<script setup lang="ts">
import { ArrowUp, LoaderCircle, Lock, PanelLeft, Plug, ScrollText, SlidersHorizontal, Square, SquarePen } from 'lucide-vue-next'
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'

import { api, errorMessage, seg } from '../api/client'
import { streamChat } from '../api/sse'
import type {
  CatalogModel,
  Conversation,
  ConversationDetail,
  ChatMessage,
  SendMessageRequest,
  ToolDescriptor,
} from '../api/types'
import ChatMessageView from '../components/chat/ChatMessage.vue'
import ChatSettings from '../components/chat/ChatSettings.vue'
import ConversationList from '../components/chat/ConversationList.vue'
import ModelPicker from '../components/chat/ModelPicker.vue'
import SystemPromptPanel from '../components/chat/SystemPromptPanel.vue'
import Badge from '../components/ui/Badge.vue'
import KigiLogo from '../components/ui/KigiLogo.vue'
import { type UiMessage, applyEvent, fromStored, newMessage } from '../lib/chat'
import { useAuthStore } from '../stores/auth'
import { useConfirmStore } from '../stores/confirm'
import { useToastStore } from '../stores/toast'

const MODEL_KEY = 'kigi.chat.model'

const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const toast = useToastStore()
const confirm = useConfirmStore()

const conversations = ref<Conversation[]>([])
const showArchived = ref(false)
const listLoading = ref(true)
const listOpen = ref(false)
const current = ref<Conversation | null>(null)
const messages = ref<UiMessage[]>([])
const opening = ref(false)
const models = ref<CatalogModel[]>([])
const tools = ref<ToolDescriptor[]>([])

const modelName = ref('')
const systemPrompt = ref('')
const temperature = ref<number | null>(null)
const maxTokens = ref<number | null>(null)
const effort = ref('')
const mcpEnabled = ref(false)
const panel = ref<'system' | 'params' | null>(null)

const draft = ref('')
const streaming = ref(false)
/** Epoch milliseconds when the running turn was sent. */
const turnStart = ref(0)
/** True from sending until the server starts the assistant message. */
const awaitingStart = ref(false)
const pending = ref<UiMessage>(newMessage('assistant'))
let controller: AbortController | null = null
const scroller = ref<HTMLElement | null>(null)
const composer = ref<HTMLTextAreaElement | null>(null)

const chatModels = computed(() => models.value.filter((model) => model.kind === 'chat'))
const selectedModel = computed(() => chatModels.value.find((model) => model.name === modelName.value) ?? null)
const localModel = computed(() => selectedModel.value?.is_local ?? false)
const waitLabel = computed(() => (localModel.value && !selectedModel.value?.loaded ? 'Loading model' : 'Waiting for response'))
const waitHint = computed(() => (localModel.value ? 'Local models may take a moment to load into memory.' : undefined))
const systemPreview = computed(() => {
  const text = systemPrompt.value.trim()
  return text ? `System prompt: ${text.length > 160 ? `${text.slice(0, 160)}…` : text}` : 'Set a system prompt'
})
const mcpAllowed = computed(() => auth.policy?.mcp_enabled ?? false)
const activeId = computed(() => (typeof route.params.id === 'string' && route.params.id ? route.params.id : null))

function defaultModel(): string {
  let stored: string | null = null
  try {
    stored = localStorage.getItem(MODEL_KEY)
  } catch {
    stored = null
  }
  const list = chatModels.value
  const pick =
    list.find((model) => model.name === stored) ??
    list.find((model) => model.is_local && model.loaded && model.available) ??
    list.find((model) => model.available) ??
    list[0]
  return pick?.name ?? ''
}

async function scrollToEnd(force = false): Promise<void> {
  const element = scroller.value
  if (!element) return
  const near = element.scrollHeight - element.scrollTop - element.clientHeight < 160
  if (!force && !near) return
  await nextTick()
  element.scrollTop = element.scrollHeight
}

function upsertListed(conversation: Conversation): void {
  const index = conversations.value.findIndex((item) => item.id === conversation.id)
  if (conversation.archived !== showArchived.value) {
    if (index >= 0) conversations.value.splice(index, 1)
  } else if (index >= 0) {
    conversations.value[index] = conversation
  } else {
    conversations.value.unshift(conversation)
  }
  if (current.value?.id === conversation.id) current.value = conversation
}

async function loadList(): Promise<void> {
  listLoading.value = true
  try {
    const result = await api.get<{ conversations: Conversation[] }>('/api/portal/conversations', {
      archived: showArchived.value,
    })
    conversations.value = result.conversations
  } catch (err) {
    toast.error(err, 'Could not load conversations')
  } finally {
    listLoading.value = false
  }
}

function stop(): void {
  controller?.abort()
}

async function openConversation(id: string | null): Promise<void> {
  stop()
  listOpen.value = false
  if (!id) {
    current.value = null
    messages.value = []
    systemPrompt.value = ''
    mcpEnabled.value = false
    modelName.value ||= defaultModel()
    await nextTick()
    composer.value?.focus()
    return
  }
  opening.value = true
  try {
    const path = `/api/portal/conversations/${seg(id)}`
    let result = await api.get<ConversationDetail>(path, { limit: 200 })
    let stored: ChatMessage[] = result.messages
    while (result.has_more && result.next_before_seq !== null) {
      result = await api.get<ConversationDetail>(path, { limit: 200, before_seq: result.next_before_seq })
      stored = [...result.messages, ...stored]
    }
    current.value = result.conversation
    messages.value = fromStored(stored)
    modelName.value = result.conversation.model_name
    systemPrompt.value = result.conversation.system_prompt ?? ''
    mcpEnabled.value = result.conversation.mcp_enabled && mcpAllowed.value
    await scrollToEnd(true)
  } catch (err) {
    toast.error(err, 'Could not open the conversation')
    await router.replace({ name: 'chat' })
  } finally {
    opening.value = false
  }
}

async function patchConversation(conversation: Conversation, body: Partial<Conversation>): Promise<void> {
  try {
    const result = await api.patch<{ conversation: Conversation }>(
      `/api/portal/conversations/${seg(conversation.id)}`,
      body,
    )
    upsertListed(result.conversation)
  } catch (err) {
    toast.error(err, 'Could not save the conversation')
  }
}

watch(activeId, (id) => {
  if (id && id === current.value?.id) return
  void openConversation(id)
})
watch(showArchived, loadList)
watch(modelName, (name) => {
  if (!name) return
  try {
    localStorage.setItem(MODEL_KEY, name)
  } catch {
    // Remembering the model is optional.
  }
  if (current.value && name !== current.value.model_name) void patchConversation(current.value, { model_name: name })
})
watch(mcpEnabled, (enabled) => {
  if (current.value && enabled !== current.value.mcp_enabled) void patchConversation(current.value, { mcp_enabled: enabled })
})

function commitSystem(): void {
  const prompt = systemPrompt.value.trim() || null
  if (current.value && prompt !== current.value.system_prompt) void patchConversation(current.value, { system_prompt: prompt })
}

async function run(path: string, body: unknown): Promise<void> {
  const list = messages.value
  const active = new AbortController()
  controller = active
  streaming.value = true
  turnStart.value = Date.now()
  pending.value = { ...newMessage('assistant'), model: modelName.value || null }
  awaitingStart.value = true
  void scrollToEnd(true)
  let live: UiMessage | null = null
  try {
    for await (const event of streamChat(path, body, active.signal)) {
      if (event.event === 'message_start' || event.event === 'error') awaitingStart.value = false
      live = applyEvent(list, live, event)
      void scrollToEnd()
    }
  } catch (err) {
    if (!active.signal.aborted) {
      live = applyEvent(list, live, { event: 'error', data: { code: 'request_failed', message: errorMessage(err) } })
    }
  } finally {
    for (const message of list) if (message.status === 'streaming') message.status = 'complete'
    if (controller === active) controller = null
    awaitingStart.value = false
    streaming.value = false
    void loadList()
  }
}

async function send(): Promise<void> {
  const content = draft.value.trim()
  if (!content || streaming.value) return
  if (!modelName.value) {
    toast.info('Choose a model first')
    return
  }
  let conversation = current.value
  if (!conversation) {
    try {
      const result = await api.post<{ conversation: Conversation }>('/api/portal/conversations', {
        model_name: modelName.value,
        title: content.split('\n')[0]!.slice(0, 60),
        system_prompt: systemPrompt.value.trim() || null,
        mcp_enabled: mcpEnabled.value,
        local_only: localModel.value,
      })
      conversation = result.conversation
      current.value = conversation
      if (showArchived.value) showArchived.value = false
      else upsertListed(conversation)
      await router.replace({ name: 'chat', params: { id: conversation.id } })
    } catch (err) {
      toast.error(err, 'Could not start the conversation')
      return
    }
  }
  draft.value = ''
  resize()
  if (panel.value === 'system') panel.value = null
  messages.value.push(newMessage('user', content))
  await scrollToEnd(true)
  const body: SendMessageRequest = {
    content,
    model_name: modelName.value,
    mcp_enabled: mcpEnabled.value,
    local_only: localModel.value,
  }
  if (temperature.value !== null) body.temperature = temperature.value
  if (maxTokens.value) body.max_tokens = maxTokens.value
  if (effort.value) body.reasoning_effort = effort.value
  await run(`/api/portal/conversations/${seg(conversation.id)}/messages`, body)
}

async function decide(message: UiMessage, approved: boolean): Promise<void> {
  if (!current.value || !message.id || streaming.value) return
  message.approvalPending = false
  for (const call of message.toolCalls) if (call.state === 'awaiting') call.state = approved ? 'running' : 'denied'
  await run(`/api/portal/conversations/${seg(current.value.id)}/approvals/${seg(message.id)}`, { approved })
}

async function remove(conversation: Conversation): Promise<void> {
  const ok = await confirm.ask({
    title: 'Delete conversation',
    message: `"${conversation.title || 'Untitled'}" and all its messages will be deleted. This cannot be undone.`,
    confirmLabel: 'Delete',
    danger: true,
  })
  if (!ok) return
  try {
    await api.del(`/api/portal/conversations/${seg(conversation.id)}`)
    conversations.value = conversations.value.filter((item) => item.id !== conversation.id)
    if (current.value?.id === conversation.id) await router.push({ name: 'chat' })
  } catch (err) {
    toast.error(err, 'Could not delete the conversation')
  }
}

function resize(): void {
  const element = composer.value
  if (!element) return
  element.style.height = 'auto'
  element.style.height = `${Math.min(element.scrollHeight, 220)}px`
}

function onKey(event: KeyboardEvent): void {
  if (event.key === 'Enter' && !event.shiftKey && !event.isComposing) {
    event.preventDefault()
    void send()
  }
}

onMounted(async () => {
  const [modelResult, toolResult] = await Promise.allSettled([
    api.get<{ models: CatalogModel[] }>('/api/portal/models'),
    mcpAllowed.value ? api.get<{ tools: ToolDescriptor[] }>('/api/portal/tools') : Promise.resolve({ tools: [] }),
  ])
  if (modelResult.status === 'fulfilled') models.value = modelResult.value.models
  else toast.error(modelResult.reason, 'Could not load models')
  if (toolResult.status === 'fulfilled') tools.value = toolResult.value.tools
  await Promise.all([loadList(), openConversation(activeId.value)])
})
onBeforeUnmount(stop)
</script>

<template>
  <div class="flex h-[calc(100dvh-3.5rem)] md:h-dvh">
    <div v-if="listOpen" class="fixed inset-0 z-30 bg-black/50 lg:hidden" @click="listOpen = false" />
    <aside
      class="fixed inset-y-0 left-0 z-40 w-72 max-w-[85vw] border-r border-line bg-surface transition-transform md:left-60 lg:static lg:z-auto lg:w-64 lg:max-w-none lg:translate-x-0 xl:w-72"
      :class="listOpen ? 'translate-x-0' : '-translate-x-[calc(100%+15rem)]'"
    >
      <ConversationList
        v-model:archived="showArchived"
        :conversations="conversations"
        :active-id="current?.id ?? null"
        :loading="listLoading"
        @open="(id) => router.push({ name: 'chat', params: { id } })"
        @create="router.push({ name: 'chat' })"
        @rename="(conversation, title) => patchConversation(conversation, { title })"
        @archive="(conversation, archived) => patchConversation(conversation, { archived })"
        @remove="remove"
      />
    </aside>

    <section class="flex min-w-0 flex-1 flex-col bg-canvas">
      <header class="flex h-14 shrink-0 items-center gap-2 border-b border-line bg-surface/60 px-3 backdrop-blur md:px-4">
        <button type="button" class="btn btn-ghost btn-icon lg:hidden" aria-label="Conversations" @click="listOpen = true">
          <PanelLeft :size="16" />
        </button>
        <p class="min-w-0 flex-1 truncate text-[13px] font-medium" :title="current?.title">{{ current ? current.title || 'Untitled' : 'New chat' }}</p>
        <Badge v-if="current?.local_only" tone="accent" title="Every turn uses local backends only">
          <Lock :size="11" />
          Local only
        </Badge>
        <button type="button" class="btn btn-ghost btn-icon" aria-label="New chat" title="New chat" @click="router.push({ name: 'chat' })">
          <SquarePen :size="15" />
        </button>
      </header>

      <div ref="scroller" class="min-h-0 flex-1 overflow-y-auto">
        <div v-if="opening" class="flex justify-center py-16 text-faint"><LoaderCircle :size="20" class="animate-spin" /></div>
        <div
          v-else-if="!messages.length"
          class="flex min-h-full flex-col items-center justify-center bg-[radial-gradient(ellipse_60%_45%_at_50%_40%,color-mix(in_oklab,var(--accent)_8%,transparent),transparent)] px-6 py-10 text-center"
        >
          <KigiLogo :size="48" />
          <p class="mt-5 text-lg font-semibold tracking-tight">Start a conversation</p>
          <p class="mt-1.5 max-w-sm text-[13px] leading-relaxed text-muted">
            Pick a local or cloud model below and ask anything. Conversations are saved to your Kigi account.
          </p>
          <button type="button" class="chip mt-5" :class="systemPrompt.trim() ? 'chip-on' : ''" @click="panel = 'system'">
            <ScrollText :size="13" /> {{ systemPrompt.trim() ? 'Edit the system prompt' : 'Add a system prompt' }}
          </button>
          <p v-if="!chatModels.length" class="mt-4 text-xs text-warn">No chat models are available to you yet.</p>
        </div>
        <div v-else class="mx-auto max-w-3xl space-y-8 px-4 py-8 md:px-6">
          <ChatMessageView
            v-for="message in messages"
            :key="message.key"
            :message="message"
            :busy="streaming"
            :started-at="turnStart"
            :wait-label="waitLabel"
            :wait-hint="waitHint"
            @decide="decide"
          />
          <ChatMessageView
            v-if="awaitingStart"
            :message="pending"
            busy
            :started-at="turnStart"
            :wait-label="waitLabel"
            :wait-hint="waitHint"
          />
        </div>
      </div>

      <footer class="shrink-0 px-3 pb-3 md:px-6 md:pb-5">
        <div class="mx-auto max-w-3xl">
          <SystemPromptPanel
            v-if="panel === 'system'"
            v-model="systemPrompt"
            :saved="current !== null"
            @commit="commitSystem"
            @close="panel = null"
          />
          <ChatSettings
            v-else-if="panel === 'params'"
            v-model:temperature="temperature"
            v-model:max-tokens="maxTokens"
            v-model:effort="effort"
            v-model:mcp-enabled="mcpEnabled"
            :tools="tools"
            :mcp-allowed="mcpAllowed"
            @close="panel = null"
          />
          <form
            class="@container rounded-2xl border border-line bg-surface shadow-(--shadow-lg) transition-colors focus-within:border-accent/50 focus-within:ring-4 focus-within:ring-accent/10"
            @submit.prevent="send"
          >
            <textarea
              ref="composer"
              v-model="draft"
              rows="1"
              class="block max-h-56 w-full resize-none bg-transparent px-4 pt-3.5 pb-1.5 text-[14.5px] leading-relaxed outline-none placeholder:text-faint"
              placeholder="Message the model"
              aria-label="Message"
              @input="resize"
              @keydown="onKey"
            />
            <div class="flex min-w-0 items-center gap-1.5 px-2.5 pb-2.5">
              <ModelPicker v-model="modelName" :models="chatModels" />
              <button
                type="button"
                class="chip"
                :class="[systemPrompt.trim() ? 'chip-on' : '', panel === 'system' ? 'bg-raised' : '']"
                :title="systemPreview"
                aria-label="System prompt"
                :aria-expanded="panel === 'system'"
                @click="panel = panel === 'system' ? null : 'system'"
              >
                <ScrollText :size="13" class="shrink-0" /><span class="hidden @sm:inline">System prompt</span>
              </button>
              <button
                v-if="mcpAllowed"
                type="button"
                class="chip"
                :class="mcpEnabled ? 'chip-on' : ''"
                :title="mcpEnabled ? 'MCP tools are on' : 'MCP tools are off'"
                aria-label="MCP tools"
                :aria-pressed="mcpEnabled"
                @click="mcpEnabled = !mcpEnabled"
              >
                <Plug :size="13" class="shrink-0" /><span class="hidden @lg:inline">Tools</span>
              </button>
              <button
                type="button"
                class="chip"
                :class="panel === 'params' ? 'bg-raised text-fg' : ''"
                title="Parameters and tools"
                aria-label="Parameters"
                :aria-expanded="panel === 'params'"
                @click="panel = panel === 'params' ? null : 'params'"
              >
                <SlidersHorizontal :size="13" class="shrink-0" /><span class="hidden @xl:inline">Parameters</span>
              </button>
              <span class="min-w-0 flex-1" />
              <button
                v-if="streaming"
                type="button"
                class="flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center rounded-full bg-fg text-canvas transition-opacity hover:opacity-85"
                aria-label="Stop"
                title="Stop"
                @click="stop"
              >
                <Square :size="12" fill="currentColor" />
              </button>
              <button
                v-else
                type="submit"
                class="flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center rounded-full bg-accent text-accent-fg transition-colors hover:bg-accent-strong disabled:cursor-not-allowed disabled:bg-raised disabled:text-faint"
                aria-label="Send"
                title="Send"
                :disabled="!draft.trim() || !modelName"
              >
                <ArrowUp :size="16" />
              </button>
            </div>
          </form>
          <p class="mt-2 hidden text-center text-[11px] text-faint sm:block">
            <span class="kbd">Enter</span> to send, <span class="kbd">Shift</span>+<span class="kbd">Enter</span> for a new line
          </p>
        </div>
      </footer>
    </section>
  </div>
</template>
