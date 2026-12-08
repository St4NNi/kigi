<script setup lang="ts">
import { Brain, ChevronRight, CircleX } from 'lucide-vue-next'
import { computed, ref, watch } from 'vue'

import type { UiMessage } from '../../lib/chat'
import MarkdownView from '../MarkdownView.vue'
import CopyButton from '../ui/CopyButton.vue'
import KigiLogo from '../ui/KigiLogo.vue'
import ApprovalCard from './ApprovalCard.vue'
import ElapsedTime from './ElapsedTime.vue'
import TelemetryBar from './TelemetryBar.vue'
import ToolCard from './ToolCard.vue'
import WaitingIndicator from './WaitingIndicator.vue'

const props = defineProps<{
  message: UiMessage
  busy: boolean
  /** Epoch milliseconds when the current turn was sent. */
  startedAt?: number
  waitLabel?: string
  waitHint?: string
}>()
const emit = defineEmits<{ decide: [message: UiMessage, approved: boolean] }>()

const thinkingOpen = ref(false)
// A stored message can still say "streaming" after a reload; only the running turn is live.
const live = computed(() => props.busy && props.message.status === 'streaming')
const waiting = computed(() => live.value && !props.message.text && !props.message.reasoning && !props.message.toolCalls.length)
const thinking = computed(() => live.value && !!props.message.reasoning && !props.message.text)
const awaiting = computed(() => props.message.toolCalls.filter((call) => call.state === 'awaiting'))

// How long the model reasoned, measured only while this page watched it.
const thinkStart = ref<number | null>(null)
const thinkEnd = ref<number | null>(null)
watch(
  () => [live.value && !!props.message.reasoning, live.value && !!props.message.text] as const,
  ([reasoning, text]) => {
    if (reasoning && thinkStart.value === null) thinkStart.value = Date.now()
    if (text && thinkStart.value !== null && thinkEnd.value === null) thinkEnd.value = Date.now()
  },
  { immediate: true },
)
const thoughtFor = computed(() =>
  thinkStart.value !== null && thinkEnd.value !== null ? Math.max(1, Math.round((thinkEnd.value - thinkStart.value) / 1000)) : null,
)
</script>

<template>
  <div v-if="message.role === 'user'" class="flex justify-end">
    <div
      class="max-w-[85%] min-w-0 rounded-2xl rounded-br-md bg-raised px-4 py-2.5 text-[14.5px] leading-relaxed whitespace-pre-wrap ring-1 ring-line [overflow-wrap:anywhere]"
    >{{ message.text }}</div>
  </div>

  <div v-else class="chat-turn min-w-0">
    <div class="mb-2 flex min-w-0 items-center gap-2">
      <KigiLogo :size="20" />
      <p class="min-w-0 truncate font-mono text-[11px] text-faint" :title="message.model ?? undefined">{{ message.model ?? 'Assistant' }}</p>
    </div>

    <div class="min-w-0 space-y-3">
      <WaitingIndicator v-if="waiting && startedAt" :since="startedAt" :label="waitLabel ?? 'Waiting for response'" :hint="waitHint" />

      <div
        v-if="message.reasoning"
        class="overflow-hidden rounded-xl border bg-surface transition-colors"
        :class="thinking ? 'border-accent/30' : 'border-line'"
      >
        <button
          type="button"
          class="flex w-full min-w-0 cursor-pointer items-center gap-2 px-3 py-2 text-left text-xs text-muted hover:text-fg"
          :aria-expanded="thinkingOpen"
          @click="thinkingOpen = !thinkingOpen"
        >
          <ChevronRight :size="14" class="shrink-0 transition-transform" :class="thinkingOpen ? 'rotate-90' : ''" />
          <Brain :size="13" class="shrink-0" :class="thinking ? 'text-accent' : ''" />
          <span v-if="thinking" class="sweep-text font-medium">Thinking</span>
          <span v-else-if="thoughtFor !== null" class="font-medium">Thought for {{ thoughtFor }}s</span>
          <span v-else class="font-medium">Reasoning</span>
          <span class="num ml-auto shrink-0 text-faint">
            <template v-if="thinking && thinkStart !== null"><ElapsedTime :since="thinkStart" /> · </template>
            {{ message.reasoning.length.toLocaleString() }} chars
          </span>
        </button>
        <div
          v-if="thinking && !thinkingOpen"
          class="flex h-[4.25rem] flex-col-reverse overflow-hidden border-t border-line px-3 py-1.5 [mask-image:linear-gradient(to_bottom,transparent,black_45%)]"
          aria-hidden="true"
        >
          <p class="text-xs leading-5 whitespace-pre-wrap text-muted [overflow-wrap:anywhere]">{{ message.reasoning }}</p>
        </div>
        <p
          v-if="thinkingOpen"
          class="max-h-80 overflow-auto border-t border-line px-3 py-2.5 text-xs leading-relaxed whitespace-pre-wrap text-muted [overflow-wrap:anywhere]"
        >{{ message.reasoning }}</p>
      </div>

      <div v-if="message.text" class="min-w-0">
        <MarkdownView :source="message.text" />
        <span v-if="live" class="stream-caret" aria-hidden="true" />
      </div>

      <div v-if="message.toolCalls.length" class="space-y-2">
        <ToolCard v-for="call in message.toolCalls" :key="call.id" :call="call" />
      </div>

      <ApprovalCard
        v-if="message.approvalPending && awaiting.length"
        :calls="awaiting"
        :busy="busy"
        @decide="(approved) => emit('decide', message, approved)"
      />

      <p v-if="message.error" role="alert" class="flex items-start gap-2 rounded-lg border border-danger/30 bg-danger/5 px-3 py-2 text-xs text-danger">
        <CircleX :size="14" class="mt-px shrink-0" />
        <span class="min-w-0 [overflow-wrap:anywhere]">{{ message.error }}</span>
      </p>

      <div v-if="!live" class="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1">
        <CopyButton
          v-if="message.text"
          :text="message.text"
          label="Copy response"
          quiet
          class="turn-action"
        />
        <TelemetryBar :message="message" />
      </div>
    </div>
  </div>
</template>
