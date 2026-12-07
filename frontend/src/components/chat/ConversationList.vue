<script setup lang="ts">
import { Archive, ArchiveRestore, Check, MessageSquarePlus, Pencil, Search, Trash2 } from 'lucide-vue-next'
import { computed, nextTick, ref } from 'vue'

import type { Conversation } from '../../api/types'
import { relativeTime } from '../../lib/format'
import Segmented from '../ui/Segmented.vue'

const props = defineProps<{ conversations: Conversation[]; activeId: string | null; loading: boolean }>()
const archived = defineModel<boolean>('archived', { required: true })
const emit = defineEmits<{
  open: [id: string]
  create: []
  rename: [conversation: Conversation, title: string]
  archive: [conversation: Conversation, archived: boolean]
  remove: [conversation: Conversation]
}>()

const filter = ref('')
const editing = ref<string | null>(null)
const draft = ref('')
const input = ref<HTMLInputElement[]>([])

const visible = computed(() => {
  const needle = filter.value.trim().toLowerCase()
  return [...props.conversations]
    .filter((item) => !needle || item.title.toLowerCase().includes(needle))
    .sort((a, b) => b.updated_at - a.updated_at)
})

async function startRename(conversation: Conversation): Promise<void> {
  editing.value = conversation.id
  draft.value = conversation.title
  await nextTick()
  input.value[0]?.select()
}

function commitRename(conversation: Conversation): void {
  if (editing.value !== conversation.id) return
  const title = draft.value.trim()
  editing.value = null
  if (title && title !== conversation.title) emit('rename', conversation, title)
}
</script>

<template>
  <div class="flex h-full flex-col">
    <div class="space-y-2.5 border-b border-line p-3">
      <button type="button" class="btn btn-primary w-full" @click="emit('create')">
        <MessageSquarePlus :size="14" /> New chat
      </button>
      <div class="relative">
        <Search :size="13" class="absolute top-1/2 left-2.5 -translate-y-1/2 text-faint" />
        <input v-model="filter" class="input h-8 pl-8" placeholder="Filter conversations" aria-label="Filter conversations" />
      </div>
      <Segmented
        v-model="archived"
        class="w-full [&>button]:flex-1"
        label="Conversation list"
        :options="[
          { value: false, label: 'Active' },
          { value: true, label: 'Archived' },
        ]"
      />
    </div>
    <ul class="flex-1 space-y-0.5 overflow-y-auto p-2">
      <li v-if="!loading && !visible.length" class="px-3 py-8 text-center text-xs text-faint">
        {{ archived ? 'No archived conversations.' : 'No conversations yet.' }}
      </li>
      <li v-for="conversation in visible" :key="conversation.id">
        <div
          class="group flex items-center gap-1 rounded-lg pr-1 transition-colors"
          :class="conversation.id === activeId ? 'bg-raised' : 'hover:bg-raised/50'"
        >
          <form v-if="editing === conversation.id" class="flex flex-1 items-center gap-1 p-1" @submit.prevent="commitRename(conversation)">
            <input
              ref="input"
              v-model="draft"
              class="input h-7 px-2"
              aria-label="Conversation title"
              @keydown.esc="editing = null"
              @blur="commitRename(conversation)"
            />
            <button type="submit" class="btn btn-ghost btn-icon h-7 w-7" aria-label="Save title"><Check :size="13" /></button>
          </form>
          <template v-else>
            <button type="button" class="min-w-0 flex-1 cursor-pointer px-2.5 py-2 text-left" @click="emit('open', conversation.id)">
              <p class="truncate text-[13px]" :class="conversation.id === activeId ? 'font-medium' : ''">
                {{ conversation.title || 'Untitled' }}
              </p>
              <p class="mt-0.5 flex gap-1.5 truncate text-[11px] text-faint">
                <span class="truncate font-mono">{{ conversation.model_name }}</span>
                <span class="shrink-0">{{ relativeTime(conversation.updated_at) }}</span>
              </p>
            </button>
            <div class="hidden shrink-0 group-focus-within:flex group-hover:flex">
              <button type="button" class="btn btn-ghost btn-icon h-7 w-7" title="Rename" aria-label="Rename" @click="startRename(conversation)">
                <Pencil :size="13" />
              </button>
              <button
                type="button"
                class="btn btn-ghost btn-icon h-7 w-7"
                :title="conversation.archived ? 'Restore' : 'Archive'"
                :aria-label="conversation.archived ? 'Restore' : 'Archive'"
                @click="emit('archive', conversation, !conversation.archived)"
              >
                <component :is="conversation.archived ? ArchiveRestore : Archive" :size="13" />
              </button>
              <button
                type="button"
                class="btn btn-ghost btn-icon h-7 w-7 hover:text-danger"
                title="Delete"
                aria-label="Delete"
                @click="emit('remove', conversation)"
              >
                <Trash2 :size="13" />
              </button>
            </div>
          </template>
        </div>
      </li>
    </ul>
  </div>
</template>
