<script setup lang="ts">
import { Brain, ChevronRight, CircleX, TreePine } from 'lucide-vue-next'
import { computed, ref } from 'vue'

import type { UiMessage } from '../../lib/chat'
import MarkdownView from '../MarkdownView.vue'
import ApprovalCard from './ApprovalCard.vue'
import TelemetryBar from './TelemetryBar.vue'
import ToolCard from './ToolCard.vue'

const props = defineProps<{ message: UiMessage; busy: boolean }>()
const emit = defineEmits<{ decide: [message: UiMessage, approved: boolean] }>()

const thinkingOpen = ref(false)
const streaming = computed(() => props.message.status === 'streaming')
const awaiting = computed(() => props.message.toolCalls.filter((call) => call.state === 'awaiting'))
</script>

<template>
  <div v-if="message.role === 'user'" class="flex justify-end">
    <div class="max-w-[85%] rounded-2xl rounded-br-md border border-line bg-raised px-4 py-2.5 text-[14px] leading-relaxed whitespace-pre-wrap break-words">{{ message.text }}</div>
  </div>

  <div v-else class="flex gap-3">
    <div class="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-accent/10 text-accent ring-1 ring-accent/25">
      <TreePine :size="14" />
    </div>
    <div class="min-w-0 flex-1 space-y-3">
      <p v-if="message.model" class="font-mono text-[11px] text-faint">{{ message.model }}</p>

      <div v-if="message.reasoning" class="rounded-lg border border-line bg-surface">
        <button
          type="button"
          class="flex w-full cursor-pointer items-center gap-2 px-3 py-2 text-left text-xs text-muted hover:text-fg"
          :aria-expanded="thinkingOpen"
          @click="thinkingOpen = !thinkingOpen"
        >
          <ChevronRight :size="14" class="transition-transform" :class="thinkingOpen ? 'rotate-90' : ''" />
          <Brain :size="13" />
          {{ streaming && !message.text ? 'Thinking' : 'Reasoning' }}
          <span class="num text-faint">{{ message.reasoning.length.toLocaleString() }} chars</span>
        </button>
        <p v-if="thinkingOpen" class="max-h-80 overflow-auto border-t border-line px-3 py-2.5 text-xs leading-relaxed whitespace-pre-wrap text-muted">{{ message.reasoning }}</p>
      </div>

      <div v-if="message.text || (streaming && !message.toolCalls.length)">
        <MarkdownView :source="message.text" />
        <span v-if="streaming" class="stream-caret" aria-hidden="true" />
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
        <span class="break-words">{{ message.error }}</span>
      </p>

      <TelemetryBar v-if="!streaming" :message="message" />
    </div>
  </div>
</template>
