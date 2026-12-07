<script setup lang="ts">
import { ChevronRight, LoaderCircle, Wrench } from 'lucide-vue-next'
import { computed, ref, watch } from 'vue'

import type { UiToolCall } from '../../lib/chat'
import { prettyJson } from '../../lib/format'
import Badge, { type Tone } from '../ui/Badge.vue'

const props = defineProps<{ call: UiToolCall }>()
const open = ref(props.call.state === 'awaiting' || props.call.state === 'error')
watch(
  () => props.call.state,
  (state) => {
    if (state === 'error') open.value = true
  },
)

const states: Record<UiToolCall['state'], { label: string; tone: Tone }> = {
  running: { label: 'Running', tone: 'info' },
  awaiting: { label: 'Needs approval', tone: 'warn' },
  done: { label: 'Done', tone: 'accent' },
  error: { label: 'Failed', tone: 'danger' },
  denied: { label: 'Denied', tone: 'neutral' },
}
const state = computed(() => states[props.call.state])
</script>

<template>
  <div class="overflow-hidden rounded-lg border border-line bg-surface">
    <button
      type="button"
      class="flex w-full cursor-pointer items-center gap-2 px-3 py-2 text-left hover:bg-raised/50"
      :aria-expanded="open"
      @click="open = !open"
    >
      <ChevronRight :size="14" class="shrink-0 text-faint transition-transform" :class="open ? 'rotate-90' : ''" />
      <Wrench :size="13" class="shrink-0 text-muted" />
      <span class="min-w-0 flex-1 truncate font-mono text-xs">{{ call.name }}</span>
      <Badge v-if="call.autoRun === true" mono>auto-run</Badge>
      <Badge :tone="state.tone">
        <LoaderCircle v-if="call.state === 'running'" :size="11" class="animate-spin" />
        {{ state.label }}
      </Badge>
    </button>
    <div v-if="open" class="space-y-2 border-t border-line px-3 py-2.5">
      <div>
        <p class="mb-1 text-[11px] font-medium tracking-wide text-faint uppercase">Arguments</p>
        <pre class="max-h-56 overflow-auto rounded-md bg-canvas p-2 font-mono text-xs whitespace-pre-wrap break-all">{{ prettyJson(call.arguments || '{}') }}</pre>
      </div>
      <div v-if="call.result !== null">
        <p class="mb-1 text-[11px] font-medium tracking-wide uppercase" :class="call.state === 'error' ? 'text-danger' : 'text-faint'">
          Result
        </p>
        <pre class="max-h-72 overflow-auto rounded-md bg-canvas p-2 font-mono text-xs whitespace-pre-wrap break-words">{{ call.result }}</pre>
      </div>
    </div>
  </div>
</template>
