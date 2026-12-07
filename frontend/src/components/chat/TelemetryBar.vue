<script setup lang="ts">
import { computed } from 'vue'

import type { UiMessage } from '../../lib/chat'
import { formatMs, formatNumber, formatUsd } from '../../lib/format'

const props = defineProps<{ message: UiMessage }>()

const items = computed(() => {
  const usage = props.message.usage
  const list: { label: string; value: string; title?: string }[] = []
  if (props.message.inputTokens !== null) list.push({ label: 'in', value: formatNumber(props.message.inputTokens) })
  if (props.message.outputTokens !== null) list.push({ label: 'out', value: formatNumber(props.message.outputTokens) })
  if (!usage) return list
  if (usage.reasoning_tokens) list.push({ label: 'reasoning', value: formatNumber(usage.reasoning_tokens) })
  if (usage.cache_read_tokens) list.push({ label: 'cached', value: formatNumber(usage.cache_read_tokens) })
  if (usage.tokens_per_sec !== null) list.push({ label: 'tok/s', value: usage.tokens_per_sec.toFixed(1) })
  if (usage.ttft_ms !== null) list.push({ label: 'TTFT', value: formatMs(usage.ttft_ms), title: 'Time to first token' })
  if (usage.duration_ms !== null) list.push({ label: 'total', value: formatMs(usage.duration_ms) })
  list.push({
    label: usage.estimated ? 'est. cost' : 'cost',
    value: formatUsd(usage.cost_nusd),
    title: usage.estimated ? 'The backend did not report usage; tokens were estimated' : undefined,
  })
  return list
})
</script>

<template>
  <div v-if="items.length" class="flex flex-wrap gap-x-3 gap-y-1 font-mono text-[11px] text-faint">
    <span v-for="item in items" :key="item.label" :title="item.title">
      <span class="text-muted">{{ item.value }}</span> {{ item.label }}
    </span>
  </div>
</template>
