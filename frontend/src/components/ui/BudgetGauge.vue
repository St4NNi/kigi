<script setup lang="ts">
import { computed } from 'vue'

import type { BudgetWindow } from '../../api/types'
import { formatUsd } from '../../lib/format'

const props = defineProps<{ label: string; window: BudgetWindow | null }>()

const used = computed(() => (props.window ? props.window.spent_nusd + props.window.reserved_nusd : 0))
const limit = computed(() => props.window?.limit_nusd ?? null)
const percent = (value: number) => (limit.value ? Math.min(100, (value / limit.value) * 100) : 0)
const spentPct = computed(() => percent(props.window?.spent_nusd ?? 0))
const reservedPct = computed(() => Math.min(100 - spentPct.value, percent(props.window?.reserved_nusd ?? 0)))
const usedPct = computed(() => (limit.value ? (used.value / limit.value) * 100 : 0))
const tone = computed(() => (usedPct.value >= 95 ? 'bg-danger' : usedPct.value >= 80 ? 'bg-warn' : 'bg-accent'))
</script>

<template>
  <div class="card px-4 py-3.5">
    <div class="flex items-baseline justify-between gap-2">
      <span class="text-xs text-muted">{{ label }}</span>
      <span v-if="limit" class="num text-xs" :class="usedPct >= 80 ? 'text-warn' : 'text-faint'">
        {{ usedPct.toFixed(usedPct < 10 ? 1 : 0) }}%
      </span>
      <span v-else class="text-xs text-faint">No limit</span>
    </div>
    <p class="mt-2 flex items-baseline gap-1.5">
      <span class="num text-xl font-semibold tracking-tight">{{ formatUsd(window?.spent_nusd ?? 0) }}</span>
      <span v-if="limit" class="num text-xs text-faint">of {{ formatUsd(limit) }}</span>
    </p>
    <div
      class="mt-3 flex h-1.5 overflow-hidden rounded-full bg-raised"
      role="meter"
      :aria-label="label"
      :aria-valuenow="Math.round(usedPct)"
      aria-valuemin="0"
      aria-valuemax="100"
    >
      <div class="h-full transition-all" :class="tone" :style="{ width: `${limit ? spentPct : 0}%` }" />
      <div class="h-full bg-warn/50 transition-all" :style="{ width: `${reservedPct}%` }" />
    </div>
    <p class="num mt-2 text-[11px] text-faint">
      {{ formatUsd(window?.reserved_nusd ?? 0) }} reserved by requests in flight
    </p>
  </div>
</template>
