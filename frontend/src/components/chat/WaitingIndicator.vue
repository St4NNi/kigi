<script setup lang="ts">
import { onBeforeUnmount, ref } from 'vue'

import ElapsedTime from './ElapsedTime.vue'

/** Shown from the moment a message is sent until the first token arrives. */
const props = defineProps<{ since: number; label: string; hint?: string }>()

const HINT_AFTER_MS = 10_000
const late = ref(Date.now() - props.since >= HINT_AFTER_MS)
const timer = window.setTimeout(() => (late.value = true), Math.max(0, props.since + HINT_AFTER_MS - Date.now()))
onBeforeUnmount(() => window.clearTimeout(timer))
</script>

<template>
  <div role="status" aria-live="polite" class="inline-flex max-w-full flex-col gap-1.5 rounded-xl border border-line bg-surface px-3.5 py-2.5">
    <p class="flex min-w-0 items-center gap-2.5 text-[13px]">
      <span class="wait-dots shrink-0" aria-hidden="true"><span /><span /><span /></span>
      <span class="truncate text-fg">{{ label }}</span>
      <ElapsedTime :since="since" class="shrink-0 text-xs text-faint" />
    </p>
    <p v-if="hint && late" class="text-xs text-muted">{{ hint }}</p>
  </div>
</template>
