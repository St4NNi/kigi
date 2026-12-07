<script setup lang="ts">
export type Tone = 'neutral' | 'accent' | 'cloud' | 'pq' | 'info' | 'warn' | 'danger'

withDefaults(defineProps<{ tone?: Tone; mono?: boolean }>(), { tone: 'neutral', mono: false })

const tones: Record<Tone, string> = {
  neutral: 'bg-raised text-muted ring-line-strong',
  accent: 'bg-accent/10 text-accent ring-accent/25',
  cloud: 'bg-cloud/10 text-cloud ring-cloud/25',
  pq: 'bg-pq/10 text-pq ring-pq/25',
  info: 'bg-info/10 text-info ring-info/25',
  warn: 'bg-warn/10 text-warn ring-warn/25',
  danger: 'bg-danger/10 text-danger ring-danger/25',
}
</script>

<template>
  <span
    class="inline-flex h-5 shrink-0 items-center gap-1 rounded-md px-1.5 text-[11px] font-medium whitespace-nowrap ring-1 ring-inset"
    :class="[tones[tone], mono ? 'font-mono' : '']"
  >
    <slot />
  </span>
</template>
