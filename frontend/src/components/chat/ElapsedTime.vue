<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue'

/** Seconds since `since` (epoch milliseconds), updated every second while mounted. */
const props = defineProps<{ since: number }>()

const now = ref(Date.now())
const timer = window.setInterval(() => (now.value = Date.now()), 1000)
onBeforeUnmount(() => window.clearInterval(timer))

const text = computed(() => {
  const seconds = Math.max(0, Math.floor((now.value - props.since) / 1000))
  if (seconds < 60) return `${seconds}s`
  return `${Math.floor(seconds / 60)}m ${String(seconds % 60).padStart(2, '0')}s`
})
</script>

<template>
  <span class="num tabular-nums">{{ text }}</span>
</template>
