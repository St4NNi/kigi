<script setup lang="ts">
// The Kigi mark: a branching tree whose branches end in nodes, one gateway fanning out to many models.
withDefaults(defineProps<{ size?: number; tile?: boolean }>(), { size: 28, tile: true })
</script>

<template>
  <svg :width="size" :height="size" viewBox="0 0 32 32" fill="none" aria-hidden="true" class="shrink-0">
    <rect v-if="tile" width="32" height="32" rx="8" class="fill-[var(--logo-tile)] stroke-[var(--logo-ring)]" stroke-width="1" />
    <path
      d="M16 24.5V9M16 19.5l-6-6M16 19.5l6-6"
      class="stroke-[var(--logo-trunk)]"
      stroke-width="2.4"
      stroke-linecap="round"
      stroke-linejoin="round"
    />
    <circle cx="16" cy="25.2" r="2.1" class="fill-[var(--logo-trunk)]" />
    <circle cx="16" cy="7.6" r="3" class="fill-[var(--logo-node)]" />
    <circle cx="9.2" cy="12.6" r="2.7" class="fill-[var(--logo-node)]" />
    <circle cx="22.8" cy="12.6" r="2.7" class="fill-[var(--logo-node)]" />
  </svg>
</template>
