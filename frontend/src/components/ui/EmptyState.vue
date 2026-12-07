<script setup lang="ts">
import type { Component } from 'vue'

defineProps<{ title: string; text?: string; icon?: Component }>()
</script>

<template>
  <div class="flex flex-col items-center justify-center px-6 py-12 text-center">
    <div v-if="icon" class="mb-3 flex h-10 w-10 items-center justify-center rounded-xl border border-line bg-raised text-muted">
      <component :is="icon" :size="18" />
    </div>
    <p class="text-[13px] font-medium">{{ title }}</p>
    <p v-if="text" class="mt-1 max-w-sm text-xs text-muted">{{ text }}</p>
    <div v-if="$slots.default" class="mt-4 flex gap-2">
      <slot />
    </div>
  </div>
</template>
