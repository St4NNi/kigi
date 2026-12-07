<script setup lang="ts">
import type { Component } from 'vue'

defineProps<{ label: string; value: string; sub?: string; icon?: Component }>()
</script>

<template>
  <div class="card px-4 py-3.5">
    <div class="flex items-center justify-between text-xs text-muted">
      <span>{{ label }}</span>
      <component :is="icon" v-if="icon" :size="14" class="text-faint" />
    </div>
    <p class="num mt-2 text-xl font-semibold tracking-tight">{{ value }}</p>
    <p v-if="sub" class="num mt-0.5 text-xs text-faint">{{ sub }}</p>
  </div>
</template>
