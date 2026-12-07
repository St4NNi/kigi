<script setup lang="ts">
defineProps<{ label: string; hint?: string; for?: string }>()
</script>

<template>
  <div>
    <label class="label" :for="$props.for">{{ label }}</label>
    <slot />
    <p v-if="hint" class="hint">{{ hint }}</p>
  </div>
</template>
