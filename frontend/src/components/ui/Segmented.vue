<script setup lang="ts" generic="T extends string | number | boolean">
const model = defineModel<T>({ required: true })
defineProps<{ options: { value: T; label: string }[]; label?: string }>()
</script>

<template>
  <div role="tablist" :aria-label="label" class="inline-flex rounded-lg border border-line bg-raised p-0.5">
    <button
      v-for="option in options"
      :key="String(option.value)"
      type="button"
      role="tab"
      :aria-selected="model === option.value"
      class="h-7 cursor-pointer rounded-md px-2.5 text-xs font-medium transition-colors"
      :class="model === option.value ? 'bg-surface text-fg shadow-sm ring-1 ring-line' : 'text-muted hover:text-fg'"
      @click="model = option.value"
    >
      {{ option.label }}
    </button>
  </div>
</template>
