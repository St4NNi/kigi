<script setup lang="ts">
const model = defineModel<boolean>({ required: true })
defineProps<{ label: string; disabled?: boolean }>()
</script>

<template>
  <button
    type="button"
    role="switch"
    :aria-checked="model"
    :aria-label="label"
    :title="label"
    :disabled="disabled"
    class="relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border transition-colors disabled:cursor-not-allowed disabled:opacity-50"
    :class="model ? 'border-accent/60 bg-accent/80' : 'border-line-strong bg-raised'"
    @click="model = !model"
  >
    <span
      class="inline-block h-3.5 w-3.5 rounded-full shadow transition-transform"
      :class="model ? 'translate-x-[18px] bg-accent-fg' : 'translate-x-[2px] bg-muted'"
    />
  </button>
</template>
