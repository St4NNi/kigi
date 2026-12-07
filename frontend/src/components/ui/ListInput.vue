<script setup lang="ts">
import { X } from 'lucide-vue-next'
import { ref } from 'vue'

const model = defineModel<string[]>({ required: true })
defineProps<{ placeholder?: string; id?: string }>()
const draft = ref('')

function commit(): void {
  const items = draft.value
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item && !model.value.includes(item))
  if (items.length) model.value = [...model.value, ...items]
  draft.value = ''
}

function onKey(event: KeyboardEvent): void {
  if (event.key === 'Enter' || event.key === ',') {
    event.preventDefault()
    commit()
  } else if (event.key === 'Backspace' && !draft.value && model.value.length) {
    model.value = model.value.slice(0, -1)
  }
}

function remove(item: string): void {
  model.value = model.value.filter((value) => value !== item)
}
</script>

<template>
  <div
    class="flex min-h-9 w-full flex-wrap items-center gap-1 rounded-lg border border-line bg-canvas px-1.5 py-1 focus-within:border-accent/60 focus-within:ring-2 focus-within:ring-accent/15"
  >
    <span
      v-for="item in model"
      :key="item"
      class="inline-flex h-6 items-center gap-1 rounded-md border border-line bg-raised pr-1 pl-2 font-mono text-xs"
    >
      {{ item }}
      <button type="button" class="text-faint hover:text-danger" :aria-label="`Remove ${item}`" @click="remove(item)">
        <X :size="12" />
      </button>
    </span>
    <input
      :id="id"
      v-model="draft"
      class="h-6 min-w-24 flex-1 bg-transparent px-1 text-[13px] outline-none placeholder:text-faint"
      :placeholder="model.length ? '' : placeholder"
      @keydown="onKey"
      @blur="commit"
    />
  </div>
</template>
