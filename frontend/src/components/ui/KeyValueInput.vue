<script setup lang="ts">
import { Plus, Trash2 } from 'lucide-vue-next'
import { ref, watch } from 'vue'

const model = defineModel<Record<string, string>>({ required: true })
defineProps<{ keyPlaceholder?: string; valuePlaceholder?: string }>()

const rows = ref<{ key: string; value: string }[]>([])

watch(
  model,
  (value) => {
    const current = Object.fromEntries(rows.value.filter((row) => row.key.trim()).map((row) => [row.key.trim(), row.value]))
    if (JSON.stringify(current) !== JSON.stringify(value)) {
      rows.value = Object.entries(value).map(([key, item]) => ({ key, value: item }))
    }
  },
  { immediate: true },
)

function sync(): void {
  model.value = Object.fromEntries(rows.value.filter((row) => row.key.trim()).map((row) => [row.key.trim(), row.value]))
}

function add(): void {
  rows.value.push({ key: '', value: '' })
}

function remove(index: number): void {
  rows.value.splice(index, 1)
  sync()
}
</script>

<template>
  <div class="space-y-1.5">
    <div v-for="(row, index) in rows" :key="index" class="flex gap-1.5">
      <input v-model="row.key" class="input font-mono" :placeholder="keyPlaceholder ?? 'Header'" @input="sync" />
      <input v-model="row.value" class="input font-mono" :placeholder="valuePlaceholder ?? 'Value'" @input="sync" />
      <button type="button" class="btn btn-ghost btn-icon h-9" aria-label="Remove row" @click="remove(index)">
        <Trash2 :size="14" />
      </button>
    </div>
    <button type="button" class="btn btn-sm btn-ghost" @click="add"><Plus :size="13" /> Add</button>
  </div>
</template>
