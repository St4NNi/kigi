<script setup lang="ts">
import { Check, ChevronDown, MemoryStick, Search } from 'lucide-vue-next'
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'

import type { CatalogModel } from '../../api/types'
import { formatCompact, priceSummary } from '../../lib/format'
import Badge from '../ui/Badge.vue'
import LocalityBadge from '../ui/LocalityBadge.vue'

const model = defineModel<string>({ required: true })
const props = defineProps<{ models: CatalogModel[] }>()

const open = ref(false)
const query = ref('')
const root = ref<HTMLElement | null>(null)
const search = ref<HTMLInputElement | null>(null)

const selected = computed(() => props.models.find((item) => item.name === model.value) ?? null)
const groups = computed(() => {
  const needle = query.value.trim().toLowerCase()
  const matches = props.models.filter(
    (item) => !needle || item.name.toLowerCase().includes(needle) || item.display_name.toLowerCase().includes(needle),
  )
  return [
    { title: 'Local (private)', items: matches.filter((item) => item.is_local === true) },
    { title: 'Cloud / hybrid', items: matches.filter((item) => item.is_local !== true) },
  ].filter((group) => group.items.length)
})

function onPointer(event: PointerEvent): void {
  if (root.value && !root.value.contains(event.target as Node)) open.value = false
}
function onKey(event: KeyboardEvent): void {
  if (event.key === 'Escape') open.value = false
}

watch(open, async (value) => {
  if (value) {
    document.addEventListener('pointerdown', onPointer)
    document.addEventListener('keydown', onKey)
    query.value = ''
    await nextTick()
    search.value?.focus()
  } else {
    document.removeEventListener('pointerdown', onPointer)
    document.removeEventListener('keydown', onKey)
  }
})
onBeforeUnmount(() => (open.value = false))

function choose(item: CatalogModel): void {
  model.value = item.name
  open.value = false
}
</script>

<template>
  <div ref="root" class="relative min-w-0">
    <button
      type="button"
      class="btn h-9 max-w-full min-w-0 gap-2 px-2.5"
      :aria-expanded="open"
      aria-haspopup="listbox"
      @click="open = !open"
    >
      <LocalityBadge v-if="selected" :local="selected.is_local" />
      <span class="truncate font-mono text-xs">{{ selected?.name ?? (model || 'Choose a model') }}</span>
      <ChevronDown :size="14" class="shrink-0 text-faint" />
    </button>

    <div
      v-if="open"
      class="card absolute top-full left-0 z-30 mt-1.5 w-[min(460px,calc(100vw-2rem))] overflow-hidden shadow-2xl shadow-black/40"
    >
      <div class="flex items-center gap-2 border-b border-line px-3">
        <Search :size="14" class="text-faint" />
        <input ref="search" v-model="query" class="h-10 flex-1 bg-transparent text-[13px] outline-none placeholder:text-faint" placeholder="Search models" />
      </div>
      <div class="max-h-[60vh] overflow-y-auto p-1.5" role="listbox">
        <p v-if="!groups.length" class="px-3 py-6 text-center text-xs text-faint">No matching models.</p>
        <div v-for="group in groups" :key="group.title" class="mb-1">
          <p class="section-label px-2 py-1.5">{{ group.title }}</p>
          <button
            v-for="item in group.items"
            :key="item.id"
            type="button"
            role="option"
            :aria-selected="item.name === model"
            class="flex w-full cursor-pointer items-start gap-2.5 rounded-lg px-2 py-2 text-left hover:bg-raised"
            :class="item.available ? '' : 'opacity-60'"
            @click="choose(item)"
          >
            <Check :size="14" class="mt-0.5 shrink-0" :class="item.name === model ? 'text-accent' : 'invisible'" />
            <div class="min-w-0 flex-1">
              <div class="flex items-center gap-1.5">
                <span class="truncate text-[13px] font-medium">{{ item.display_name || item.name }}</span>
                <Badge v-if="item.loaded" tone="accent" title="Loaded in VRAM"><MemoryStick :size="11" /> VRAM</Badge>
                <Badge v-if="!item.available" tone="danger">Unavailable</Badge>
              </div>
              <p class="truncate font-mono text-[11px] text-faint">{{ item.name }}</p>
            </div>
            <div class="shrink-0 text-right font-mono text-[11px] leading-relaxed text-faint">
              <p v-if="item.context_window">{{ formatCompact(item.context_window) }} ctx</p>
              <p :title="'Input / output price per 1M tokens'">{{ priceSummary(item.pricing.tiers) }}</p>
            </div>
          </button>
        </div>
      </div>
    </div>
  </div>
</template>
