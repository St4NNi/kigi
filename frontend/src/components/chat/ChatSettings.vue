<script setup lang="ts">
import { Plug, ShieldAlert, SlidersHorizontal, X } from 'lucide-vue-next'

import type { ToolDescriptor } from '../../api/types'
import Badge from '../ui/Badge.vue'
import Segmented from '../ui/Segmented.vue'
import Toggle from '../ui/Toggle.vue'

const temperature = defineModel<number | null>('temperature', { required: true })
const maxTokens = defineModel<number | null>('maxTokens', { required: true })
const effort = defineModel<string>('effort', { required: true })
const mcpEnabled = defineModel<boolean>('mcpEnabled', { required: true })
defineProps<{ tools: ToolDescriptor[]; mcpAllowed: boolean }>()
const emit = defineEmits<{ close: [] }>()

const efforts = [
  { value: '', label: 'Default' },
  { value: 'low', label: 'Low' },
  { value: 'medium', label: 'Medium' },
  { value: 'high', label: 'High' },
]

function setNumber(target: EventTarget | null, apply: (value: number | null) => void): void {
  const text = (target as HTMLInputElement).value
  apply(text === '' ? null : Number(text))
}
</script>

<template>
  <section class="card mb-2 flex max-h-[45dvh] flex-col overflow-hidden shadow-(--shadow-lg)" aria-label="Parameters and tools">
    <div class="flex shrink-0 items-center gap-2 border-b border-line py-1.5 pr-1.5 pl-3.5">
      <SlidersHorizontal :size="14" class="shrink-0 text-accent" />
      <p class="card-title min-w-0 flex-1 truncate">Parameters and tools</p>
      <button type="button" class="btn btn-ghost btn-icon h-7 w-7" aria-label="Close parameters" @click="emit('close')"><X :size="14" /></button>
    </div>
    <div class="grid grid-cols-1 min-h-0 flex-1 gap-x-5 gap-y-4 overflow-y-auto p-3.5 sm:grid-cols-2">
      <div>
        <div class="mb-1.5 flex items-center justify-between">
          <label class="label mb-0" for="temperature">Temperature</label>
          <span class="num text-xs text-muted">{{ temperature === null ? 'Default' : temperature.toFixed(1) }}</span>
        </div>
        <div class="flex items-center gap-2">
          <input
            id="temperature"
            type="range"
            min="0"
            max="2"
            step="0.1"
            class="flex-1 accent-[var(--accent)]"
            :value="temperature ?? 1"
            @input="setNumber($event.target, (value) => (temperature = value))"
          />
          <button type="button" class="btn btn-ghost btn-sm" :disabled="temperature === null" @click="temperature = null">Reset</button>
        </div>
      </div>

      <div>
        <label class="label" for="max-tokens">Max output tokens</label>
        <input
          id="max-tokens"
          type="number"
          min="1"
          class="input num"
          placeholder="Model default"
          :value="maxTokens ?? ''"
          @input="setNumber($event.target, (value) => (maxTokens = value))"
        />
      </div>

      <div class="sm:col-span-2">
        <p class="label">Reasoning effort</p>
        <Segmented v-model="effort" label="Reasoning effort" :options="efforts" />
      </div>

      <div class="border-t border-line pt-4 sm:col-span-2">
        <div class="flex items-center justify-between gap-3">
          <div class="min-w-0">
            <p class="flex items-center gap-1.5 text-[13px] font-medium"><Plug :size="14" /> MCP tools</p>
            <p class="mt-0.5 text-xs text-muted">Let the model call the tools your policy allows.</p>
          </div>
          <Toggle v-model="mcpEnabled" label="Enable MCP tools" :disabled="!mcpAllowed" />
        </div>
        <p v-if="!mcpAllowed" class="mt-3 flex items-center gap-1.5 text-xs text-warn">
          <ShieldAlert :size="13" /> Your policy does not allow MCP tools.
        </p>
        <p v-else-if="!tools.length" class="mt-3 text-xs text-faint">No tools are available to you.</p>
        <ul v-else class="mt-3 grid grid-cols-1 gap-1.5 md:grid-cols-2" :class="mcpEnabled ? '' : 'opacity-50'">
          <li v-for="tool in tools" :key="tool.qualified_name" class="min-w-0 rounded-lg border border-line px-2.5 py-2">
            <div class="flex items-center gap-1.5">
              <span class="min-w-0 flex-1 truncate font-mono text-xs">{{ tool.qualified_name }}</span>
              <Badge :tone="tool.auto_run ? 'accent' : 'warn'">{{ tool.auto_run ? 'Auto-run' : 'Approval' }}</Badge>
            </div>
            <p v-if="tool.title || tool.description" class="mt-1 line-clamp-2 text-[11px] text-muted">
              {{ tool.title || tool.description }}
            </p>
          </li>
        </ul>
      </div>
    </div>
  </section>
</template>
