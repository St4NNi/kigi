<script setup lang="ts">
import { Plug, ShieldAlert, X } from 'lucide-vue-next'

import type { ToolDescriptor } from '../../api/types'
import Badge from '../ui/Badge.vue'
import Segmented from '../ui/Segmented.vue'
import Toggle from '../ui/Toggle.vue'

const systemPrompt = defineModel<string>('systemPrompt', { required: true })
const temperature = defineModel<number | null>('temperature', { required: true })
const maxTokens = defineModel<number | null>('maxTokens', { required: true })
const effort = defineModel<string>('effort', { required: true })
const mcpEnabled = defineModel<boolean>('mcpEnabled', { required: true })
defineProps<{ tools: ToolDescriptor[]; mcpAllowed: boolean }>()
const emit = defineEmits<{ close: []; commitSystem: [] }>()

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
  <div class="flex h-full flex-col">
    <div class="flex h-14 shrink-0 items-center justify-between border-b border-line px-4">
      <p class="card-title">Chat settings</p>
      <button type="button" class="btn btn-ghost btn-icon" aria-label="Close settings" @click="emit('close')"><X :size="15" /></button>
    </div>
    <div class="flex-1 space-y-5 overflow-y-auto p-4">
      <div>
        <label class="label" for="system-prompt">System prompt</label>
        <textarea
          id="system-prompt"
          v-model="systemPrompt"
          class="input min-h-28 resize-y"
          placeholder="You are a helpful assistant."
          @blur="emit('commitSystem')"
        />
        <p class="hint">Saved with the conversation.</p>
      </div>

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

      <div>
        <p class="label">Reasoning effort</p>
        <Segmented v-model="effort" label="Reasoning effort" :options="efforts" />
      </div>

      <div class="border-t border-line pt-4">
        <div class="flex items-center justify-between gap-3">
          <div>
            <p class="flex items-center gap-1.5 text-[13px] font-medium"><Plug :size="14" /> MCP tools</p>
            <p class="mt-0.5 text-xs text-muted">Let the model call the tools your policy allows.</p>
          </div>
          <Toggle v-model="mcpEnabled" label="Enable MCP tools" :disabled="!mcpAllowed" />
        </div>
        <p v-if="!mcpAllowed" class="mt-3 flex items-center gap-1.5 text-xs text-warn">
          <ShieldAlert :size="13" /> Your policy does not allow MCP tools.
        </p>
        <p v-else-if="!tools.length" class="mt-3 text-xs text-faint">No tools are available to you.</p>
        <ul v-else class="mt-3 space-y-1.5" :class="mcpEnabled ? '' : 'opacity-50'">
          <li v-for="tool in tools" :key="tool.qualified_name" class="rounded-lg border border-line px-2.5 py-2">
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
  </div>
</template>
