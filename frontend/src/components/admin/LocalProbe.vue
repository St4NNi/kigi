<script setup lang="ts">
import { Check, Cpu, LoaderCircle, Plus, Radar } from 'lucide-vue-next'
import { ref } from 'vue'

import { api } from '../../api/client'
import type { Backend, ProbeCandidate } from '../../api/types'
import { presetLabel, scopeForUrl } from '../../lib/presets'
import { useToastStore } from '../../stores/toast'
import Badge from '../ui/Badge.vue'

const props = withDefaults(defineProps<{ takenNames?: string[] }>(), { takenNames: () => [] })
const emit = defineEmits<{ added: [backend: Backend] }>()
const toast = useToastStore()

const candidates = ref<ProbeCandidate[] | null>(null)
const probing = ref(false)
const busy = ref<Set<string>>(new Set())
const added = ref<Set<string>>(new Set())

async function probe(): Promise<void> {
  probing.value = true
  try {
    const result = await api.post<{ candidates: ProbeCandidate[] }>('/api/admin/backends/probe-local')
    candidates.value = result.candidates
  } catch (err) {
    toast.error(err, 'Probing local AI servers failed')
  } finally {
    probing.value = false
  }
}

function uniqueName(base: string): string {
  const taken = new Set(props.takenNames)
  let name = base
  for (let i = 2; taken.has(name); i += 1) name = `${base} ${i}`
  return name
}

async function add(candidate: ProbeCandidate): Promise<void> {
  busy.value = new Set(busy.value).add(candidate.base_url)
  try {
    const result = await api.post<{ backend: Backend }>('/api/admin/backends', {
      name: uniqueName(presetLabel(candidate.preset, candidate.kind)),
      kind: candidate.kind,
      preset: candidate.preset,
      base_url: candidate.base_url,
      network_scope: scopeForUrl(candidate.base_url),
      enabled: true,
      discovery_enabled: true,
    })
    added.value = new Set(added.value).add(candidate.base_url)
    toast.success(`Added ${result.backend.name}`)
    emit('added', result.backend)
  } catch (err) {
    toast.error(err, 'Adding the backend failed')
  } finally {
    const next = new Set(busy.value)
    next.delete(candidate.base_url)
    busy.value = next
  }
}
</script>

<template>
  <div class="card">
    <div class="card-head">
      <div>
        <p class="card-title">Local AI servers</p>
        <p class="mt-0.5 text-xs text-muted">Finds Ollama, llama.cpp, LM Studio and vLLM on their default ports.</p>
      </div>
      <button type="button" class="btn" :disabled="probing" @click="probe">
        <component :is="probing ? LoaderCircle : Radar" :size="14" :class="probing ? 'animate-spin' : ''" />
        Probe local AI servers
      </button>
    </div>
    <p v-if="candidates === null" class="px-4 py-5 text-xs text-faint">Nothing probed yet.</p>
    <p v-else-if="candidates.length === 0" class="px-4 py-5 text-xs text-faint">No local servers answered.</p>
    <ul v-else class="divide-y divide-line">
      <li v-for="candidate in candidates" :key="candidate.base_url" class="flex flex-wrap items-center gap-3 px-4 py-3">
        <div class="flex h-8 w-8 items-center justify-center rounded-lg border border-line bg-raised text-muted">
          <Cpu :size="15" />
        </div>
        <div class="min-w-0 flex-1 basis-40">
          <p class="text-[13px] font-medium">{{ presetLabel(candidate.preset, candidate.kind) }}</p>
          <p class="truncate font-mono text-xs text-faint">{{ candidate.base_url }}</p>
        </div>
        <Badge v-if="candidate.reachable" tone="accent">Reachable · {{ candidate.models_count }} models</Badge>
        <Badge v-else>Not reachable</Badge>
        <Badge v-if="candidate.already_configured || added.has(candidate.base_url)" tone="info">
          <Check :size="11" /> Configured
        </Badge>
        <button
          v-else
          type="button"
          class="btn btn-sm btn-primary"
          :disabled="!candidate.reachable || busy.has(candidate.base_url)"
          @click="add(candidate)"
        >
          <Plus :size="13" /> Add
        </button>
      </li>
    </ul>
  </div>
</template>
