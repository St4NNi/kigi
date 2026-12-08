<script setup lang="ts">
import { Activity, CircleCheck, CircleX, Cloud, Gauge, HardDrive, LoaderCircle, MemoryStick, Pencil, Plug, Plus, RefreshCw, ScanSearch, Server, Trash2 } from 'lucide-vue-next'
import { onMounted, onUnmounted, ref } from 'vue'

import { api, seg } from '../../api/client'
import type { Backend, BackendTestResult, DiscoverResult } from '../../api/types'
import BackendModal from '../../components/admin/BackendModal.vue'
import LocalProbe from '../../components/admin/LocalProbe.vue'
import Badge, { type Tone } from '../../components/ui/Badge.vue'
import EmptyState from '../../components/ui/EmptyState.vue'
import LocalityBadge from '../../components/ui/LocalityBadge.vue'
import PageHeader from '../../components/ui/PageHeader.vue'
import ScopeBadge from '../../components/ui/ScopeBadge.vue'
import Toggle from '../../components/ui/Toggle.vue'
import { formatBytes, formatCompact, formatMs, relativeTime } from '../../lib/format'
import { presetLabel } from '../../lib/presets'
import { useConfirmStore } from '../../stores/confirm'
import { useToastStore } from '../../stores/toast'

const toast = useToastStore()
const confirm = useConfirmStore()
const backends = ref<Backend[]>([])
const loading = ref(true)
const editing = ref<Backend | null>(null)
const modalOpen = ref(false)
const busy = ref<Record<string, 'test' | 'discover' | 'toggle'>>({})
const tests = ref<Record<string, BackendTestResult>>({})
const live = ref(false)
let timer: ReturnType<typeof setInterval> | null = null

const health: Record<string, { label: string; tone: Tone }> = {
  healthy: { label: 'Healthy', tone: 'accent' },
  degraded: { label: 'Degraded', tone: 'warn' },
  down: { label: 'Down', tone: 'danger' },
}

async function load(): Promise<void> {
  try {
    backends.value = (await api.get<{ backends: Backend[] }>('/api/admin/backends')).backends
  } catch (err) {
    toast.error(err, 'Could not load backends')
  } finally {
    loading.value = false
  }
}

async function poll(): Promise<void> {
  try {
    backends.value = (await api.get<{ backends: Backend[] }>('/api/admin/backends')).backends
  } catch {
    // The next tick retries; a failed poll must not flood the toasts.
  }
}

function stopLive(): void {
  if (timer !== null) clearInterval(timer)
  timer = null
}

function toggleLive(): void {
  live.value = !live.value
  stopLive()
  if (live.value) {
    void poll()
    timer = setInterval(poll, 5000)
  }
}

function speed(value: number): string {
  return value.toFixed(1)
}

function replace(backend: Backend): void {
  const index = backends.value.findIndex((item) => item.id === backend.id)
  if (index >= 0) backends.value[index] = backend
  else backends.value.push(backend)
}

function openModal(backend: Backend | null): void {
  editing.value = backend
  modalOpen.value = true
}

function onSaved(backend: Backend): void {
  modalOpen.value = false
  replace(backend)
  toast.success(`Saved ${backend.name}`)
}

async function withBusy(backend: Backend, kind: 'test' | 'discover' | 'toggle', action: () => Promise<void>): Promise<void> {
  busy.value = { ...busy.value, [backend.id]: kind }
  try {
    await action()
  } finally {
    const next = { ...busy.value }
    delete next[backend.id]
    busy.value = next
  }
}

function setEnabled(backend: Backend, enabled: boolean): Promise<void> {
  return withBusy(backend, 'toggle', async () => {
    try {
      replace((await api.patch<{ backend: Backend }>(`/api/admin/backends/${seg(backend.id)}`, { enabled })).backend)
    } catch (err) {
      toast.error(err, 'Could not update the backend')
    }
  })
}

function test(backend: Backend): Promise<void> {
  return withBusy(backend, 'test', async () => {
    try {
      tests.value = { ...tests.value, [backend.id]: await api.post<BackendTestResult>(`/api/admin/backends/${seg(backend.id)}/test`) }
    } catch (err) {
      toast.error(err, 'Connection test failed')
    }
  })
}

function discover(backend: Backend): Promise<void> {
  return withBusy(backend, 'discover', async () => {
    try {
      const result = await api.post<DiscoverResult>(`/api/admin/backends/${seg(backend.id)}/discover`)
      toast.success(
        `Discovered ${result.discovered} models on ${backend.name}`,
        `${result.created_models} new models, ${result.updated_routes} routes updated`,
      )
      await load()
    } catch (err) {
      toast.error(err, 'Model discovery failed')
    }
  })
}

async function remove(backend: Backend): Promise<void> {
  const ok = await confirm.ask({
    title: 'Delete backend',
    message: `"${backend.name}" and every model route that points to it will be removed.`,
    confirmLabel: 'Delete backend',
    danger: true,
  })
  if (!ok) return
  try {
    await api.del(`/api/admin/backends/${seg(backend.id)}`)
    backends.value = backends.value.filter((item) => item.id !== backend.id)
    toast.success(`Deleted ${backend.name}`)
  } catch (err) {
    toast.error(err, 'Could not delete the backend')
  }
}

onMounted(load)
onUnmounted(stopLive)
</script>

<template>
  <div>
    <PageHeader title="Backends and local AI" description="Model servers Kigi routes to. Local backends are preferred and free by default.">
      <button type="button" class="btn" :class="live ? 'border-accent/40 text-accent' : ''" :aria-pressed="live" title="Reload backends every 5 seconds" @click="toggleLive">
        <RefreshCw :size="14" :class="live ? 'animate-spin [animation-duration:3s]' : ''" /> Live refresh
      </button>
      <button type="button" class="btn btn-primary" @click="openModal(null)"><Plus :size="14" /> Add backend</button>
    </PageHeader>

    <LocalProbe class="mb-6" :taken-names="backends.map((item) => item.name)" @added="replace" />

    <div v-if="loading" class="flex justify-center py-12 text-faint"><LoaderCircle :size="18" class="animate-spin" /></div>
    <div v-else-if="!backends.length" class="card">
      <EmptyState :icon="Server" title="No backends yet" text="Probe for local AI servers above or add a cloud provider." />
    </div>
    <div v-else class="grid grid-cols-1 gap-4 xl:grid-cols-2">
      <article v-for="backend in backends" :key="backend.id" class="card flex flex-col" :class="backend.enabled ? '' : 'opacity-70'">
        <div class="flex items-start gap-3 p-4">
          <div class="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-line bg-raised text-muted">
            <component :is="backend.is_local ? HardDrive : Cloud" :size="16" />
          </div>
          <div class="min-w-0 flex-1">
            <div class="flex items-center gap-2">
              <p class="truncate text-[14px] font-semibold">{{ backend.name }}</p>
              <span class="text-xs text-faint">{{ presetLabel(backend.preset, backend.kind) }}</span>
            </div>
            <p class="truncate font-mono text-xs text-muted">{{ backend.base_url }}</p>
            <div class="mt-2 flex flex-wrap gap-1.5">
              <LocalityBadge :local="backend.is_local" />
              <ScopeBadge :scope="backend.network_scope" />
              <Badge
                :tone="backend.health_status ? health[backend.health_status]!.tone : 'neutral'"
                :title="backend.health_checked_at ? `Checked ${relativeTime(backend.health_checked_at)}` : 'Not checked yet'"
              >
                {{ backend.health_status ? health[backend.health_status]!.label : 'Unknown' }}
              </Badge>
              <Badge mono>{{ backend.source }}</Badge>
              <Badge v-if="backend.has_api_key" tone="pq">key sealed</Badge>
            </div>
            <div class="mt-1.5 flex min-w-0 flex-wrap gap-1.5">
              <Badge :tone="backend.in_flight > 0 ? 'info' : 'neutral'" title="Calls running on this backend right now">
                <Activity :size="11" /> <span class="num">{{ backend.in_flight }}</span> active
              </Badge>
              <Badge :tone="backend.live_tokens_per_sec > 0 ? 'accent' : 'neutral'" title="Output tokens per second across running calls">
                <Gauge :size="11" /> <span class="num">{{ speed(backend.live_tokens_per_sec) }}</span> tok/s live
              </Badge>
              <Badge title="Mean output speed of completed calls">
                Avg <span class="num">{{ backend.avg_tokens_per_sec === null ? 'n/a' : `${speed(backend.avg_tokens_per_sec)} tok/s` }}</span>
              </Badge>
            </div>
          </div>
          <Toggle
            :model-value="backend.enabled"
            :label="backend.enabled ? 'Disable backend' : 'Enable backend'"
            :disabled="busy[backend.id] !== undefined"
            @update:model-value="(value) => setEnabled(backend, value)"
          />
        </div>

        <div class="grid grid-cols-4 border-y border-line text-center text-xs">
          <div class="px-2 py-2"><p class="text-faint">Priority</p><p class="num mt-0.5">{{ backend.priority }}</p></div>
          <div class="border-l border-line px-2 py-2"><p class="text-faint">Weight</p><p class="num mt-0.5">{{ backend.weight }}</p></div>
          <div class="border-l border-line px-2 py-2"><p class="text-faint">Concurrency</p><p class="num mt-0.5">{{ backend.max_concurrency ?? 'Any' }}</p></div>
          <div class="border-l border-line px-2 py-2"><p class="text-faint">First byte</p><p class="num mt-0.5">{{ formatMs(backend.first_byte_timeout_ms) }}</p></div>
        </div>

        <div class="flex-1 space-y-3 p-4">
          <div>
            <p class="mb-1.5 flex items-center gap-1.5 text-xs font-medium text-muted"><MemoryStick :size="13" /> Loaded in memory</p>
            <p v-if="!backend.loaded_models.length" class="text-xs text-faint">No models loaded right now.</p>
            <ul v-else class="space-y-1">
              <li v-for="model in backend.loaded_models" :key="model.id" class="flex items-center gap-2 rounded-md bg-raised/60 px-2 py-1 text-xs">
                <span class="min-w-0 flex-1 truncate font-mono">{{ model.id }}</span>
                <span class="num text-faint" title="VRAM">{{ formatBytes(model.size_vram_bytes) }}</span>
                <span v-if="model.context_length" class="num text-faint">{{ formatCompact(model.context_length) }} ctx</span>
              </li>
            </ul>
          </div>
          <p v-if="backend.last_error" class="rounded-md border border-danger/30 bg-danger/5 px-2.5 py-1.5 font-mono text-[11px] break-words text-danger">
            {{ backend.last_error }}
          </p>
          <div
            v-if="tests[backend.id]"
            class="flex items-start gap-2 rounded-md border px-2.5 py-2 text-xs"
            :class="tests[backend.id]!.ok ? 'border-accent/30 bg-accent/5' : 'border-danger/30 bg-danger/5'"
          >
            <component :is="tests[backend.id]!.ok ? CircleCheck : CircleX" :size="14" :class="tests[backend.id]!.ok ? 'text-accent' : 'text-danger'" class="mt-px shrink-0" />
            <div class="min-w-0">
              <p v-if="tests[backend.id]!.ok">
                Connected in <span class="num">{{ formatMs(tests[backend.id]!.latency_ms) }}</span>,
                <span class="num">{{ tests[backend.id]!.models_found }}</span> models found,
                <span class="num">{{ tests[backend.id]!.loaded_models.length }}</span> loaded.
              </p>
              <p v-else class="break-words text-danger">{{ tests[backend.id]!.error ?? 'The backend did not answer.' }}</p>
            </div>
          </div>
        </div>

        <div class="flex flex-wrap gap-1.5 border-t border-line px-4 py-2.5">
          <button type="button" class="btn btn-sm" :disabled="busy[backend.id] !== undefined" @click="test(backend)">
            <component :is="busy[backend.id] === 'test' ? LoaderCircle : Plug" :size="13" :class="busy[backend.id] === 'test' ? 'animate-spin' : ''" />
            Test connection
          </button>
          <button type="button" class="btn btn-sm" :disabled="busy[backend.id] !== undefined || !backend.discovery_enabled" @click="discover(backend)">
            <component :is="busy[backend.id] === 'discover' ? LoaderCircle : ScanSearch" :size="13" :class="busy[backend.id] === 'discover' ? 'animate-spin' : ''" />
            Discover models
          </button>
          <span class="flex-1" />
          <button type="button" class="btn btn-ghost btn-sm" @click="openModal(backend)"><Pencil :size="13" /> Edit</button>
          <button type="button" class="btn btn-ghost btn-sm hover:text-danger" @click="remove(backend)"><Trash2 :size="13" /> Delete</button>
        </div>
      </article>
    </div>

    <BackendModal :open="modalOpen" :backend="editing" @close="modalOpen = false" @saved="onSaved" />
  </div>
</template>
