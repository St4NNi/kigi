<script setup lang="ts">
import { Boxes, LoaderCircle, Pencil, Plus, Search, Trash2 } from 'lucide-vue-next'
import { computed, onMounted, ref } from 'vue'

import { api, seg } from '../../api/client'
import type { AdminModel, Backend, ModelKind } from '../../api/types'
import ModelModal from '../../components/admin/ModelModal.vue'
import Badge from '../../components/ui/Badge.vue'
import EmptyState from '../../components/ui/EmptyState.vue'
import LocalityBadge from '../../components/ui/LocalityBadge.vue'
import PageHeader from '../../components/ui/PageHeader.vue'
import Segmented from '../../components/ui/Segmented.vue'
import Toggle from '../../components/ui/Toggle.vue'
import { formatCompact, priceSummary } from '../../lib/format'
import { useConfirmStore } from '../../stores/confirm'
import { useToastStore } from '../../stores/toast'

const toast = useToastStore()
const confirm = useConfirmStore()
const models = ref<AdminModel[]>([])
const backends = ref<Backend[]>([])
const loading = ref(true)
const filter = ref('')
const kind = ref<ModelKind | 'all'>('all')
const editing = ref<AdminModel | null>(null)
const modalOpen = ref(false)

const visible = computed(() => {
  const needle = filter.value.trim().toLowerCase()
  return models.value
    .filter((model) => kind.value === 'all' || model.kind === kind.value)
    .filter((model) => !needle || model.name.toLowerCase().includes(needle) || model.display_name.toLowerCase().includes(needle))
    .sort((a, b) => a.name.localeCompare(b.name))
})

/** Local only when every enabled route goes to a local backend. */
function isLocal(model: AdminModel): boolean {
  const routes = model.routes.filter((route) => route.enabled)
  return routes.length > 0 && routes.every((route) => backends.value.find((backend) => backend.id === route.backend_id)?.is_local === true)
}

async function load(): Promise<void> {
  const [modelResult, backendResult] = await Promise.allSettled([
    api.get<{ models: AdminModel[] }>('/api/admin/models'),
    api.get<{ backends: Backend[] }>('/api/admin/backends'),
  ])
  if (modelResult.status === 'fulfilled') models.value = modelResult.value.models
  else toast.error(modelResult.reason, 'Could not load models')
  if (backendResult.status === 'fulfilled') backends.value = backendResult.value.backends
  loading.value = false
}

function replace(model: AdminModel): void {
  const index = models.value.findIndex((item) => item.id === model.id)
  if (index >= 0) models.value[index] = model
  else models.value.push(model)
}

function onSaved(model: AdminModel): void {
  replace(model)
  editing.value = model
}

async function setFlag(model: AdminModel, field: 'enabled' | 'visible', value: boolean): Promise<void> {
  try {
    replace((await api.patch<{ model: AdminModel }>(`/api/admin/models/${seg(model.id)}`, { [field]: value })).model)
  } catch (err) {
    toast.error(err, 'Could not update the model')
  }
}

async function remove(model: AdminModel): Promise<void> {
  const ok = await confirm.ask({
    title: 'Delete model',
    message: `"${model.name}" with its prices and routes will be removed. Clients using this name will get errors.`,
    confirmLabel: 'Delete model',
    danger: true,
  })
  if (!ok) return
  try {
    await api.del(`/api/admin/models/${seg(model.id)}`)
    models.value = models.value.filter((item) => item.id !== model.id)
  } catch (err) {
    toast.error(err, 'Could not delete the model')
  }
}

onMounted(load)
</script>

<template>
  <div>
    <PageHeader title="Models and pricing" description="The unified catalog clients see, with per-model prices and multi-backend routes.">
      <button type="button" class="btn btn-primary" @click="(editing = null), (modalOpen = true)"><Plus :size="14" /> Add model</button>
    </PageHeader>

    <div class="mb-4 flex flex-wrap items-center gap-2">
      <div class="relative w-full sm:w-72">
        <Search :size="13" class="absolute top-1/2 left-2.5 -translate-y-1/2 text-faint" />
        <input v-model="filter" class="input pl-8" placeholder="Filter models" aria-label="Filter models" />
      </div>
      <Segmented
        v-model="kind"
        label="Kind"
        :options="[
          { value: 'all', label: 'All' },
          { value: 'chat', label: 'Chat' },
          { value: 'completion', label: 'Completion' },
          { value: 'embedding', label: 'Embedding' },
        ]"
      />
    </div>

    <div class="card overflow-hidden">
      <div v-if="loading" class="flex justify-center py-12 text-faint"><LoaderCircle :size="18" class="animate-spin" /></div>
      <EmptyState v-else-if="!visible.length" :icon="Boxes" title="No models" text="Discover models from a backend or add one by hand." />
      <div v-else class="overflow-x-auto">
        <table class="table">
          <thead>
            <tr>
              <th>Model</th><th>Kind</th><th>Capabilities</th><th class="text-right">Context</th>
              <th>Price per 1M (in / out)</th><th>Routes</th><th>Enabled</th><th>Listed</th><th class="w-0" />
            </tr>
          </thead>
          <tbody>
            <tr v-for="model in visible" :key="model.id">
              <td class="max-w-64">
                <div class="flex items-center gap-1.5">
                  <p class="truncate font-medium">{{ model.display_name || model.name }}</p>
                  <LocalityBadge v-if="model.routes.length" :local="isLocal(model)" />
                </div>
                <p class="truncate font-mono text-[11px] text-faint">{{ model.name }}</p>
              </td>
              <td><Badge mono>{{ model.kind }}</Badge></td>
              <td>
                <div class="flex max-w-56 flex-wrap gap-1">
                  <Badge v-for="capability in model.capabilities" :key="capability" mono>{{ capability }}</Badge>
                </div>
              </td>
              <td class="num text-right">{{ model.context_window ? formatCompact(model.context_window) : '-' }}</td>
              <td class="num text-xs whitespace-nowrap">
                {{ priceSummary(model.prices) }}
                <span v-if="model.prices.length > 1" class="text-faint">+{{ model.prices.length - 1 }} tiers</span>
              </td>
              <td class="num text-xs" :class="model.routes.length ? '' : 'text-danger'">{{ model.routes.length }}</td>
              <td><Toggle :model-value="model.enabled" label="Enabled" @update:model-value="(value) => setFlag(model, 'enabled', value)" /></td>
              <td><Toggle :model-value="model.visible" label="Listed for users" @update:model-value="(value) => setFlag(model, 'visible', value)" /></td>
              <td>
                <div class="flex justify-end gap-1">
                  <button type="button" class="btn btn-ghost btn-sm" @click="(editing = model), (modalOpen = true)"><Pencil :size="13" /> Edit</button>
                  <button type="button" class="btn btn-ghost btn-icon hover:text-danger" aria-label="Delete model" @click="remove(model)">
                    <Trash2 :size="14" />
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <ModelModal :open="modalOpen" :model="editing" :backends="backends" @close="modalOpen = false" @saved="onSaved" />
  </div>
</template>
