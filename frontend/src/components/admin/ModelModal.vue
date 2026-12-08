<script setup lang="ts">
import { LoaderCircle, Plus, Trash2 } from 'lucide-vue-next'
import { computed, reactive, ref, watch } from 'vue'

import { api, seg } from '../../api/client'
import type { AdminModel, Backend, ModelKind, ModelRoute, PriceTier } from '../../api/types'
import { microToPrice, optionalNumber, priceToMicro } from '../../lib/format'
import { useConfirmStore } from '../../stores/confirm'
import { useToastStore } from '../../stores/toast'
import Badge from '../ui/Badge.vue'
import Field from '../ui/Field.vue'
import Modal from '../ui/Modal.vue'
import Segmented from '../ui/Segmented.vue'
import Toggle from '../ui/Toggle.vue'

const props = defineProps<{ open: boolean; model: AdminModel | null; backends: Backend[] }>()
const emit = defineEmits<{ close: []; saved: [model: AdminModel] }>()
const toast = useToastStore()
const confirm = useConfirmStore()

const CAPABILITIES = ['tools', 'vision', 'reasoning', 'json_mode', 'json_schema', 'prompt_caching']
type Tab = 'general' | 'pricing' | 'routes'
type TierRow = { min: number | string; input: number | string; output: number | string; cacheRead: number | string; cacheWrite: number | string }

const tab = ref<Tab>('general')
const busy = ref(false)
const general = reactive({
  name: '',
  displayName: '',
  description: '',
  kind: 'chat' as ModelKind,
  capabilities: [] as string[],
  context: '' as number | string,
  maxOutput: '' as number | string,
  enabled: true,
  visible: true,
})
const tiers = ref<TierRow[]>([])
const routes = ref<ModelRoute[]>([])
const route = reactive({ backendId: '', upstream: '', priority: 100 as number | string, weight: 1 as number | string })

const tabs = computed(() => [
  { value: 'general' as Tab, label: 'General' },
  ...(props.model
    ? [
        { value: 'pricing' as Tab, label: 'Pricing' },
        { value: 'routes' as Tab, label: `Routes (${routes.value.length})` },
      ]
    : []),
])
const backendName = (id: string) => props.backends.find((backend) => backend.id === id)?.name ?? id
const loadedOnBackend = computed(() => props.backends.find((backend) => backend.id === route.backendId)?.loaded_models ?? [])

function toRow(tier: PriceTier): TierRow {
  return {
    min: tier.min_input_tokens,
    input: microToPrice(tier.input_micro_usd_per_mtok),
    output: microToPrice(tier.output_micro_usd_per_mtok),
    cacheRead: microToPrice(tier.cache_read_micro_usd_per_mtok),
    cacheWrite: microToPrice(tier.cache_write_micro_usd_per_mtok),
  }
}

watch(
  () => [props.open, props.model?.id] as const,
  ([open], previous) => {
    if (!open) return
    const model = props.model
    if (!previous?.[0]) tab.value = 'general'
    Object.assign(general, {
      name: model?.name ?? '',
      displayName: model?.display_name ?? '',
      description: model?.description ?? '',
      kind: model?.kind ?? 'chat',
      capabilities: [...(model?.capabilities ?? [])],
      context: model?.context_window ?? '',
      maxOutput: model?.max_output_tokens ?? '',
      enabled: model?.enabled ?? true,
      visible: model?.visible ?? true,
    })
    tiers.value = (model?.prices ?? []).map(toRow)
    routes.value = [...(model?.routes ?? [])]
    Object.assign(route, { backendId: props.backends[0]?.id ?? '', upstream: '', priority: 100, weight: 1 })
  },
)

async function saveGeneral(): Promise<void> {
  busy.value = true
  const body = {
    name: general.name.trim(),
    display_name: general.displayName.trim() || general.name.trim(),
    description: general.description.trim(),
    kind: general.kind,
    capabilities: general.capabilities,
    context_window: optionalNumber(general.context),
    max_output_tokens: optionalNumber(general.maxOutput),
    enabled: general.enabled,
    visible: general.visible,
  }
  try {
    const result = props.model
      ? await api.patch<{ model: AdminModel }>(`/api/admin/models/${seg(props.model.id)}`, body)
      : await api.post<{ model: AdminModel }>('/api/admin/models', body)
    emit('saved', result.model)
    toast.success(`Saved ${result.model.name}`)
  } catch (err) {
    toast.error(err, 'Could not save the model')
  } finally {
    busy.value = false
  }
}

async function savePricing(): Promise<void> {
  if (!props.model) return
  busy.value = true
  const body = {
    tiers: tiers.value
      .map((row) => ({
        min_input_tokens: Number(row.min) || 0,
        input_micro_usd_per_mtok: priceToMicro(Number(row.input) || 0),
        output_micro_usd_per_mtok: priceToMicro(Number(row.output) || 0),
        cache_read_micro_usd_per_mtok: priceToMicro(Number(row.cacheRead) || 0),
        cache_write_micro_usd_per_mtok: priceToMicro(Number(row.cacheWrite) || 0),
      }))
      .sort((a, b) => a.min_input_tokens - b.min_input_tokens),
  }
  try {
    const result = await api.put<{ prices: PriceTier[] }>(`/api/admin/models/${seg(props.model.id)}/prices`, body)
    tiers.value = result.prices.map(toRow)
    emit('saved', { ...props.model, prices: result.prices })
    toast.success('Prices saved')
  } catch (err) {
    toast.error(err, 'Could not save the prices')
  } finally {
    busy.value = false
  }
}

async function addRoute(): Promise<void> {
  if (!props.model) return
  busy.value = true
  try {
    const result = await api.post<{ route: ModelRoute }>(`/api/admin/models/${seg(props.model.id)}/routes`, {
      backend_id: route.backendId,
      upstream_model: route.upstream.trim(),
      priority: Number(route.priority),
      weight: Number(route.weight),
      enabled: true,
    })
    routes.value = [...routes.value, result.route]
    route.upstream = ''
    emit('saved', { ...props.model, routes: routes.value })
  } catch (err) {
    toast.error(err, 'Could not add the route')
  } finally {
    busy.value = false
  }
}

async function removeRoute(item: ModelRoute): Promise<void> {
  if (!props.model) return
  const ok = await confirm.ask({
    title: 'Remove route',
    message: `Requests for ${props.model.name} will no longer go to ${backendName(item.backend_id)} (${item.upstream_model}).`,
    confirmLabel: 'Remove route',
    danger: true,
  })
  if (!ok) return
  try {
    await api.del(`/api/admin/models/${seg(props.model.id)}/routes/${seg(item.id)}`)
    routes.value = routes.value.filter((existing) => existing.id !== item.id)
    emit('saved', { ...props.model, routes: routes.value })
  } catch (err) {
    toast.error(err, 'Could not remove the route')
  }
}

function toggleCapability(capability: string): void {
  general.capabilities = general.capabilities.includes(capability)
    ? general.capabilities.filter((item) => item !== capability)
    : [...general.capabilities, capability]
}
</script>

<template>
  <Modal :open="open" :title="model ? model.name : 'Add model'" size="xl" @close="emit('close')">
    <Segmented v-if="tabs.length > 1" v-model="tab" class="mb-4" label="Model sections" :options="tabs" />

    <form v-if="tab === 'general'" id="model-form" class="space-y-4" @submit.prevent="saveGeneral">
      <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <Field label="Client-visible name" for="model-name" hint="What clients send as model.">
          <input id="model-name" v-model="general.name" class="input font-mono" required />
        </Field>
        <Field label="Display name" for="model-display">
          <input id="model-display" v-model="general.displayName" class="input" />
        </Field>
      </div>
      <Field label="Description" for="model-description">
        <textarea id="model-description" v-model="general.description" class="input" rows="2" />
      </Field>
      <div class="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <Field label="Kind" for="model-kind">
          <select id="model-kind" v-model="general.kind" class="input">
            <option value="chat">Chat</option>
            <option value="completion">Completion</option>
            <option value="embedding">Embedding</option>
          </select>
        </Field>
        <Field label="Context window" for="model-context">
          <input id="model-context" v-model="general.context" class="input num" type="number" min="1" placeholder="Unknown" />
        </Field>
        <Field label="Max output tokens" for="model-output">
          <input id="model-output" v-model="general.maxOutput" class="input num" type="number" min="1" placeholder="Unknown" />
        </Field>
      </div>
      <div>
        <p class="label">Capabilities</p>
        <div class="flex flex-wrap gap-1.5">
          <button
            v-for="capability in CAPABILITIES"
            :key="capability"
            type="button"
            class="h-7 cursor-pointer rounded-md border px-2 font-mono text-xs transition-colors"
            :class="general.capabilities.includes(capability) ? 'border-accent/50 bg-accent/10 text-accent' : 'border-line text-muted hover:text-fg'"
            :aria-pressed="general.capabilities.includes(capability)"
            @click="toggleCapability(capability)"
          >
            {{ capability }}
          </button>
        </div>
      </div>
      <div class="flex gap-6">
        <label class="flex items-center gap-2 text-[13px]"><Toggle v-model="general.enabled" label="Enabled" /> Enabled</label>
        <label class="flex items-center gap-2 text-[13px]"><Toggle v-model="general.visible" label="Visible" /> Listed for users</label>
      </div>
    </form>

    <div v-else-if="tab === 'pricing'" class="space-y-3">
      <p class="text-xs text-muted">
        USD per one million tokens. The tier with the highest threshold at or below the request's input tokens applies.
        No tiers means the model is free.
      </p>
      <div class="overflow-x-auto rounded-lg border border-line">
        <table class="table">
          <thead>
            <tr><th>From input tokens</th><th>Input</th><th>Output</th><th>Cache read</th><th>Cache write</th><th class="w-0" /></tr>
          </thead>
          <tbody>
            <tr v-for="(row, index) in tiers" :key="index">
              <td><input v-model="row.min" class="input num h-8" type="number" min="0" aria-label="From input tokens" /></td>
              <td><input v-model="row.input" class="input num h-8" type="number" min="0" step="0.01" aria-label="Input price" /></td>
              <td><input v-model="row.output" class="input num h-8" type="number" min="0" step="0.01" aria-label="Output price" /></td>
              <td><input v-model="row.cacheRead" class="input num h-8" type="number" min="0" step="0.01" aria-label="Cache read price" /></td>
              <td><input v-model="row.cacheWrite" class="input num h-8" type="number" min="0" step="0.01" aria-label="Cache write price" /></td>
              <td>
                <button type="button" class="btn btn-ghost btn-icon" aria-label="Remove tier" @click="tiers.splice(index, 1)"><Trash2 :size="14" /></button>
              </td>
            </tr>
            <tr v-if="!tiers.length"><td colspan="6" class="py-6 text-center text-xs text-faint">Free: no price tiers.</td></tr>
          </tbody>
        </table>
      </div>
      <button
        type="button"
        class="btn btn-sm"
        @click="tiers.push({ min: tiers.length ? 200000 : 0, input: 0, output: 0, cacheRead: 0, cacheWrite: 0 })"
      >
        <Plus :size="13" /> Add tier
      </button>
    </div>

    <div v-else class="space-y-4">
      <p class="text-xs text-muted">Lower priority values are tried first; weight spreads load inside one priority tier.</p>
      <ul v-if="routes.length" class="divide-y divide-line rounded-lg border border-line">
        <li v-for="item in [...routes].sort((a, b) => a.priority - b.priority)" :key="item.id" class="flex items-center gap-3 px-3 py-2 text-[13px]">
          <div class="min-w-0 flex-1">
            <p class="truncate">{{ backendName(item.backend_id) }}</p>
            <p class="truncate font-mono text-xs text-faint">{{ item.upstream_model }}</p>
          </div>
          <span class="num text-xs text-muted">priority {{ item.priority }} · weight {{ item.weight }}</span>
          <Badge :tone="item.enabled ? 'accent' : 'neutral'">{{ item.enabled ? 'Enabled' : 'Disabled' }}</Badge>
          <button type="button" class="btn btn-ghost btn-icon hover:text-danger" aria-label="Remove route" @click="removeRoute(item)">
            <Trash2 :size="14" />
          </button>
        </li>
      </ul>
      <p v-else class="rounded-lg border border-dashed border-line py-6 text-center text-xs text-faint">No routes. The model cannot be served.</p>
      <form class="grid grid-cols-1 gap-3 rounded-lg border border-line p-3 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_90px_90px_auto] sm:items-end" @submit.prevent="addRoute">
        <Field label="Backend" for="route-backend">
          <select id="route-backend" v-model="route.backendId" class="input" required>
            <option v-for="backend in backends" :key="backend.id" :value="backend.id">{{ backend.name }}</option>
          </select>
        </Field>
        <Field label="Upstream model" for="route-upstream">
          <input id="route-upstream" v-model="route.upstream" class="input font-mono" list="route-loaded" required />
          <datalist id="route-loaded">
            <option v-for="loaded in loadedOnBackend" :key="loaded.id" :value="loaded.id" />
          </datalist>
        </Field>
        <Field label="Priority" for="route-priority">
          <input id="route-priority" v-model="route.priority" class="input num" type="number" />
        </Field>
        <Field label="Weight" for="route-weight">
          <input id="route-weight" v-model="route.weight" class="input num" type="number" min="0" />
        </Field>
        <button type="submit" class="btn h-9" :disabled="busy || !route.backendId || !route.upstream.trim()"><Plus :size="14" /> Add route</button>
      </form>
    </div>

    <template #footer>
      <button type="button" class="btn btn-ghost" @click="emit('close')">Close</button>
      <button v-if="tab === 'general'" type="submit" form="model-form" class="btn btn-primary" :disabled="busy || !general.name.trim()">
        <LoaderCircle v-if="busy" :size="14" class="animate-spin" /> {{ model ? 'Save changes' : 'Create model' }}
      </button>
      <button v-else-if="tab === 'pricing'" type="button" class="btn btn-primary" :disabled="busy" @click="savePricing">
        <LoaderCircle v-if="busy" :size="14" class="animate-spin" /> Save prices
      </button>
    </template>
  </Modal>
</template>
