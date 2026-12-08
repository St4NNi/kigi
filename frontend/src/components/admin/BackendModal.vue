<script setup lang="ts">
import { ChevronRight, LoaderCircle } from 'lucide-vue-next'
import { computed, reactive, ref, watch } from 'vue'

import { api, seg } from '../../api/client'
import type { Backend, BackendKind, NetworkScope } from '../../api/types'
import { optionalNumber } from '../../lib/format'
import { KIND_LABELS, PRESETS, scopeForUrl } from '../../lib/presets'
import { useToastStore } from '../../stores/toast'
import Field from '../ui/Field.vue'
import KeyValueInput from '../ui/KeyValueInput.vue'
import ListInput from '../ui/ListInput.vue'
import Modal from '../ui/Modal.vue'
import Toggle from '../ui/Toggle.vue'

const props = defineProps<{ open: boolean; backend: Backend | null }>()
const emit = defineEmits<{ close: []; saved: [backend: Backend] }>()
const toast = useToastStore()

const SCOPES: { value: NetworkScope; label: string }[] = [
  { value: 'loopback', label: 'Loopback (this machine only)' },
  { value: 'private', label: 'Private network (RFC 1918, ULA)' },
  { value: 'public', label: 'Public internet' },
]

function blank() {
  return {
    template: 'ollama',
    name: '',
    kind: 'ollama' as BackendKind,
    preset: '' as string,
    baseUrl: 'http://127.0.0.1:11434',
    scope: 'loopback' as NetworkScope,
    isLocal: true,
    apiKey: '',
    clearKey: false,
    apiVersion: '',
    enabled: true,
    discovery: true,
    priority: 100 as number | string,
    weight: 1 as number | string,
    concurrency: '' as number | string,
    connectMs: 5000 as number | string,
    firstByteMs: 120000 as number | string,
    idleMs: 60000 as number | string,
    totalMs: 600000 as number | string,
    extraParams: [] as string[],
    headers: {} as Record<string, string>,
  }
}

const form = reactive(blank())
const advanced = ref(false)
const busy = ref(false)
const editing = computed(() => props.backend !== null)
const presetOptions = computed(() => PRESETS.filter((item) => item.kind === form.kind && item.preset))

watch(
  () => props.open,
  (open) => {
    if (!open) return
    Object.assign(form, blank())
    advanced.value = false
    const backend = props.backend
    if (!backend) return
    Object.assign(form, {
      template: '',
      name: backend.name,
      kind: backend.kind,
      preset: backend.preset ?? '',
      baseUrl: backend.base_url,
      scope: backend.network_scope,
      isLocal: backend.is_local,
      apiVersion: backend.api_version ?? '',
      enabled: backend.enabled,
      discovery: backend.discovery_enabled,
      priority: backend.priority,
      weight: backend.weight,
      concurrency: backend.max_concurrency ?? '',
      connectMs: backend.connect_timeout_ms,
      firstByteMs: backend.first_byte_timeout_ms,
      idleMs: backend.idle_timeout_ms,
      totalMs: backend.total_timeout_ms,
      extraParams: [...backend.extra_params],
      headers: { ...backend.headers },
    })
  },
)

function applyTemplate(): void {
  const preset = PRESETS.find((item) => item.id === form.template)
  if (!preset) return
  form.kind = preset.kind
  form.preset = preset.preset ?? ''
  form.baseUrl = preset.baseUrl
  form.scope = preset.scope
  form.isLocal = preset.scope !== 'public'
  if (!form.name) form.name = preset.label
}

function onUrlBlur(): void {
  if (!editing.value) form.scope = scopeForUrl(form.baseUrl)
}

async function submit(): Promise<void> {
  busy.value = true
  const body: Record<string, unknown> = {
    name: form.name.trim(),
    kind: form.kind,
    preset: form.preset || null,
    base_url: form.baseUrl.trim(),
    network_scope: form.scope,
    is_local: form.isLocal,
    api_version: form.apiVersion.trim() || null,
    enabled: form.enabled,
    discovery_enabled: form.discovery,
    priority: Number(form.priority),
    weight: Number(form.weight),
    max_concurrency: optionalNumber(form.concurrency),
    connect_timeout_ms: Number(form.connectMs),
    first_byte_timeout_ms: Number(form.firstByteMs),
    idle_timeout_ms: Number(form.idleMs),
    total_timeout_ms: Number(form.totalMs),
    extra_params: form.extraParams,
    headers: form.headers,
  }
  if (form.clearKey) body.api_key = ''
  else if (form.apiKey) body.api_key = form.apiKey
  try {
    const result = props.backend
      ? await api.patch<{ backend: Backend }>(`/api/admin/backends/${seg(props.backend.id)}`, body)
      : await api.post<{ backend: Backend }>('/api/admin/backends', body)
    form.apiKey = ''
    emit('saved', result.backend)
  } catch (err) {
    toast.error(err, 'Could not save the backend')
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <Modal :open="open" :title="editing ? `Edit ${backend?.name}` : 'Add backend'" size="lg" @close="emit('close')">
    <form id="backend-form" class="space-y-4" @submit.prevent="submit">
      <Field v-if="!editing" label="Template" for="backend-template">
        <select id="backend-template" v-model="form.template" class="input" @change="applyTemplate">
          <option v-for="preset in PRESETS" :key="preset.id" :value="preset.id">{{ preset.label }}</option>
        </select>
      </Field>
      <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <Field label="Name" for="backend-name">
          <input id="backend-name" v-model="form.name" class="input" required maxlength="80" />
        </Field>
        <Field label="Adapter" for="backend-kind">
          <select id="backend-kind" v-model="form.kind" class="input">
            <option v-for="(label, kind) in KIND_LABELS" :key="kind" :value="kind">{{ label }}</option>
          </select>
        </Field>
        <Field v-if="form.kind === 'openai_compat'" label="Preset" for="backend-preset">
          <select id="backend-preset" v-model="form.preset" class="input">
            <option value="">None</option>
            <option v-for="preset in presetOptions" :key="preset.id" :value="preset.preset ?? ''">{{ preset.label }}</option>
          </select>
        </Field>
        <Field label="Base URL" for="backend-url" :class="form.kind === 'openai_compat' ? '' : 'sm:col-span-2'">
          <input id="backend-url" v-model="form.baseUrl" class="input font-mono" type="url" required @blur="onUrlBlur" />
        </Field>
        <Field label="Network scope" for="backend-scope" hint="Connections outside this scope are blocked at connect time.">
          <select id="backend-scope" v-model="form.scope" class="input">
            <option v-for="scope in SCOPES" :key="scope.value" :value="scope.value">{{ scope.label }}</option>
          </select>
        </Field>
        <Field label="API key" for="backend-key" :hint="backend?.has_api_key ? 'A key is stored. Leave empty to keep it.' : 'Stored encrypted.'">
          <input
            id="backend-key"
            v-model="form.apiKey"
            class="input font-mono"
            type="password"
            autocomplete="new-password"
            :disabled="form.clearKey"
            :placeholder="backend?.has_api_key ? 'Stored' : 'Not set'"
          />
          <label v-if="backend?.has_api_key" class="mt-1.5 flex items-center gap-2 text-xs text-muted">
            <input v-model="form.clearKey" type="checkbox" class="accent-accent" /> Remove the stored key
          </label>
        </Field>
      </div>
      <div class="flex flex-wrap gap-x-6 gap-y-3 rounded-lg border border-line px-3 py-2.5">
        <label class="flex items-center gap-2 text-[13px]"><Toggle v-model="form.enabled" label="Enabled" /> Enabled</label>
        <label class="flex items-center gap-2 text-[13px]"><Toggle v-model="form.isLocal" label="Local AI" /> Counts as local AI</label>
        <label class="flex items-center gap-2 text-[13px]"><Toggle v-model="form.discovery" label="Model discovery" /> Discover models</label>
      </div>

      <button type="button" class="flex cursor-pointer items-center gap-1.5 text-xs font-medium text-muted hover:text-fg" @click="advanced = !advanced">
        <ChevronRight :size="14" class="transition-transform" :class="advanced ? 'rotate-90' : ''" /> Routing, timeouts and parameters
      </button>
      <div v-if="advanced" class="space-y-4">
        <div class="grid grid-cols-1 gap-3 sm:grid-cols-4">
          <Field label="Priority" for="backend-priority" hint="Lower wins.">
            <input id="backend-priority" v-model="form.priority" class="input num" type="number" />
          </Field>
          <Field label="Weight" for="backend-weight">
            <input id="backend-weight" v-model="form.weight" class="input num" type="number" min="0" />
          </Field>
          <Field label="Concurrency" for="backend-concurrency">
            <input id="backend-concurrency" v-model="form.concurrency" class="input num" type="number" min="1" placeholder="No limit" />
          </Field>
          <Field label="API version" for="backend-version">
            <input id="backend-version" v-model="form.apiVersion" class="input font-mono" placeholder="Default" />
          </Field>
          <Field label="Connect (ms)" for="backend-connect">
            <input id="backend-connect" v-model="form.connectMs" class="input num" type="number" min="1" />
          </Field>
          <Field label="First byte (ms)" for="backend-first">
            <input id="backend-first" v-model="form.firstByteMs" class="input num" type="number" min="1" />
          </Field>
          <Field label="Idle (ms)" for="backend-idle">
            <input id="backend-idle" v-model="form.idleMs" class="input num" type="number" min="1" />
          </Field>
          <Field label="Total (ms)" for="backend-total">
            <input id="backend-total" v-model="form.totalMs" class="input num" type="number" min="1" />
          </Field>
        </div>
        <Field label="Extra request parameters" hint="Fields forwarded beyond the dialect allowlist, for example top_k or min_p.">
          <ListInput v-model="form.extraParams" placeholder="top_k, min_p" />
        </Field>
        <Field label="Extra headers">
          <KeyValueInput v-model="form.headers" />
        </Field>
      </div>
    </form>
    <template #footer>
      <button type="button" class="btn btn-ghost" @click="emit('close')">Cancel</button>
      <button type="submit" form="backend-form" class="btn btn-primary" :disabled="busy || !form.name.trim() || !form.baseUrl.trim()">
        <LoaderCircle v-if="busy" :size="14" class="animate-spin" /> {{ editing ? 'Save changes' : 'Add backend' }}
      </button>
    </template>
  </Modal>
</template>
