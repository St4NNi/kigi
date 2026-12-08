<script setup lang="ts">
import { LoaderCircle } from 'lucide-vue-next'
import { computed, reactive, ref, watch } from 'vue'

import { api } from '../../api/client'
import type { CreateKeyRequest, CreatedKey, KeyScope, Policy } from '../../api/types'
import { formatDuration, optionalNumber, optionalUsd } from '../../lib/format'
import { useToastStore } from '../../stores/toast'
import Field from '../ui/Field.vue'
import ListInput from '../ui/ListInput.vue'
import Modal from '../ui/Modal.vue'

const props = defineProps<{ open: boolean; policy: Policy | null }>()
const emit = defineEmits<{ close: []; created: [created: CreatedKey] }>()
const toast = useToastStore()

const DAY = 86400
const CUSTOM = -1
const lifetimes = [
  { value: 7 * DAY, label: '7 days' },
  { value: 30 * DAY, label: '30 days' },
  { value: 90 * DAY, label: '90 days' },
  { value: 180 * DAY, label: '6 months' },
  { value: 365 * DAY, label: '1 year' },
  { value: 0, label: 'No expiry' },
]

const maxTtl = computed(() => props.policy?.api_key_max_ttl_secs ?? null)
// Presets within the limit, plus the limit itself so it can always be picked.
const options = computed(() => {
  const max = maxTtl.value
  if (max === null) return lifetimes
  const allowed = lifetimes.filter((item) => item.value > 0 && item.value <= max)
  return allowed.some((item) => item.value === max) ? allowed : [...allowed, { value: max, label: formatDuration(max) }]
})
// The earliest custom date is tomorrow, so it needs a limit of at least a day.
const choices = computed(() =>
  maxTtl.value === null || maxTtl.value >= DAY ? [...options.value, { value: CUSTOM, label: 'Custom date' }] : options.value,
)
/** Earliest and latest custom expiry dates (local), set when the dialog opens. */
const bounds = ref<{ min: string; max: string | null }>({ min: '', max: null })
const busy = ref(false)
const form = reactive({
  name: '',
  scopes: ['inference'] as KeyScope[],
  patterns: [] as string[],
  rpm: '',
  tpm: '',
  daily: '',
  monthly: '',
  ttl: 90 * DAY,
  expiry: '',
})

/** `YYYY-MM-DD` of the local day `offset` days after `from`. */
function localDay(offset = 0, from = new Date()): string {
  const date = new Date(from.getFullYear(), from.getMonth(), from.getDate() + offset)
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}`
}

function longDay(day: string): string {
  return new Date(`${day}T00:00:00`).toLocaleDateString(undefined, { dateStyle: 'medium' })
}

const expiryError = computed(() => {
  if (form.ttl !== CUSTOM) return null
  if (!form.expiry) return 'Pick an expiry date.'
  if (form.expiry < bounds.value.min) return 'Pick a date after today.'
  const max = bounds.value.max
  if (max !== null && form.expiry > max) return `Keys can last until ${longDay(max)} at most.`
  return null
})
const expiryPreview = computed(() => {
  const days = (Date.parse(form.expiry) - Date.parse(bounds.value.min)) / (DAY * 1000) + 1
  return `Expires in ${days} day${days === 1 ? '' : 's'}, on ${longDay(form.expiry)}.`
})

/** Seconds until the end of the picked local day, at most the limit. */
function customTtl(): number {
  const secs = Math.floor((new Date(`${form.expiry}T23:59:59`).getTime() - Date.now()) / 1000)
  return maxTtl.value === null ? secs : Math.min(secs, maxTtl.value)
}

watch(
  () => props.open,
  (open) => {
    if (!open) return
    Object.assign(form, { name: '', scopes: ['inference'], patterns: [], rpm: '', tpm: '', daily: '', monthly: '' })
    const fallback = options.value.find((item) => item.value === 90 * DAY) ?? options.value[options.value.length - 1]
    form.ttl = fallback?.value ?? maxTtl.value ?? 0
    const max = maxTtl.value === null ? null : localDay(0, new Date(Date.now() + maxTtl.value * 1000))
    bounds.value = { min: localDay(1), max }
    form.expiry = max !== null && localDay(30) > max ? max : localDay(30)
  },
)

function toggleScope(scope: KeyScope): void {
  form.scopes = form.scopes.includes(scope) ? form.scopes.filter((item) => item !== scope) : [...form.scopes, scope]
}

async function submit(): Promise<void> {
  if (expiryError.value) return
  busy.value = true
  const body: CreateKeyRequest = {
    name: form.name.trim(),
    scopes: form.scopes,
    rpm_limit: optionalNumber(form.rpm),
    tpm_limit: optionalNumber(form.tpm),
    daily_budget_nusd: optionalUsd(form.daily),
    monthly_budget_nusd: optionalUsd(form.monthly),
    ttl_secs: form.ttl === CUSTOM ? customTtl() : form.ttl || null,
  }
  if (form.patterns.length) body.model_patterns = form.patterns
  try {
    emit('created', await api.post<CreatedKey>('/api/portal/keys', body))
  } catch (err) {
    toast.error(err, 'Could not create the key')
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <Modal :open="open" title="Create API key" description="Keys authenticate the /v1 and /mcp endpoints." @close="emit('close')">
    <form id="create-key" class="space-y-4" @submit.prevent="submit">
      <Field label="Name" for="key-name">
        <input id="key-name" v-model="form.name" class="input" placeholder="laptop, ci, claude-code" maxlength="80" required />
      </Field>
      <div>
        <p class="label">Scopes</p>
        <div class="flex gap-2">
          <label
            v-for="scope in ['inference', 'mcp'] as KeyScope[]"
            :key="scope"
            class="flex flex-1 cursor-pointer items-start gap-2 rounded-lg border px-3 py-2"
            :class="form.scopes.includes(scope) ? 'border-accent/50 bg-accent/5' : 'border-line'"
          >
            <input
              type="checkbox"
              class="mt-0.5 accent-accent"
              :checked="form.scopes.includes(scope)"
              :disabled="scope === 'mcp' && policy?.mcp_enabled === false"
              @change="toggleScope(scope)"
            />
            <span>
              <span class="block font-mono text-xs">{{ scope }}</span>
              <span class="text-[11px] text-muted">{{ scope === 'inference' ? 'Models through /v1' : 'Tools through /mcp' }}</span>
            </span>
          </label>
        </div>
      </div>
      <Field label="Model patterns" hint="Exact names or a trailing *. Empty means every model your policy allows.">
        <ListInput v-model="form.patterns" placeholder="qwen3*, claude-sonnet-5-5" />
      </Field>
      <div class="grid grid-cols-2 gap-3">
        <Field label="Requests per minute" for="key-rpm">
          <input id="key-rpm" v-model="form.rpm" class="input num" type="number" min="0" placeholder="Policy limit" />
        </Field>
        <Field label="Tokens per minute" for="key-tpm">
          <input id="key-tpm" v-model="form.tpm" class="input num" type="number" min="0" placeholder="Policy limit" />
        </Field>
        <Field label="Daily budget (USD)" for="key-daily">
          <input id="key-daily" v-model="form.daily" class="input num" type="number" min="0" step="0.01" placeholder="No limit" />
        </Field>
        <Field label="Monthly budget (USD)" for="key-monthly">
          <input id="key-monthly" v-model="form.monthly" class="input num" type="number" min="0" step="0.01" placeholder="No limit" />
        </Field>
      </div>
      <Field
        label="Expires after"
        for="key-ttl"
        :hint="maxTtl ? `Keys can last up to ${formatDuration(maxTtl)}.` : undefined"
      >
        <select id="key-ttl" v-model.number="form.ttl" class="input">
          <option v-for="item in choices" :key="item.value" :value="item.value">{{ item.label }}</option>
        </select>
      </Field>
      <Field v-if="form.ttl === CUSTOM" label="Expiry date" for="key-expiry">
        <input id="key-expiry" v-model="form.expiry" type="date" class="input" :min="bounds.min" :max="bounds.max ?? undefined" />
        <p v-if="expiryError" role="alert" class="hint text-danger">{{ expiryError }}</p>
        <p v-else class="hint">{{ expiryPreview }}</p>
      </Field>
    </form>
    <template #footer>
      <button type="button" class="btn btn-ghost" @click="emit('close')">Cancel</button>
      <button
        type="submit"
        form="create-key"
        class="btn btn-primary"
        :disabled="busy || !form.name.trim() || !form.scopes.length || !!expiryError"
      >
        <LoaderCircle v-if="busy" :size="14" class="animate-spin" /> Create key
      </button>
    </template>
  </Modal>
</template>
