<script setup lang="ts">
import { LoaderCircle } from 'lucide-vue-next'
import { computed, reactive, ref, watch } from 'vue'

import { api, seg } from '../../api/client'
import type { Policy } from '../../api/types'
import { LIFETIME_PRESETS, daysToSecs, optionalNumber, optionalUsd, usdInput } from '../../lib/format'
import { useToastStore } from '../../stores/toast'
import Field from '../ui/Field.vue'
import ListInput from '../ui/ListInput.vue'
import Modal from '../ui/Modal.vue'
import Toggle from '../ui/Toggle.vue'

const props = defineProps<{ open: boolean; policy: Policy | null }>()
const emit = defineEmits<{ close: []; saved: [policy: Policy] }>()
const toast = useToastStore()

type Text = number | string
const busy = ref(false)
const form = reactive({
  name: '',
  description: '',
  patterns: ['*'] as string[],
  maxKeys: 10 as Text,
  ttlDays: '' as Text,
  rpm: '' as Text,
  tpm: '' as Text,
  concurrency: '' as Text,
  maxOutput: '' as Text,
  daily: '' as Text,
  monthly: '' as Text,
  mcp: true,
})
const ttlSecs = computed(() => daysToSecs(form.ttlDays))

watch(
  () => props.open,
  (open) => {
    if (!open) return
    const policy = props.policy
    Object.assign(form, {
      name: policy?.name ?? '',
      description: policy?.description ?? '',
      patterns: [...(policy?.model_patterns ?? ['*'])],
      maxKeys: policy?.max_api_keys ?? 10,
      ttlDays: policy?.api_key_max_ttl_secs ? policy.api_key_max_ttl_secs / 86400 : '',
      rpm: policy?.rpm_limit ?? '',
      tpm: policy?.tpm_limit ?? '',
      concurrency: policy?.max_concurrency ?? '',
      maxOutput: policy?.max_output_tokens ?? '',
      daily: usdInput(policy?.daily_budget_nusd),
      monthly: usdInput(policy?.monthly_budget_nusd),
      mcp: policy?.mcp_enabled ?? true,
    })
  },
)

async function submit(): Promise<void> {
  const ttl = ttlSecs.value
  if (ttl === undefined) return
  busy.value = true
  const body = {
    name: form.name.trim(),
    description: form.description.trim(),
    model_patterns: form.patterns,
    max_api_keys: Number(form.maxKeys) || 0,
    api_key_max_ttl_secs: ttl,
    rpm_limit: optionalNumber(form.rpm),
    tpm_limit: optionalNumber(form.tpm),
    max_concurrency: optionalNumber(form.concurrency),
    max_output_tokens: optionalNumber(form.maxOutput),
    daily_budget_nusd: optionalUsd(form.daily),
    monthly_budget_nusd: optionalUsd(form.monthly),
    mcp_enabled: form.mcp,
  }
  try {
    const result = props.policy
      ? await api.patch<{ policy: Policy }>(`/api/admin/policies/${seg(props.policy.id)}`, body)
      : await api.post<{ policy: Policy }>('/api/admin/policies', body)
    emit('saved', result.policy)
  } catch (err) {
    toast.error(err, 'Could not save the policy')
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <Modal :open="open" :title="policy ? `Edit policy ${policy.name}` : 'Add policy'" size="lg" @close="emit('close')">
    <form id="policy-form" class="space-y-4" @submit.prevent="submit">
      <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <Field label="Name" for="policy-name">
          <input id="policy-name" v-model="form.name" class="input" required />
        </Field>
        <Field label="Description" for="policy-description">
          <input id="policy-description" v-model="form.description" class="input" />
        </Field>
      </div>
      <Field label="Allowed models" hint="Exact names or a trailing *. Use * for every model.">
        <ListInput v-model="form.patterns" placeholder="*" />
      </Field>
      <div class="grid grid-cols-1 gap-3 sm:grid-cols-4">
        <Field label="Requests / min" for="policy-rpm"><input id="policy-rpm" v-model="form.rpm" class="input num" type="number" min="0" placeholder="No limit" /></Field>
        <Field label="Tokens / min" for="policy-tpm"><input id="policy-tpm" v-model="form.tpm" class="input num" type="number" min="0" placeholder="No limit" /></Field>
        <Field label="Concurrency" for="policy-concurrency"><input id="policy-concurrency" v-model="form.concurrency" class="input num" type="number" min="0" placeholder="No limit" /></Field>
        <Field label="Max output tokens" for="policy-output"><input id="policy-output" v-model="form.maxOutput" class="input num" type="number" min="1" placeholder="No limit" /></Field>
        <Field label="Daily budget (USD)" for="policy-daily"><input id="policy-daily" v-model="form.daily" class="input num" type="number" min="0" step="0.01" placeholder="No limit" /></Field>
        <Field label="Monthly budget (USD)" for="policy-monthly"><input id="policy-monthly" v-model="form.monthly" class="input num" type="number" min="0" step="0.01" placeholder="No limit" /></Field>
        <Field label="API keys per user" for="policy-keys"><input id="policy-keys" v-model="form.maxKeys" class="input num" type="number" min="0" /></Field>
      </div>
      <Field
        label="Max API key lifetime (days)"
        for="policy-ttl"
        hint="Applies to new and rotated keys of this policy. Empty means no policy limit, and any global limit still applies."
      >
        <div class="flex min-w-0 flex-wrap items-center gap-2">
          <input id="policy-ttl" v-model="form.ttlDays" class="input num w-28" type="number" min="1" step="1" placeholder="No limit" />
          <button
            v-for="preset in LIFETIME_PRESETS"
            :key="preset.label"
            type="button"
            class="chip"
            :class="{ 'chip-on': ttlSecs === daysToSecs(preset.days) }"
            @click="form.ttlDays = preset.days ?? ''"
          >
            {{ preset.label }}
          </button>
        </div>
      </Field>
      <label class="flex items-center gap-2 text-[13px]"><Toggle v-model="form.mcp" label="MCP tools" /> Allow MCP tools</label>
    </form>
    <template #footer>
      <button type="button" class="btn btn-ghost" @click="emit('close')">Cancel</button>
      <button type="submit" form="policy-form" class="btn btn-primary" :disabled="busy || !form.name.trim() || ttlSecs === undefined">
        <LoaderCircle v-if="busy" :size="14" class="animate-spin" /> {{ policy ? 'Save changes' : 'Add policy' }}
      </button>
    </template>
  </Modal>
</template>
