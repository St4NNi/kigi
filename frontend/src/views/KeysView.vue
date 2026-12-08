<script setup lang="ts">
import { Ban, KeyRound, LoaderCircle, Plus, RotateCw } from 'lucide-vue-next'
import { computed, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'

import { api, seg } from '../api/client'
import type { ApiKeySummary, CatalogModel, CreatedKey } from '../api/types'
import CreateKeyModal from '../components/keys/CreateKeyModal.vue'
import SecretKeyModal from '../components/keys/SecretKeyModal.vue'
import Badge, { type Tone } from '../components/ui/Badge.vue'
import EmptyState from '../components/ui/EmptyState.vue'
import Modal from '../components/ui/Modal.vue'
import PageHeader from '../components/ui/PageHeader.vue'
import { formatCompact, formatDateTime, formatUsd, relativeTime } from '../lib/format'
import { useAuthStore } from '../stores/auth'
import { useConfirmStore } from '../stores/confirm'
import { useToastStore } from '../stores/toast'

const auth = useAuthStore()
const toast = useToastStore()
const confirm = useConfirmStore()
const route = useRoute()
const router = useRouter()

const keys = ref<ApiKeySummary[]>([])
const loading = ref(true)
const creating = ref(false)
const created = ref<CreatedKey | null>(null)
const exampleModel = ref('')
const rotating = ref<ApiKeySummary | null>(null)
const grace = ref(0)
const rotateBusy = ref(false)

const graceOptions = [
  { value: 0, label: 'Revoke the old key now' },
  { value: 3600, label: 'Keep the old key for 1 hour' },
  { value: 86400, label: 'Keep the old key for 24 hours' },
  { value: 7 * 86400, label: 'Keep the old key for 7 days' },
]

const now = () => Date.now() / 1000
const activeCount = computed(() => keys.value.filter((key) => status(key).label === 'Active').length)
const sorted = computed(() =>
  [...keys.value].sort((a, b) => Number(a.revoked_at !== null) - Number(b.revoked_at !== null) || b.created_at - a.created_at),
)

function status(key: ApiKeySummary): { label: string; tone: Tone } {
  if (key.revoked_at) return { label: 'Revoked', tone: 'neutral' }
  if (key.expires_at && key.expires_at <= now()) return { label: 'Expired', tone: 'warn' }
  return { label: 'Active', tone: 'accent' }
}

function limits(key: ApiKeySummary): string {
  const parts: string[] = []
  if (key.rpm_limit !== null) parts.push(`${formatCompact(key.rpm_limit)} rpm`)
  if (key.tpm_limit !== null) parts.push(`${formatCompact(key.tpm_limit)} tpm`)
  if (key.daily_budget_nusd !== null) parts.push(`${formatUsd(key.daily_budget_nusd)}/day`)
  if (key.monthly_budget_nusd !== null) parts.push(`${formatUsd(key.monthly_budget_nusd)}/mo`)
  return parts.join(' · ') || 'Policy limits'
}

async function load(): Promise<void> {
  try {
    keys.value = (await api.get<{ keys: ApiKeySummary[] }>('/api/portal/keys')).keys
  } catch (err) {
    toast.error(err, 'Could not load API keys')
  } finally {
    loading.value = false
  }
}

function onCreated(result: CreatedKey): void {
  creating.value = false
  created.value = result
  keys.value = [result.key, ...keys.value]
}

async function rotate(): Promise<void> {
  const key = rotating.value
  if (!key) return
  rotateBusy.value = true
  try {
    const result = await api.post<CreatedKey>(`/api/portal/keys/${seg(key.id)}/rotate`, { grace_secs: grace.value || null })
    rotating.value = null
    created.value = result
    await load()
  } catch (err) {
    toast.error(err, 'Could not rotate the key')
  } finally {
    rotateBusy.value = false
  }
}

async function revoke(key: ApiKeySummary): Promise<void> {
  const ok = await confirm.ask({
    title: 'Revoke API key',
    message: `Clients using "${key.name}" (${key.display_hint}) will stop working immediately.`,
    confirmLabel: 'Revoke key',
    danger: true,
  })
  if (!ok) return
  try {
    await api.del(`/api/portal/keys/${seg(key.id)}`)
    toast.success(`Revoked ${key.name}`)
    await load()
  } catch (err) {
    toast.error(err, 'Could not revoke the key')
  }
}

onMounted(async () => {
  await load()
  if (route.query.create) {
    creating.value = true
    void router.replace({ query: {} })
  }
  try {
    const models = (await api.get<{ models: CatalogModel[] }>('/api/portal/models')).models
    exampleModel.value = models.find((model) => model.kind === 'chat')?.name ?? ''
  } catch {
    exampleModel.value = ''
  }
})
</script>

<template>
  <div>
    <PageHeader title="API keys" description="Personal keys for SDKs, IDE agents and MCP clients. Each key can narrow your policy further.">
      <span v-if="auth.policy" class="num text-xs text-faint">{{ activeCount }} of {{ auth.policy.max_api_keys }} active</span>
      <button type="button" class="btn btn-primary" @click="creating = true"><Plus :size="14" /> Create key</button>
    </PageHeader>

    <div class="card overflow-hidden">
      <div v-if="loading" class="flex justify-center py-12 text-faint"><LoaderCircle :size="18" class="animate-spin" /></div>
      <EmptyState v-else-if="!keys.length" :icon="KeyRound" title="No API keys yet" text="Create a key to call Kigi from code, Claude Code or an MCP client.">
        <button type="button" class="btn btn-primary" @click="creating = true"><Plus :size="14" /> Create key</button>
      </EmptyState>
      <div v-else class="relative overflow-x-auto">
        <table class="table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Scopes</th>
              <th>Models</th>
              <th>Limits</th>
              <th>Expires</th>
              <th>Last used</th>
              <th>Status</th>
              <th class="w-0"><span class="sr-only">Actions</span></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="key in sorted" :key="key.id" :class="key.revoked_at ? 'opacity-60' : ''">
              <td>
                <p class="font-medium">{{ key.name }}</p>
                <p class="font-mono text-[11px] text-faint">{{ key.display_hint }}</p>
              </td>
              <td>
                <div class="flex gap-1"><Badge v-for="scope in key.scopes" :key="scope" mono>{{ scope }}</Badge></div>
              </td>
              <td class="max-w-48">
                <p class="truncate font-mono text-xs" :title="key.model_patterns.join(', ')">
                  {{ key.model_patterns.length ? key.model_patterns.join(', ') : 'Policy models' }}
                </p>
              </td>
              <td class="num text-xs whitespace-nowrap text-muted">{{ limits(key) }}</td>
              <td class="text-xs whitespace-nowrap" :title="formatDateTime(key.expires_at)">
                {{ key.expires_at ? relativeTime(key.expires_at) : 'Never' }}
              </td>
              <td class="text-xs whitespace-nowrap text-muted" :title="formatDateTime(key.last_used_at)">
                {{ relativeTime(key.last_used_at) }}
              </td>
              <td><Badge :tone="status(key).tone">{{ status(key).label }}</Badge></td>
              <td>
                <div v-if="!key.revoked_at" class="flex justify-end gap-1">
                  <button type="button" class="btn btn-ghost btn-sm" @click="(rotating = key), (grace = 0)">
                    <RotateCw :size="13" /> Rotate
                  </button>
                  <button type="button" class="btn btn-ghost btn-sm hover:text-danger" @click="revoke(key)">
                    <Ban :size="13" /> Revoke
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <CreateKeyModal :open="creating" :policy="auth.policy" @close="creating = false" @created="onCreated" />
    <SecretKeyModal :created="created" :model="exampleModel" @close="created = null" />

    <Modal :open="rotating !== null" title="Rotate API key" :description="rotating ? `${rotating.name} (${rotating.display_hint})` : ''" size="sm" @close="rotating = null">
      <p class="mb-3 text-[13px] text-muted">A new key with the same settings replaces this one. Choose how long the old key keeps working.</p>
      <div class="space-y-1.5">
        <label v-for="option in graceOptions" :key="option.value" class="flex cursor-pointer items-center gap-2.5 rounded-lg border px-3 py-2 text-[13px]" :class="grace === option.value ? 'border-accent/50 bg-accent/5' : 'border-line'">
          <input v-model="grace" type="radio" class="accent-accent" :value="option.value" />
          {{ option.label }}
        </label>
      </div>
      <template #footer>
        <button type="button" class="btn btn-ghost" @click="rotating = null">Cancel</button>
        <button type="button" class="btn btn-primary" :disabled="rotateBusy" @click="rotate">
          <LoaderCircle v-if="rotateBusy" :size="14" class="animate-spin" /> Rotate key
        </button>
      </template>
    </Modal>
  </div>
</template>
