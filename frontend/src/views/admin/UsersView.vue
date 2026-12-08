<script setup lang="ts">
import { KeySquare, LoaderCircle, LogOut, Pencil, Plus, Trash2 } from 'lucide-vue-next'
import { computed, onMounted, ref } from 'vue'

import { api, seg } from '../../api/client'
import type { AdminUser, AuthSettings, Policy } from '../../api/types'
import PolicyModal from '../../components/admin/PolicyModal.vue'
import UserModal from '../../components/admin/UserModal.vue'
import Badge from '../../components/ui/Badge.vue'
import Modal from '../../components/ui/Modal.vue'
import PageHeader from '../../components/ui/PageHeader.vue'
import Segmented from '../../components/ui/Segmented.vue'
import { LIFETIME_PRESETS, daysToSecs, formatCompact, formatDateTime, formatDuration, formatUsd, relativeTime } from '../../lib/format'
import { useAuthStore } from '../../stores/auth'
import { useConfirmStore } from '../../stores/confirm'
import { useToastStore } from '../../stores/toast'

type Tab = 'users' | 'policies'

const auth = useAuthStore()
const toast = useToastStore()
const confirm = useConfirmStore()
const tab = ref<Tab>('users')
const users = ref<AdminUser[]>([])
const policies = ref<Policy[]>([])
const loading = ref(true)
const userModal = ref<{ open: boolean; user: AdminUser | null }>({ open: false, user: null })
const policyModal = ref<{ open: boolean; policy: Policy | null }>({ open: false, policy: null })
const resetting = ref<AdminUser | null>(null)
const newPassword = ref('')
const resetBusy = ref(false)
const lifetimeLoaded = ref(false)
const savedLifetime = ref<number | null>(null)
const lifetimeDays = ref<number | string>('')
const lifetimeBusy = ref(false)
const lifetimeSecs = computed(() => daysToSecs(lifetimeDays.value))

const policyName = computed(() => {
  const names = new Map(policies.value.map((policy) => [policy.id, policy.name]))
  const fallback = policies.value.find((policy) => policy.is_default)?.name ?? 'default'
  return (id: string | null) => (id ? (names.get(id) ?? id) : fallback)
})
const limit = (value: number | null) => (value === null ? 'No limit' : formatCompact(value))
const budget = (value: number | null) => (value === null ? 'No limit' : formatUsd(value))

function applyLifetime(settings: AuthSettings): void {
  lifetimeLoaded.value = true
  savedLifetime.value = settings.api_key_max_ttl_secs
  lifetimeDays.value = settings.api_key_max_ttl_secs ? settings.api_key_max_ttl_secs / 86400 : ''
}

async function load(): Promise<void> {
  const [userResult, policyResult, authResult] = await Promise.allSettled([
    api.get<{ users: AdminUser[] }>('/api/admin/users'),
    api.get<{ policies: Policy[] }>('/api/admin/policies'),
    api.get<AuthSettings>('/api/admin/auth/settings'),
  ])
  if (userResult.status === 'fulfilled') users.value = userResult.value.users
  else toast.error(userResult.reason, 'Could not load users')
  if (policyResult.status === 'fulfilled') policies.value = policyResult.value.policies
  else toast.error(policyResult.reason, 'Could not load policies')
  if (authResult.status === 'fulfilled') applyLifetime(authResult.value)
  else toast.error(authResult.reason, 'Could not load the API key lifetime limit')
  loading.value = false
}

async function saveLifetime(): Promise<void> {
  const secs = lifetimeSecs.value
  if (secs === undefined) return
  lifetimeBusy.value = true
  try {
    applyLifetime(await api.put<AuthSettings>('/api/admin/auth/settings', { api_key_max_ttl_secs: secs }))
    toast.success('API key lifetime limit saved')
  } catch (err) {
    toast.error(err, 'Could not save the API key lifetime limit')
  } finally {
    lifetimeBusy.value = false
  }
}

function upsert<T extends { id: string }>(list: T[], item: T): T[] {
  return list.some((existing) => existing.id === item.id) ? list.map((existing) => (existing.id === item.id ? item : existing)) : [...list, item]
}

async function resetPassword(): Promise<void> {
  if (!resetting.value) return
  resetBusy.value = true
  try {
    await api.patch(`/api/admin/users/${seg(resetting.value.id)}`, { password: newPassword.value })
    toast.success(`Password reset for ${resetting.value.login}`)
    resetting.value = null
  } catch (err) {
    toast.error(err, 'Could not reset the password')
  } finally {
    newPassword.value = ''
    resetBusy.value = false
  }
}

async function revokeSessions(user: AdminUser): Promise<void> {
  const ok = await confirm.ask({
    title: 'Sign out everywhere',
    message: `Every browser session of ${user.login} ends now. API keys keep working.`,
    confirmLabel: 'Revoke sessions',
    danger: true,
  })
  if (!ok) return
  try {
    const result = await api.post<{ revoked: number }>(`/api/admin/users/${seg(user.id)}/revoke-sessions`)
    toast.success(`Revoked ${result.revoked} sessions of ${user.login}`)
  } catch (err) {
    toast.error(err, 'Could not revoke the sessions')
  }
}

async function removeUser(user: AdminUser): Promise<void> {
  const ok = await confirm.ask({
    title: 'Delete user',
    message: `${user.login}, their API keys and conversations will be deleted. Usage history is kept.`,
    confirmLabel: 'Delete user',
    danger: true,
  })
  if (!ok) return
  try {
    await api.del(`/api/admin/users/${seg(user.id)}`)
    users.value = users.value.filter((item) => item.id !== user.id)
  } catch (err) {
    toast.error(err, 'Could not delete the user')
  }
}

async function removePolicy(policy: Policy): Promise<void> {
  const ok = await confirm.ask({
    title: 'Delete policy',
    message: `Users on "${policy.name}" fall back to the default policy.`,
    confirmLabel: 'Delete policy',
    danger: true,
  })
  if (!ok) return
  try {
    await api.del(`/api/admin/policies/${seg(policy.id)}`)
    policies.value = policies.value.filter((item) => item.id !== policy.id)
  } catch (err) {
    toast.error(err, 'Could not delete the policy')
  }
}

onMounted(load)
</script>

<template>
  <div>
    <PageHeader title="Users and quotas" description="Accounts, roles and the policies that set their limits and budgets.">
      <Segmented
        v-model="tab"
        label="Section"
        :options="[
          { value: 'users', label: `Users (${users.length})` },
          { value: 'policies', label: `Policies (${policies.length})` },
        ]"
      />
      <button v-if="tab === 'users'" type="button" class="btn btn-primary" @click="userModal = { open: true, user: null }">
        <Plus :size="14" /> Add user
      </button>
      <button v-else type="button" class="btn btn-primary" @click="policyModal = { open: true, policy: null }">
        <Plus :size="14" /> Add policy
      </button>
    </PageHeader>

    <section v-if="tab === 'policies' && lifetimeLoaded" class="card mb-4 min-w-0">
      <div class="card-head flex-wrap">
        <div class="min-w-0">
          <p class="card-title">Global maximum API key lifetime</p>
          <p class="text-xs text-muted">Caps newly created and rotated API keys across every policy. A policy can set a shorter limit.</p>
        </div>
        <span class="shrink-0 text-xs whitespace-nowrap text-muted">Current limit: {{ savedLifetime ? formatDuration(savedLifetime) : 'none' }}</span>
      </div>
      <form class="flex min-w-0 flex-wrap items-center gap-2 p-4" @submit.prevent="saveLifetime">
        <button
          v-for="preset in LIFETIME_PRESETS"
          :key="preset.label"
          type="button"
          class="chip"
          :class="{ 'chip-on': lifetimeSecs === daysToSecs(preset.days) }"
          @click="lifetimeDays = preset.days ?? ''"
        >
          {{ preset.label }}
        </button>
        <div class="flex min-w-0 items-center gap-2">
          <input
            v-model="lifetimeDays"
            class="input num w-28"
            type="number"
            min="1"
            step="1"
            placeholder="No limit"
            aria-label="Global maximum API key lifetime in days"
          />
          <span class="text-xs text-muted">days</span>
          <button type="submit" class="btn btn-primary" :disabled="lifetimeBusy || lifetimeSecs === undefined || lifetimeSecs === savedLifetime">
            <LoaderCircle v-if="lifetimeBusy" :size="14" class="animate-spin" /> Save
          </button>
        </div>
      </form>
    </section>

    <div class="card overflow-hidden">
      <div v-if="loading" class="flex justify-center py-12 text-faint"><LoaderCircle :size="18" class="animate-spin" /></div>
      <div v-else-if="tab === 'users'" class="overflow-x-auto">
        <table class="table">
          <thead>
            <tr><th>User</th><th>Role</th><th>Status</th><th>Sign-in</th><th>Policy</th><th class="text-right">Keys</th><th>Last sign-in</th><th class="w-0" /></tr>
          </thead>
          <tbody>
            <tr v-for="user in users" :key="user.id">
              <td>
                <p class="font-medium">{{ user.display_name || user.login }}</p>
                <p class="font-mono text-[11px] text-faint">{{ user.login }}<template v-if="user.email"> · {{ user.email }}</template></p>
              </td>
              <td><Badge :tone="user.role === 'admin' ? 'pq' : 'neutral'">{{ user.role }}</Badge></td>
              <td>
                <Badge v-if="user.locked_until && user.locked_until > Date.now() / 1000" tone="danger" :title="`${user.failed_logins} failed sign-ins`">
                  Locked until {{ formatDateTime(user.locked_until) }}
                </Badge>
                <Badge v-else :tone="user.status === 'active' ? 'accent' : 'neutral'">{{ user.status }}</Badge>
              </td>
              <td>
                <Badge mono :title="user.oidc_issuer ?? undefined">{{ user.auth_method }}</Badge>
                <p v-if="user.oidc_groups.length" class="mt-0.5 max-w-40 truncate text-[11px] text-faint">{{ user.oidc_groups.join(', ') }}</p>
              </td>
              <td class="text-xs">{{ policyName(user.policy_id) }}</td>
              <td class="num text-right">{{ user.api_key_count }}</td>
              <td class="text-xs whitespace-nowrap text-muted">{{ relativeTime(user.last_login_at) }}</td>
              <td>
                <div class="flex justify-end gap-0.5">
                  <button type="button" class="btn btn-ghost btn-icon" title="Edit" aria-label="Edit" @click="userModal = { open: true, user }"><Pencil :size="14" /></button>
                  <button
                    v-if="user.auth_method !== 'oidc'"
                    type="button"
                    class="btn btn-ghost btn-icon"
                    title="Reset password"
                    aria-label="Reset password"
                    @click="(resetting = user), (newPassword = '')"
                  >
                    <KeySquare :size="14" />
                  </button>
                  <button type="button" class="btn btn-ghost btn-icon" title="Revoke sessions" aria-label="Revoke sessions" @click="revokeSessions(user)">
                    <LogOut :size="14" />
                  </button>
                  <button
                    type="button"
                    class="btn btn-ghost btn-icon hover:text-danger"
                    title="Delete"
                    aria-label="Delete"
                    :disabled="user.id === auth.user?.id"
                    @click="removeUser(user)"
                  >
                    <Trash2 :size="14" />
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <div v-else class="overflow-x-auto">
        <table class="table">
          <thead>
            <tr><th>Policy</th><th>Models</th><th class="text-right">RPM</th><th class="text-right">TPM</th><th class="text-right">Concurrency</th><th class="text-right">Daily</th><th class="text-right">Monthly</th><th>Keys</th><th>MCP</th><th class="w-0" /></tr>
          </thead>
          <tbody>
            <tr v-for="policy in policies" :key="policy.id">
              <td>
                <div class="flex items-center gap-1.5">
                  <p class="font-medium">{{ policy.name }}</p>
                  <Badge v-if="policy.is_default" tone="info">default</Badge>
                </div>
                <p v-if="policy.description" class="max-w-56 truncate text-[11px] text-faint">{{ policy.description }}</p>
              </td>
              <td class="max-w-48"><p class="truncate font-mono text-xs">{{ policy.model_patterns.join(', ') }}</p></td>
              <td class="num text-right">{{ limit(policy.rpm_limit) }}</td>
              <td class="num text-right">{{ limit(policy.tpm_limit) }}</td>
              <td class="num text-right">{{ limit(policy.max_concurrency) }}</td>
              <td class="num text-right">{{ budget(policy.daily_budget_nusd) }}</td>
              <td class="num text-right">{{ budget(policy.monthly_budget_nusd) }}</td>
              <td class="num text-xs whitespace-nowrap">
                {{ policy.max_api_keys }}
                <span class="text-faint">· {{ policy.api_key_max_ttl_secs ? formatDuration(policy.api_key_max_ttl_secs) : 'no policy limit' }}</span>
              </td>
              <td><Badge :tone="policy.mcp_enabled ? 'accent' : 'neutral'">{{ policy.mcp_enabled ? 'on' : 'off' }}</Badge></td>
              <td>
                <div class="flex justify-end gap-0.5">
                  <button type="button" class="btn btn-ghost btn-icon" aria-label="Edit policy" @click="policyModal = { open: true, policy }"><Pencil :size="14" /></button>
                  <button
                    type="button"
                    class="btn btn-ghost btn-icon hover:text-danger"
                    aria-label="Delete policy"
                    :disabled="policy.is_default"
                    @click="removePolicy(policy)"
                  >
                    <Trash2 :size="14" />
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <UserModal
      :open="userModal.open"
      :user="userModal.user"
      :policies="policies"
      @close="userModal.open = false"
      @saved="(user) => ((users = upsert(users, user)), (userModal.open = false))"
    />
    <PolicyModal
      :open="policyModal.open"
      :policy="policyModal.policy"
      @close="policyModal.open = false"
      @saved="(policy) => ((policies = upsert(policies, policy)), (policyModal.open = false))"
    />
    <Modal :open="resetting !== null" :title="`Reset password for ${resetting?.login ?? ''}`" size="sm" @close="resetting = null">
      <form id="reset-form" @submit.prevent="resetPassword">
        <label class="label" for="reset-password">New password</label>
        <input id="reset-password" v-model="newPassword" class="input" type="password" autocomplete="new-password" required />
        <p class="hint">Existing sessions stay valid; revoke them separately if needed.</p>
      </form>
      <template #footer>
        <button type="button" class="btn btn-ghost" @click="resetting = null">Cancel</button>
        <button type="submit" form="reset-form" class="btn btn-primary" :disabled="resetBusy || !newPassword">Reset password</button>
      </template>
    </Modal>
  </div>
</template>
