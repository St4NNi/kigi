<script setup lang="ts">
import { CircleCheck, CircleX, LoaderCircle, Plus, Radar, Trash2 } from 'lucide-vue-next'
import { onMounted, reactive, ref } from 'vue'

import { api } from '../../api/client'
import type { NetworkScope, OidcSettings, OidcTestResult, Policy } from '../../api/types'
import CopyButton from '../../components/ui/CopyButton.vue'
import Field from '../../components/ui/Field.vue'
import ListInput from '../../components/ui/ListInput.vue'
import PageHeader from '../../components/ui/PageHeader.vue'
import Toggle from '../../components/ui/Toggle.vue'
import { useToastStore } from '../../stores/toast'

const toast = useToastStore()
const callbackUrl = `${window.location.origin}/auth/oidc/callback`

const loaded = ref(false)
const busy = ref(false)
const testing = ref(false)
const hasSecret = ref(false)
const result = ref<OidcTestResult | null>(null)
const policies = ref<Policy[]>([])
const mappings = ref<{ group: string; policyId: string }[]>([])
const form = reactive({
  enabled: false,
  displayName: 'Single sign-on',
  issuerUrl: '',
  clientId: '',
  clientSecret: '',
  clearSecret: false,
  scope: 'public' as NetworkScope,
  scopes: ['openid', 'profile', 'email'] as string[],
  groupsClaim: 'groups',
  adminGroups: [] as string[],
  autoProvision: true,
})

function apply(settings: OidcSettings): void {
  Object.assign(form, {
    enabled: settings.enabled,
    displayName: settings.display_name,
    issuerUrl: settings.issuer_url,
    clientId: settings.client_id,
    clientSecret: '',
    clearSecret: false,
    scope: settings.network_scope,
    scopes: [...settings.scopes],
    groupsClaim: settings.groups_claim,
    adminGroups: [...settings.admin_groups],
    autoProvision: settings.auto_provision,
  })
  hasSecret.value = settings.has_client_secret
  mappings.value = Object.entries(settings.group_policies).map(([group, policyId]) => ({ group, policyId }))
}

async function save(): Promise<void> {
  busy.value = true
  const body: Record<string, unknown> = {
    enabled: form.enabled,
    display_name: form.displayName.trim(),
    issuer_url: form.issuerUrl.trim(),
    client_id: form.clientId.trim(),
    network_scope: form.scope,
    scopes: form.scopes,
    groups_claim: form.groupsClaim.trim(),
    admin_groups: form.adminGroups,
    group_policies: Object.fromEntries(
      mappings.value.filter((row) => row.group.trim() && row.policyId).map((row) => [row.group.trim(), row.policyId]),
    ),
    auto_provision: form.autoProvision,
  }
  if (form.clearSecret) body.client_secret = ''
  else if (form.clientSecret) body.client_secret = form.clientSecret
  try {
    apply(await api.put<OidcSettings>('/api/admin/oidc', body))
    toast.success('OIDC settings saved')
  } catch (err) {
    toast.error(err, 'Could not save the OIDC settings')
  } finally {
    busy.value = false
  }
}

async function test(): Promise<void> {
  testing.value = true
  try {
    result.value = await api.post<OidcTestResult>('/api/admin/oidc/test')
  } catch (err) {
    toast.error(err, 'Discovery test failed')
  } finally {
    testing.value = false
  }
}

onMounted(async () => {
  const [settingsResult, policyResult] = await Promise.allSettled([
    api.get<OidcSettings>('/api/admin/oidc'),
    api.get<{ policies: Policy[] }>('/api/admin/policies'),
  ])
  if (settingsResult.status === 'fulfilled') apply(settingsResult.value)
  else toast.error(settingsResult.reason, 'Could not load the OIDC settings')
  if (policyResult.status === 'fulfilled') policies.value = policyResult.value.policies
  loaded.value = true
})
</script>

<template>
  <div>
    <PageHeader title="OIDC and authentication" description="Single sign-on with PKCE (S256). Users are matched by issuer and subject; groups can grant admin rights and policies.">
      <button type="button" class="btn" :disabled="testing || !loaded" @click="test">
        <component :is="testing ? LoaderCircle : Radar" :size="14" :class="testing ? 'animate-spin' : ''" /> Test discovery
      </button>
    </PageHeader>

    <div
      v-if="result"
      class="mb-6 rounded-xl border px-4 py-3 text-xs"
      :class="result.ok ? 'border-accent/30 bg-accent/5' : 'border-danger/30 bg-danger/5'"
    >
      <p class="flex items-center gap-1.5 text-[13px] font-medium" :class="result.ok ? 'text-accent' : 'text-danger'">
        <component :is="result.ok ? CircleCheck : CircleX" :size="15" />
        {{ result.ok ? 'Discovery document loaded' : 'Discovery failed' }}
      </p>
      <dl v-if="result.ok" class="mt-2 grid grid-cols-1 gap-x-4 gap-y-1 font-mono sm:grid-cols-[auto_minmax(0,1fr)]">
        <dt class="text-faint">issuer</dt><dd class="break-all">{{ result.issuer }}</dd>
        <dt class="text-faint">authorization</dt><dd class="break-all">{{ result.authorization_endpoint }}</dd>
        <dt class="text-faint">jwks_uri</dt><dd class="break-all">{{ result.jwks_uri }}</dd>
      </dl>
      <p v-else class="mt-1 break-words text-danger">{{ result.error }}</p>
    </div>

    <form class="grid grid-cols-1 gap-6 lg:grid-cols-3" @submit.prevent="save">
      <section class="card lg:col-span-2">
        <div class="card-head">
          <p class="card-title">Identity provider</p>
          <label class="flex items-center gap-2 text-xs text-muted">Enabled <Toggle v-model="form.enabled" label="Enable OIDC" /></label>
        </div>
        <div class="grid grid-cols-1 gap-3 p-4 sm:grid-cols-2">
          <Field label="Button label" for="oidc-name" hint="Shown as Sign in with ...">
            <input id="oidc-name" v-model="form.displayName" class="input" />
          </Field>
          <Field label="Network scope" for="oidc-scope">
            <select id="oidc-scope" v-model="form.scope" class="input">
              <option value="public">Public internet</option>
              <option value="private">Private network</option>
              <option value="loopback">Loopback</option>
            </select>
          </Field>
          <Field label="Issuer URL" for="oidc-issuer" class="sm:col-span-2">
            <input id="oidc-issuer" v-model="form.issuerUrl" class="input font-mono" type="url" placeholder="https://login.example.com/realms/main" />
          </Field>
          <Field label="Client ID" for="oidc-client">
            <input id="oidc-client" v-model="form.clientId" class="input font-mono" autocomplete="off" />
          </Field>
          <Field label="Client secret" for="oidc-secret" :hint="hasSecret ? 'A secret is stored. Leave empty to keep it.' : 'Stored encrypted.'">
            <input id="oidc-secret" v-model="form.clientSecret" class="input font-mono" type="password" autocomplete="new-password" :disabled="form.clearSecret" />
            <label v-if="hasSecret" class="mt-1.5 flex items-center gap-2 text-xs text-muted">
              <input v-model="form.clearSecret" type="checkbox" class="accent-accent" /> Remove the stored secret
            </label>
          </Field>
          <Field label="Scopes" class="sm:col-span-2"><ListInput v-model="form.scopes" placeholder="openid" /></Field>
          <div class="sm:col-span-2">
            <p class="label">Redirect URI to register at the provider</p>
            <div class="flex items-center gap-2">
              <code class="min-w-0 flex-1 truncate rounded-lg border border-line bg-canvas px-2.5 py-1.5 font-mono text-xs">{{ callbackUrl }}</code>
              <CopyButton :text="callbackUrl" />
            </div>
          </div>
        </div>
      </section>

      <section class="card">
        <div class="card-head"><p class="card-title">Groups and provisioning</p></div>
        <div class="space-y-4 p-4">
          <label class="flex items-center justify-between gap-3 text-[13px]">
            Create accounts on first sign-in <Toggle v-model="form.autoProvision" label="Auto-provision users" />
          </label>
          <Field label="Groups claim" for="oidc-claim"><input id="oidc-claim" v-model="form.groupsClaim" class="input font-mono" /></Field>
          <Field label="Admin groups" hint="Members get the admin role at each sign-in."><ListInput v-model="form.adminGroups" placeholder="kigi-admins" /></Field>
          <div>
            <p class="label">Group to policy</p>
            <div class="space-y-1.5">
              <div v-for="(row, index) in mappings" :key="index" class="flex gap-1.5">
                <input v-model="row.group" class="input font-mono" placeholder="group" aria-label="Group" />
                <select v-model="row.policyId" class="input" aria-label="Policy">
                  <option value="" disabled>Policy</option>
                  <option v-for="policy in policies" :key="policy.id" :value="policy.id">{{ policy.name }}</option>
                </select>
                <button type="button" class="btn btn-ghost btn-icon h-9" aria-label="Remove mapping" @click="mappings.splice(index, 1)"><Trash2 :size="14" /></button>
              </div>
              <button type="button" class="btn btn-ghost btn-sm" @click="mappings.push({ group: '', policyId: '' })"><Plus :size="13" /> Add mapping</button>
            </div>
          </div>
        </div>
      </section>

      <div class="flex justify-end lg:col-span-3">
        <button type="submit" class="btn btn-primary" :disabled="busy || !loaded">
          <LoaderCircle v-if="busy" :size="14" class="animate-spin" /> Save OIDC settings
        </button>
      </div>
    </form>
  </div>
</template>
