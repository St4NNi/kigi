<script setup lang="ts">
import { ArrowRight, CircleAlert, CircleCheck, CircleX, Info, KeyRound, LoaderCircle, Network, RotateCw, ScrollText, ShieldCheck } from 'lucide-vue-next'
import { computed, onMounted, ref } from 'vue'

import { api } from '../../api/client'
import type { AuditVerificationReport, DekRotationReport, PqStatus } from '../../api/types'
import Badge from '../../components/ui/Badge.vue'
import PageHeader from '../../components/ui/PageHeader.vue'
import { formatDateTime, formatNumber } from '../../lib/format'
import { useConfirmStore } from '../../stores/confirm'
import { useToastStore } from '../../stores/toast'

const toast = useToastStore()
const confirm = useConfirmStore()
const status = ref<PqStatus | null>(null)
const rotation = ref<DekRotationReport | null>(null)
const verification = ref<AuditVerificationReport | null>(null)
const rotating = ref(false)
const verifying = ref(false)

const signedRatio = computed(() => {
  const audit = status.value?.audit
  return audit && audit.entries_total ? (audit.entries_signed / audit.entries_total) * 100 : 0
})
// A valid chain with unsigned entries is not shown as fully signed.
const verdict = computed(() => {
  const report = verification.value
  if (!report?.valid) return { icon: CircleX, label: 'Verification failed', box: 'border-danger/30 bg-danger/5', text: 'text-danger' }
  if (report.unsigned_entries > 0) {
    return { icon: CircleAlert, label: 'Chain valid, some entries unsigned', box: 'border-warn/40 bg-warn/5', text: 'text-warn' }
  }
  return { icon: CircleCheck, label: 'Chain and signatures valid', box: 'border-accent/30 bg-accent/5', text: 'text-accent' }
})

async function load(): Promise<void> {
  try {
    status.value = await api.get<PqStatus>('/api/admin/security/pq')
  } catch (err) {
    toast.error(err, 'Could not load the security status')
  }
}

async function rotate(): Promise<void> {
  const ok = await confirm.ask({
    title: 'Rotate encryption keys',
    message: 'Kigi creates a new key encryption key and data key, then re-encrypts every stored secret in one transaction.',
    confirmLabel: 'Rotate keys',
    danger: true,
  })
  if (!ok) return
  rotating.value = true
  try {
    rotation.value = await api.post<DekRotationReport>('/api/admin/security/pq/rotate-dek')
    toast.success(`Rotated to key version ${rotation.value.new_version}`)
    await load()
  } catch (err) {
    toast.error(err, 'Key rotation failed')
  } finally {
    rotating.value = false
  }
}

async function verify(): Promise<void> {
  verifying.value = true
  try {
    verification.value = await api.post<AuditVerificationReport>('/api/admin/security/audit/verify')
  } catch (err) {
    toast.error(err, 'Audit verification failed')
  } finally {
    verifying.value = false
  }
}

onMounted(load)
</script>

<template>
  <div>
    <PageHeader title="Security" description="How Kigi accepts connections, encrypts stored secrets and protects the audit log." />

    <div v-if="!status" class="flex justify-center py-12 text-faint"><LoaderCircle :size="18" class="animate-spin" /></div>
    <div v-else class="grid grid-cols-1 gap-4 lg:grid-cols-2 xl:grid-cols-3">
      <section class="card flex min-w-0 flex-col">
        <div class="card-head">
          <div class="flex min-w-0 items-center gap-2"><Network :size="15" class="shrink-0 text-muted" /><p class="card-title">Listener and TLS</p></div>
          <Badge :tone="status.tls.inbound_tls ? 'accent' : 'neutral'">{{ status.tls.inbound_tls ? 'HTTPS' : 'HTTP' }}</Badge>
        </div>
        <dl class="divide-y divide-line text-[13px]">
          <div class="flex flex-wrap justify-between gap-x-3 gap-y-1 px-4 py-2.5">
            <dt class="text-muted">Inbound HTTPS</dt>
            <dd>{{ status.tls.inbound_tls ? 'Enabled' : 'Off, behind a reverse proxy or plain HTTP' }}</dd>
          </div>
          <div v-if="status.tls.inbound_tls" class="flex flex-wrap justify-between gap-x-3 gap-y-1 px-4 py-2.5">
            <dt class="text-muted">Minimum TLS version</dt>
            <dd class="num">{{ status.tls.min_version }}</dd>
          </div>
        </dl>
        <p class="mt-auto flex gap-2 border-t border-line px-4 py-3 text-xs leading-relaxed text-muted">
          <Info :size="14" class="mt-0.5 shrink-0 text-faint" />
          <span>
            In Kubernetes behind an Ingress or another reverse proxy, the proxy handles client TLS and Kigi listens on plain
            HTTP inside the cluster.
          </span>
        </p>
      </section>

      <section class="card flex min-w-0 flex-col">
        <div class="card-head">
          <div class="flex min-w-0 items-center gap-2"><KeyRound :size="15" class="shrink-0 text-muted" /><p class="card-title">Secret encryption</p></div>
          <Badge :tone="status.envelope.enabled ? 'accent' : 'neutral'">{{ status.envelope.enabled ? 'Envelope' : 'Direct key' }}</Badge>
        </div>
        <dl class="flex-1 divide-y divide-line text-[13px]">
          <div class="flex flex-wrap justify-between gap-x-3 gap-y-1 px-4 py-2.5">
            <dt class="text-muted">Active key version</dt>
            <dd class="num">v{{ status.envelope.dek_version }} <span class="text-xs text-faint">{{ formatDateTime(status.envelope.dek_created_at) }}</span></dd>
          </div>
          <div class="flex flex-wrap justify-between gap-x-3 gap-y-1 px-4 py-2.5">
            <dt class="text-muted">Envelope algorithm</dt>
            <dd class="min-w-0 font-mono text-xs break-all">{{ status.envelope.algorithm ?? '-' }}</dd>
          </div>
          <div class="flex flex-wrap justify-between gap-x-3 gap-y-1 px-4 py-2.5"><dt class="text-muted">Secret cipher</dt><dd class="font-mono text-xs">AES-256-GCM</dd></div>
          <div class="px-4 py-2.5">
            <dt class="text-muted">Key fingerprint</dt>
            <dd class="mt-0.5 font-mono text-[11px] break-all text-fg/90">{{ status.envelope.kek_fingerprint ?? '-' }}</dd>
          </div>
          <div class="flex flex-wrap justify-between gap-x-3 gap-y-1 px-4 py-2.5">
            <dt class="text-muted">Stored secrets</dt>
            <dd class="num">
              {{ formatNumber(status.envelope.secrets_total) }}
              <span v-if="status.envelope.secrets_on_old_keys" class="text-warn">({{ status.envelope.secrets_on_old_keys }} on old keys)</span>
            </dd>
          </div>
        </dl>
        <div class="space-y-3 border-t border-line p-4">
          <button type="button" class="btn w-full" :disabled="rotating" @click="rotate">
            <component :is="rotating ? LoaderCircle : RotateCw" :size="14" :class="rotating ? 'animate-spin' : ''" /> Rotate encryption keys
          </button>
          <p v-if="rotation" class="rounded-lg border border-accent/30 bg-accent/5 px-3 py-2 text-xs">
            v{{ rotation.previous_version }} to v{{ rotation.new_version }},
            {{ formatNumber(rotation.secrets_rewrapped) }} secrets re-encrypted.
            <span class="mt-1 block font-mono text-[11px] break-all text-muted">{{ rotation.kek_fingerprint }}</span>
          </p>
        </div>
      </section>

      <section class="card flex min-w-0 flex-col lg:col-span-2 xl:col-span-1">
        <div class="card-head">
          <div class="flex min-w-0 items-center gap-2"><ShieldCheck :size="15" class="shrink-0 text-muted" /><p class="card-title">Audit integrity</p></div>
          <Badge :tone="status.audit.enabled ? 'accent' : 'neutral'">{{ status.audit.enabled ? 'Signed' : 'Hash chain only' }}</Badge>
        </div>
        <dl class="divide-y divide-line text-[13px]">
          <div class="flex flex-wrap justify-between gap-x-3 gap-y-1 px-4 py-2.5"><dt class="text-muted">Hash chain</dt><dd>On</dd></div>
          <div class="flex flex-wrap justify-between gap-x-3 gap-y-1 px-4 py-2.5">
            <dt class="text-muted">Signatures</dt>
            <dd class="min-w-0 font-mono text-xs break-all">{{ status.audit.enabled ? status.audit.algorithm : 'Off' }}</dd>
          </div>
          <div class="px-4 py-2.5">
            <dt class="text-muted">Signing key</dt>
            <dd class="mt-0.5 font-mono text-[11px] break-all text-fg/90">{{ status.audit.key_id ?? '-' }}</dd>
          </div>
          <div class="px-4 py-2.5">
            <div class="flex justify-between gap-3 text-[13px]">
              <dt class="text-muted">Signed entries</dt>
              <dd class="num">{{ formatNumber(status.audit.entries_signed) }} / {{ formatNumber(status.audit.entries_total) }}</dd>
            </div>
            <div class="mt-2 h-1.5 overflow-hidden rounded-full bg-raised" role="meter" aria-label="Signed entries" :aria-valuenow="Math.round(signedRatio)" aria-valuemin="0" aria-valuemax="100">
              <div class="h-full rounded-full bg-accent" :style="{ width: `${signedRatio}%` }" />
            </div>
          </div>
        </dl>
        <div class="mt-auto space-y-3 border-t border-line p-4">
          <button type="button" class="btn w-full" :disabled="verifying" @click="verify">
            <component :is="verifying ? LoaderCircle : ShieldCheck" :size="14" :class="verifying ? 'animate-spin' : ''" /> Verify audit log
          </button>
          <div v-if="verification" class="rounded-lg border px-3 py-2.5 text-xs" :class="verdict.box">
            <p class="flex items-center gap-1.5 font-medium" :class="verdict.text">
              <component :is="verdict.icon" :size="14" class="shrink-0" />
              {{ verdict.label }}
            </p>
            <p v-if="verification.valid && verification.unsigned_entries > 0" class="mt-1 text-warn">
              Some entries were written while signing was off. The hash chain covers them, but no signature does.
            </p>
            <dl class="mt-2 grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-0.5">
              <dt class="text-faint">Entries</dt><dd class="num">{{ formatNumber(verification.entries_checked) }}</dd>
              <dt class="text-faint">Signatures</dt><dd class="num">{{ formatNumber(verification.signatures_verified) }}</dd>
              <dt class="text-faint">Unsigned</dt><dd class="num">{{ formatNumber(verification.unsigned_entries) }}</dd>
              <template v-if="verification.first_invalid_id !== null">
                <dt class="text-faint">First invalid</dt><dd class="num text-danger">#{{ verification.first_invalid_id }}</dd>
              </template>
              <template v-if="verification.failure">
                <dt class="text-faint">Reason</dt><dd class="break-words text-danger">{{ verification.failure }}</dd>
              </template>
              <dt class="text-faint">Head hash</dt><dd class="font-mono text-[11px] break-all">{{ verification.head_hash ?? '-' }}</dd>
              <dt class="text-faint">Checked</dt><dd>{{ formatDateTime(verification.verified_at) }}</dd>
            </dl>
          </div>
          <RouterLink :to="{ name: 'admin-audit' }" class="btn btn-ghost btn-sm w-full"><ScrollText :size="13" /> Open the audit log <ArrowRight :size="13" /></RouterLink>
        </div>
      </section>
    </div>
  </div>
</template>
