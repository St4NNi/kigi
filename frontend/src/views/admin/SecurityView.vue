<script setup lang="ts">
import { ArrowRight, CircleAlert, CircleCheck, CircleX, KeyRound, LoaderCircle, Lock, RotateCw, ScrollText, ShieldCheck } from 'lucide-vue-next'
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

const isPqGroup = (group: string) => /MLKEM|KYBER/i.test(group)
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
const modes = { prefer: 'Prefer hybrid PQ', strict_tls13: 'Strict TLS 1.3 + PQ only', classical: 'Classical only' }

async function load(): Promise<void> {
  try {
    status.value = await api.get<PqStatus>('/api/admin/security/pq')
  } catch (err) {
    toast.error(err, 'Could not load the security status')
  }
}

async function rotate(): Promise<void> {
  const ok = await confirm.ask({
    title: 'Rotate KEK and DEK',
    message:
      'Kigi creates a new hybrid ML-KEM + X25519 key encryption key and data key, then re-encrypts every stored secret in one transaction.',
    confirmLabel: 'Rotate keys',
    danger: true,
  })
  if (!ok) return
  rotating.value = true
  try {
    rotation.value = await api.post<DekRotationReport>('/api/admin/security/pq/rotate-dek')
    toast.success(`Rotated to DEK version ${rotation.value.new_version}`)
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
    <PageHeader title="Security and post-quantum" description="Hybrid post-quantum key exchange in transit, a hybrid KEM envelope at rest and ML-DSA signatures on the audit chain." />

    <div v-if="!status" class="flex justify-center py-12 text-faint"><LoaderCircle :size="18" class="animate-spin" /></div>
    <div v-else class="grid gap-6 xl:grid-cols-3">
      <section class="card flex flex-col">
        <div class="card-head">
          <div class="flex items-center gap-2"><Lock :size="15" class="text-pq" /><p class="card-title">In transit</p></div>
          <Badge :tone="status.tls.hybrid_pq_preferred ? 'pq' : 'warn'" mono>{{ status.tls.preferred_group ?? 'none' }}</Badge>
        </div>
        <dl class="divide-y divide-line text-[13px]">
          <div class="flex justify-between gap-3 px-4 py-2"><dt class="text-muted">Policy</dt><dd>{{ modes[status.tls.mode] }}</dd></div>
          <div class="flex justify-between gap-3 px-4 py-2"><dt class="text-muted">Minimum TLS</dt><dd class="num">{{ status.tls.min_version }}</dd></div>
          <div class="flex justify-between gap-3 px-4 py-2"><dt class="text-muted">Provider</dt><dd class="font-mono text-xs">{{ status.tls.provider }}</dd></div>
          <div class="flex justify-between gap-3 px-4 py-2">
            <dt class="text-muted">Inbound HTTPS</dt>
            <dd><Badge :tone="status.tls.inbound_tls ? 'accent' : 'neutral'">{{ status.tls.inbound_tls ? 'Built-in TLS' : 'Off (proxy or HTTP)' }}</Badge></dd>
          </div>
          <div class="flex justify-between gap-3 px-4 py-2">
            <dt class="text-muted">Classical fallback</dt>
            <dd>{{ status.tls.classical_fallback ? 'Allowed' : 'Refused' }}</dd>
          </div>
        </dl>
        <div class="border-t border-line p-4">
          <p class="mb-2 text-xs text-muted">Key exchange groups in preference order</p>
          <ol class="flex flex-wrap gap-1.5">
            <li v-for="(group, index) in status.tls.key_exchange_groups" :key="group">
              <Badge :tone="isPqGroup(group) ? 'pq' : 'neutral'" mono>{{ index + 1 }}. {{ group }}</Badge>
            </li>
          </ol>
        </div>
      </section>

      <section class="card flex flex-col">
        <div class="card-head">
          <div class="flex items-center gap-2"><KeyRound :size="15" class="text-pq" /><p class="card-title">At rest</p></div>
          <Badge :tone="status.envelope.enabled ? 'pq' : 'warn'">{{ status.envelope.enabled ? 'Hybrid envelope' : 'Classical key' }}</Badge>
        </div>
        <dl class="flex-1 divide-y divide-line text-[13px]">
          <div class="flex justify-between gap-3 px-4 py-2">
            <dt class="text-muted">KEM</dt>
            <dd class="font-mono text-xs">{{ status.envelope.algorithm ?? 'none' }} <span class="text-faint">(FIPS 203)</span></dd>
          </div>
          <div class="flex justify-between gap-3 px-4 py-2"><dt class="text-muted">Level</dt><dd class="font-mono text-xs">{{ status.envelope.kem_level ?? '-' }}</dd></div>
          <div class="flex justify-between gap-3 px-4 py-2"><dt class="text-muted">Secret cipher</dt><dd class="font-mono text-xs">AES-256-GCM</dd></div>
          <div class="px-4 py-2">
            <dt class="text-muted">KEK fingerprint</dt>
            <dd class="mt-0.5 font-mono text-[11px] break-all">{{ status.envelope.kek_fingerprint ?? '-' }}</dd>
          </div>
          <div class="flex justify-between gap-3 px-4 py-2">
            <dt class="text-muted">DEK version</dt>
            <dd class="num">v{{ status.envelope.dek_version }} <span class="text-xs text-faint">{{ formatDateTime(status.envelope.dek_created_at) }}</span></dd>
          </div>
          <div class="flex justify-between gap-3 px-4 py-2">
            <dt class="text-muted">Secrets</dt>
            <dd class="num">
              {{ formatNumber(status.envelope.secrets_total) }}
              <span v-if="status.envelope.secrets_on_old_keys" class="text-warn">({{ status.envelope.secrets_on_old_keys }} on old keys)</span>
            </dd>
          </div>
        </dl>
        <div class="space-y-3 border-t border-line p-4">
          <button type="button" class="btn w-full" :disabled="rotating" @click="rotate">
            <component :is="rotating ? LoaderCircle : RotateCw" :size="14" :class="rotating ? 'animate-spin' : ''" /> Rotate PQ KEK and DEK
          </button>
          <p v-if="rotation" class="rounded-lg border border-accent/30 bg-accent/5 px-3 py-2 text-xs">
            v{{ rotation.previous_version }} to v{{ rotation.new_version }} ({{ rotation.kem_level }}),
            {{ formatNumber(rotation.secrets_rewrapped) }} secrets re-encrypted.
            <span class="mt-1 block font-mono text-[11px] break-all text-muted">{{ rotation.kek_fingerprint }}</span>
          </p>
        </div>
      </section>

      <section class="card flex flex-col">
        <div class="card-head">
          <div class="flex items-center gap-2"><ShieldCheck :size="15" class="text-pq" /><p class="card-title">Audit chain</p></div>
          <Badge :tone="status.audit.enabled ? 'pq' : 'warn'" mono>{{ status.audit.algorithm }}</Badge>
        </div>
        <dl class="divide-y divide-line text-[13px]">
          <div class="flex justify-between gap-3 px-4 py-2"><dt class="text-muted">Signatures</dt><dd>{{ status.audit.enabled ? 'On (FIPS 204)' : 'Off' }}</dd></div>
          <div class="px-4 py-2">
            <dt class="text-muted">Signing key</dt>
            <dd class="mt-0.5 font-mono text-[11px] break-all">{{ status.audit.key_id ?? '-' }}</dd>
          </div>
          <div class="px-4 py-2.5">
            <div class="flex justify-between text-[13px]">
              <dt class="text-muted">Signed entries</dt>
              <dd class="num">{{ formatNumber(status.audit.entries_signed) }} / {{ formatNumber(status.audit.entries_total) }}</dd>
            </div>
            <div class="mt-2 h-1.5 overflow-hidden rounded-full bg-raised" role="meter" aria-label="Signed entries" :aria-valuenow="Math.round(signedRatio)" aria-valuemin="0" aria-valuemax="100">
              <div class="h-full rounded-full bg-pq" :style="{ width: `${signedRatio}%` }" />
            </div>
          </div>
        </dl>
        <div class="mt-auto space-y-3 border-t border-line p-4">
          <button type="button" class="btn w-full" :disabled="verifying" @click="verify">
            <component :is="verifying ? LoaderCircle : ShieldCheck" :size="14" :class="verifying ? 'animate-spin' : ''" /> Verify audit chain
          </button>
          <div v-if="verification" class="rounded-lg border px-3 py-2.5 text-xs" :class="verdict.box">
            <p class="flex items-center gap-1.5 font-medium" :class="verdict.text">
              <component :is="verdict.icon" :size="14" />
              {{ verdict.label }}
            </p>
            <p v-if="verification.valid && verification.unsigned_entries > 0" class="mt-1 text-warn">
              Some entries were written while signing was off. The hash chain covers them, but no signature does.
            </p>
            <dl class="mt-2 grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5">
              <dt class="text-faint">Entries</dt><dd class="num">{{ formatNumber(verification.entries_checked) }}</dd>
              <dt class="text-faint">Signatures</dt><dd class="num">{{ formatNumber(verification.signatures_verified) }}</dd>
              <dt class="text-faint">Unsigned</dt><dd class="num">{{ formatNumber(verification.unsigned_entries) }}</dd>
              <template v-if="verification.first_invalid_id !== null">
                <dt class="text-faint">First invalid</dt><dd class="num text-danger">#{{ verification.first_invalid_id }}</dd>
              </template>
              <template v-if="verification.failure">
                <dt class="text-faint">Reason</dt><dd class="break-words text-danger">{{ verification.failure }}</dd>
              </template>
              <dt class="text-faint">Head</dt><dd class="font-mono text-[11px] break-all">{{ verification.head_hash ?? '-' }}</dd>
              <dt class="text-faint">Checked</dt><dd>{{ formatDateTime(verification.verified_at) }}</dd>
            </dl>
          </div>
          <RouterLink :to="{ name: 'admin-audit' }" class="btn btn-ghost btn-sm w-full"><ScrollText :size="13" /> Open the audit log <ArrowRight :size="13" /></RouterLink>
        </div>
      </section>
    </div>
  </div>
</template>
