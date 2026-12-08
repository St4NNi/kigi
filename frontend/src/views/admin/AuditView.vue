<script setup lang="ts">
import { ChevronRight, LoaderCircle, Search, ShieldCheck } from 'lucide-vue-next'
import { onMounted, reactive, ref } from 'vue'

import { api } from '../../api/client'
import type { AuditPage, AuditRecord } from '../../api/types'
import Badge, { type Tone } from '../../components/ui/Badge.vue'
import PageHeader from '../../components/ui/PageHeader.vue'
import { formatDateTime, shortHash } from '../../lib/format'
import { useToastStore } from '../../stores/toast'

const toast = useToastStore()
const items = ref<AuditRecord[]>([])
const cursor = ref<number | null>(null)
const loading = ref(false)
const open = ref<Set<number>>(new Set())
const filters = reactive({ action: '', actor: '' })
const applied = reactive({ action: '', actor: '' })

const outcomes: Record<AuditRecord['outcome'], Tone> = { success: 'accent', failure: 'danger', denied: 'warn' }

async function load(more = false): Promise<void> {
  loading.value = true
  try {
    const page = await api.get<AuditPage>('/api/admin/audit', {
      limit: 50,
      before_id: more ? cursor.value : undefined,
      action_prefix: applied.action,
      actor_user_id: applied.actor,
    })
    items.value = more ? [...items.value, ...page.items] : page.items
    cursor.value = page.next_before_id
  } catch (err) {
    toast.error(err, 'Could not load the audit log')
  } finally {
    loading.value = false
  }
}

function search(): void {
  applied.action = filters.action.trim()
  applied.actor = filters.actor.trim()
  open.value = new Set()
  void load()
}

function toggle(id: number): void {
  const next = new Set(open.value)
  if (!next.delete(id)) next.add(id)
  open.value = next
}

onMounted(() => load())
</script>

<template>
  <div>
    <PageHeader title="Audit log" description="Append-only and hash-chained. Each entry is signed with ML-DSA-65 when audit signing is on.">
      <RouterLink :to="{ name: 'admin-security' }" class="btn"><ShieldCheck :size="14" /> Verify the chain</RouterLink>
    </PageHeader>

    <form class="mb-4 flex flex-wrap gap-2" @submit.prevent="search">
      <input v-model="filters.action" class="input w-full font-mono sm:w-64" placeholder="Action prefix, for example user." aria-label="Action prefix" />
      <input v-model="filters.actor" class="input w-full font-mono sm:w-72" placeholder="Actor user ID" aria-label="Actor user ID" />
      <button type="submit" class="btn"><Search :size="14" /> Filter</button>
    </form>

    <div class="card overflow-hidden">
      <div class="overflow-x-auto">
        <table class="table">
          <thead>
            <tr><th class="w-0" /><th>ID</th><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Outcome</th><th>IP</th><th>Signature</th></tr>
          </thead>
          <tbody>
            <template v-for="item in items" :key="item.id">
              <tr class="cursor-pointer" @click="toggle(item.id)">
                <td><ChevronRight :size="13" class="text-faint transition-transform" :class="open.has(item.id) ? 'rotate-90' : ''" /></td>
                <td class="num text-xs text-muted">{{ item.id }}</td>
                <td class="text-xs whitespace-nowrap">{{ formatDateTime(item.ts) }}</td>
                <td>
                  <Badge mono>{{ item.actor.kind }}</Badge>
                  <p v-if="item.actor.user_id" class="mt-0.5 max-w-36 truncate font-mono text-[11px] text-faint" :title="item.actor.user_id">{{ item.actor.user_id }}</p>
                </td>
                <td class="font-mono text-xs">{{ item.action }}</td>
                <td class="max-w-48 truncate font-mono text-[11px] text-muted">
                  <template v-if="item.target_type">{{ item.target_type }}:{{ item.target_id }}</template>
                </td>
                <td><Badge :tone="outcomes[item.outcome]">{{ item.outcome }}</Badge></td>
                <td class="font-mono text-[11px] text-muted">{{ item.ip ?? '-' }}</td>
                <td>
                  <Badge v-if="item.signed" tone="pq" mono :title="item.pq_key_id ?? undefined">ML-DSA-65</Badge>
                  <Badge v-else>unsigned</Badge>
                </td>
              </tr>
              <tr v-if="open.has(item.id)">
                <td />
                <td colspan="8" class="bg-raised/30">
                  <div class="grid grid-cols-1 gap-3 py-1 text-xs lg:grid-cols-[minmax(0,1fr)_auto]">
                    <pre class="max-h-64 overflow-auto rounded-lg border border-line bg-canvas p-2.5 font-mono text-[11px]">{{ JSON.stringify(item.details, null, 2) }}</pre>
                    <dl class="grid grid-cols-[auto_1fr] content-start gap-x-3 gap-y-1 font-mono text-[11px]">
                      <dt class="text-faint">entry hash</dt><dd :title="item.entry_hash ?? undefined">{{ shortHash(item.entry_hash, 24) }}</dd>
                      <dt class="text-faint">key</dt><dd>{{ item.pq_key_id ?? '-' }}</dd>
                      <dt class="text-faint">request</dt><dd>{{ item.request_id ?? '-' }}</dd>
                      <dt class="text-faint">api key</dt><dd>{{ item.actor.api_key_id ?? '-' }}</dd>
                    </dl>
                  </div>
                </td>
              </tr>
            </template>
            <tr v-if="!items.length && !loading">
              <td colspan="9" class="py-10 text-center text-xs text-faint">No audit entries match.</td>
            </tr>
          </tbody>
        </table>
      </div>
      <div v-if="cursor || loading" class="flex justify-center border-t border-line p-3">
        <button type="button" class="btn btn-sm" :disabled="loading" @click="load(true)">
          <LoaderCircle v-if="loading" :size="13" class="animate-spin" /> Load older entries
        </button>
      </div>
    </div>
  </div>
</template>
