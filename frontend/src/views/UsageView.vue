<script setup lang="ts">
import { Activity, ArrowDownToLine, ArrowUpFromLine, ChartColumn, Coins, LoaderCircle, Table2 } from 'lucide-vue-next'
import { computed, reactive, ref, watch } from 'vue'

import { api } from '../api/client'
import type { AdminUsageSummary, DailyUsage, ModelUsage, Page, PortalUsage, UsageEvent, UsageEventStatus } from '../api/types'
import BarChart, { type BarPoint } from '../components/ui/BarChart.vue'
import Badge, { type Tone } from '../components/ui/Badge.vue'
import BudgetGauge from '../components/ui/BudgetGauge.vue'
import LocalityBadge from '../components/ui/LocalityBadge.vue'
import PageHeader from '../components/ui/PageHeader.vue'
import Segmented from '../components/ui/Segmented.vue'
import StatTile from '../components/ui/StatTile.vue'
import { formatCompact, formatDateTime, formatMs, formatNumber, formatUsd } from '../lib/format'
import { useAuthStore } from '../stores/auth'
import { useToastStore } from '../stores/toast'

type Scope = 'mine' | 'all'
type Metric = 'cost' | 'tokens' | 'requests'
/** Days ending today, or a custom range. */
type Period = number | 'custom'

const DAY_MS = 86_400_000
const MAX_RANGE_DAYS = 366

/** `YYYY-MM-DD` of the UTC day `offset` days from today. */
function utcDay(offset = 0): string {
  const now = new Date()
  return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + offset)).toISOString().slice(0, 10)
}

const auth = useAuthStore()
const toast = useToastStore()
const scope = ref<Scope>('mine')
const period = ref<Period>(30)
const today = utcDay()
const range = reactive({ from: utcDay(-29), to: today })
/** The days of the loaded summary; `days` is `null` for a custom range. */
const loaded = ref<{ from: string; to: string; days: number | null }>({ from: utcDay(-29), to: today, days: 30 })
const metric = ref<Metric>('cost')
const showTable = ref(false)
const summary = ref<PortalUsage | AdminUsageSummary | null>(null)
const events = ref<UsageEvent[]>([])
const cursor = ref<string | null>(null)
const loading = ref(true)
const loadingEvents = ref(false)

const base = computed(() => (scope.value === 'all' ? '/api/admin/usage' : '/api/portal/usage'))
const budgets = computed(() => (summary.value && 'budgets' in summary.value ? summary.value.budgets : null))
const byUser = computed(() => (summary.value && 'by_user' in summary.value ? summary.value.by_user : []))
const byBackend = computed(() => (summary.value && 'by_backend' in summary.value ? (summary.value.by_backend ?? []) : []))
const totals = computed(() => summary.value?.totals)

const rangeError = computed(() => {
  if (period.value !== 'custom') return null
  if (!range.from || !range.to) return 'Pick a start and an end date.'
  if (range.from > range.to) return 'The start date must not be after the end date.'
  if ((Date.parse(range.to) - Date.parse(range.from)) / DAY_MS + 1 > MAX_RANGE_DAYS) return `A range spans at most ${MAX_RANGE_DAYS} days.`
  return null
})
/** `from` and `to` of a valid custom range, empty for a preset, `null` while invalid. */
const rangeQuery = computed(() => {
  if (period.value !== 'custom') return {}
  return rangeError.value ? null : { from: range.from, to: range.to }
})

function shortDay(day: string, year: boolean): string {
  const options: Intl.DateTimeFormatOptions = { month: 'short', day: 'numeric', timeZone: 'UTC' }
  return new Date(`${day}T00:00:00Z`).toLocaleDateString(undefined, year ? { ...options, year: 'numeric' } : options)
}
const periodLabel = computed(() => {
  const { from, to, days } = loaded.value
  if (days !== null) return `last ${days} days`
  const year = from.slice(0, 4) !== to.slice(0, 4) || to.slice(0, 4) !== today.slice(0, 4)
  return `${shortDay(from, year)} to ${shortDay(to, year)}`
})

/** One entry per UTC day of the loaded summary, oldest first, with zero rows for quiet days. */
const series = computed<DailyUsage[]>(() => {
  const rows = new Map((summary.value?.daily ?? []).map((row) => [row.day, row]))
  const list: DailyUsage[] = []
  for (let time = Date.parse(loaded.value.from); time <= Date.parse(loaded.value.to); time += DAY_MS) {
    const day = new Date(time).toISOString().slice(0, 10)
    list.push(rows.get(day) ?? { day, requests: 0, failed_requests: 0, input_tokens: 0, output_tokens: 0, cost_nusd: 0 })
  }
  return list
})

const formatters: Record<Metric, (value: number) => string> = {
  cost: formatUsd,
  tokens: formatCompact,
  requests: formatCompact,
}
const points = computed<BarPoint[]>(() =>
  series.value.map((row) => ({
    key: row.day,
    label: new Date(`${row.day}T00:00:00Z`).toLocaleDateString(undefined, { month: 'short', day: 'numeric', timeZone: 'UTC' }),
    value: metric.value === 'cost' ? row.cost_nusd : metric.value === 'tokens' ? row.input_tokens + row.output_tokens : row.requests,
    detail: `${formatNumber(row.requests)} requests · ${formatCompact(row.input_tokens + row.output_tokens)} tokens`,
  })),
)
const models = computed(() => [...(summary.value?.by_model ?? [])].sort((a, b) => b.cost_nusd - a.cost_nusd || b.requests - a.requests))
const share = (row: ModelUsage | { cost_nusd: number; requests: number }, list: { cost_nusd: number; requests: number }[]) => {
  const totalCost = list.reduce((sum, item) => sum + item.cost_nusd, 0)
  if (totalCost > 0) return (row.cost_nusd / totalCost) * 100
  const totalRequests = list.reduce((sum, item) => sum + item.requests, 0)
  return totalRequests ? (row.requests / totalRequests) * 100 : 0
}

const statusTones: Record<UsageEventStatus, Tone> = {
  pending: 'info',
  completed: 'accent',
  failed: 'danger',
  cancelled: 'neutral',
  orphaned: 'warn',
}

async function loadSummary(): Promise<void> {
  const filter = rangeQuery.value
  if (!filter) return
  const days = period.value === 'custom' ? null : period.value
  const shown = days === null ? { from: range.from, to: range.to, days } : { from: utcDay(1 - days), to: utcDay(), days }
  loading.value = true
  try {
    const path = scope.value === 'all' ? '/api/admin/usage/summary' : '/api/portal/usage'
    summary.value = await api.get<PortalUsage | AdminUsageSummary>(path, days === null ? filter : { days })
    loaded.value = shown
  } catch (err) {
    toast.error(err, 'Could not load usage')
  } finally {
    loading.value = false
  }
}

async function loadEvents(more = false): Promise<void> {
  const filter = rangeQuery.value
  if (!filter) return
  loadingEvents.value = true
  try {
    const page = await api.get<Page<UsageEvent>>(`${base.value}/events`, {
      limit: 50,
      before_id: more ? cursor.value : undefined,
      ...filter,
    })
    events.value = more ? [...events.value, ...page.items] : page.items
    cursor.value = page.next_before_id
  } catch (err) {
    toast.error(err, 'Could not load requests')
  } finally {
    loadingEvents.value = false
  }
}

// A custom range starts as the window of the preset it replaces.
watch(period, (next, prev) => {
  if (next === 'custom' && prev !== 'custom') Object.assign(range, { from: utcDay(1 - prev), to: utcDay() })
})
// Events are only filtered by a custom range.
watch([period, () => range.from, () => range.to], ([next], [prev]) => {
  void loadSummary()
  if (next === 'custom' || prev === 'custom') void loadEvents()
})
watch(
  scope,
  () => {
    void loadSummary()
    void loadEvents()
  },
  { immediate: true },
)
</script>

<template>
  <div>
    <PageHeader title="Usage and costs" description="Spend, tokens and requests, settled from the metered request ledger.">
      <Segmented
        v-if="auth.isAdmin"
        v-model="scope"
        label="Scope"
        :options="[
          { value: 'mine', label: 'My usage' },
          { value: 'all', label: 'All users' },
        ]"
      />
      <Segmented
        v-model="period"
        label="Period"
        :options="[
          { value: 7, label: '7 days' },
          { value: 30, label: '30 days' },
          { value: 90, label: '90 days' },
          { value: 'custom', label: 'Custom' },
        ]"
      />
      <div v-if="period === 'custom'" class="flex w-full flex-col gap-1 sm:w-auto">
        <div class="flex items-center gap-1.5 text-xs text-muted">
          <label for="usage-from">From</label>
          <input id="usage-from" v-model="range.from" type="date" class="input h-8 flex-1 sm:w-36 sm:flex-none" :max="today" />
          <label for="usage-to">to</label>
          <input id="usage-to" v-model="range.to" type="date" class="input h-8 flex-1 sm:w-36 sm:flex-none" :max="today" />
        </div>
        <p v-if="rangeError" role="alert" class="text-xs text-danger">{{ rangeError }}</p>
      </div>
    </PageHeader>

    <div v-if="budgets" class="mb-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
      <BudgetGauge label="Daily budget" :window="budgets.daily" />
      <BudgetGauge label="Monthly budget" :window="budgets.monthly" />
    </div>
    <div class="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
      <StatTile label="Cost" :icon="Coins" :value="formatUsd(totals?.cost_nusd ?? 0)" :sub="periodLabel" />
      <StatTile
        label="Requests"
        :icon="Activity"
        :value="formatNumber(totals?.requests ?? 0)"
        :sub="`${formatNumber(totals?.failed_requests ?? 0)} failed`"
      />
      <StatTile
        label="Input tokens"
        :icon="ArrowUpFromLine"
        :value="formatCompact(totals?.input_tokens ?? 0)"
        :sub="`${formatCompact(totals?.cache_read_tokens ?? 0)} cache read · ${formatCompact(totals?.cache_write_tokens ?? 0)} written`"
      />
      <StatTile label="Output tokens" :icon="ArrowDownToLine" :value="formatCompact(totals?.output_tokens ?? 0)" />
    </div>

    <section class="card mt-6">
      <div class="card-head flex-wrap">
        <p class="card-title">Daily {{ metric }}</p>
        <div class="flex items-center gap-2">
          <Segmented
            v-model="metric"
            label="Metric"
            :options="[
              { value: 'cost', label: 'Cost' },
              { value: 'tokens', label: 'Tokens' },
              { value: 'requests', label: 'Requests' },
            ]"
          />
          <button
            type="button"
            class="btn btn-ghost btn-icon"
            :aria-label="showTable ? 'Show chart' : 'Show table'"
            :title="showTable ? 'Show chart' : 'Show table'"
            @click="showTable = !showTable"
          >
            <component :is="showTable ? ChartColumn : Table2" :size="15" />
          </button>
        </div>
      </div>
      <div v-if="loading" class="flex justify-center py-16 text-faint"><LoaderCircle :size="18" class="animate-spin" /></div>
      <div v-else-if="!showTable" class="px-4 pt-6 pb-3">
        <BarChart :points="points" :format="formatters[metric]" :title="`Daily ${metric}, ${periodLabel}`" />
      </div>
      <div v-else class="max-h-80 overflow-auto">
        <table class="table">
          <thead>
            <tr><th>Day (UTC)</th><th class="text-right">Requests</th><th class="text-right">Failed</th><th class="text-right">Input</th><th class="text-right">Output</th><th class="text-right">Cost</th></tr>
          </thead>
          <tbody>
            <tr v-for="row in [...series].reverse()" :key="row.day">
              <td class="num">{{ row.day }}</td>
              <td class="num text-right">{{ formatNumber(row.requests) }}</td>
              <td class="num text-right">{{ formatNumber(row.failed_requests) }}</td>
              <td class="num text-right">{{ formatNumber(row.input_tokens) }}</td>
              <td class="num text-right">{{ formatNumber(row.output_tokens) }}</td>
              <td class="num text-right">{{ formatUsd(row.cost_nusd) }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <div class="mt-6 grid grid-cols-1 gap-6" :class="byUser.length ? 'xl:grid-cols-2' : ''">
      <section class="card overflow-hidden">
        <div class="card-head"><p class="card-title">By model</p></div>
        <p v-if="!models.length" class="px-4 py-8 text-center text-xs text-faint">No usage in this period.</p>
        <div v-else class="overflow-x-auto">
          <table class="table">
            <thead>
              <tr><th>Model</th><th class="text-right">Requests</th><th class="text-right">Tokens in / out</th><th class="text-right">Cost</th><th class="w-32">Share</th></tr>
            </thead>
            <tbody>
              <tr v-for="row in models" :key="row.model_name">
                <td class="font-mono text-xs">{{ row.model_name }}</td>
                <td class="num text-right">{{ formatNumber(row.requests) }}</td>
                <td class="num text-right text-muted">{{ formatCompact(row.input_tokens) }} / {{ formatCompact(row.output_tokens) }}</td>
                <td class="num text-right">{{ formatUsd(row.cost_nusd) }}</td>
                <td>
                  <div class="flex items-center gap-2">
                    <div class="h-1.5 flex-1 overflow-hidden rounded-full bg-raised">
                      <div class="h-full rounded-full bg-chart" :style="{ width: `${share(row, models)}%` }" />
                    </div>
                    <span class="num w-9 text-right text-[11px] text-faint">{{ share(row, models).toFixed(0) }}%</span>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section v-if="byUser.length" class="card overflow-hidden">
        <div class="card-head"><p class="card-title">By user</p></div>
        <div class="overflow-x-auto">
          <table class="table">
            <thead>
              <tr><th>User</th><th class="text-right">Requests</th><th class="text-right">Tokens in / out</th><th class="text-right">Cost</th></tr>
            </thead>
            <tbody>
              <tr v-for="row in byUser" :key="row.user_id">
                <td>
                  <p>{{ row.display_name || row.login }}</p>
                  <p class="font-mono text-[11px] text-faint">{{ row.login }}</p>
                </td>
                <td class="num text-right">{{ formatNumber(row.requests) }}</td>
                <td class="num text-right text-muted">{{ formatCompact(row.input_tokens) }} / {{ formatCompact(row.output_tokens) }}</td>
                <td class="num text-right">{{ formatUsd(row.cost_nusd) }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
    </div>

    <section v-if="byBackend.length" class="card mt-6 overflow-hidden">
      <div class="card-head"><p class="card-title">By provider</p></div>
      <div class="overflow-x-auto">
        <table class="table">
          <thead>
            <tr>
              <th>Provider</th><th class="text-right">Active</th><th class="text-right">Live tok/s</th><th class="text-right">Avg tok/s</th>
              <th class="text-right">Avg latency</th><th class="text-right">Requests</th><th class="text-right">Output tokens</th><th class="text-right">Cost</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in byBackend" :key="row.backend_id">
              <td>
                <div class="flex items-center gap-2">
                  <span class="truncate">{{ row.backend_name }}</span>
                  <LocalityBadge :local="row.is_local" />
                </div>
              </td>
              <td class="num text-right" :class="row.in_flight > 0 ? 'text-info' : 'text-muted'">{{ formatNumber(row.in_flight) }}</td>
              <td class="num text-right">{{ row.live_tokens_per_sec.toFixed(1) }}</td>
              <td class="num text-right text-muted">{{ row.avg_tokens_per_sec === null ? 'n/a' : row.avg_tokens_per_sec.toFixed(1) }}</td>
              <td class="num text-right text-muted">{{ row.avg_latency_ms === null ? 'n/a' : `${Math.round(row.avg_latency_ms)} ms` }}</td>
              <td class="num text-right">
                {{ formatNumber(row.requests) }}
                <span v-if="row.failed_requests > 0" class="text-danger"> ({{ formatNumber(row.failed_requests) }} failed)</span>
              </td>
              <td class="num text-right text-muted">{{ formatCompact(row.output_tokens) }}</td>
              <td class="num text-right">{{ formatUsd(row.cost_nusd) }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="card mt-6 overflow-hidden">
      <div class="card-head"><p class="card-title">Recent requests</p></div>
      <p v-if="!events.length && !loadingEvents" class="px-4 py-8 text-center text-xs text-faint">
        {{ period === 'custom' ? 'No requests in this period.' : 'No requests yet.' }}
      </p>
      <div v-else class="overflow-x-auto">
        <table class="table">
          <thead>
            <tr>
              <th>Time</th><th>Model</th><th>Endpoint</th><th>Status</th>
              <th class="text-right">In</th><th class="text-right">Out</th><th class="text-right">Latency</th><th class="text-right">Cost</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="event in events" :key="event.id">
              <td class="text-xs whitespace-nowrap text-muted">{{ formatDateTime(event.created_at) }}</td>
              <td class="max-w-56">
                <p class="truncate font-mono text-xs">{{ event.model_name }}</p>
                <p v-if="event.upstream_model && event.upstream_model !== event.model_name" class="truncate font-mono text-[11px] text-faint">
                  {{ event.upstream_model }}
                </p>
              </td>
              <td><Badge mono>{{ event.endpoint }}</Badge></td>
              <td>
                <Badge :tone="statusTones[event.status]" :title="event.error_code ?? undefined">{{ event.status }}</Badge>
              </td>
              <td
                class="num text-right"
                :title="`cache read ${formatNumber(event.cache_read_tokens)}, cache write ${formatNumber(event.cache_write_tokens)}`"
              >
                {{ formatNumber(event.input_tokens) }}
              </td>
              <td class="num text-right" :title="`reasoning ${formatNumber(event.reasoning_tokens)}`">{{ formatNumber(event.output_tokens) }}</td>
              <td class="num text-right text-muted">{{ formatMs(event.latency_ms) }}</td>
              <td class="num text-right whitespace-nowrap">
                {{ formatUsd(event.cost_nusd) }}
                <span v-if="event.usage_estimated" class="text-[10px] text-warn" title="Usage was estimated">est.</span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <div v-if="cursor || loadingEvents" class="flex justify-center border-t border-line p-3">
        <button type="button" class="btn btn-sm" :disabled="loadingEvents" @click="loadEvents(true)">
          <LoaderCircle v-if="loadingEvents" :size="13" class="animate-spin" /> Load older requests
        </button>
      </div>
    </section>
  </div>
</template>
