<script setup lang="ts">
import { Activity, ArrowRight, Coins, KeyRound, LoaderCircle, MemoryStick, MessagesSquare } from 'lucide-vue-next'
import { computed, onMounted, ref } from 'vue'

import { api } from '../api/client'
import type { CatalogModel, PortalUsage } from '../api/types'
import Badge from '../components/ui/Badge.vue'
import BudgetGauge from '../components/ui/BudgetGauge.vue'
import CopyButton from '../components/ui/CopyButton.vue'
import LocalityBadge from '../components/ui/LocalityBadge.vue'
import PageHeader from '../components/ui/PageHeader.vue'
import StatTile from '../components/ui/StatTile.vue'
import { formatCompact, formatDuration, formatNumber, formatUsd, priceSummary } from '../lib/format'
import { useAuthStore } from '../stores/auth'
import { useToastStore } from '../stores/toast'

const auth = useAuthStore()
const toast = useToastStore()
const usage = ref<PortalUsage | null>(null)
const models = ref<CatalogModel[]>([])
const loading = ref(true)

const firstName = computed(() => (auth.user?.display_name || auth.user?.login || '').split(' ')[0])
const chatModels = computed(() => models.value.filter((model) => model.kind === 'chat'))
const groups = computed(() => [
  { title: 'Local models', local: true, items: chatModels.value.filter((model) => model.is_local) },
  { title: 'Cloud / hybrid models', local: false, items: chatModels.value.filter((model) => !model.is_local) },
])
const baseUrl = `${window.location.origin}/v1`

const limits = computed(() => {
  const policy = auth.policy
  if (!policy) return []
  const value = (number: number | null, unit = '') => (number === null ? 'No limit' : `${formatNumber(number)}${unit}`)
  return [
    ['Requests per minute', value(policy.rpm_limit)],
    ['Tokens per minute', value(policy.tpm_limit)],
    ['Concurrent requests', value(policy.max_concurrency)],
    ['Max output tokens', value(policy.max_output_tokens)],
    ['API keys', `up to ${policy.max_api_keys}`],
    ['API key lifetime', policy.api_key_max_ttl_secs ? formatDuration(policy.api_key_max_ttl_secs) : 'No limit'],
    ['MCP tools', policy.mcp_enabled ? 'Enabled' : 'Disabled'],
  ]
})

onMounted(async () => {
  const [usageResult, modelsResult] = await Promise.allSettled([
    api.get<PortalUsage>('/api/portal/usage', { days: 30 }),
    api.get<{ models: CatalogModel[] }>('/api/portal/models'),
  ])
  if (usageResult.status === 'fulfilled') usage.value = usageResult.value
  else toast.error(usageResult.reason, 'Could not load usage')
  if (modelsResult.status === 'fulfilled') models.value = modelsResult.value.models
  else toast.error(modelsResult.reason, 'Could not load models')
  loading.value = false
})
</script>

<template>
  <div>
    <PageHeader :title="`Welcome back, ${firstName}`" description="Your gateway at a glance for the last 30 days.">
      <RouterLink :to="{ name: 'keys', query: { create: '1' } }" class="btn"><KeyRound :size="14" /> Create API key</RouterLink>
      <RouterLink :to="{ name: 'chat' }" class="btn btn-primary"><MessagesSquare :size="14" /> New chat</RouterLink>
    </PageHeader>

    <div class="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
      <BudgetGauge label="Today" :window="usage?.budgets.daily ?? null" />
      <BudgetGauge label="This month" :window="usage?.budgets.monthly ?? null" />
      <StatTile
        label="Tokens"
        :icon="Activity"
        :value="formatCompact((usage?.totals.input_tokens ?? 0) + (usage?.totals.output_tokens ?? 0))"
        :sub="`${formatCompact(usage?.totals.input_tokens ?? 0)} in · ${formatCompact(usage?.totals.output_tokens ?? 0)} out`"
      />
      <StatTile
        label="Requests"
        :icon="Coins"
        :value="formatNumber(usage?.totals.requests ?? 0)"
        :sub="`${formatNumber(usage?.totals.failed_requests ?? 0)} failed · ${formatUsd(usage?.totals.cost_nusd ?? 0)} spent`"
      />
    </div>

    <div class="mt-6 grid grid-cols-1 gap-6 lg:grid-cols-3">
      <section class="card lg:col-span-2">
        <div class="card-head">
          <p class="card-title">Available models</p>
          <RouterLink :to="{ name: 'chat' }" class="btn btn-ghost btn-sm">Open Lite Chat <ArrowRight :size="13" /></RouterLink>
        </div>
        <div v-if="loading" class="flex justify-center py-10 text-faint"><LoaderCircle :size="18" class="animate-spin" /></div>
        <div v-else class="grid grid-cols-1 divide-line md:grid-cols-2 md:divide-x">
          <div v-for="group in groups" :key="group.title" class="p-4">
            <div class="mb-3 flex items-center justify-between">
              <p class="text-xs font-medium text-muted">{{ group.title }}</p>
              <LocalityBadge :local="group.local" />
            </div>
            <p v-if="group.items.length === 0" class="py-4 text-xs text-faint">None available to you.</p>
            <ul class="space-y-1">
              <li
                v-for="model in group.items.slice(0, 6)"
                :key="model.id"
                class="flex items-center gap-2 rounded-lg px-2 py-1.5 hover:bg-raised/50"
              >
                <div class="min-w-0 flex-1">
                  <p class="truncate text-[13px]">{{ model.display_name || model.name }}</p>
                  <p class="truncate font-mono text-[11px] text-faint">{{ model.name }}</p>
                </div>
                <Badge v-if="model.loaded" tone="accent" title="Loaded in memory"><MemoryStick :size="11" /> Loaded</Badge>
                <Badge v-if="!model.available" tone="danger">Unavailable</Badge>
                <span class="num text-[11px] text-faint">{{ priceSummary(model.pricing.tiers) }}</span>
              </li>
            </ul>
            <p v-if="group.items.length > 6" class="mt-2 px-2 text-xs text-faint">and {{ group.items.length - 6 }} more</p>
          </div>
        </div>
      </section>

      <div class="space-y-6">
        <section class="card">
          <div class="card-head"><p class="card-title">Connect a client</p></div>
          <div class="space-y-3 p-4">
            <p class="text-xs text-muted">OpenAI and Anthropic SDKs, Claude Code and MCP clients use this base URL with an API key.</p>
            <div class="flex items-center gap-2">
              <code class="min-w-0 flex-1 truncate rounded-lg border border-line bg-canvas px-2.5 py-1.5 font-mono text-xs">{{ baseUrl }}</code>
              <CopyButton :text="baseUrl" />
            </div>
          </div>
        </section>
        <section class="card">
          <div class="card-head">
            <p class="card-title shrink-0">Your policy</p>
            <div class="flex min-w-0 justify-end">
              <Badge mono class="max-w-full" :title="auth.policy?.name"><span class="min-w-0 truncate">{{ auth.policy?.name }}</span></Badge>
            </div>
          </div>
          <dl class="divide-y divide-line text-[13px]">
            <div v-for="[label, value] in limits" :key="label" class="flex justify-between gap-3 px-4 py-2">
              <dt class="text-muted">{{ label }}</dt>
              <dd class="num text-right">{{ value }}</dd>
            </div>
            <div class="px-4 py-2.5">
              <dt class="mb-1.5 text-muted">Model patterns</dt>
              <dd class="flex flex-wrap gap-1">
                <Badge v-for="pattern in auth.policy?.model_patterns ?? []" :key="pattern" mono>{{ pattern }}</Badge>
              </dd>
            </div>
          </dl>
        </section>
      </div>
    </div>
  </div>
</template>
