<script setup lang="ts">
import { CircleCheck, CircleX, Globe, LoaderCircle, Search } from 'lucide-vue-next'
import { onMounted, reactive, ref } from 'vue'

import { api } from '../../api/client'
import type { NetworkScope, SearchSettings, SearchTestResult } from '../../api/types'
import { scopeForUrl } from '../../lib/presets'
import { useToastStore } from '../../stores/toast'
import Field from '../ui/Field.vue'
import Toggle from '../ui/Toggle.vue'

const toast = useToastStore()
const DEFAULT_URLS: Record<SearchSettings['provider'], string> = {
  searxng: 'http://127.0.0.1:8888',
  brave: 'https://api.search.brave.com',
  tavily: 'https://api.tavily.com',
}

const loaded = ref(false)
const hasKey = ref(false)
const busy = ref(false)
const testing = ref(false)
const query = ref('local LLM inference')
const result = ref<SearchTestResult | null>(null)
const form = reactive({
  enabled: false,
  provider: 'searxng' as SearchSettings['provider'],
  baseUrl: DEFAULT_URLS.searxng,
  scope: 'loopback' as NetworkScope,
  apiKey: '',
  clearKey: false,
  maxResults: 5 as number | string,
  timeoutMs: 10000 as number | string,
  autoRun: true,
})

function apply(settings: SearchSettings): void {
  Object.assign(form, {
    enabled: settings.enabled,
    provider: settings.provider,
    baseUrl: settings.base_url,
    scope: settings.network_scope,
    apiKey: '',
    clearKey: false,
    maxResults: settings.max_results,
    timeoutMs: settings.timeout_ms,
    autoRun: settings.auto_run,
  })
  hasKey.value = settings.has_api_key
}

function onProvider(): void {
  form.baseUrl = DEFAULT_URLS[form.provider]
  form.scope = scopeForUrl(form.baseUrl)
}

async function save(): Promise<void> {
  busy.value = true
  const body: Record<string, unknown> = {
    enabled: form.enabled,
    provider: form.provider,
    base_url: form.baseUrl.trim(),
    network_scope: form.scope,
    max_results: Number(form.maxResults),
    timeout_ms: Number(form.timeoutMs),
    auto_run: form.autoRun,
  }
  if (form.clearKey) body.api_key = ''
  else if (form.apiKey) body.api_key = form.apiKey
  try {
    apply(await api.put<SearchSettings>('/api/admin/search', body))
    toast.success('Web search settings saved')
  } catch (err) {
    toast.error(err, 'Could not save the web search settings')
  } finally {
    busy.value = false
  }
}

async function test(): Promise<void> {
  testing.value = true
  try {
    result.value = await api.post<SearchTestResult>('/api/admin/search/test', { query: query.value })
  } catch (err) {
    toast.error(err, 'Search test failed')
  } finally {
    testing.value = false
  }
}

onMounted(async () => {
  try {
    apply(await api.get<SearchSettings>('/api/admin/search'))
  } catch (err) {
    toast.error(err, 'Could not load the web search settings')
  } finally {
    loaded.value = true
  }
})
</script>

<template>
  <section class="card">
    <div class="card-head">
      <div class="flex items-center gap-2.5">
        <Globe :size="16" class="text-muted" />
        <div>
          <p class="card-title">Proxied web search</p>
          <p class="text-xs text-muted">Served to models as the built-in search tool. Queries leave through Kigi, never from the browser.</p>
        </div>
      </div>
      <Toggle v-model="form.enabled" label="Enable web search" :disabled="!loaded" />
    </div>
    <form class="space-y-4 p-4" @submit.prevent="save">
      <div class="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <Field label="Provider" for="search-provider">
          <select id="search-provider" v-model="form.provider" class="input" @change="onProvider">
            <option value="searxng">SearXNG (self-hosted)</option>
            <option value="brave">Brave Search API</option>
            <option value="tavily">Tavily</option>
          </select>
        </Field>
        <Field label="Base URL" for="search-url" class="sm:col-span-2">
          <input id="search-url" v-model="form.baseUrl" class="input font-mono" type="url" required @blur="form.scope = scopeForUrl(form.baseUrl)" />
        </Field>
        <Field label="Network scope" for="search-scope">
          <select id="search-scope" v-model="form.scope" class="input">
            <option value="loopback">Loopback</option>
            <option value="private">Private network</option>
            <option value="public">Public internet</option>
          </select>
        </Field>
        <Field label="Max results" for="search-max"><input id="search-max" v-model="form.maxResults" class="input num" type="number" min="1" max="50" /></Field>
        <Field label="Timeout (ms)" for="search-timeout"><input id="search-timeout" v-model="form.timeoutMs" class="input num" type="number" min="1" /></Field>
      </div>
      <Field label="API key" for="search-key" :hint="hasKey ? 'A key is stored. Leave empty to keep it.' : 'Needed for Brave and Tavily.'">
        <input id="search-key" v-model="form.apiKey" class="input font-mono" type="password" autocomplete="new-password" :disabled="form.clearKey" />
        <label v-if="hasKey" class="mt-1.5 flex items-center gap-2 text-xs text-muted">
          <input v-model="form.clearKey" type="checkbox" class="accent-accent" /> Remove the stored key
        </label>
      </Field>
      <div class="flex flex-wrap items-center justify-between gap-3">
        <label class="flex items-center gap-2 text-[13px]"><Toggle v-model="form.autoRun" label="Auto-run" /> Run searches without chat approval</label>
        <button type="submit" class="btn btn-primary" :disabled="busy || !loaded">
          <LoaderCircle v-if="busy" :size="14" class="animate-spin" /> Save search settings
        </button>
      </div>
    </form>
    <div class="space-y-3 border-t border-line p-4">
      <form class="flex gap-2" @submit.prevent="test">
        <input v-model="query" class="input" placeholder="Test query" aria-label="Test query" />
        <button type="submit" class="btn" :disabled="testing || !query.trim()">
          <component :is="testing ? LoaderCircle : Search" :size="14" :class="testing ? 'animate-spin' : ''" /> Test search
        </button>
      </form>
      <div v-if="result" class="rounded-lg border px-3 py-2.5 text-xs" :class="result.ok ? 'border-accent/30 bg-accent/5' : 'border-danger/30 bg-danger/5'">
        <p class="flex items-center gap-1.5 font-medium" :class="result.ok ? 'text-accent' : 'text-danger'">
          <component :is="result.ok ? CircleCheck : CircleX" :size="14" />
          {{ result.ok ? `${result.results_count} results` : (result.error ?? 'The search failed') }}
        </p>
        <ul v-if="result.sample_titles.length" class="mt-2 list-disc space-y-0.5 pl-5 text-muted [overflow-wrap:anywhere]">
          <li v-for="(title, index) in result.sample_titles" :key="index">{{ title }}</li>
        </ul>
      </div>
    </div>
  </section>
</template>
