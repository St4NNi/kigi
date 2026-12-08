<script setup lang="ts">
import { CircleCheck, CircleX, Globe, Link, LoaderCircle } from 'lucide-vue-next'
import { onMounted, reactive, ref } from 'vue'

import { api } from '../../api/client'
import type { FetchConfig, FetchTestResult } from '../../api/types'
import { formatBytes, parseList } from '../../lib/format'
import { useToastStore } from '../../stores/toast'
import Field from '../ui/Field.vue'
import Toggle from '../ui/Toggle.vue'

const toast = useToastStore()

const loaded = ref(false)
const busy = ref(false)
const testing = ref(false)
const url = ref('https://example.com')
const result = ref<FetchTestResult | null>(null)
const form = reactive({
  enabled: false,
  autoRun: false,
  allowHttp: false,
  blockedCidrs: '',
  allowedDomains: '',
  blockedDomains: '',
  maxResponseBytes: 262144 as number | string,
  maxOutputChars: 24000 as number | string,
  timeoutMs: 15000 as number | string,
  maxRedirects: 0 as number | string,
})

function apply(config: FetchConfig): void {
  Object.assign(form, {
    enabled: config.enabled,
    autoRun: config.auto_run,
    allowHttp: config.allow_http,
    blockedCidrs: config.blocked_cidrs.join('\n'),
    allowedDomains: config.allowed_domains.join('\n'),
    blockedDomains: config.blocked_domains.join('\n'),
    maxResponseBytes: config.max_response_bytes,
    maxOutputChars: config.max_output_chars,
    timeoutMs: config.timeout_ms,
    maxRedirects: config.max_redirects,
  })
}

async function save(): Promise<void> {
  busy.value = true
  const body: FetchConfig = {
    enabled: form.enabled,
    auto_run: form.autoRun,
    allow_http: form.allowHttp,
    blocked_cidrs: parseList(form.blockedCidrs),
    allowed_domains: parseList(form.allowedDomains),
    blocked_domains: parseList(form.blockedDomains),
    max_response_bytes: Number(form.maxResponseBytes),
    max_output_chars: Number(form.maxOutputChars),
    timeout_ms: Number(form.timeoutMs),
    max_redirects: Number(form.maxRedirects),
  }
  try {
    apply(await api.put<FetchConfig>('/api/admin/fetch', body))
    toast.success('Web fetch settings saved')
  } catch (err) {
    toast.error(err, 'Could not save the web fetch settings')
  } finally {
    busy.value = false
  }
}

async function test(): Promise<void> {
  testing.value = true
  try {
    result.value = await api.post<FetchTestResult>('/api/admin/fetch/test', { url: url.value.trim() })
  } catch (err) {
    toast.error(err, 'Fetch test failed')
  } finally {
    testing.value = false
  }
}

onMounted(async () => {
  try {
    apply(await api.get<FetchConfig>('/api/admin/fetch'))
  } catch (err) {
    toast.error(err, 'Could not load the web fetch settings')
  } finally {
    loaded.value = true
  }
})
</script>

<template>
  <section class="card min-w-0">
    <div class="card-head">
      <div class="flex min-w-0 items-center gap-2.5">
        <Link :size="16" class="shrink-0 text-muted" />
        <div class="min-w-0">
          <p class="card-title">Built-in web fetch</p>
          <p class="text-xs text-muted">
            Served to models as the <span class="font-mono [overflow-wrap:anywhere]">web__fetch_url</span> tool. Pages are fetched by Kigi over HTTPS and returned as readable text.
          </p>
        </div>
      </div>
      <Toggle v-model="form.enabled" label="Enable web fetch" :disabled="!loaded" />
    </div>
    <form class="space-y-4 p-4" @submit.prevent="save">
      <Field
        label="Blocked IP / CIDR ranges"
        for="fetch-cidrs"
        hint="Loopback, private, link-local and cloud metadata ranges are always blocked. Add extra unreachable IPs or CIDRs here, one per line, for example 203.0.113.0/24."
      >
        <textarea id="fetch-cidrs" v-model="form.blockedCidrs" class="input font-mono" rows="4" spellcheck="false" placeholder="203.0.113.0/24" />
      </Field>
      <div class="grid grid-cols-1 gap-3 md:grid-cols-2">
        <Field label="Allowed domains" for="fetch-allowed" hint="Optional allowlist, one per line. Leave empty to allow every public domain.">
          <textarea id="fetch-allowed" v-model="form.allowedDomains" class="input font-mono" rows="3" spellcheck="false" placeholder="docs.example.com" />
        </Field>
        <Field label="Blocked domains" for="fetch-blocked" hint="One per line. Subdomains are blocked too.">
          <textarea id="fetch-blocked" v-model="form.blockedDomains" class="input font-mono" rows="3" spellcheck="false" placeholder="example.net" />
        </Field>
      </div>
      <div class="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Field label="Timeout (ms)" for="fetch-timeout"><input id="fetch-timeout" v-model="form.timeoutMs" class="input num" type="number" min="1" /></Field>
        <Field label="Max redirects" for="fetch-redirects"><input id="fetch-redirects" v-model="form.maxRedirects" class="input num" type="number" min="0" max="5" /></Field>
        <Field label="Max response bytes" for="fetch-bytes"><input id="fetch-bytes" v-model="form.maxResponseBytes" class="input num" type="number" min="1" /></Field>
        <Field label="Max output characters" for="fetch-chars"><input id="fetch-chars" v-model="form.maxOutputChars" class="input num" type="number" min="1" /></Field>
      </div>
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div class="flex min-w-0 flex-wrap gap-x-5 gap-y-2">
          <label class="flex items-center gap-2 text-[13px]"><Toggle v-model="form.autoRun" label="Auto-run" /> Fetch without chat approval</label>
          <label class="flex items-center gap-2 text-[13px]"><Toggle v-model="form.allowHttp" label="Allow plain HTTP" /> Allow plain HTTP</label>
        </div>
        <button type="submit" class="btn btn-primary" :disabled="busy || !loaded">
          <LoaderCircle v-if="busy" :size="14" class="animate-spin" /> Save fetch settings
        </button>
      </div>
    </form>
    <div class="space-y-3 border-t border-line p-4">
      <form class="flex min-w-0 gap-2" @submit.prevent="test">
        <input v-model="url" class="input font-mono" type="url" placeholder="https://example.com" aria-label="Test URL" />
        <button type="submit" class="btn shrink-0" :disabled="testing || !url.trim()">
          <component :is="testing ? LoaderCircle : Globe" :size="14" :class="testing ? 'animate-spin' : ''" /> Test URL
        </button>
      </form>
      <div v-if="result" class="min-w-0 rounded-lg border px-3 py-2.5 text-xs" :class="result.ok ? 'border-accent/30 bg-accent/5' : 'border-danger/30 bg-danger/5'">
        <p class="flex items-center gap-1.5 font-medium" :class="result.ok ? 'text-accent' : 'text-danger'">
          <component :is="result.ok ? CircleCheck : CircleX" :size="14" class="shrink-0" />
          <span class="[overflow-wrap:anywhere]">{{ result.error ?? `HTTP ${result.status ?? 'n/a'}, ${formatBytes(result.bytes_read)} read` }}</span>
        </p>
        <p v-if="result.title" class="mt-1.5 font-medium [overflow-wrap:anywhere]">{{ result.title }}</p>
        <p v-if="result.excerpt" class="mt-1 whitespace-pre-wrap text-muted [overflow-wrap:anywhere]">{{ result.excerpt }}</p>
      </div>
    </div>
  </section>
</template>
