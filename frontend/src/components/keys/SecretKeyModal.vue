<script setup lang="ts">
import { TriangleAlert } from 'lucide-vue-next'
import { computed, ref } from 'vue'

import type { CreatedKey } from '../../api/types'
import CopyButton from '../ui/CopyButton.vue'
import Modal from '../ui/Modal.vue'
import Segmented from '../ui/Segmented.vue'

const props = defineProps<{ created: CreatedKey | null; model: string }>()
const emit = defineEmits<{ close: [] }>()

type Tab = 'curl' | 'openai' | 'claude' | 'mcp'
const tab = ref<Tab>('curl')
const tabs: { value: Tab; label: string }[] = [
  { value: 'curl', label: 'curl' },
  { value: 'openai', label: 'OpenAI SDK' },
  { value: 'claude', label: 'Claude Code' },
  { value: 'mcp', label: 'MCP' },
]
const origin = window.location.origin

const snippet = computed(() => {
  const key = props.created?.plaintext_key ?? ''
  const model = props.model || 'MODEL'
  switch (tab.value) {
    case 'curl':
      return [
        `curl ${origin}/v1/chat/completions \\`,
        `  -H "Authorization: Bearer ${key}" \\`,
        `  -H "Content-Type: application/json" \\`,
        `  -d '{"model": "${model}", "messages": [{"role": "user", "content": "Hello"}]}'`,
      ].join('\n')
    case 'openai':
      return [
        'from openai import OpenAI',
        '',
        `client = OpenAI(base_url="${origin}/v1", api_key="${key}")`,
        'reply = client.chat.completions.create(',
        `    model="${model}",`,
        '    messages=[{"role": "user", "content": "Hello"}],',
        ')',
        'print(reply.choices[0].message.content)',
      ].join('\n')
    case 'claude':
      return [
        `export ANTHROPIC_BASE_URL="${origin}"`,
        `export ANTHROPIC_AUTH_TOKEN="${key}"`,
        `export ANTHROPIC_MODEL="${model}"`,
        'claude',
      ].join('\n')
    case 'mcp':
      return [
        `claude mcp add --transport http kigi ${origin}/mcp --header "Authorization: Bearer ${key}"`,
        '',
        '# Other MCP clients (Streamable HTTP):',
        JSON.stringify(
          { mcpServers: { kigi: { type: 'http', url: `${origin}/mcp`, headers: { Authorization: `Bearer ${key}` } } } },
          null,
          2,
        ),
      ].join('\n')
  }
  return ''
})
</script>

<template>
  <Modal :open="created !== null" title="Your new API key" size="lg" @close="emit('close')">
    <div class="space-y-4">
      <div class="flex items-start gap-2.5 rounded-lg border border-warn/30 bg-warn/5 px-3 py-2.5 text-xs text-warn">
        <TriangleAlert :size="14" class="mt-px shrink-0" />
        <p>Copy the key now. Kigi stores only a hash and cannot show it again.</p>
      </div>
      <div class="rounded-xl border border-accent/40 bg-accent/5 p-3">
        <p class="mb-2 text-xs text-muted">{{ created?.key.name }}</p>
        <div class="flex items-center gap-2">
          <code class="min-w-0 flex-1 rounded-lg border border-line bg-canvas px-3 py-2 font-mono text-[13px] break-all select-all">{{
            created?.plaintext_key
          }}</code>
          <CopyButton :text="created?.plaintext_key ?? ''" label="Copy key" />
        </div>
      </div>
      <div>
        <div class="mb-2 flex flex-wrap items-center justify-between gap-2">
          <p class="text-xs font-medium text-muted">Quick start</p>
          <Segmented v-model="tab" label="Client" :options="tabs" />
        </div>
        <div class="relative">
          <pre class="max-h-72 overflow-auto rounded-lg border border-line bg-canvas p-3 font-mono text-xs leading-relaxed">{{ snippet }}</pre>
          <CopyButton class="absolute top-2 right-2" :text="snippet" />
        </div>
      </div>
    </div>
    <template #footer>
      <button type="button" class="btn btn-primary" @click="emit('close')">I stored the key</button>
    </template>
  </Modal>
</template>
