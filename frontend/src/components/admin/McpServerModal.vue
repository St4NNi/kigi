<script setup lang="ts">
import { LoaderCircle } from 'lucide-vue-next'
import { computed, reactive, ref, watch } from 'vue'

import { api, seg } from '../../api/client'
import type { McpServer, NetworkScope } from '../../api/types'
import { scopeForUrl } from '../../lib/presets'
import { useToastStore } from '../../stores/toast'
import Field from '../ui/Field.vue'
import KeyValueInput from '../ui/KeyValueInput.vue'
import Modal from '../ui/Modal.vue'

const props = defineProps<{ open: boolean; server: McpServer | null }>()
const emit = defineEmits<{ close: []; saved: [server: McpServer] }>()
const toast = useToastStore()

const busy = ref(false)
const form = reactive({
  name: '',
  slug: '',
  url: '',
  scope: 'loopback' as NetworkScope,
  secret: '',
  clearSecret: false,
  headers: {} as Record<string, string>,
  timeoutMs: 60000 as number | string,
})
const slugError = computed(() => {
  if (!form.slug) return null
  if (!/^[a-z0-9_-]{1,24}$/.test(form.slug)) return 'Use 1 to 24 lowercase letters, digits, hyphens or underscores.'
  if (form.slug.includes('__')) return 'A double underscore separates server and tool names.'
  return null
})

watch(
  () => props.open,
  (open) => {
    if (!open) return
    const server = props.server
    Object.assign(form, {
      name: server?.name ?? '',
      slug: server?.slug ?? '',
      url: server?.url ?? '',
      scope: server?.network_scope ?? 'loopback',
      secret: '',
      clearSecret: false,
      headers: { ...(server?.headers ?? {}) },
      timeoutMs: server?.tool_timeout_ms ?? 60000,
    })
  },
)

async function submit(): Promise<void> {
  busy.value = true
  const body: Record<string, unknown> = {
    name: form.name.trim(),
    url: form.url.trim(),
    network_scope: form.scope,
    headers: form.headers,
    tool_timeout_ms: Number(form.timeoutMs),
  }
  if (form.clearSecret) body.auth_secret = ''
  else if (form.secret) body.auth_secret = form.secret
  try {
    const result = props.server
      ? await api.patch<{ server: McpServer }>(`/api/admin/mcp/servers/${seg(props.server.id)}`, body)
      : await api.post<{ server: McpServer }>('/api/admin/mcp/servers', {
          ...body,
          slug: form.slug.trim(),
          transport: 'http',
          enabled: false,
        })
    form.secret = ''
    emit('saved', result.server)
  } catch (err) {
    toast.error(err, 'Could not save the MCP server')
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <Modal
    :open="open"
    :title="server ? `Edit ${server.name}` : 'Add HTTP MCP server'"
    description="Streamable HTTP only. stdio servers are defined in kigi.toml."
    @close="emit('close')"
  >
    <form id="mcp-form" class="space-y-3.5" @submit.prevent="submit">
      <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <Field label="Name" for="mcp-name"><input id="mcp-name" v-model="form.name" class="input" required /></Field>
        <Field label="Slug" for="mcp-slug" :hint="slugError ?? 'Tool names become slug__tool.'">
          <input id="mcp-slug" v-model="form.slug" class="input font-mono" required :aria-invalid="slugError !== null" />
        </Field>
      </div>
      <Field label="URL" for="mcp-url">
        <input id="mcp-url" v-model="form.url" class="input font-mono" type="url" placeholder="https://mcp.example.com/mcp" required @blur="form.scope = scopeForUrl(form.url)" />
      </Field>
      <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <Field label="Network scope" for="mcp-scope">
          <select id="mcp-scope" v-model="form.scope" class="input">
            <option value="loopback">Loopback</option>
            <option value="private">Private network</option>
            <option value="public">Public internet</option>
          </select>
        </Field>
        <Field label="Tool timeout (ms)" for="mcp-timeout">
          <input id="mcp-timeout" v-model="form.timeoutMs" class="input num" type="number" min="1" />
        </Field>
      </div>
      <Field label="Bearer token" for="mcp-secret" :hint="server?.has_auth_secret ? 'A token is stored. Leave empty to keep it.' : 'Optional. Stored encrypted.'">
        <input id="mcp-secret" v-model="form.secret" class="input font-mono" type="password" autocomplete="new-password" :disabled="form.clearSecret" />
        <label v-if="server?.has_auth_secret" class="mt-1.5 flex items-center gap-2 text-xs text-muted">
          <input v-model="form.clearSecret" type="checkbox" class="accent-accent" /> Remove the stored token
        </label>
      </Field>
      <Field label="Extra headers"><KeyValueInput v-model="form.headers" /></Field>
    </form>
    <template #footer>
      <button type="button" class="btn btn-ghost" @click="emit('close')">Cancel</button>
      <button type="submit" form="mcp-form" class="btn btn-primary" :disabled="busy || slugError !== null || !form.name || !form.slug || !form.url">
        <LoaderCircle v-if="busy" :size="14" class="animate-spin" /> {{ server ? 'Save changes' : 'Add server' }}
      </button>
    </template>
  </Modal>
</template>
