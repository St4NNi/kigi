<script setup lang="ts">
import { ChevronRight, FileCode, LoaderCircle, Pencil, Plug, Plus, RefreshCw, Search, Trash2, Users } from 'lucide-vue-next'
import { onMounted, ref } from 'vue'

import { api, seg } from '../../api/client'
import type { McpGrant, McpServer, McpTool, Policy } from '../../api/types'
import AccessModal from '../../components/admin/AccessModal.vue'
import FetchPanel from '../../components/admin/FetchPanel.vue'
import McpServerModal from '../../components/admin/McpServerModal.vue'
import SearchPanel from '../../components/admin/SearchPanel.vue'
import ToolTable from '../../components/admin/ToolTable.vue'
import Badge from '../../components/ui/Badge.vue'
import EmptyState from '../../components/ui/EmptyState.vue'
import PageHeader from '../../components/ui/PageHeader.vue'
import ScopeBadge from '../../components/ui/ScopeBadge.vue'
import Toggle from '../../components/ui/Toggle.vue'
import { relativeTime } from '../../lib/format'
import { useConfirmStore } from '../../stores/confirm'
import { useToastStore } from '../../stores/toast'

const toast = useToastStore()
const confirm = useConfirmStore()
const servers = ref<McpServer[]>([])
const policies = ref<Policy[]>([])
const loading = ref(true)
const expanded = ref<Set<string>>(new Set())
const syncing = ref<string | null>(null)
const modal = ref<{ open: boolean; server: McpServer | null }>({ open: false, server: null })
const access = ref<McpServer | null>(null)

const transportIcons = { http: Plug, stdio: FileCode, builtin: Search }

function counts(server: McpServer): { pending: number; changed: number } {
  let pending = 0
  let changed = 0
  for (const tool of server.tools) {
    if (!tool.approved_hash) pending += 1
    else if (tool.approved_hash !== tool.definition_hash) changed += 1
  }
  return { pending, changed }
}

async function load(): Promise<void> {
  const [serverResult, policyResult] = await Promise.allSettled([
    api.get<{ servers: McpServer[] }>('/api/admin/mcp/servers'),
    api.get<{ policies: Policy[] }>('/api/admin/policies'),
  ])
  if (serverResult.status === 'fulfilled') servers.value = serverResult.value.servers
  else toast.error(serverResult.reason, 'Could not load MCP servers')
  if (policyResult.status === 'fulfilled') policies.value = policyResult.value.policies
  loading.value = false
}

function replace(server: McpServer): void {
  const index = servers.value.findIndex((item) => item.id === server.id)
  if (index >= 0) servers.value[index] = server
  else servers.value.push(server)
}

function toggleExpanded(id: string): void {
  const next = new Set(expanded.value)
  if (!next.delete(id)) next.add(id)
  expanded.value = next
}

async function setEnabled(server: McpServer, enabled: boolean): Promise<void> {
  try {
    replace((await api.patch<{ server: McpServer }>(`/api/admin/mcp/servers/${seg(server.id)}`, { enabled })).server)
  } catch (err) {
    toast.error(err, 'Could not update the server')
  }
}

async function sync(server: McpServer): Promise<void> {
  syncing.value = server.id
  try {
    const result = await api.post<{ server: McpServer; tools_discovered: number; tools_changed: number }>(
      `/api/admin/mcp/servers/${seg(server.id)}/sync`,
    )
    replace(result.server)
    expanded.value = new Set(expanded.value).add(server.id)
    if (result.tools_changed > 0) {
      toast.push('error', `${result.tools_changed} tools on ${server.name} changed`, 'They stay blocked until you review them.')
    } else {
      toast.success(`Synced ${result.tools_discovered} tools from ${server.name}`)
    }
  } catch (err) {
    toast.error(err, 'Sync failed')
  } finally {
    syncing.value = null
  }
}

function onToolUpdated(server: McpServer, tool: McpTool): void {
  replace({ ...server, tools: server.tools.map((item) => (item.name === tool.name ? tool : item)) })
}

function onAccessSaved(grants: McpGrant[]): void {
  if (access.value) replace({ ...access.value, access: grants })
  access.value = null
  toast.success('Access saved')
}

async function remove(server: McpServer): Promise<void> {
  const ok = await confirm.ask({
    title: 'Delete MCP server',
    message: `"${server.name}" and its tool approvals will be removed.`,
    confirmLabel: 'Delete server',
    danger: true,
  })
  if (!ok) return
  try {
    await api.del(`/api/admin/mcp/servers/${seg(server.id)}`)
    servers.value = servers.value.filter((item) => item.id !== server.id)
  } catch (err) {
    toast.error(err, 'Could not delete the server')
  }
}

onMounted(load)
</script>

<template>
  <div>
    <PageHeader title="MCP and tools" description="Tool servers for Lite Chat and the /mcp gateway. Every tool definition is pinned by its BLAKE3 hash.">
      <button type="button" class="btn btn-primary" @click="modal = { open: true, server: null }"><Plus :size="14" /> Add HTTP server</button>
    </PageHeader>

    <div v-if="loading" class="flex justify-center py-12 text-faint"><LoaderCircle :size="18" class="animate-spin" /></div>
    <div v-else-if="!servers.length" class="card mb-6">
      <EmptyState :icon="Plug" title="No MCP servers" text="Add a Streamable HTTP server, or define stdio servers in kigi.toml." />
    </div>
    <div v-else class="mb-6 space-y-4">
      <article v-for="server in servers" :key="server.id" class="card" :class="server.enabled ? '' : 'opacity-80'">
        <div class="flex flex-wrap items-start gap-3 p-4">
          <div class="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-line bg-raised text-muted">
            <component :is="transportIcons[server.transport]" :size="16" />
          </div>
          <div class="min-w-0 flex-1">
            <div class="flex flex-wrap items-center gap-2">
              <p class="min-w-0 text-[14px] font-semibold [overflow-wrap:anywhere]">{{ server.name }}</p>
              <Badge mono class="max-w-full" :title="server.slug"><span class="min-w-0 truncate">{{ server.slug }}</span></Badge>
              <Badge :tone="server.transport === 'builtin' ? 'info' : 'neutral'">{{ server.transport }}</Badge>
              <ScopeBadge v-if="server.transport === 'http'" :scope="server.network_scope" />
              <Badge v-if="counts(server).changed" tone="danger">{{ counts(server).changed }} changed</Badge>
              <Badge v-if="counts(server).pending" tone="warn">{{ counts(server).pending }} need approval</Badge>
            </div>
            <p v-if="server.transport === 'http'" class="mt-1 truncate font-mono text-xs text-muted">{{ server.url }}</p>
            <p v-else-if="server.transport === 'stdio'" class="mt-1 text-xs text-muted">
              Command from <span class="font-mono">[mcp.stdio.{{ server.config_key }}]</span> in kigi.toml. Read-only here; only
              the switch and access can change.
            </p>
            <p v-else class="mt-1 text-xs text-muted">Built-in proxied web search. Configure the provider below.</p>
            <p class="mt-1 text-[11px] text-faint">
              {{ server.tools.length }} tools · synced {{ relativeTime(server.last_synced_at) }}
              <template v-if="server.status"> · {{ server.status }}</template>
            </p>
            <p v-if="server.last_error" class="mt-2 rounded-md border border-danger/30 bg-danger/5 px-2.5 py-1.5 font-mono text-[11px] break-words text-danger">
              {{ server.last_error }}
            </p>
          </div>
          <Toggle :model-value="server.enabled" :label="server.enabled ? 'Disable server' : 'Enable server'" @update:model-value="(value) => setEnabled(server, value)" />
        </div>
        <div class="flex flex-wrap items-center gap-1.5 border-t border-line px-4 py-2.5">
          <button type="button" class="btn btn-ghost btn-sm" :aria-expanded="expanded.has(server.id)" @click="toggleExpanded(server.id)">
            <ChevronRight :size="13" class="transition-transform" :class="expanded.has(server.id) ? 'rotate-90' : ''" /> Tools
          </button>
          <button type="button" class="btn btn-sm" :disabled="syncing !== null" @click="sync(server)">
            <RefreshCw :size="13" :class="syncing === server.id ? 'animate-spin' : ''" /> Sync tools
          </button>
          <button type="button" class="btn btn-sm" @click="access = server"><Users :size="13" /> Access ({{ server.access.length }})</button>
          <span class="flex-1" />
          <template v-if="server.transport === 'http'">
            <button type="button" class="btn btn-ghost btn-sm" @click="modal = { open: true, server }"><Pencil :size="13" /> Edit</button>
            <button type="button" class="btn btn-ghost btn-sm hover:text-danger" @click="remove(server)"><Trash2 :size="13" /> Delete</button>
          </template>
        </div>
        <div v-if="expanded.has(server.id)" class="border-t border-line">
          <ToolTable :server="server" @updated="(tool) => onToolUpdated(server, tool)" @stale="load" />
        </div>
      </article>
    </div>

    <div class="min-w-0 space-y-6">
      <FetchPanel />
      <SearchPanel />
    </div>

    <McpServerModal :open="modal.open" :server="modal.server" @close="modal.open = false" @saved="(server) => (replace(server), (modal.open = false))" />
    <AccessModal :server="access" :policies="policies" @close="access = null" @saved="onAccessSaved" />
  </div>
</template>
