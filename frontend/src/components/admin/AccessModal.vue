<script setup lang="ts">
import { LoaderCircle } from 'lucide-vue-next'
import { ref, watch } from 'vue'

import { api, seg } from '../../api/client'
import type { McpGrant, McpServer, Policy } from '../../api/types'
import { useToastStore } from '../../stores/toast'
import Modal from '../ui/Modal.vue'

const props = defineProps<{ server: McpServer | null; policies: Policy[] }>()
const emit = defineEmits<{ close: []; saved: [access: McpGrant[]] }>()
const toast = useToastStore()

interface Row {
  allowed: boolean
  all: boolean
  tools: string[]
}
const rows = ref<Record<string, Row>>({})
const busy = ref(false)

watch(
  () => props.server,
  (server) => {
    if (!server) return
    rows.value = Object.fromEntries(
      props.policies.map((policy) => {
        const grant = server.access.find((item) => item.policy_id === policy.id)
        const all = !grant || grant.allowed_tools.includes('*')
        return [policy.id, { allowed: Boolean(grant), all, tools: all ? [] : [...grant.allowed_tools] }]
      }),
    )
  },
)

function toggleTool(row: Row, name: string): void {
  row.tools = row.tools.includes(name) ? row.tools.filter((item) => item !== name) : [...row.tools, name]
}

async function save(): Promise<void> {
  if (!props.server) return
  busy.value = true
  const grants = Object.entries(rows.value)
    .filter(([, row]) => row.allowed)
    .map(([policyId, row]) => ({ policy_id: policyId, allowed_tools: row.all ? ['*'] : row.tools }))
  try {
    const result = await api.put<{ access: McpGrant[] }>(`/api/admin/mcp/servers/${seg(props.server.id)}/access`, { grants })
    emit('saved', result.access)
  } catch (err) {
    toast.error(err, 'Could not save the access grants')
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <Modal :open="server !== null" :title="`Access to ${server?.name ?? ''}`" description="Which policies may use this server, and which of its tools." size="lg" @close="emit('close')">
    <ul class="space-y-2">
      <li v-for="policy in policies" :key="policy.id" class="rounded-lg border border-line">
        <label class="flex cursor-pointer items-center gap-2.5 px-3 py-2.5">
          <input v-model="rows[policy.id]!.allowed" type="checkbox" class="accent-accent" />
          <span class="flex-1 text-[13px] font-medium">{{ policy.name }}</span>
          <span v-if="!policy.mcp_enabled" class="text-[11px] text-warn">MCP is off in this policy</span>
        </label>
        <div v-if="rows[policy.id]?.allowed" class="space-y-2 border-t border-line px-3 py-2.5">
          <div class="flex gap-4 text-xs">
            <label class="flex items-center gap-1.5"><input v-model="rows[policy.id]!.all" type="radio" :value="true" class="accent-accent" /> All tools</label>
            <label class="flex items-center gap-1.5"><input v-model="rows[policy.id]!.all" type="radio" :value="false" class="accent-accent" /> Selected tools</label>
          </div>
          <div v-if="!rows[policy.id]!.all" class="grid grid-cols-1 gap-1 sm:grid-cols-2">
            <label v-for="tool in server?.tools ?? []" :key="tool.name" class="flex items-center gap-2 text-xs">
              <input type="checkbox" class="accent-accent" :checked="rows[policy.id]!.tools.includes(tool.name)" @change="toggleTool(rows[policy.id]!, tool.name)" />
              <span class="truncate font-mono">{{ tool.name }}</span>
            </label>
            <p v-if="!server?.tools.length" class="text-xs text-faint">Sync the server to list its tools.</p>
          </div>
        </div>
      </li>
    </ul>
    <template #footer>
      <button type="button" class="btn btn-ghost" @click="emit('close')">Cancel</button>
      <button type="button" class="btn btn-primary" :disabled="busy" @click="save">
        <LoaderCircle v-if="busy" :size="14" class="animate-spin" /> Save access
      </button>
    </template>
  </Modal>
</template>
