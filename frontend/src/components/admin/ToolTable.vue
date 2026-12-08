<script setup lang="ts">
import { LoaderCircle, ShieldAlert, ShieldCheck, ShieldQuestion } from 'lucide-vue-next'
import { ref } from 'vue'

import { ApiError, api, seg } from '../../api/client'
import type { ApproveToolRequest, McpServer, McpTool } from '../../api/types'
import { formatDateTime, shortHash } from '../../lib/format'
import { useToastStore } from '../../stores/toast'
import Badge from '../ui/Badge.vue'
import Modal from '../ui/Modal.vue'
import Toggle from '../ui/Toggle.vue'

const props = defineProps<{ server: McpServer }>()
const emit = defineEmits<{ updated: [tool: McpTool]; stale: [] }>()
const toast = useToastStore()

const busy = ref<string | null>(null)
const reviewing = ref<McpTool | null>(null)
const review = ref({ enabled: true, autoRun: false })

type Pin = 'approved' | 'new' | 'changed'
function pin(tool: McpTool): Pin {
  if (!tool.approved_hash) return 'new'
  return tool.approved_hash === tool.definition_hash ? 'approved' : 'changed'
}
const pins = {
  approved: { label: 'Approved', tone: 'accent', icon: ShieldCheck },
  new: { label: 'Needs approval', tone: 'warn', icon: ShieldQuestion },
  changed: { label: 'Changed since approval', tone: 'danger', icon: ShieldAlert },
} as const

async function approve(tool: McpTool, enabled: boolean, autoRun: boolean): Promise<void> {
  busy.value = tool.name
  try {
    const body: ApproveToolRequest = { definition_hash: tool.definition_hash, enabled, auto_run: autoRun }
    const result = await api.post<{ tool: McpTool }>(
      `/api/admin/mcp/servers/${seg(props.server.id)}/tools/${seg(tool.name)}/approve`,
      body,
    )
    emit('updated', result.tool)
    reviewing.value = null
  } catch (err) {
    toast.error(err, 'Could not update the tool')
    if (err instanceof ApiError && err.status === 409) {
      reviewing.value = null
      emit('stale')
    }
  } finally {
    busy.value = null
  }
}

function openReview(tool: McpTool): void {
  reviewing.value = tool
  review.value = { enabled: true, autoRun: pin(tool) === 'approved' ? tool.auto_run : false }
}
</script>

<template>
  <div class="overflow-x-auto">
    <table class="table">
      <thead>
        <tr><th>Tool</th><th>Definition</th><th>Pinning</th><th>Enabled</th><th>Auto-run</th><th class="w-0" /></tr>
      </thead>
      <tbody>
        <tr v-for="tool in server.tools" :key="tool.name">
          <td class="max-w-80">
            <p class="truncate font-mono text-xs">{{ tool.qualified_name }}</p>
            <p class="truncate text-[11px] text-faint" :title="tool.description">{{ tool.title || tool.description }}</p>
          </td>
          <td class="font-mono text-[11px] text-muted" :title="`BLAKE3 ${tool.definition_hash}`">{{ shortHash(tool.definition_hash) }}</td>
          <td>
            <Badge :tone="pins[pin(tool)].tone">
              <component :is="pins[pin(tool)].icon" :size="11" />
              {{ pins[pin(tool)].label }}
            </Badge>
          </td>
          <td>
            <Toggle
              :model-value="tool.enabled"
              label="Enabled"
              :disabled="pin(tool) !== 'approved' || busy === tool.name"
              @update:model-value="(value) => approve(tool, value, tool.auto_run)"
            />
          </td>
          <td>
            <Toggle
              :model-value="tool.auto_run"
              label="Run without chat approval"
              :disabled="pin(tool) !== 'approved' || !tool.enabled || busy === tool.name"
              @update:model-value="(value) => approve(tool, tool.enabled, value)"
            />
          </td>
          <td>
            <button
              type="button"
              class="btn btn-sm"
              :class="pin(tool) === 'approved' ? 'btn-ghost' : pin(tool) === 'changed' ? 'btn-danger' : 'btn-primary'"
              @click="openReview(tool)"
            >
              {{ pin(tool) === 'approved' ? 'View' : 'Review' }}
            </button>
          </td>
        </tr>
        <tr v-if="!server.tools.length">
          <td colspan="6" class="py-6 text-center text-xs text-faint">No tools synced yet.</td>
        </tr>
      </tbody>
    </table>

    <Modal :open="reviewing !== null" :title="reviewing?.qualified_name ?? ''" size="lg" @close="reviewing = null">
      <template v-if="reviewing">
        <div
          v-if="pin(reviewing) === 'changed'"
          class="mb-4 flex gap-2.5 rounded-lg border border-danger/30 bg-danger/5 px-3 py-2.5 text-xs text-danger"
        >
          <ShieldAlert :size="15" class="shrink-0" />
          <p>
            The server changed this tool after it was approved. A changed description or schema can carry prompt
            injection. Compare it with what you expect before approving it again.
          </p>
        </div>
        <dl class="space-y-3 text-[13px]">
          <div>
            <dt class="label">Description</dt>
            <dd class="max-h-40 overflow-auto rounded-lg border border-line bg-canvas p-2.5 text-xs leading-relaxed whitespace-pre-wrap">{{ reviewing.description || 'No description.' }}</dd>
          </div>
          <div>
            <dt class="label">Input schema</dt>
            <dd>
              <pre class="max-h-64 overflow-auto rounded-lg border border-line bg-canvas p-2.5 font-mono text-xs">{{ JSON.stringify(reviewing.input_schema, null, 2) }}</pre>
            </dd>
          </div>
          <div class="grid grid-cols-1 gap-2 font-mono text-[11px] sm:grid-cols-2">
            <div><dt class="label">Current hash</dt><dd class="break-all">{{ reviewing.definition_hash }}</dd></div>
            <div><dt class="label">Approved hash</dt><dd class="break-all text-muted">{{ reviewing.approved_hash ?? 'None' }}</dd></div>
          </div>
          <p v-if="reviewing.approved_at" class="text-xs text-faint">Last approved {{ formatDateTime(reviewing.approved_at) }}</p>
        </dl>
        <div class="mt-4 flex gap-6 border-t border-line pt-4">
          <label class="flex items-center gap-2 text-[13px]"><Toggle v-model="review.enabled" label="Enable" /> Enable</label>
          <label class="flex items-center gap-2 text-[13px]"><Toggle v-model="review.autoRun" label="Auto-run" :disabled="!review.enabled" /> Run without chat approval</label>
        </div>
      </template>
      <template #footer>
        <button type="button" class="btn btn-ghost" @click="reviewing = null">Close</button>
        <button
          v-if="reviewing"
          type="button"
          class="btn btn-primary"
          :disabled="busy !== null"
          @click="approve(reviewing, review.enabled, review.enabled && review.autoRun)"
        >
          <LoaderCircle v-if="busy" :size="14" class="animate-spin" />
          {{ pin(reviewing) === 'approved' ? 'Save' : 'Approve this definition' }}
        </button>
      </template>
    </Modal>
  </div>
</template>
