<script setup lang="ts">
import { Check, ShieldAlert, X } from 'lucide-vue-next'

import type { UiToolCall } from '../../lib/chat'
import { prettyJson } from '../../lib/format'

defineProps<{ calls: UiToolCall[]; busy: boolean }>()
const emit = defineEmits<{ decide: [approved: boolean] }>()
</script>

<template>
  <div class="rounded-lg border border-warn/40 bg-warn/5 p-3">
    <div class="flex items-start gap-2.5">
      <ShieldAlert :size="16" class="mt-0.5 shrink-0 text-warn" />
      <div class="min-w-0 flex-1">
        <p class="text-[13px] font-medium">The model wants to run {{ calls.length === 1 ? 'a tool' : `${calls.length} tools` }}</p>
        <p class="mt-0.5 text-xs text-muted">Check the tool and its arguments before you allow it to run.</p>
      </div>
    </div>
    <ul class="mt-3 space-y-2">
      <li v-for="call in calls" :key="call.id" class="rounded-md border border-line bg-surface">
        <p class="border-b border-line px-2.5 py-1.5 font-mono text-xs">{{ call.name }}</p>
        <pre class="max-h-48 overflow-auto p-2.5 font-mono text-xs whitespace-pre-wrap break-all">{{ prettyJson(call.arguments || '{}') }}</pre>
      </li>
    </ul>
    <div class="mt-3 flex justify-end gap-2">
      <button type="button" class="btn btn-sm" :disabled="busy" @click="emit('decide', false)"><X :size="13" /> Deny</button>
      <button type="button" class="btn btn-sm btn-primary" :disabled="busy" @click="emit('decide', true)">
        <Check :size="13" /> Approve and run
      </button>
    </div>
  </div>
</template>
