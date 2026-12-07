<script setup lang="ts">
import { ShieldCheck, ShieldOff } from 'lucide-vue-next'
import { computed } from 'vue'

import { useAuthStore } from '../../stores/auth'
import Badge from './Badge.vue'

const auth = useAuthStore()
const active = computed(() => auth.status?.pq_tls_active ?? false)
const group = computed(() => auth.status?.pq_preferred_group || 'X25519MLKEM768')
// The server reports its configured preference, not what this connection negotiated.
const https = window.location.protocol === 'https:'
const label = computed(() => {
  if (!https) return active.value ? 'HTTP, outbound PQ-TLS preferred' : 'Plain HTTP'
  return active.value ? `PQ-TLS preferred: ${group.value}` : 'Configured: classical TLS'
})
const title = computed(() => {
  if (!https) {
    const outbound = active.value ? 'Outbound connections prefer hybrid post-quantum TLS.' : 'Post-quantum TLS is off.'
    return `This page is served without TLS. ${outbound}`
  }
  return active.value
    ? 'Kigi prefers hybrid post-quantum key exchange. A TLS proxy or an older client can still negotiate a classical group.'
    : 'Post-quantum TLS is off'
})
</script>

<template>
  <Badge
    v-if="auth.status"
    :tone="active && https ? 'pq' : 'neutral'"
    mono
    :title="title"
  >
    <component :is="active && https ? ShieldCheck : ShieldOff" :size="11" />
    {{ label }}
  </Badge>
</template>
