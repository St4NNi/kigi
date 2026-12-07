<script setup lang="ts">
import { ShieldCheck, ShieldOff } from 'lucide-vue-next'
import { computed } from 'vue'

import { useAuthStore } from '../../stores/auth'
import Badge from './Badge.vue'

const auth = useAuthStore()
const active = computed(() => auth.status?.pq_tls_active ?? false)
const group = computed(() => auth.status?.pq_preferred_group || 'X25519MLKEM768')
</script>

<template>
  <Badge
    v-if="auth.status"
    :tone="active ? 'pq' : 'neutral'"
    mono
    :title="active ? 'Hybrid post-quantum TLS key exchange is preferred' : 'Post-quantum TLS is off'"
  >
    <component :is="active ? ShieldCheck : ShieldOff" :size="11" />
    {{ active ? `PQ-TLS ${group}` : 'Classical TLS' }}
  </Badge>
</template>
