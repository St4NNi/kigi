<script setup lang="ts">
import { Globe, Lock, Network } from 'lucide-vue-next'

import type { NetworkScope } from '../../api/types'
import Badge from './Badge.vue'

defineProps<{ scope: NetworkScope }>()

const look = {
  loopback: { tone: 'accent', icon: Lock },
  private: { tone: 'info', icon: Network },
  public: { tone: 'cloud', icon: Globe },
} as const
</script>

<template>
  <Badge :tone="look[scope].tone" :title="`Network scope: ${scope}`">
    <component :is="look[scope].icon" :size="11" />
    {{ scope }}
  </Badge>
</template>
