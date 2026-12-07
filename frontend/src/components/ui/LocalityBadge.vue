<script setup lang="ts">
import { Cloud, HardDrive } from 'lucide-vue-next'

import Badge from './Badge.vue'

defineProps<{ local: boolean }>()
</script>

<template>
  <Badge :tone="local ? 'accent' : 'cloud'">
    <component :is="local ? HardDrive : Cloud" :size="11" />
    {{ local ? 'Local' : 'Cloud' }}
  </Badge>
</template>
