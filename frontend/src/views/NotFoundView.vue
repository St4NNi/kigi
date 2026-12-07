<script setup lang="ts">
import { Compass } from 'lucide-vue-next'

import EmptyState from '../components/ui/EmptyState.vue'
</script>

<template>
  <EmptyState :icon="Compass" title="Page not found" text="This address does not match any page in the Kigi console.">
    <RouterLink :to="{ name: 'dashboard' }" class="btn">Back to the dashboard</RouterLink>
  </EmptyState>
</template>
