<script setup lang="ts">
import { Moon, Sun, TreePine } from 'lucide-vue-next'

import { useThemeStore } from '../stores/theme'
import PqBadge from './ui/PqBadge.vue'

withDefaults(defineProps<{ subtitle: string; wide?: boolean }>(), { wide: false })
const theme = useThemeStore()
</script>

<template>
  <div
    class="relative flex min-h-dvh flex-col items-center justify-center bg-[radial-gradient(ellipse_at_top,color-mix(in_oklab,var(--accent)_12%,transparent),transparent_60%)] px-4 py-12"
  >
    <button
      type="button"
      class="btn btn-ghost btn-icon absolute top-4 right-4"
      :aria-label="theme.mode === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'"
      @click="theme.toggle()"
    >
      <component :is="theme.mode === 'dark' ? Sun : Moon" :size="16" />
    </button>
    <div class="w-full" :class="wide ? 'max-w-2xl' : 'max-w-sm'">
      <div class="mb-6 flex flex-col items-center text-center">
        <div class="flex h-11 w-11 items-center justify-center rounded-xl bg-accent/15 text-accent ring-1 ring-accent/30">
          <TreePine :size="22" />
        </div>
        <h1 class="mt-4 text-xl font-semibold tracking-tight">Kigi</h1>
        <p class="mt-1 text-[13px] text-muted">{{ subtitle }}</p>
        <div class="mt-3"><PqBadge /></div>
      </div>
      <slot />
    </div>
  </div>
</template>
