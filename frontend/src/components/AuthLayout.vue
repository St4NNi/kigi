<script setup lang="ts">
import { Moon, Sun } from 'lucide-vue-next'

import { useThemeStore } from '../stores/theme'
import KigiLogo from './ui/KigiLogo.vue'

withDefaults(defineProps<{ subtitle: string; wide?: boolean }>(), { wide: false })
const theme = useThemeStore()
</script>

<template>
  <div
    class="relative flex min-h-dvh flex-col items-center justify-center bg-[radial-gradient(ellipse_80%_50%_at_50%_0%,color-mix(in_oklab,var(--accent)_10%,transparent),transparent)] px-4 py-12"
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
        <KigiLogo :size="44" />
        <h1 class="mt-4 text-xl font-semibold tracking-tight">Kigi</h1>
        <p class="mt-1 text-[13px] text-muted">{{ subtitle }}</p>
      </div>
      <slot />
    </div>
  </div>
</template>
