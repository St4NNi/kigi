<script setup lang="ts">
import { CircleCheck, CircleX, Info, X } from 'lucide-vue-next'

import { useToastStore } from '../../stores/toast'

const toast = useToastStore()
const icons = { success: CircleCheck, error: CircleX, info: Info }
const tones = { success: 'text-accent', error: 'text-danger', info: 'text-info' }
</script>

<template>
  <div class="pointer-events-none fixed right-4 bottom-4 z-[60] flex w-[min(380px,calc(100vw-2rem))] flex-col gap-2">
    <TransitionGroup
      enter-active-class="transition duration-200 ease-out"
      enter-from-class="translate-y-2 opacity-0"
      leave-active-class="transition duration-150 ease-in"
      leave-to-class="opacity-0"
    >
      <div
        v-for="item in toast.toasts"
        :key="item.id"
        role="status"
        class="card pointer-events-auto flex items-start gap-3 px-3.5 py-3 shadow-xl shadow-black/30"
      >
        <component :is="icons[item.kind]" :size="16" class="mt-0.5 shrink-0" :class="tones[item.kind]" />
        <div class="min-w-0 flex-1">
          <p class="text-[13px] font-medium">{{ item.title }}</p>
          <p v-if="item.detail" class="mt-0.5 text-xs break-words text-muted">{{ item.detail }}</p>
        </div>
        <button type="button" class="text-faint hover:text-fg" aria-label="Dismiss" @click="toast.dismiss(item.id)">
          <X :size="14" />
        </button>
      </div>
    </TransitionGroup>
  </div>
</template>
