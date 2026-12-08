<script setup lang="ts">
import { X } from 'lucide-vue-next'
import { nextTick, onBeforeUnmount, ref, watch } from 'vue'

const props = withDefaults(
  defineProps<{ open: boolean; title: string; description?: string; size?: 'sm' | 'md' | 'lg' | 'xl' }>(),
  { size: 'md', description: undefined },
)
const emit = defineEmits<{ close: [] }>()

const panel = ref<HTMLElement | null>(null)
const widths = { sm: 'max-w-md', md: 'max-w-lg', lg: 'max-w-2xl', xl: 'max-w-4xl' }

function onKey(event: KeyboardEvent): void {
  if (event.key === 'Escape') emit('close')
}

watch(
  () => props.open,
  async (open) => {
    if (open) {
      document.addEventListener('keydown', onKey)
      await nextTick()
      panel.value?.querySelector<HTMLElement>('[autofocus], input:not([type=hidden]), select, textarea')?.focus()
    } else {
      document.removeEventListener('keydown', onKey)
    }
  },
  { immediate: true },
)
onBeforeUnmount(() => document.removeEventListener('keydown', onKey))
</script>

<template>
  <Teleport to="body">
    <Transition
      enter-active-class="transition duration-150 ease-out"
      enter-from-class="opacity-0"
      leave-active-class="transition duration-100 ease-in"
      leave-to-class="opacity-0"
    >
      <div
        v-if="open"
        class="fixed inset-0 z-50 flex items-start justify-center bg-black/60 p-3 backdrop-blur-[2px] sm:items-center sm:p-6"
        @mousedown.self="emit('close')"
      >
        <div
          ref="panel"
          role="dialog"
          aria-modal="true"
          :aria-label="title"
          class="card flex max-h-[calc(100dvh-1.5rem)] w-full min-w-0 flex-col shadow-(--shadow-lg) sm:max-h-[90dvh]"
          :class="widths[size]"
        >
          <div class="flex shrink-0 items-start justify-between gap-4 border-b border-line px-5 py-4">
            <div class="min-w-0">
              <h2 class="text-[15px] font-semibold tracking-tight [overflow-wrap:anywhere]">{{ title }}</h2>
              <p v-if="description" class="mt-0.5 text-[13px] text-muted [overflow-wrap:anywhere]">{{ description }}</p>
            </div>
            <button type="button" class="btn btn-ghost btn-icon -mr-2 -mt-1" aria-label="Close" @click="emit('close')">
              <X :size="16" />
            </button>
          </div>
          <div class="min-h-0 flex-1 overflow-y-auto px-5 py-4">
            <slot />
          </div>
          <div v-if="$slots.footer" class="flex shrink-0 flex-wrap items-center justify-end gap-2 border-t border-line px-5 py-3">
            <slot name="footer" />
          </div>
        </div>
      </div>
    </Transition>
  </Teleport>
</template>
