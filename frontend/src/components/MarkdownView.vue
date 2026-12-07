<script setup lang="ts">
import { computed } from 'vue'

import { renderMarkdown } from '../lib/markdown'

const props = defineProps<{ source: string }>()
const html = computed(() => renderMarkdown(props.source))

async function onClick(event: MouseEvent): Promise<void> {
  const button = (event.target as HTMLElement | null)?.closest<HTMLButtonElement>('button.copy-code')
  if (!button) return
  const code = button.closest('.code-block')?.querySelector('code')?.textContent ?? ''
  try {
    await navigator.clipboard.writeText(code)
    button.textContent = 'Copied'
  } catch {
    button.textContent = 'Copy failed'
  }
  setTimeout(() => (button.textContent = 'Copy'), 1500)
}
</script>

<template>
  <!-- The only v-html in the app; renderMarkdown escapes raw HTML and sanitizes the output. -->
  <!-- eslint-disable-next-line vue/no-v-html -->
  <div class="md" @click="onClick" v-html="html" />
</template>
