<script setup lang="ts">
import { Check, Copy } from 'lucide-vue-next'
import { ref } from 'vue'

import { useToastStore } from '../../stores/toast'

const props = withDefaults(defineProps<{ text: string; label?: string }>(), { label: 'Copy' })
const copied = ref(false)
const toast = useToastStore()

async function copy(): Promise<void> {
  try {
    await navigator.clipboard.writeText(props.text)
    copied.value = true
    setTimeout(() => (copied.value = false), 1500)
  } catch (err) {
    toast.error(err, 'Could not copy to the clipboard')
  }
}
</script>

<template>
  <button type="button" class="btn btn-sm" :aria-label="label" @click="copy">
    <component :is="copied ? Check : Copy" :size="13" :class="copied ? 'text-accent' : ''" />
    {{ copied ? 'Copied' : label }}
  </button>
</template>
