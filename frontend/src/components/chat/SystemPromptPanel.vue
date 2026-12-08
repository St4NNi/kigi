<script setup lang="ts">
import { ScrollText, X } from 'lucide-vue-next'

/** Inline editor for the conversation's system prompt, opened from the composer. */
const prompt = defineModel<string>({ required: true })
defineProps<{ saved: boolean }>()
const emit = defineEmits<{ commit: []; close: [] }>()

const presets = [
  { label: 'Concise', text: 'Answer concisely. Prefer short paragraphs and lists, and skip filler.' },
  {
    label: 'Code assistant',
    text: 'You are a careful senior software engineer. Give working code with short explanations and point out edge cases.',
  },
  { label: 'JSON only', text: 'Reply with valid JSON only. Do not add prose or code fences.' },
]

function apply(text: string): void {
  prompt.value = text
  emit('commit')
}

function save(): void {
  emit('commit')
  emit('close')
}
</script>

<template>
  <section class="card mb-2 overflow-hidden shadow-(--shadow-lg)" aria-label="System prompt">
    <div class="flex items-center gap-2 border-b border-line py-1.5 pr-1.5 pl-3.5">
      <ScrollText :size="14" class="shrink-0 text-accent" />
      <p class="card-title">System prompt</p>
      <p class="min-w-0 flex-1 truncate text-[11px] text-faint">
        {{ saved ? 'Saved with this conversation' : 'Used when you send the first message' }}
      </p>
      <button type="button" class="btn btn-ghost btn-icon h-7 w-7" aria-label="Close system prompt" @click="emit('close')">
        <X :size="14" />
      </button>
    </div>
    <div class="space-y-2.5 p-3">
      <textarea
        v-model="prompt"
        rows="4"
        class="input max-h-[32dvh] min-h-24 resize-y"
        placeholder="Instructions the model follows in this conversation, for example: You are a helpful assistant."
        aria-label="System prompt"
        @blur="emit('commit')"
      />
      <div class="flex flex-wrap items-center gap-1.5">
        <button v-for="preset in presets" :key="preset.label" type="button" class="chip" :title="preset.text" @click="apply(preset.text)">
          {{ preset.label }}
        </button>
        <button type="button" class="chip" :disabled="!prompt" @click="apply('')">Clear</button>
        <span class="num ml-auto text-[11px] text-faint">{{ prompt.length.toLocaleString() }} characters</span>
      </div>
    </div>
    <div class="flex justify-end border-t border-line px-3 py-2">
      <button type="button" class="btn btn-primary btn-sm" @click="save">Save</button>
    </div>
  </section>
</template>
