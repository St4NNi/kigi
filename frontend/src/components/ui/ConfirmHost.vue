<script setup lang="ts">
import { TriangleAlert } from 'lucide-vue-next'
import { computed } from 'vue'

import { useConfirmStore } from '../../stores/confirm'
import Modal from './Modal.vue'

const confirm = useConfirmStore()
const request = computed(() => confirm.current)
</script>

<template>
  <Modal :open="request !== null" :title="request?.title ?? ''" size="sm" @close="confirm.settle(false)">
    <div class="flex gap-3">
      <div
        v-if="request?.danger"
        class="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-danger/10 text-danger"
      >
        <TriangleAlert :size="16" />
      </div>
      <p class="text-[13px] leading-relaxed text-muted">{{ request?.message }}</p>
    </div>
    <template #footer>
      <button type="button" class="btn btn-ghost" @click="confirm.settle(false)">Cancel</button>
      <button
        type="button"
        class="btn"
        :class="request?.danger ? 'btn-danger' : 'btn-primary'"
        autofocus
        @click="confirm.settle(true)"
      >
        {{ request?.confirmLabel ?? 'Confirm' }}
      </button>
    </template>
  </Modal>
</template>
