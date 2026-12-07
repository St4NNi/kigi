import { defineStore } from 'pinia'
import { ref } from 'vue'

import { errorMessage } from '../api/client'

export interface Toast {
  id: number
  kind: 'success' | 'error' | 'info'
  title: string
  detail?: string
}

export const useToastStore = defineStore('toast', () => {
  const toasts = ref<Toast[]>([])
  let nextId = 1

  function push(kind: Toast['kind'], title: string, detail?: string): void {
    const id = nextId++
    toasts.value = [...toasts.value.slice(-4), { id, kind, title, detail }]
    setTimeout(() => dismiss(id), kind === 'error' ? 8000 : 4000)
  }

  function dismiss(id: number): void {
    toasts.value = toasts.value.filter((toast) => toast.id !== id)
  }

  const success = (title: string, detail?: string) => push('success', title, detail)
  const info = (title: string, detail?: string) => push('info', title, detail)
  const error = (err: unknown, title = 'Request failed') => push('error', title, errorMessage(err))

  return { toasts, push, dismiss, success, info, error }
})
