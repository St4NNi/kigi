import { defineStore } from 'pinia'
import { shallowRef } from 'vue'

export interface ConfirmRequest {
  title: string
  message: string
  confirmLabel?: string
  danger?: boolean
}

interface Pending extends ConfirmRequest {
  resolve: (confirmed: boolean) => void
}

/** One confirmation dialog at a time; `ask` resolves with the choice. */
export const useConfirmStore = defineStore('confirm', () => {
  const current = shallowRef<Pending | null>(null)

  function ask(request: ConfirmRequest): Promise<boolean> {
    current.value?.resolve(false)
    return new Promise((resolve) => {
      current.value = { ...request, resolve }
    })
  }

  function settle(confirmed: boolean): void {
    current.value?.resolve(confirmed)
    current.value = null
  }

  return { current, ask, settle }
})
