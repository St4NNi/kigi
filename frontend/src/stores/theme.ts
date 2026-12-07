import { defineStore } from 'pinia'
import { ref, watchEffect } from 'vue'

export type ThemeMode = 'dark' | 'light'

const STORAGE_KEY = 'kigi.theme'

function stored(): ThemeMode {
  try {
    return localStorage.getItem(STORAGE_KEY) === 'light' ? 'light' : 'dark'
  } catch {
    return 'dark'
  }
}

/** Dark first; the choice (never anything sensitive) lives in localStorage. */
export const useThemeStore = defineStore('theme', () => {
  const mode = ref<ThemeMode>(stored())

  watchEffect(() => {
    document.documentElement.classList.toggle('dark', mode.value === 'dark')
    try {
      localStorage.setItem(STORAGE_KEY, mode.value)
    } catch {
      // Storage can be unavailable (private windows); the toggle still works.
    }
  })

  function toggle(): void {
    mode.value = mode.value === 'dark' ? 'light' : 'dark'
  }

  return { mode, toggle }
})
