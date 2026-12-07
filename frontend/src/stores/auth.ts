import { defineStore } from 'pinia'
import { computed, ref } from 'vue'

import { ApiError, api, errorMessage, request } from '../api/client'
import type { AuthStatus, MeResponse, SessionResponse, SetupRequest } from '../api/types'

export const useAuthStore = defineStore('auth', () => {
  const status = ref<AuthStatus | null>(null)
  const me = ref<MeResponse | null>(null)
  /** Kept in memory only; the session cookie is HttpOnly. */
  const csrfToken = ref<string | null>(null)
  const initError = ref<string | null>(null)
  let initPromise: Promise<void> | null = null

  const user = computed(() => me.value?.user ?? null)
  const policy = computed(() => me.value?.policy ?? null)
  const isAdmin = computed(() => user.value?.role === 'admin')

  async function loadStatus(): Promise<void> {
    status.value = await api.get<AuthStatus>('/auth/status')
  }

  /** Loads the session user; false when there is no valid session. */
  async function loadMe(): Promise<boolean> {
    try {
      const response = await request<MeResponse>('GET', '/api/portal/me', { quiet401: true })
      me.value = response
      csrfToken.value = response.csrf_token
      return true
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
        clear()
        return false
      }
      throw err
    }
  }

  /** Runs once per page load; errors are kept for the login page. */
  function init(): Promise<void> {
    initPromise ??= (async () => {
      try {
        initError.value = null
        await loadStatus()
        if (!status.value?.setup_required) await loadMe()
      } catch (err) {
        initError.value = errorMessage(err)
        initPromise = null
      }
    })()
    return initPromise
  }

  async function login(login: string, password: string): Promise<void> {
    const response = await api.post<SessionResponse>('/auth/login', { login, password })
    csrfToken.value = response.csrf_token
    await loadMe()
  }

  /** Creates the first admin; `finishSetup` ends the wizard afterwards. */
  async function setup(body: SetupRequest): Promise<void> {
    const response = await api.post<SessionResponse>('/auth/setup', body)
    csrfToken.value = response.csrf_token
    await loadMe()
  }

  function finishSetup(): void {
    if (status.value) status.value = { ...status.value, setup_required: false }
  }

  async function logout(): Promise<void> {
    try {
      await api.post('/auth/logout')
    } finally {
      clear()
    }
  }

  function clear(): void {
    me.value = null
    csrfToken.value = null
  }

  return {
    status,
    me,
    csrfToken,
    initError,
    user,
    policy,
    isAdmin,
    init,
    loadStatus,
    loadMe,
    login,
    setup,
    finishSetup,
    logout,
    clear,
  }
})
