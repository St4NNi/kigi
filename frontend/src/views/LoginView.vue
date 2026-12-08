<script setup lang="ts">
import { CircleX, KeyRound, LoaderCircle, LogIn, RefreshCw } from 'lucide-vue-next'
import { computed, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'

import { errorMessage } from '../api/client'
import AuthLayout from '../components/AuthLayout.vue'
import { safeRedirect } from '../router'
import { useAuthStore } from '../stores/auth'

const auth = useAuthStore()
const route = useRoute()
const router = useRouter()

const login = ref('')
const password = ref('')
const busy = ref(false)
const error = ref<string | null>(null)

const redirect = computed(() => safeRedirect(route.query.redirect))
const mode = computed(() => auth.status?.local_login ?? 'enabled')
const oidcHref = computed(() => `/auth/oidc/login?return_to=${encodeURIComponent(redirect.value)}`)

async function submit(): Promise<void> {
  busy.value = true
  error.value = null
  try {
    await auth.login(login.value.trim(), password.value)
    password.value = ''
    await router.replace(redirect.value)
  } catch (err) {
    error.value = errorMessage(err)
  } finally {
    busy.value = false
  }
}

async function retry(): Promise<void> {
  await auth.init()
  if (!auth.initError) await router.replace(auth.status?.setup_required ? { name: 'setup' } : redirect.value)
}
</script>

<template>
  <AuthLayout subtitle="Sign in to your LLM and MCP gateway">
    <div v-if="auth.initError" class="card p-5">
      <div class="flex gap-3">
        <CircleX :size="18" class="mt-0.5 shrink-0 text-danger" />
        <div>
          <p class="text-[13px] font-medium">Kigi is not reachable</p>
          <p class="mt-1 text-xs text-muted">{{ auth.initError }}</p>
        </div>
      </div>
      <button type="button" class="btn mt-4 w-full" @click="retry"><RefreshCw :size="14" /> Try again</button>
    </div>

    <div v-else class="card p-5">
      <a v-if="auth.status?.oidc_enabled" :href="oidcHref" class="btn btn-primary h-auto min-h-9 w-full py-2 text-center whitespace-normal">
        <KeyRound :size="15" /> Sign in with {{ auth.status.oidc_display_name }}
      </a>

      <div v-if="auth.status?.oidc_enabled && mode !== 'disabled'" class="my-4 flex items-center gap-3 text-[11px] text-faint">
        <span class="h-px flex-1 bg-line" /> or with a local account <span class="h-px flex-1 bg-line" />
      </div>

      <form v-if="mode !== 'disabled'" class="space-y-3.5" @submit.prevent="submit">
        <p v-if="mode === 'admin_only'" class="rounded-lg border border-line bg-raised px-3 py-2 text-xs text-muted">
          Local sign-in is limited to administrators.
        </p>
        <div>
          <label class="label" for="login">Username or email</label>
          <input id="login" v-model="login" class="input" autocomplete="username" required autofocus />
        </div>
        <div>
          <label class="label" for="password">Password</label>
          <input id="password" v-model="password" class="input" type="password" autocomplete="current-password" required />
        </div>
        <p v-if="error" role="alert" class="flex items-start gap-2 text-xs text-danger">
          <CircleX :size="14" class="mt-px shrink-0" /> {{ error }}
        </p>
        <button type="submit" class="btn btn-primary h-9 w-full" :disabled="busy || !login || !password">
          <component :is="busy ? LoaderCircle : LogIn" :size="15" :class="busy ? 'animate-spin' : ''" />
          Sign in
        </button>
      </form>

      <p v-if="mode === 'disabled' && !auth.status?.oidc_enabled" class="text-center text-xs text-muted">
        No sign-in method is enabled. Ask an administrator to check the Kigi configuration.
      </p>
    </div>
  </AuthLayout>
</template>
