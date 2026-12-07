<script setup lang="ts">
import { ArrowRight, CircleX, LoaderCircle, ShieldCheck } from 'lucide-vue-next'
import { computed, reactive, ref } from 'vue'
import { useRouter } from 'vue-router'

import { errorMessage } from '../api/client'
import type { Backend } from '../api/types'
import LocalProbe from '../components/admin/LocalProbe.vue'
import AuthLayout from '../components/AuthLayout.vue'
import Field from '../components/ui/Field.vue'
import { useAuthStore } from '../stores/auth'

const MIN_PASSWORD = 12

const auth = useAuthStore()
const router = useRouter()
const step = ref<1 | 2>(1)
const busy = ref(false)
const error = ref<string | null>(null)
const added = ref<Backend[]>([])
const form = reactive({ token: '', login: 'admin', displayName: 'Administrator', email: '', password: '', confirm: '' })

const problem = computed(() => {
  if (form.password && form.password.length < MIN_PASSWORD) return `Use at least ${MIN_PASSWORD} characters.`
  if (form.confirm && form.password !== form.confirm) return 'The passwords do not match.'
  return null
})
const ready = computed(
  () => form.token.trim() && form.login.trim() && form.password && form.password === form.confirm && !problem.value,
)

async function createAdmin(): Promise<void> {
  busy.value = true
  error.value = null
  try {
    await auth.setup({
      setup_token: form.token.trim(),
      login: form.login.trim(),
      display_name: form.displayName.trim() || form.login.trim(),
      email: form.email.trim() || undefined,
      password: form.password,
    })
    form.password = ''
    form.confirm = ''
    form.token = ''
    step.value = 2
  } catch (err) {
    error.value = errorMessage(err)
  } finally {
    busy.value = false
  }
}

async function finish(): Promise<void> {
  auth.finishSetup()
  await router.replace({ name: 'dashboard' })
}
</script>

<template>
  <AuthLayout subtitle="First-run setup" :wide="step === 2">
    <ol class="mb-4 flex items-center justify-center gap-2 text-xs">
      <li :class="step === 1 ? 'font-medium text-fg' : 'text-faint'">1. Create the administrator</li>
      <li class="text-faint">/</li>
      <li :class="step === 2 ? 'font-medium text-fg' : 'text-faint'">2. Connect local AI</li>
    </ol>

    <form v-if="step === 1" class="card space-y-3.5 p-5" @submit.prevent="createAdmin">
      <Field label="Setup token" hint="Printed once on the server's standard error when Kigi first starts." for="token">
        <input id="token" v-model="form.token" class="input font-mono" autocomplete="off" spellcheck="false" required autofocus />
      </Field>
      <div class="grid grid-cols-2 gap-3">
        <Field label="Username" for="admin-login">
          <input id="admin-login" v-model="form.login" class="input" autocomplete="username" required />
        </Field>
        <Field label="Display name" for="admin-name">
          <input id="admin-name" v-model="form.displayName" class="input" />
        </Field>
      </div>
      <Field label="Email (optional)" for="admin-email">
        <input id="admin-email" v-model="form.email" class="input" type="email" autocomplete="email" />
      </Field>
      <div class="grid grid-cols-2 gap-3">
        <Field label="Password" for="admin-password">
          <input id="admin-password" v-model="form.password" class="input" type="password" autocomplete="new-password" required />
        </Field>
        <Field label="Repeat password" for="admin-confirm">
          <input id="admin-confirm" v-model="form.confirm" class="input" type="password" autocomplete="new-password" required />
        </Field>
      </div>
      <p v-if="problem" class="text-xs text-warn">{{ problem }}</p>
      <p v-if="error" role="alert" class="flex items-start gap-2 text-xs text-danger">
        <CircleX :size="14" class="mt-px shrink-0" /> {{ error }}
      </p>
      <button type="submit" class="btn btn-primary h-9 w-full" :disabled="busy || !ready">
        <component :is="busy ? LoaderCircle : ShieldCheck" :size="15" :class="busy ? 'animate-spin' : ''" />
        Create administrator
      </button>
    </form>

    <div v-else class="space-y-4">
      <div class="card flex items-center gap-3 p-4">
        <ShieldCheck :size="18" class="text-accent" />
        <p class="text-[13px]">
          Signed in as <span class="font-medium">{{ auth.user?.login }}</span>. Add the local model servers Kigi should
          route to, or skip this step and configure backends later.
        </p>
      </div>
      <LocalProbe :taken-names="added.map((backend) => backend.name)" @added="(backend) => added.push(backend)" />
      <div class="flex justify-end">
        <button type="button" class="btn btn-primary" @click="finish">
          {{ added.length ? 'Open the dashboard' : 'Skip for now' }} <ArrowRight :size="14" />
        </button>
      </div>
    </div>
  </AuthLayout>
</template>
