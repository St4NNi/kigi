<script setup lang="ts">
import { LoaderCircle } from 'lucide-vue-next'
import { reactive, ref, watch } from 'vue'

import { api, seg } from '../../api/client'
import type { AdminUser, Policy, Role, UserStatus } from '../../api/types'
import { useToastStore } from '../../stores/toast'
import Field from '../ui/Field.vue'
import Modal from '../ui/Modal.vue'

const props = defineProps<{ open: boolean; user: AdminUser | null; policies: Policy[] }>()
const emit = defineEmits<{ close: []; saved: [user: AdminUser] }>()
const toast = useToastStore()

const busy = ref(false)
const form = reactive({
  login: '',
  displayName: '',
  email: '',
  password: '',
  role: 'user' as Role,
  status: 'active' as UserStatus,
  policyId: '',
})

watch(
  () => props.open,
  (open) => {
    if (!open) return
    const user = props.user
    Object.assign(form, {
      login: user?.login ?? '',
      displayName: user?.display_name ?? '',
      email: user?.email ?? '',
      password: '',
      role: user?.role ?? 'user',
      status: user?.status ?? 'active',
      policyId: user?.policy_id ?? '',
    })
  },
)

async function submit(): Promise<void> {
  busy.value = true
  const common = {
    display_name: form.displayName.trim() || form.login.trim(),
    email: form.email.trim() || null,
    role: form.role,
    policy_id: form.policyId || null,
  }
  try {
    const result = props.user
      ? await api.patch<{ user: AdminUser }>(`/api/admin/users/${seg(props.user.id)}`, { ...common, status: form.status })
      : await api.post<{ user: AdminUser }>('/api/admin/users', { ...common, login: form.login.trim(), password: form.password })
    emit('saved', result.user)
  } catch (err) {
    toast.error(err, 'Could not save the user')
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <Modal :open="open" :title="user ? `Edit ${user.login}` : 'Add user'" @close="emit('close')">
    <form id="user-form" class="space-y-3.5" @submit.prevent="submit">
      <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <Field label="Username" for="user-login">
          <input id="user-login" v-model="form.login" class="input" :disabled="user !== null" required autocomplete="off" />
        </Field>
        <Field label="Display name" for="user-name">
          <input id="user-name" v-model="form.displayName" class="input" />
        </Field>
      </div>
      <Field label="Email" for="user-email">
        <input id="user-email" v-model="form.email" class="input" type="email" placeholder="Optional" />
      </Field>
      <Field v-if="!user" label="Initial password" for="user-password" hint="Share it securely; the user can change it later.">
        <input id="user-password" v-model="form.password" class="input" type="password" autocomplete="new-password" required />
      </Field>
      <div class="grid grid-cols-1 gap-3" :class="user ? 'sm:grid-cols-3' : 'sm:grid-cols-2'">
        <Field label="Role" for="user-role">
          <select id="user-role" v-model="form.role" class="input">
            <option value="user">User</option>
            <option value="admin">Admin</option>
          </select>
        </Field>
        <Field v-if="user" label="Status" for="user-status">
          <select id="user-status" v-model="form.status" class="input">
            <option value="active">Active</option>
            <option value="disabled">Disabled</option>
          </select>
        </Field>
        <Field label="Policy" for="user-policy">
          <select id="user-policy" v-model="form.policyId" class="input">
            <option value="">Default policy</option>
            <option v-for="policy in policies" :key="policy.id" :value="policy.id">{{ policy.name }}</option>
          </select>
        </Field>
      </div>
    </form>
    <template #footer>
      <button type="button" class="btn btn-ghost" @click="emit('close')">Cancel</button>
      <button type="submit" form="user-form" class="btn btn-primary" :disabled="busy || !form.login.trim() || (!user && !form.password)">
        <LoaderCircle v-if="busy" :size="14" class="animate-spin" /> {{ user ? 'Save changes' : 'Add user' }}
      </button>
    </template>
  </Modal>
</template>
