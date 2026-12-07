<script setup lang="ts">
import {
  Boxes,
  ChartColumn,
  Fingerprint,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  MessagesSquare,
  Moon,
  Plug,
  ScrollText,
  Server,
  ShieldCheck,
  Sun,
  TreePine,
  Users,
  X,
} from 'lucide-vue-next'
import { computed, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'

import { useAuthStore } from '../stores/auth'
import { useThemeStore } from '../stores/theme'
import { useToastStore } from '../stores/toast'
import PqBadge from './ui/PqBadge.vue'

const auth = useAuthStore()
const theme = useThemeStore()
const toast = useToastStore()
const route = useRoute()
const router = useRouter()
const open = ref(false)

const workspace = [
  { to: { name: 'dashboard' }, label: 'Dashboard', icon: LayoutDashboard, exact: true },
  { to: { name: 'chat' }, label: 'Lite Chat', icon: MessagesSquare },
  { to: { name: 'keys' }, label: 'API keys', icon: KeyRound },
  { to: { name: 'usage' }, label: 'Usage and costs', icon: ChartColumn },
]
const admin = [
  { to: { name: 'admin-backends' }, label: 'Backends and local AI', icon: Server },
  { to: { name: 'admin-models' }, label: 'Models and pricing', icon: Boxes },
  { to: { name: 'admin-users' }, label: 'Users and quotas', icon: Users },
  { to: { name: 'admin-mcp' }, label: 'MCP and web search', icon: Plug },
  { to: { name: 'admin-oidc' }, label: 'OIDC and auth', icon: Fingerprint },
  { to: { name: 'admin-security' }, label: 'Security and PQC', icon: ShieldCheck },
  { to: { name: 'admin-audit' }, label: 'Audit log', icon: ScrollText },
]
// The dashboard sits on the parent path, so only an exact match marks it active.
const isCurrent = (item: { label: string; exact?: boolean }, active: boolean, exact: boolean) => (item.exact ? exact : active)
const sections = computed(() =>
  auth.isAdmin
    ? [
        { title: 'Workspace', items: workspace },
        { title: 'Admin', items: admin },
      ]
    : [{ title: 'Workspace', items: workspace }],
)
const initials = computed(() =>
  (auth.user?.display_name || auth.user?.login || '?')
    .split(/\s+/)
    .map((part) => part[0])
    .join('')
    .slice(0, 2)
    .toUpperCase(),
)

watch(
  () => route.fullPath,
  () => (open.value = false),
)

async function logout(): Promise<void> {
  try {
    await auth.logout()
  } catch (err) {
    toast.error(err, 'Sign out failed')
  }
  await router.replace({ name: 'login' })
}
</script>

<template>
  <div class="min-h-dvh">
    <div v-if="open" class="fixed inset-0 z-30 bg-black/50 md:hidden" @click="open = false" />
    <aside
      class="fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-line bg-surface transition-transform md:w-60 md:translate-x-0"
      :class="open ? 'translate-x-0' : '-translate-x-full'"
    >
      <div class="flex h-14 items-center gap-2.5 border-b border-line px-4">
        <div class="flex h-7 w-7 items-center justify-center rounded-lg bg-accent/15 text-accent ring-1 ring-accent/30">
          <TreePine :size="16" />
        </div>
        <div class="leading-tight">
          <p class="text-[14px] font-semibold tracking-tight">Kigi</p>
          <p class="text-[11px] text-faint">LLM and MCP gateway</p>
        </div>
        <button type="button" class="btn btn-ghost btn-icon ml-auto md:hidden" aria-label="Close menu" @click="open = false">
          <X :size="16" />
        </button>
      </div>

      <nav class="flex-1 space-y-5 overflow-y-auto px-2 py-4">
        <div v-for="section in sections" :key="section.title">
          <p class="section-label mb-1.5">{{ section.title }}</p>
          <RouterLink v-for="item in section.items" :key="item.label" v-slot="{ href, navigate, isActive, isExactActive }" :to="item.to" custom>
            <a
              :href="href"
              class="group relative flex h-8 items-center gap-2.5 rounded-lg px-3 text-[13px] transition-colors"
              :class="isCurrent(item, isActive, isExactActive) ? 'bg-raised font-medium text-fg' : 'text-muted hover:bg-raised/60 hover:text-fg'"
              :aria-current="isCurrent(item, isActive, isExactActive) ? 'page' : undefined"
              @click="navigate"
            >
              <span v-if="isCurrent(item, isActive, isExactActive)" class="absolute top-1.5 bottom-1.5 left-0 w-0.5 rounded-full bg-accent" />
              <component :is="item.icon" :size="15" :class="isCurrent(item, isActive, isExactActive) ? 'text-accent' : 'text-faint group-hover:text-muted'" />
              {{ item.label }}
            </a>
          </RouterLink>
        </div>
      </nav>

      <div class="space-y-3 border-t border-line p-3">
        <PqBadge />
        <div class="flex items-center gap-2.5">
          <div
            class="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-raised font-mono text-[11px] font-semibold text-muted ring-1 ring-line"
          >
            {{ initials }}
          </div>
          <div class="min-w-0 flex-1 leading-tight">
            <p class="truncate text-[13px] font-medium">{{ auth.user?.display_name || auth.user?.login }}</p>
            <p class="truncate text-[11px] text-faint">{{ auth.user?.login }} · {{ auth.user?.role }}</p>
          </div>
          <button
            type="button"
            class="btn btn-ghost btn-icon"
            :aria-label="theme.mode === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'"
            :title="theme.mode === 'dark' ? 'Light mode' : 'Dark mode'"
            @click="theme.toggle()"
          >
            <component :is="theme.mode === 'dark' ? Sun : Moon" :size="15" />
          </button>
          <button type="button" class="btn btn-ghost btn-icon" aria-label="Sign out" title="Sign out" @click="logout">
            <LogOut :size="15" />
          </button>
        </div>
      </div>
    </aside>

    <div class="flex min-h-dvh flex-col md:pl-60">
      <header class="sticky top-0 z-20 flex h-14 items-center gap-3 border-b border-line bg-surface/90 px-4 backdrop-blur md:hidden">
        <button type="button" class="btn btn-ghost btn-icon" aria-label="Open menu" @click="open = true">
          <Menu :size="18" />
        </button>
        <TreePine :size="16" class="text-accent" />
        <span class="font-semibold">Kigi</span>
      </header>
      <main v-if="route.meta.fullBleed" class="flex min-h-0 flex-1 flex-col">
        <RouterView />
      </main>
      <main v-else class="mx-auto w-full max-w-7xl flex-1 px-4 py-6 md:px-8 md:py-8">
        <RouterView />
      </main>
    </div>
  </div>
</template>
