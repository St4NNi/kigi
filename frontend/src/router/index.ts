import { createRouter, createWebHistory } from 'vue-router'

import AppShell from '../components/AppShell.vue'
import { useAuthStore } from '../stores/auth'

declare module 'vue-router' {
  interface RouteMeta {
    /** Reachable without a session. */
    public?: boolean
    /** Requires the admin role. */
    admin?: boolean
    /** Renders without the page padding (Lite Chat). */
    fullBleed?: boolean
    title?: string
  }
}

/** Only same-origin paths; blocks `//host` and `/\host` open redirects. */
export function safeRedirect(value: unknown): string {
  if (typeof value !== 'string' || !value.startsWith('/')) return '/'
  if (value.startsWith('//') || value.startsWith('/\\')) return '/'
  return value
}

export const router = createRouter({
  history: createWebHistory(),
  routes: [
    {
      path: '/setup',
      name: 'setup',
      component: () => import('../views/SetupView.vue'),
      meta: { public: true, title: 'First-run setup' },
    },
    {
      path: '/login',
      name: 'login',
      component: () => import('../views/LoginView.vue'),
      meta: { public: true, title: 'Sign in' },
    },
    {
      path: '/',
      component: AppShell,
      children: [
        {
          path: '',
          name: 'dashboard',
          component: () => import('../views/DashboardView.vue'),
          meta: { title: 'Dashboard' },
        },
        {
          path: 'chat/:id?',
          name: 'chat',
          component: () => import('../views/ChatView.vue'),
          meta: { title: 'Lite Chat', fullBleed: true },
        },
        {
          path: 'keys',
          name: 'keys',
          component: () => import('../views/KeysView.vue'),
          meta: { title: 'API keys' },
        },
        {
          path: 'usage',
          name: 'usage',
          component: () => import('../views/UsageView.vue'),
          meta: { title: 'Usage and costs' },
        },
        { path: 'admin', redirect: { name: 'admin-backends' } },
        {
          path: 'admin/backends',
          name: 'admin-backends',
          component: () => import('../views/admin/BackendsView.vue'),
          meta: { admin: true, title: 'Backends and local AI' },
        },
        {
          path: 'admin/models',
          name: 'admin-models',
          component: () => import('../views/admin/ModelsView.vue'),
          meta: { admin: true, title: 'Models and pricing' },
        },
        {
          path: 'admin/users',
          name: 'admin-users',
          component: () => import('../views/admin/UsersView.vue'),
          meta: { admin: true, title: 'Users and quotas' },
        },
        {
          path: 'admin/mcp',
          name: 'admin-mcp',
          component: () => import('../views/admin/McpView.vue'),
          meta: { admin: true, title: 'MCP and web search' },
        },
        {
          path: 'admin/oidc',
          name: 'admin-oidc',
          component: () => import('../views/admin/OidcView.vue'),
          meta: { admin: true, title: 'OIDC and authentication' },
        },
        {
          path: 'admin/security',
          name: 'admin-security',
          component: () => import('../views/admin/SecurityView.vue'),
          meta: { admin: true, title: 'Security and post-quantum' },
        },
        {
          path: 'admin/audit',
          name: 'admin-audit',
          component: () => import('../views/admin/AuditView.vue'),
          meta: { admin: true, title: 'Audit log' },
        },
        {
          path: ':pathMatch(.*)*',
          name: 'not-found',
          component: () => import('../views/NotFoundView.vue'),
          meta: { title: 'Not found' },
        },
      ],
    },
  ],
  scrollBehavior: () => ({ top: 0 }),
})

router.beforeEach(async (to) => {
  const auth = useAuthStore()
  await auth.init()
  if (auth.initError) return to.name === 'login' ? true : { name: 'login' }

  if (auth.status?.setup_required) return to.name === 'setup' ? true : { name: 'setup' }
  if (to.name === 'setup') return { name: auth.user ? 'dashboard' : 'login' }

  if (to.meta.public) {
    return auth.user && to.name === 'login' ? safeRedirect(to.query.redirect) : true
  }
  if (!auth.user) return { name: 'login', query: { redirect: to.fullPath } }
  if (to.meta.admin && !auth.isAdmin) return { name: 'dashboard' }
  return true
})

router.afterEach((to) => {
  document.title = to.meta.title ? `${to.meta.title} · Kigi` : 'Kigi'
})
