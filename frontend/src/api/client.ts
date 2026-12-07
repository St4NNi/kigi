// The only place that talks HTTP to Kigi. Same-origin cookies, the CSRF
// header on every mutation, and one 401 handler for the whole app.

import { router } from '../router'
import { useAuthStore } from '../stores/auth'
import type { ErrorBody } from './types'

const MUTATING = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly scope?: string,
    readonly period?: string,
  ) {
    super(message)
    this.name = 'ApiError'
  }
}

export type Query = Record<string, string | number | boolean | null | undefined>

export interface RequestOptions {
  body?: unknown
  query?: Query
  signal?: AbortSignal
  accept?: string
  /** Report a 401 to the caller instead of redirecting to the login page. */
  quiet401?: boolean
}

function withQuery(path: string, query?: Query): string {
  if (!query) return path
  const params = new URLSearchParams()
  for (const [key, value] of Object.entries(query)) {
    if (value !== undefined && value !== null && value !== '') params.set(key, String(value))
  }
  const text = params.toString()
  return text ? `${path}?${text}` : path
}

async function toError(response: Response): Promise<ApiError> {
  let body: Partial<ErrorBody> | null = null
  try {
    body = (await response.json()) as Partial<ErrorBody>
  } catch {
    body = null
  }
  const error = body?.error
  const message = error?.message || response.statusText || `HTTP ${response.status}`
  return new ApiError(response.status, error?.code ?? 'http_error', message, error?.scope, error?.period)
}

/** Sends a request and returns the raw response; throws `ApiError` on failure. */
export async function send(method: string, path: string, options: RequestOptions = {}): Promise<Response> {
  const auth = useAuthStore()
  const headers = new Headers({ Accept: options.accept ?? 'application/json' })
  if (options.body !== undefined) headers.set('Content-Type', 'application/json')
  if (MUTATING.has(method) && auth.csrfToken) headers.set('X-CSRF-Token', auth.csrfToken)

  let response: Response
  try {
    response = await fetch(withQuery(path, options.query), {
      method,
      headers,
      credentials: 'same-origin',
      cache: 'no-store',
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
      signal: options.signal,
    })
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') throw err
    throw new ApiError(0, 'network_error', 'Kigi is not reachable. Check the connection and try again.')
  }
  if (response.ok) return response

  const error = await toError(response)
  if (response.status === 401 && !options.quiet401 && !path.startsWith('/auth/')) {
    auth.clear()
    const current = router.currentRoute.value
    if (current.name !== 'login') {
      void router.replace({ name: 'login', query: { redirect: current.fullPath } })
    }
  }
  throw error
}

export async function request<T>(method: string, path: string, options: RequestOptions = {}): Promise<T> {
  const response = await send(method, path, options)
  if (response.status === 204) return undefined as T
  const text = await response.text()
  return (text ? JSON.parse(text) : undefined) as T
}

export const api = {
  get: <T>(path: string, query?: Query, signal?: AbortSignal) => request<T>('GET', path, { query, signal }),
  post: <T>(path: string, body?: unknown) => request<T>('POST', path, { body }),
  put: <T>(path: string, body?: unknown) => request<T>('PUT', path, { body }),
  patch: <T>(path: string, body?: unknown) => request<T>('PATCH', path, { body }),
  del: <T = void>(path: string) => request<T>('DELETE', path),
}

/** Encodes one path segment (IDs, tool names). */
export function seg(value: string): string {
  return encodeURIComponent(value)
}

/** A readable message for any thrown value. */
export function errorMessage(err: unknown): string {
  if (err instanceof ApiError) return err.message
  if (err instanceof Error) return err.message
  return String(err)
}
