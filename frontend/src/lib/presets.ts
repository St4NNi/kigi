// Backend templates for the add and edit forms. `preset` names match the
// Rust provider presets; base URLs follow kigi.example.toml.

import type { BackendKind, NetworkScope } from '../api/types'

export interface Preset {
  id: string
  label: string
  kind: BackendKind
  /** Sent as `preset`; null for the native Ollama and Anthropic adapters. */
  preset: string | null
  baseUrl: string
  scope: NetworkScope
}

export const PRESETS: Preset[] = [
  { id: 'ollama', label: 'Ollama', kind: 'ollama', preset: null, baseUrl: 'http://127.0.0.1:11434', scope: 'loopback' },
  { id: 'llamacpp', label: 'llama.cpp', kind: 'openai_compat', preset: 'llamacpp', baseUrl: 'http://127.0.0.1:8081/v1', scope: 'loopback' },
  { id: 'lmstudio', label: 'LM Studio', kind: 'openai_compat', preset: 'lmstudio', baseUrl: 'http://127.0.0.1:1234/v1', scope: 'loopback' },
  { id: 'vllm', label: 'vLLM', kind: 'openai_compat', preset: 'vllm', baseUrl: 'http://127.0.0.1:8000/v1', scope: 'loopback' },
  { id: 'localai', label: 'LocalAI', kind: 'openai_compat', preset: 'localai', baseUrl: 'http://127.0.0.1:8080/v1', scope: 'loopback' },
  { id: 'openai', label: 'OpenAI', kind: 'openai_compat', preset: 'openai', baseUrl: 'https://api.openai.com/v1', scope: 'public' },
  { id: 'azure', label: 'Azure OpenAI', kind: 'openai_compat', preset: 'azure', baseUrl: 'https://RESOURCE.openai.azure.com/openai', scope: 'public' },
  { id: 'openrouter', label: 'OpenRouter', kind: 'openai_compat', preset: 'openrouter', baseUrl: 'https://openrouter.ai/api/v1', scope: 'public' },
  { id: 'groq', label: 'Groq', kind: 'openai_compat', preset: 'groq', baseUrl: 'https://api.groq.com/openai/v1', scope: 'public' },
  { id: 'fireworks', label: 'Fireworks', kind: 'openai_compat', preset: 'fireworks', baseUrl: 'https://api.fireworks.ai/inference/v1', scope: 'public' },
  { id: 'together', label: 'Together', kind: 'openai_compat', preset: 'together', baseUrl: 'https://api.together.xyz/v1', scope: 'public' },
  { id: 'gemini_openai', label: 'Gemini (OpenAI API)', kind: 'openai_compat', preset: 'gemini_openai', baseUrl: 'https://generativelanguage.googleapis.com/v1beta/openai', scope: 'public' },
  { id: 'generic_openai', label: 'Other OpenAI-compatible', kind: 'openai_compat', preset: 'generic_openai', baseUrl: 'http://127.0.0.1:8000/v1', scope: 'loopback' },
  { id: 'anthropic', label: 'Anthropic', kind: 'anthropic', preset: null, baseUrl: 'https://api.anthropic.com', scope: 'public' },
]

export const KIND_LABELS: Record<BackendKind, string> = {
  openai_compat: 'OpenAI-compatible',
  ollama: 'Ollama',
  anthropic: 'Anthropic',
}

export function presetLabel(preset: string | null, kind?: BackendKind): string {
  const match = PRESETS.find((item) => item.id === preset || (preset === null && item.kind === kind && item.preset === null))
  return match?.label ?? preset ?? (kind ? KIND_LABELS[kind] : 'Backend')
}

/** Best guess of the network scope a URL needs. */
export function scopeForUrl(url: string): NetworkScope {
  let host: string
  try {
    host = new URL(url).hostname.replace(/^\[|\]$/g, '').toLowerCase()
  } catch {
    return 'loopback'
  }
  if (host === 'localhost' || host === '::1' || host.startsWith('127.')) return 'loopback'
  if (
    /^10\./.test(host) ||
    /^192\.168\./.test(host) ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(host) ||
    /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(host) ||
    /^f[cd][0-9a-f]{2}:/.test(host) ||
    /\.(local|lan|internal|home\.arpa)$/.test(host) ||
    !host.includes('.')
  ) {
    return 'private'
  }
  return 'public'
}
