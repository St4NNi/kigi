// Display helpers. Money arrives as integer nano-USD, prices as integer
// micro-USD per one million tokens.

import type { PriceTier } from '../api/types'

export const NUSD_PER_USD = 1_000_000_000
export const MICRO_PER_USD = 1_000_000

export function nusdToUsd(nusd: number): number {
  return nusd / NUSD_PER_USD
}

export function usdToNusd(usd: number): number {
  return Math.round(usd * NUSD_PER_USD)
}

/** `$12.34`, with more digits for sub-cent amounts. */
export function formatUsd(nusd: number | null | undefined): string {
  if (nusd === null || nusd === undefined) return '-'
  const usd = nusdToUsd(nusd)
  const abs = Math.abs(usd)
  let digits = 2
  if (abs > 0 && abs < 0.01) digits = 6
  else if (abs > 0 && abs < 1) digits = 4
  return new Intl.NumberFormat('en-US', {
    style: 'currency',
    currency: 'USD',
    minimumFractionDigits: 2,
    maximumFractionDigits: digits,
  }).format(usd)
}

/** Price per one million tokens, `$3.00`. */
export function formatPrice(microPerMtok: number): string {
  const usd = microPerMtok / MICRO_PER_USD
  return new Intl.NumberFormat('en-US', {
    style: 'currency',
    currency: 'USD',
    minimumFractionDigits: 2,
    maximumFractionDigits: 4,
  }).format(usd)
}

export function priceToMicro(usdPerMtok: number): number {
  return Math.round(usdPerMtok * MICRO_PER_USD)
}

export function microToPrice(micro: number): number {
  return micro / MICRO_PER_USD
}

/** Input and output price of the base tier, or `Free`. */
export function priceSummary(tiers: PriceTier[]): string {
  const base = tiers.find((tier) => tier.min_input_tokens === 0) ?? tiers[0]
  if (!base || (base.input_micro_usd_per_mtok === 0 && base.output_micro_usd_per_mtok === 0)) return 'Free'
  return `${formatPrice(base.input_micro_usd_per_mtok)} / ${formatPrice(base.output_micro_usd_per_mtok)}`
}

const compact = new Intl.NumberFormat('en-US', { notation: 'compact', maximumFractionDigits: 1 })
const plain = new Intl.NumberFormat('en-US')

/** `12.4K`, `3.1M`. */
export function formatCompact(value: number | null | undefined): string {
  if (value === null || value === undefined) return '-'
  return compact.format(value)
}

export function formatNumber(value: number | null | undefined): string {
  if (value === null || value === undefined) return '-'
  return plain.format(value)
}

export function formatBytes(bytes: number | null | undefined): string {
  if (!bytes) return '-'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let value = bytes
  let unit = 0
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024
    unit += 1
  }
  return `${value.toFixed(value >= 10 || unit === 0 ? 0 : 1)} ${units[unit]}`
}

export function formatMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return '-'
  if (ms < 1000) return `${Math.round(ms)} ms`
  return `${(ms / 1000).toFixed(ms < 10_000 ? 2 : 1)} s`
}

export function formatDateTime(ts: number | null | undefined): string {
  if (!ts) return '-'
  return new Date(ts * 1000).toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

export function formatDate(ts: number | null | undefined): string {
  if (!ts) return '-'
  return new Date(ts * 1000).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' })
}

/** `3m ago`, `in 5d`. */
export function relativeTime(ts: number | null | undefined, now = Date.now() / 1000): string {
  if (!ts) return 'never'
  const diff = ts - now
  const abs = Math.abs(diff)
  const steps: [number, string][] = [
    [60, 's'],
    [3600, 'm'],
    [86400, 'h'],
    [86400 * 30, 'd'],
    [86400 * 365, 'mo'],
  ]
  let text = `${Math.floor(abs / (86400 * 365))}y`
  for (let i = 0; i < steps.length; i += 1) {
    const [limit, unit] = steps[i]!
    if (abs < limit) {
      const size = i === 0 ? 1 : steps[i - 1]![0]
      text = `${Math.floor(abs / size)}${unit}`
      break
    }
  }
  if (abs < 5) return 'just now'
  return diff < 0 ? `${text} ago` : `in ${text}`
}

/** `30 days`, `12 hours`. */
export function formatDuration(secs: number | null | undefined): string {
  if (!secs) return '-'
  if (secs % 86400 === 0) return `${secs / 86400} day${secs === 86400 ? '' : 's'}`
  if (secs % 3600 === 0) return `${secs / 3600} hour${secs === 3600 ? '' : 's'}`
  return `${Math.round(secs / 60)} min`
}

/** API key lifetime limit presets in days, `null` for no limit. */
export const LIFETIME_PRESETS: { days: number | null; label: string }[] = [
  { days: 30, label: '30 days' },
  { days: 90, label: '90 days' },
  { days: 180, label: '6 months' },
  { days: 365, label: '1 year' },
  { days: null, label: 'No limit' },
]

/** Days input to seconds: `null` when empty, `undefined` unless whole days of at least 1. */
export function daysToSecs(text: string | number | null | undefined): number | null | undefined {
  if (text === null || text === undefined || text === '') return null
  const days = Number(text)
  return Number.isInteger(days) && days >= 1 ? days * 86400 : undefined
}

/** Splits a comma or newline separated list. */
export function parseList(text: string): string[] {
  return text
    .split(/[\n,]/)
    .map((item) => item.trim())
    .filter(Boolean)
}

/** Empty input means `null`; otherwise a non-negative number. */
export function optionalNumber(text: string | number | null | undefined): number | null {
  if (text === null || text === undefined || text === '') return null
  const value = Number(text)
  return Number.isFinite(value) && value >= 0 ? value : null
}

/** Budget USD input to nano-USD, empty means no limit. */
export function optionalUsd(text: string | number | null | undefined): number | null {
  const value = optionalNumber(text)
  return value === null ? null : usdToNusd(value)
}

export function usdInput(nusd: number | null | undefined): string {
  return nusd === null || nusd === undefined ? '' : String(nusdToUsd(nusd))
}

export function shortHash(hash: string | null | undefined, size = 12): string {
  return hash ? hash.slice(0, size) : '-'
}

/** Pretty-prints JSON tool arguments; falls back to the raw text. */
export function prettyJson(text: string): string {
  try {
    return JSON.stringify(JSON.parse(text), null, 2)
  } catch {
    return text
  }
}
