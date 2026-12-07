// Server-sent events over `fetch` (EventSource cannot POST or send the
// CSRF header). Implements the WHATWG event stream parsing rules.

import { send } from './client'
import type { ChatStreamEvent } from './types'

export interface SseMessage {
  event: string
  data: string
}

const CHAT_EVENTS = new Set<ChatStreamEvent['event']>([
  'message_start',
  'text_delta',
  'reasoning_delta',
  'tool_call',
  'tool_approval_required',
  'tool_result',
  'usage',
  'done',
  'error',
])

/** Splits off one line; a trailing `\r` waits for a possible `\n`. */
function takeLine(buffer: string): [string, string] | null {
  const match = /\r\n|\r|\n/.exec(buffer)
  if (!match) return null
  if (match[0] === '\r' && match.index === buffer.length - 1) return null
  return [buffer.slice(0, match.index), buffer.slice(match.index + match[0].length)]
}

export async function* readSse(stream: ReadableStream<Uint8Array>): AsyncGenerator<SseMessage> {
  const reader = stream.getReader()
  const decoder = new TextDecoder()
  let buffer = ''
  let event = ''
  let data: string[] = []

  function* processLine(line: string): Generator<SseMessage> {
    if (line === '') {
      if (data.length > 0) yield { event: event || 'message', data: data.join('\n') }
      event = ''
      data = []
      return
    }
    if (line.startsWith(':')) return
    const colon = line.indexOf(':')
    const field = colon < 0 ? line : line.slice(0, colon)
    let value = colon < 0 ? '' : line.slice(colon + 1)
    if (value.startsWith(' ')) value = value.slice(1)
    if (field === 'event') event = value
    else if (field === 'data') data.push(value)
  }

  try {
    for (;;) {
      const { value, done } = await reader.read()
      if (done) break
      buffer += decoder.decode(value, { stream: true })
      for (let next = takeLine(buffer); next; next = takeLine(buffer)) {
        buffer = next[1]
        yield* processLine(next[0])
      }
    }
    buffer += decoder.decode()
    if (buffer) yield* processLine(buffer.replace(/\r$/, ''))
    yield* processLine('')
  } finally {
    reader.releaseLock()
  }
}

/** Posts to a Lite Chat streaming endpoint and yields typed events. */
export async function* streamChat(
  path: string,
  body: unknown,
  signal: AbortSignal,
): AsyncGenerator<ChatStreamEvent> {
  const response = await send('POST', path, { body, signal, accept: 'text/event-stream' })
  if (!response.body) return
  for await (const message of readSse(response.body)) {
    if (!CHAT_EVENTS.has(message.event as ChatStreamEvent['event'])) continue
    let data: unknown
    try {
      data = JSON.parse(message.data)
    } catch {
      continue
    }
    yield { event: message.event, data } as ChatStreamEvent
  }
}
