// Lite Chat view model: stored messages and live SSE events folded into one
// list. Tool results are attached to the call that produced them.

import type { ChatMessage, ChatStreamEvent, ContentPart, MessageStatus, ToolCall, UsageFrame } from '../api/types'

export type ToolState = 'running' | 'awaiting' | 'done' | 'error' | 'denied'

export interface UiToolCall {
  id: string
  name: string
  arguments: string
  /** Null for stored calls (the stored message does not say). */
  autoRun: boolean | null
  state: ToolState
  result: string | null
}

export interface UiMessage {
  key: string
  id: string | null
  role: 'user' | 'assistant'
  text: string
  reasoning: string
  toolCalls: UiToolCall[]
  status: MessageStatus
  approvalPending: boolean
  model: string | null
  usage: UsageFrame | null
  inputTokens: number | null
  outputTokens: number | null
  error: string | null
  createdAt: number
}

/** Live telemetry (tokens per second, TTFT) survives switching conversations. */
const telemetry = new Map<string, UsageFrame>()
let localKey = 0

function textOf(content: ContentPart[], type: 'text' | 'thinking'): string {
  return content
    .filter((part): part is Extract<ContentPart, { type: typeof type }> => part.type === type)
    .map((part) => part.text)
    .join('')
}

function callState(status: MessageStatus): ToolState {
  if (status === 'pending_approval') return 'awaiting'
  if (status === 'denied') return 'denied'
  return 'running'
}

export function fromStored(stored: ChatMessage[]): UiMessage[] {
  const messages: UiMessage[] = []
  const calls = new Map<string, UiToolCall>()
  for (const message of [...stored].sort((a, b) => a.seq - b.seq)) {
    if (message.role === 'tool') {
      const call = message.tool_call_id ? calls.get(message.tool_call_id) : undefined
      if (call) {
        call.result = textOf(message.content, 'text')
        call.state = message.status === 'error' || message.error ? 'error' : 'done'
      }
      continue
    }
    if (message.role === 'system') continue
    const ui: UiMessage = {
      key: message.id,
      id: message.id,
      role: message.role,
      text: textOf(message.content, 'text'),
      reasoning: textOf(message.content, 'thinking'),
      toolCalls: message.tool_calls.map((call) => ({
        ...call,
        autoRun: null,
        state: callState(message.status),
        result: null,
      })),
      status: message.status,
      approvalPending: message.status === 'pending_approval',
      model: message.model_name,
      usage: telemetry.get(message.id) ?? null,
      inputTokens: message.input_tokens,
      outputTokens: message.output_tokens,
      error: message.error,
      createdAt: message.created_at,
    }
    for (const call of ui.toolCalls) calls.set(call.id, call)
    messages.push(ui)
  }
  // A stored call without a result did not run (for example the stream stopped).
  for (const call of calls.values()) if (call.state === 'running') call.state = 'done'
  return messages
}

export function newMessage(role: UiMessage['role'], text = '', id: string | null = null): UiMessage {
  localKey += 1
  return {
    key: id ?? `local-${localKey}`,
    id,
    role,
    text,
    reasoning: '',
    toolCalls: [],
    status: role === 'assistant' ? 'streaming' : 'complete',
    approvalPending: false,
    model: null,
    usage: null,
    inputTokens: null,
    outputTokens: null,
    error: null,
    createdAt: Math.floor(Date.now() / 1000),
  }
}

/** Appends and returns the stored element (the reactive proxy, not the raw object). */
function append(messages: UiMessage[], message: UiMessage): UiMessage {
  messages.push(message)
  return messages[messages.length - 1]!
}

function findCall(messages: UiMessage[], id: string): UiToolCall | undefined {
  for (let i = messages.length - 1; i >= 0; i -= 1) {
    const call = messages[i]!.toolCalls.find((item) => item.id === id)
    if (call) return call
  }
  return undefined
}

function upsertCall(message: UiMessage, call: ToolCall, autoRun: boolean | null, state: ToolState): void {
  const existing = message.toolCalls.find((item) => item.id === call.id)
  if (existing) {
    existing.state = existing.state === 'done' ? existing.state : state
    if (autoRun !== null) existing.autoRun = autoRun
    return
  }
  message.toolCalls.push({ ...call, autoRun, state, result: null })
}

/**
 * Applies one SSE event. `live` is the assistant message receiving deltas;
 * the returned value is the new live message.
 */
export function applyEvent(messages: UiMessage[], live: UiMessage | null, event: ChatStreamEvent): UiMessage | null {
  const byId = (id: string) => messages.find((message) => message.id === id)
  switch (event.event) {
    case 'message_start': {
      let message = byId(event.data.message_id)
      if (!message) message = append(messages, newMessage('assistant', '', event.data.message_id))
      message.status = 'streaming'
      message.model = event.data.model
      return message
    }
    case 'text_delta':
      if (live) live.text += event.data.text
      return live
    case 'reasoning_delta':
      if (live) live.reasoning += event.data.text
      return live
    case 'tool_call':
      if (live) {
        const call = { id: event.data.call_id, name: event.data.name, arguments: event.data.arguments }
        upsertCall(live, call, event.data.auto_run, event.data.auto_run ? 'running' : 'awaiting')
      }
      return live
    case 'tool_approval_required': {
      const message = byId(event.data.message_id) ?? live
      if (message) {
        message.approvalPending = true
        message.status = 'pending_approval'
        for (const call of event.data.tool_calls) upsertCall(message, call, false, 'awaiting')
      }
      return message
    }
    case 'tool_result': {
      const call = findCall(messages, event.data.call_id)
      if (call) {
        call.result = event.data.content
        call.state = event.data.is_error ? 'error' : 'done'
      }
      return live
    }
    case 'usage':
      if (live) {
        live.usage = event.data
        live.inputTokens = event.data.input_tokens
        live.outputTokens = event.data.output_tokens
        if (live.id) telemetry.set(live.id, event.data)
      }
      return live
    case 'done': {
      const message = byId(event.data.message_id) ?? live
      if (message) {
        message.status = event.data.status
        message.approvalPending = event.data.status === 'pending_approval'
      }
      return message === live ? null : live
    }
    case 'error': {
      const message = live ?? append(messages, newMessage('assistant'))
      message.error = event.data.message
      message.status = 'error'
      return message
    }
  }
}
