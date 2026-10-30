export interface RPCError {
  code: string
  message: string
}

export interface RequestMessage {
  id: number
  method: string
  params?: unknown
}

export interface SuccessMessage {
  id: number
  result: unknown
}

export interface FailureMessage {
  id: number
  error: RPCError
}

export type ResponseMessage = SuccessMessage | FailureMessage

export interface EventMessage {
  event: string
  data?: unknown
}

export type ClassifiedMessage =
  | { kind: 'request'; message: RequestMessage }
  | { kind: 'response'; message: ResponseMessage }
  | { kind: 'event'; message: EventMessage }

export class ProtocolError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'ProtocolError'
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isValidID(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0
}

/** Classifies and validates one decoded message by its shape. */
export function classifyMessage(value: unknown): ClassifiedMessage {
  if (!isRecord(value)) {
    throw new ProtocolError('message must be a JSON object')
  }

  const hasID = 'id' in value
  if (typeof value.event === 'string' && value.event.length > 0) {
    if (hasID || 'method' in value || 'result' in value || 'error' in value) {
      throw new ProtocolError('event must not carry request/response fields')
    }
    return {
      kind: 'event',
      message: 'data' in value ? { event: value.event, data: value.data } : { event: value.event },
    }
  }

  if (typeof value.method === 'string' && value.method.length > 0) {
    if (!hasID || !isValidID(value.id)) {
      throw new ProtocolError('request requires a positive integer id')
    }
    if ('result' in value || 'error' in value || 'event' in value || 'data' in value) {
      throw new ProtocolError('request must not carry response/event fields')
    }
    const message: RequestMessage = { id: value.id, method: value.method }
    if ('params' in value) message.params = value.params
    return { kind: 'request', message }
  }

  if (hasID) {
    if (!isValidID(value.id)) {
      throw new ProtocolError('response requires a positive integer id')
    }
    if ('method' in value || 'event' in value || 'params' in value || 'data' in value) {
      throw new ProtocolError('response must not carry request/event fields')
    }
    const hasResult = 'result' in value
    const hasError = 'error' in value
    if (hasResult === hasError) {
      throw new ProtocolError('response requires exactly one of result/error')
    }
    if (hasError) {
      const err = value.error
      if (!isRecord(err) || typeof err.code !== 'string' || err.code.length === 0 || typeof err.message !== 'string') {
        throw new ProtocolError('error requires string code and message')
      }
      return { kind: 'response', message: { id: value.id, error: { code: err.code, message: err.message } } }
    }
    return { kind: 'response', message: { id: value.id, result: value.result } }
  }

  throw new ProtocolError('unknown message shape')
}

export function makeRequest(id: number, method: string, params?: unknown): RequestMessage {
  if (!isValidID(id) || method.length === 0) {
    throw new ProtocolError('request requires a positive integer id and method')
  }
  return params === undefined ? { id, method } : { id, method, params }
}

export function makeResult(id: number, result: unknown): SuccessMessage {
  if (!isValidID(id)) throw new ProtocolError('response requires a positive integer id')
  return { id, result }
}

export function makeError(id: number, code: string, message: string): FailureMessage {
  if (!isValidID(id) || code.length === 0) {
    throw new ProtocolError('error response requires a positive integer id and code')
  }
  return { id, error: { code, message } }
}

export function makeEvent(event: string, data?: unknown): EventMessage {
  if (event.length === 0) throw new ProtocolError('event requires a name')
  return data === undefined ? { event } : { event, data }
}
