import { describe, expect, it } from 'vitest'
import {
  ProtocolError,
  classifyMessage,
  makeError,
  makeEvent,
  makeRequest,
  makeResult,
} from './protocol'

describe('classifyMessage', () => {
  it('classifies requests', () => {
    expect(classifyMessage({ id: 1, method: 'hello', params: { version: '1.0' } })).toEqual({
      kind: 'request',
      message: { id: 1, method: 'hello', params: { version: '1.0' } },
    })
    expect(classifyMessage({ id: 2, method: 'status' })).toEqual({
      kind: 'request',
      message: { id: 2, method: 'status' },
    })
  })

  it('classifies responses, including null results', () => {
    expect(classifyMessage({ id: 1, result: null })).toEqual({
      kind: 'response',
      message: { id: 1, result: null },
    })
    expect(classifyMessage({ id: 2, error: { code: 'not_found', message: 'missing' } })).toEqual({
      kind: 'response',
      message: { id: 2, error: { code: 'not_found', message: 'missing' } },
    })
  })

  it('classifies events', () => {
    expect(classifyMessage({ event: 'traffic', data: { rx: 1 } })).toEqual({
      kind: 'event',
      message: { event: 'traffic', data: { rx: 1 } },
    })
    expect(classifyMessage({ event: 'status.changed' })).toEqual({
      kind: 'event',
      message: { event: 'status.changed' },
    })
  })

  it.each([
    ['null', null],
    ['array', []],
    ['string', 'x'],
    ['number', 1],
    ['empty object', {}],
    ['request without id', { method: 'x' }],
    ['request with zero id', { id: 0, method: 'x' }],
    ['request with fractional id', { id: 1.5, method: 'x' }],
    ['request with string id', { id: '1', method: 'x' }],
    ['request with result', { id: 1, method: 'x', result: {} }],
    ['response with neither', { id: 1 }],
    ['response with both', { id: 1, result: {}, error: { code: 'x', message: '' } }],
    ['error without code', { id: 1, error: { message: 'x' } }],
    ['error with non-string message', { id: 1, error: { code: 'x', message: 1 } }],
    ['event with id', { id: 1, event: 'x' }],
    ['event with result', { event: 'x', result: {} }],
    ['response with params', { id: 1, result: {}, params: {} }],
    ['empty method with id', { id: 1, method: '' }],
  ])('rejects %s', (_name, value) => {
    expect(() => classifyMessage(value)).toThrow(ProtocolError)
  })
})

describe('message constructors', () => {
  it('builds valid shapes', () => {
    expect(makeRequest(1, 'hello')).toEqual({ id: 1, method: 'hello' })
    expect(makeRequest(2, 'hello', null)).toEqual({ id: 2, method: 'hello', params: null })
    expect(makeResult(3, null)).toEqual({ id: 3, result: null })
    expect(makeError(4, 'denied', 'no')).toEqual({ id: 4, error: { code: 'denied', message: 'no' } })
    expect(makeEvent('traffic')).toEqual({ event: 'traffic' })
    expect(makeEvent('traffic', { rx: 1 })).toEqual({ event: 'traffic', data: { rx: 1 } })
  })

  it('rejects invalid ids, methods and events', () => {
    expect(() => makeRequest(0, 'hello')).toThrow(ProtocolError)
    expect(() => makeRequest(1, '')).toThrow(ProtocolError)
    expect(() => makeResult(0, null)).toThrow(ProtocolError)
    expect(() => makeError(1, '', 'x')).toThrow(ProtocolError)
    expect(() => makeEvent('')).toThrow(ProtocolError)
  })
})
