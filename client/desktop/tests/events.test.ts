import { beforeEach, describe, expect, it } from 'vitest'
import {
  clear, pushBridge, pushServer, snapshot, subscribe
} from '../src/renderer/src/lib/events'

describe('event sources', () => {
  beforeEach(() => clear())

  it('turns server HTTP lines into structured http events', () => {
    pushBridge('[srv:err] POST /api/v1/beacons 500 12.5ms alice\n')
    const event = snapshot().at(-1)!
    expect(event.level).toBe('err')
    expect(event.source).toBe('http')
    expect(event.detail).toEqual({
      method: 'POST', path: '/api/v1/beacons', status: 500,
      ms: 12.5, cn: 'alice'
    })
    expect(event.text).toBe('POST /api/v1/beacons 500 12.5ms alice')
  })

  it('keeps prose server events on the server source', () => {
    pushBridge('[srv:warn] 403 alice lacks beacon.task\n')
    const event = snapshot().at(-1)!
    expect(event.level).toBe('warn')
    expect(event.source).toBe('server')
    expect(event.detail).toBeUndefined()
  })

  it('keeps ordinary bridge output as bridge', () => {
    pushBridge('[bridge] connected\n')
    expect(snapshot().at(-1)!.source).toBe('bridge')
  })

  it('classifies unlevelled server lines as info only if malformed', () => {
    pushBridge('[srv:bogus] hello\n')
    expect(snapshot().at(-1)!.source).toBe('bridge')
  })

  it('caps server line length', () => {
    pushServer('info', 'x'.repeat(900))
    expect(snapshot().at(-1)!.text).toHaveLength(500)
  })

  it('notifies subscribers and trims the newline', () => {
    let calls = 0
    const off = subscribe(() => { calls += 1 })
    pushBridge('[srv:info] ok\n')
    off()
    expect(calls).toBe(1)
    expect(snapshot().at(-1)!.text).toBe('ok')
  })
})
