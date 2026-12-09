// @vitest-environment jsdom
import { act } from 'react'
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import axe from 'axe-core'
import EventLog from '../src/renderer/src/features/EventLog'
import { clear, push, pushBridge } from '../src/renderer/src/lib/events'

const auditRows = [{ id: 'a1', operator: 'op', action: 'beacon.task', outcome: 'ok' }]
vi.mock('../src/renderer/src/hooks', () => ({
  usePoll: () => ({ data: auditRows, error: '', reload: () => undefined })
}))

beforeAll(() => {
  Object.defineProperty(HTMLElement.prototype, 'clientHeight', {
    configurable: true, get: () => 300
  })
  vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockReturnValue({
    width: 900, height: 300, top: 0, left: 0, bottom: 300, right: 900,
    x: 0, y: 0, toJSON: () => ({})
  } as DOMRect)
})

beforeEach(() => {
  clear()
  window.t2 = { saveFile: vi.fn(async () => '/tmp/events.log') } as unknown as typeof window.t2
})

afterEach(cleanup)

const seed = () => {
  act(() => {
    push('info', 'bridge', 'connected')
    push('err', 'bridge', 'bridge lost')
    push('warn', 'system', 'certificate expires soon')
    push('task', 'task', '→ whoami on #1')
  })
}

describe('event log', () => {
  it('merges audit rows and renders sources', async () => {
    render(<EventLog onToast={() => undefined} />)
    await waitFor(() => expect(screen.getByText(/beacon\.task/)).toBeTruthy())
  })

  it('filters by level, source and text', () => {
    seed()
    act(() => push('info', 'server', 'POST /api/v1/beacons 200'))
    render(<EventLog onToast={() => undefined} />)
    expect(screen.getByText('bridge lost')).toBeTruthy()
    fireEvent.change(screen.getByLabelText('Source filter'), { target: { value: 'server' } })
    expect(screen.getByText(/api\/v1\/beacons/)).toBeTruthy()
    expect(screen.queryByText('bridge lost')).toBeNull()
    fireEvent.change(screen.getByLabelText('Source filter'), { target: { value: 'all' } })
    fireEvent.change(screen.getByLabelText('Level filter'), { target: { value: 'err' } })
    expect(screen.queryByText('connected')).toBeNull()
    expect(screen.getByText('bridge lost')).toBeTruthy()
    fireEvent.change(screen.getByLabelText('Level filter'), { target: { value: 'all' } })
    fireEvent.change(screen.getByLabelText('Source filter'), { target: { value: 'system' } })
    expect(screen.queryByText('bridge lost')).toBeNull()
    fireEvent.change(screen.getByLabelText('Source filter'), { target: { value: 'all' } })
    fireEvent.change(screen.getByLabelText('Search events'), { target: { value: 'whoami' } })
    expect(screen.queryByText('bridge lost')).toBeNull()
    expect(screen.getByText(/whoami/)).toBeTruthy()
  })

  it('offers an http source filter for request rows', () => {
    act(() => pushBridge('[srv:info] POST /api/v1/beacons 200 4ms alice'))
    act(() => push('info', 'bridge', 'plain line'))
    render(<EventLog onToast={() => undefined} />)
    fireEvent.change(screen.getByLabelText('Source filter'), { target: { value: 'http' } })
    expect(screen.getByText(/api\/v1\/beacons/)).toBeTruthy()
    expect(screen.queryByText('plain line')).toBeNull()
  })

  it('expands a row into status, duration and CN detail', () => {
    act(() => pushBridge('[srv:info] GET /api/v1/beacons 200 7ms alice'))
    render(<EventLog onToast={() => undefined} />)
    const row = screen.getByRole('button', { name: /GET \/api\/v1\/beacons/ })
    expect(row.getAttribute('aria-expanded')).toBe('false')
    fireEvent.click(row)
    expect(row.getAttribute('aria-expanded')).toBe('true')
    const detail = screen.getByRole('group', { name: 'Event detail' })
    expect(within(detail).getByText('200')).toBeTruthy()
    expect(within(detail).getByText('7.0ms')).toBeTruthy()
    expect(within(detail).getByText('alice')).toBeTruthy()
    fireEvent.click(row)
    expect(screen.queryByRole('group', { name: 'Event detail' })).toBeNull()
  })

  it('expands on keyboard and holds follow when scrolled up', () => {
    seed()
    render(<EventLog onToast={() => undefined} />)
    const log = screen.getByRole('log')
    Object.defineProperty(log, 'scrollHeight', { configurable: true, value: 900 })
    Object.defineProperty(log, 'clientHeight', { configurable: true, value: 300 })

    log.scrollTop = 100
    fireEvent.scroll(log)
    expect(screen.getByRole('button', { name: 'Follow output' })).toBeTruthy()
    expect(screen.getByText('held')).toBeTruthy()

    log.scrollTop = 600
    fireEvent.scroll(log)
    expect(screen.getByRole('button', { name: 'Hold output' })).toBeTruthy()

    const row = screen.getByRole('button', { name: /whoami/ })
    fireEvent.keyDown(row, { key: 'Enter' })
    expect(screen.getByRole('group', { name: 'Event detail' })).toBeTruthy()
  })

  it('freezes the view while paused but keeps collecting', () => {
    seed()
    render(<EventLog onToast={() => undefined} />)
    fireEvent.click(screen.getByRole('button', { name: 'Pause events' }))
    act(() => push('err', 'bridge', 'after pause'))
    expect(screen.queryByText('after pause')).toBeNull()
    expect(screen.getByText('paused')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Resume events' }))
    expect(screen.getByText('after pause')).toBeTruthy()
  })

  it('saves and clears', async () => {
    seed()
    render(<EventLog onToast={() => undefined} />)
    fireEvent.click(screen.getByRole('button', { name: 'Save visible events' }))
    await waitFor(() => expect(window.t2.saveFile).toHaveBeenCalled())
    expect((vi.mocked(window.t2.saveFile).mock.calls[0]![1])).toContain('bridge lost')
    fireEvent.click(screen.getByRole('button', { name: 'Clear events' }))
    expect(screen.queryByText('bridge lost')).toBeNull()
  })

  it('has no axe violations', () => {
    seed()
    const { container } = render(<EventLog onToast={() => undefined} />)
    const res = axe.run(container, {
      rules: { 'color-contrast': { enabled: false } }
    })
    return res.then((r) => expect(r.violations.map((v) => v.id)).toEqual([]))
  })
})
