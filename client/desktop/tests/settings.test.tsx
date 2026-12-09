// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import axe from 'axe-core'
import Settings from '../src/renderer/src/features/Settings'
import { clear, push } from '../src/renderer/src/lib/events'

const invoke = vi.fn(async (method: string) => {
  if (method === 'armory.installed') {
    return { repo: 'https://github.com/kamalx06/tornadoc2-armory', branch: 'main' }
  }
  if (method === 'ai.config.get') {
    return { provider: 'openai', model: 'gpt-5.4-mini', key_set: true }
  }
  return {}
})

vi.mock('../src/renderer/src/hooks', () => ({
  invoke: (m: string, p: Record<string, unknown>) => invoke(m, p)
}))

const props = {
  paletteKey: 'k',
  onPaletteKey: () => undefined,
  config: '/home/kamal/.config/t2/alice.cfg',
  theme: 'dark' as const,
  density: 'compact' as const,
  onTheme: () => undefined,
  onDensity: () => undefined,
  platform: 'linux',
  bridge: 'ready',
  conn: 'ok',
  ident: { name: 'alice', role: 'admin' },
  caps: ['beacon.list', 'operator.list'],
  workspace: 'Workspace 2',
  version: '0.9.0'
}

beforeEach(() => {
  clear()
  invoke.mockClear()
  push('warn', 'system', 'listener hp degraded')
  window.t2 = {
    clipboard: vi.fn(async () => true),
    saveFile: vi.fn(async () => '/tmp/diag.txt')
  } as unknown as typeof window.t2
})

afterEach(cleanup)

describe('settings', () => {
  it('shows connection facts and the locked armory source', async () => {
    render(<Settings {...props} />)
    await waitFor(() => expect(
      screen.getByText(/tornadoc2-armory/)).toBeTruthy())
    expect(screen.getByText('alice')).toBeTruthy()
    expect(screen.getByText('admin')).toBeTruthy()
    expect(screen.getByText(/read-only/i)).toBeTruthy()
  })

  it('copies a redacted diagnostics bundle with recent events', async () => {
    render(<Settings {...props} />)
    await waitFor(() => expect(
      screen.getByText(/tornadoc2-armory/)).toBeTruthy())
    fireEvent.click(screen.getByRole('button', { name: 'Copy diagnostics' }))
    await waitFor(() => expect(window.t2.clipboard).toHaveBeenCalled())
    const text = vi.mocked(window.t2.clipboard).mock.calls[0]![0]
    expect(text).toContain('TornadoC2 diagnostics')
    expect(text).toContain('version: 0.9.0')
    expect(text).toMatch(/config: alice\.cfg/)
    expect(text).toContain('operator: alice')
    expect(text).toContain('listener hp degraded')
    expect(text).toContain('https://github.com/kamalx06/tornadoc2-armory')
    expect(text).not.toContain('BEGIN CERTIFICATE')
  })

  it('saves the bundle to a file', async () => {
    render(<Settings {...props} />)
    fireEvent.click(screen.getByRole('button', { name: /Save diagnostics/ }))
    await waitFor(() => expect(window.t2.saveFile).toHaveBeenCalled())
    const [name, body] = vi.mocked(window.t2.saveFile).mock.calls[0]!
    expect(name).toBe('tornadoc2-diagnostics.txt')
    expect(body).toContain('TornadoC2 diagnostics')
  })

  it('has no axe violations', async () => {
    const { container } = render(<Settings {...props} />)
    await waitFor(() => expect(
      screen.getByText(/tornadoc2-armory/)).toBeTruthy())
    const res = await axe.run(container, {
      rules: { 'color-contrast': { enabled: false } }
    })
    expect(res.violations.map((v) => v.id)).toEqual([])
  })
})
