// @vitest-environment jsdom
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import axe from 'axe-core'
import Armory from '../src/renderer/src/features/Armory'

const rows = [
  { name: 'ok', format: 'coff-x64', description: 'works',
    version: '1.0.0', installed: false },
  { name: 'old', format: 'coff-x64', description: 'outdated',
    version: '2.0.0', installed: true, installed_version: '1.0.0' },
  { name: 'same', format: 'coff-x64', description: 'current',
    version: '1.0.0', installed: true, installed_version: '1.0.0' }
]
const invoke = vi.fn(async (method: string) => {
  if (method === 'armory.list') {
    return { repo: 'https://github.com/kamalx06/tornadoc2-armory',
      branch: 'main', catalogue: rows, error: '' }
  }
  return { done: [{ name: 'ok' }] }
})
vi.mock('../src/renderer/src/hooks', () => ({
  invoke: (m: string, p: Record<string, unknown>) => invoke(m, p)
}))

beforeAll(() => {
  Object.defineProperty(HTMLElement.prototype, 'clientHeight', {
    configurable: true, get: () => 400
  })
  vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockReturnValue({
    width: 900, height: 400, top: 0, left: 0, bottom: 400, right: 900,
    x: 0, y: 0, toJSON: () => ({})
  } as DOMRect)
})

beforeEach(() => {
  invoke.mockClear()
  window.confirm = vi.fn(() => true)
})

afterEach(cleanup)

describe('armory', () => {
  it('shows the locked source and no URL input', async () => {
    render(<Armory caps={['armory.view', 'armory.manage']}
      onToast={() => undefined} />)
    await waitFor(() => expect(screen.getAllByText(/kamalx06\/tornadoc2-armory/).length).toBeGreaterThan(0))
    expect(document.querySelector('input[type="url"]')).toBeNull()
    expect(screen.getAllByText(/locked/).length).toBeGreaterThan(0)
  })

  it('offers install, update and up-to-date states', async () => {
    render(<Armory caps={['armory.view', 'armory.manage']}
      onToast={() => undefined} />)
    await waitFor(() => expect(screen.getAllByRole('button', { name: 'Install' }).length).toBeGreaterThan(0))
    expect(screen.getAllByText('current').length).toBeGreaterThan(0)
    expect(screen.getAllByText('stale').length).toBeGreaterThan(0)
    const upd = screen.getAllByRole('button', { name: 'Update' })
      .find((b) => !(b as HTMLButtonElement).disabled) as HTMLButtonElement
    expect(upd).toBeTruthy()
  })

  it('installs and removes with confirmation', async () => {
    render(<Armory caps={['armory.view', 'armory.manage']}
      onToast={() => undefined} />)
    await waitFor(() => expect(screen.getAllByRole('button', { name: 'Install' }).length).toBeGreaterThan(0))
    const okRow = screen.getByText('ok').closest('[role="row"]') as HTMLElement
    fireEvent.click(within(okRow).getByRole('button', { name: 'Install' }))
    await waitFor(() => expect(invoke).toHaveBeenCalledWith(
      'armory.install', { names: ['ok'], replace: true }))
    const oldRow = screen.getByText('old').closest('[role="row"]') as HTMLElement
    fireEvent.click(within(oldRow).getByRole('button', { name: 'Remove' }))
    const dlg = await screen.findByRole('dialog')
    fireEvent.click(within(dlg).getByRole('button', { name: 'Remove' }))
    await waitFor(() => expect(invoke).toHaveBeenCalledWith(
      'armory.uninstall', { names: ['old'], replace: true }))
  })

  it('updates every installed extension', async () => {
    render(<Armory caps={['armory.view', 'armory.manage']} onToast={() => undefined} />)
    await waitFor(() => expect(screen.getByRole('button', { name: 'Update all' })).toBeTruthy())
    fireEvent.click(screen.getByRole('button', { name: 'Update all' }))
    await waitFor(() => expect(invoke).toHaveBeenCalledWith('armory.update', { all: true }))
  })

  it('shows a per-row server error without dropping the catalogue', async () => {
    const original = invoke.getMockImplementation()!
    invoke.mockImplementation(async (method: string) => {
      if (method === 'armory.install') {
        return { done: [], failed: [{ error: 'sha256 mismatch' }] }
      }
      return original(method)
    })
    render(<Armory caps={['armory.view', 'armory.manage']} onToast={() => undefined} />)
    await waitFor(() => expect(screen.getByText('ok')).toBeTruthy())
    const row = screen.getByText('ok').closest('[role="row"]') as HTMLElement
    fireEvent.click(within(row).getByRole('button', { name: 'Install' }))
    expect(await screen.findByText('sha256 mismatch')).toBeTruthy()
    expect(screen.getByText('old')).toBeTruthy()
    invoke.mockImplementation(original)
  })

  it('is read-only without armory.manage', async () => {
    render(<Armory caps={['armory.view']} onToast={() => undefined} />)
    await waitFor(() => expect(screen.getAllByRole('button', { name: 'Install' }).length).toBeGreaterThan(0))
    for (const b of screen.getAllByRole('button', { name: 'Install' })) {
      expect((b as HTMLButtonElement).disabled).toBe(true)
    }
  })

  it('has no axe violations', async () => {
    const { container } = render(<Armory caps={['armory.view']}
      onToast={() => undefined} />)
    await waitFor(() => expect(screen.getByText('ok')).toBeTruthy())
    const r = await axe.run(container, {
      rules: { 'color-contrast': { enabled: false } }
    })
    expect(r.violations.map((v) => v.id)).toEqual([])
  })
})
