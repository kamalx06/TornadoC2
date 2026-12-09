// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import axe from 'axe-core'
import Operators from '../src/renderer/src/features/Operators'

const CAPS = [
  'operator.list', 'operator.add', 'operator.remove', 'operator.set_role',
  'operator.export.self', 'operator.export.other',
  'operator.passwd.self', 'operator.passwd.other'
]

let rows: Array<Record<string, unknown>> = []
let calls: Array<{ method: string; params: Record<string, unknown> }> = []

const cfg = '{"name":"bob","client_key":"KEY"}'

const invoke = vi.fn(async (method: string, params: Record<string, unknown> = {}) => {
  calls.push({ method, params })
  if (method === 'operators.list') {
    return { operators: rows, audit_id: 'a1' }
  }
  if (method === 'operators.export') {
    return {
      name: String(params.name), role: 'operator',
      config_b64: btoa(cfg), sha256: 'ab'.repeat(32), bytes: cfg.length,
      ca_sha256: 'cd'.repeat(32), cert_sha256: 'ef'.repeat(32),
      signed: true, audit_id: 'a2'
    }
  }
  if (method === 'operators.add') {
    return {
      ok: true, name: params.name, role: params.role, audit_id: 'a3',
      export: {
        path: '/srv/bob.cfg', sha256: 'ab'.repeat(32), bytes: cfg.length,
        role: params.role, signed: true, config_b64: btoa(cfg),
        ca_sha256: 'cd'.repeat(32), cert_sha256: 'ef'.repeat(32)
      }
    }
  }
  return { ok: true }
})

vi.mock('../src/renderer/src/hooks', () => ({
  invoke: (m: string, p: Record<string, unknown>) => invoke(m, p)
}))

beforeEach(() => {
  calls = []
  invoke.mockClear()
  rows = [
    { name: 'alice', role: 'admin', added: Math.floor(Date.now() / 1000) - 900 },
    { name: 'bob', role: 'operator', revoked: true },
    { name: 'carol', role: 'operator', added: Math.floor(Date.now() / 1000) - 60 }
  ]
  window.t2 = {
    clipboard: vi.fn(async () => true),
    saveFile: vi.fn(async () => '/tmp/bob.cfg')
  } as unknown as typeof window.t2
})

afterEach(cleanup)

describe('operators', () => {
  it('lists the roster with revoked state and self card', async () => {
    render(<Operators caps={CAPS} me="carol" onToast={() => undefined} />)
    await waitFor(() => expect(screen.getByText('bob')).toBeTruthy())
    expect(screen.getByText('revoked')).toBeTruthy()
    expect(screen.getByText(/Export my config/)).toBeTruthy()
  })

  it('disables remote actions on an admin account', async () => {
    render(<Operators caps={CAPS} me="carol" onToast={() => undefined} />)
    await waitFor(() => expect(screen.getByText('alice')).toBeTruthy())
    const row = screen.getByText('alice').closest('tr')!
    const buttons = within(row).getAllByRole('button')
    for (const b of buttons) expect((b as HTMLButtonElement).disabled).toBe(true)
  })

  it('validates the add form before calling the bridge', async () => {
    render(<Operators caps={CAPS} me="carol" onToast={() => undefined} />)
    fireEvent.click(screen.getByRole('button', { name: /Add operator/ }))
    fireEvent.click(screen.getByRole('button', { name: /Add and export/ }))
    expect(screen.getByText('name is required')).toBeTruthy()
    expect(calls.some((c) => c.method === 'operators.add')).toBe(false)

    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'bob' } })
    fireEvent.change(screen.getByLabelText('Password (optional)'), { target: { value: 'x' } })
    fireEvent.change(screen.getByLabelText('Confirm password'), { target: { value: 'y' } })
    fireEvent.click(screen.getByRole('button', { name: /Add and export/ }))
    expect(screen.getByText('passwords do not match')).toBeTruthy()
  })

  it('adds an operator and opens the export sheet', async () => {
    render(<Operators caps={CAPS} me="carol" onToast={() => undefined} />)
    fireEvent.click(screen.getByRole('button', { name: /Add operator/ }))
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'dave' } })
    fireEvent.click(screen.getByRole('button', { name: /Add and export/ }))
    await waitFor(() => expect(
      calls.find((c) => c.method === 'operators.add')?.params).toEqual({
      name: 'dave', role: 'operator', password: ''
    }))
    await waitFor(() => expect(screen.getByText(/Export dave/)).toBeTruthy())
    expect(screen.getByText(/carries the client key/)).toBeTruthy()
  })

  it('exports, shows fingerprints and saves decoded config', async () => {
    render(<Operators caps={CAPS} me="carol" onToast={() => undefined} />)
    await waitFor(() => expect(screen.getByText('bob')).toBeTruthy())
    fireEvent.click(screen.getByRole('button', { name: 'Export my config' }))
    await waitFor(() => expect(screen.getByText(/SHA-256/)).toBeTruthy())
    expect(screen.getByText('ab'.repeat(32))).toBeTruthy()
    expect(screen.getByText('cd'.repeat(8) + '…' + 'cd'.repeat(4))).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Save .cfg' }))
    await waitFor(() => expect(window.t2.saveFile).toHaveBeenCalled())
    expect(vi.mocked(window.t2.saveFile).mock.calls[0]).toEqual(['carol.cfg', cfg])
  })

  it('changes a role and removes an operator', async () => {
    const toast = vi.fn()
    render(<Operators caps={CAPS} me="carol" onToast={toast} />)
    await waitFor(() => expect(screen.getByText('bob')).toBeTruthy())
    const row = screen.getByText('bob').closest('tr')!
    fireEvent.change(within(row).getByLabelText('Role for bob'), {
      target: { value: 'viewer' }
    })
    await waitFor(() => expect(
      calls.find((c) => c.method === 'operators.setRole')?.params).toEqual({
      name: 'bob', role: 'viewer'
    }))
    fireEvent.click(within(row).getByRole('button', { name: 'Remove' }))
    const removes = screen.getAllByRole('button', { name: 'Remove' })
    fireEvent.click(removes[removes.length - 1]!)
    await waitFor(() => expect(
      calls.some((c) => c.method === 'operators.remove')).toBe(true))
  })

  it('has no axe violations', async () => {
    const { container } = render(
      <Operators caps={CAPS} me="carol" onToast={() => undefined} />)
    await waitFor(() => expect(screen.getByText('bob')).toBeTruthy())
    const res = await axe.run(container, {
      rules: { 'color-contrast': { enabled: false } }
    })
    expect(res.violations.map((v) => v.id)).toEqual([])
  })
})
