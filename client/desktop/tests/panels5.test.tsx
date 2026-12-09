// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, render, screen, waitFor } from '@testing-library/react'
import axe from 'axe-core'
import Deadman from '../src/renderer/src/features/Deadman'
import AtRest from '../src/renderer/src/features/AtRest'
import C2Profiles from '../src/renderer/src/features/C2Profiles'
import Loot from '../src/renderer/src/features/Loot'
import Webhooks from '../src/renderer/src/features/Webhooks'
import Schedules from '../src/renderer/src/features/Schedules'
import Toolbox from '../src/renderer/src/features/Toolbox'
import Recipes from '../src/renderer/src/features/Recipes'
import Extensions from '../src/renderer/src/features/Extensions'

const beacon = {
  id: 7, os: 'linux', arch: 'amd64', alive: true
} as never

const invoke = vi.fn(async (method: string, params: Record<string, unknown> = {}) => {
  if (method === 'deadman') {
    return params.op === 'status'
      ? { status: { armed: true, seconds_left: 60 }, halt_mode: 'stop', shred_mode: 'fast' }
      : { ok: true }
  }
  if (method === 'atrest') return { plaintext: ['logs/x.log'], count: 1, migrated: false }
  if (method === 'c2profiles') {
    return params.name
      ? { profile: { name: 'chrome', user_agent: 'Mozilla' } }
      : { profiles: [{ name: 'chrome', user_agent: 'Mozilla', paths: ['/a'] }] }
  }
  if (method === 'loot') return { files: [{ sha256: 'a'.repeat(64), name: 'x.txt', size: 10, ts: Math.floor(Date.now() / 1000) }] }
  if (method === 'webhooks') {
    return { webhooks: [{ id: 'w1', name: 'ops', kind: 'slack', events: ['new-beacon'] }] }
  }
  if (method === 'schedule') return { schedules: [{ id: 's1', verb: 'whoami', args: [], interval: 300, runs: 2, outputs: 1, next_in: 100 }] }
  if (method === 'recipes.list') {
    return { recipes: [{ name: 'cron', title: 'Cron', category: 'PERSISTENCE', summary: 's', lines: [{ label: 'add', command: 'sh crontab -l' }] }] }
  }
  if (method === 'notes.list') return { notes: [{ id: 'n1', author: 'a', text: 'hello' }] }
  if (method === 'history.list') return { lines: ['use 1'], total: 1 }
  return { ok: true, task_id: 't1' }
})

vi.mock('../src/renderer/src/hooks', () => ({
  invoke: (m: string, p: Record<string, unknown>) => invoke(m, p)
}))

beforeEach(() => {
  invoke.mockClear()
  window.t2 = {
    clipboard: vi.fn(async () => true),
    pickPath: vi.fn(async () => '/tmp/x.txt'),
    pickOpen: vi.fn(async () => '/tmp/y.txt')
  } as unknown as typeof window.t2
})
afterEach(cleanup)

const toast = (): void => undefined

const noViolations = async (el: HTMLElement): Promise<void> => {
  const res = await axe.run(el, { rules: { 'color-contrast': { enabled: false } } })
  expect(res.violations.map((v) => v.id)).toEqual([])
}

describe('phase 5 panels', () => {
  it('deadman shows status and guards capabilities', async () => {
    const { container } = render(<Deadman caps={['deadman.view']} onToast={toast} />)
    await waitFor(() => expect(screen.getByText('armed')).toBeTruthy())
    expect(screen.queryByRole('button', { name: 'Arm' })).toBeNull()
    await noViolations(container)
  })

  it('at-rest renders findings', async () => {
    const { container } = render(<AtRest onToast={toast} />)
    await waitFor(() => expect(screen.getByText('logs/x.log')).toBeTruthy())
    await noViolations(container)
  })

  it('c2 profiles lists and reveals JSON', async () => {
    render(<C2Profiles onToast={toast} />)
    await waitFor(() => expect(screen.getByText('chrome')).toBeTruthy())
    screen.getByRole('button', { name: 'View JSON' }).click()
    await waitFor(() => expect(screen.getByText(/Mozilla/)).toBeTruthy())
  })

  it('loot renders rows', async () => {
    const { container } = render(<Loot onToast={toast} />)
    await waitFor(() => expect(screen.getByText('x.txt')).toBeTruthy())
    await noViolations(container)
  })

  it('webhooks renders rows', async () => {
    const { container } = render(<Webhooks onToast={toast} />)
    await waitFor(() => expect(screen.getByText('ops')).toBeTruthy())
    await noViolations(container)
  })

  it('schedules requires a target then renders', async () => {
    const { container, rerender } = render(<Schedules beacon={null} onToast={toast} />)
    expect(screen.getByText('No target selected')).toBeTruthy()
    rerender(<Schedules beacon={beacon} onToast={toast} />)
    await waitFor(() => expect(screen.getByText(/whoami/)).toBeTruthy())
    await noViolations(container)
  })

  it('toolbox tabs to notes and history', async () => {
    render(<Toolbox beacon={beacon} onToast={toast} />)
    screen.getByRole('tab', { name: 'notes' }).click()
    await waitFor(() => expect(screen.getByText('hello')).toBeTruthy())
    screen.getByRole('tab', { name: 'history' }).click()
    await waitFor(() => expect(screen.getByText('use 1')).toBeTruthy())
  })

  it('recipes expands a command', async () => {
    render(<Recipes onToast={toast} />)
    await waitFor(() => expect(screen.getByText('Cron')).toBeTruthy())
    screen.getByRole('button', { name: /Cron/ }).click()
    await waitFor(() => expect(screen.getByText('sh crontab -l')).toBeTruthy())
  })

  it('extensions needs a target and exposes verbs', () => {
    render(<Extensions beacon={beacon} onToast={toast} />)
    expect(screen.getByRole('button', { name: 'List' })).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Unload' })).toBeTruthy()
  })
})
