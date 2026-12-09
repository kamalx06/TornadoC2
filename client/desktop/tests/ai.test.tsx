// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import axe from 'axe-core'
import Ai from '../src/renderer/src/features/Ai'

type Reply = { text?: string; cancelled?: boolean; error?: string | null }

let reply: Reply | null = null
let hold: Promise<Reply> | null = null
let calls: Array<{ method: string; params: Record<string, unknown> }> = []

const invoke = vi.fn(async (method: string, params: Record<string, unknown> = {}) => {
  calls.push({ method, params })
  if (method === 'ai.config.get') {
    return { provider: 'openai', model: 'gpt-5.4-mini', key_set: true }
  }
  if (method === 'ai.cancel') return { cancelled: true }
  if (method === 'ai.chat') {
    if (hold) return await hold
    return reply ?? { text: 'ok' }
  }
  return {}
})

vi.mock('../src/renderer/src/hooks', () => ({
  invoke: (m: string, p: Record<string, unknown>) => invoke(m, p)
}))

beforeEach(() => {
  reply = null
  hold = null
  calls = []
  invoke.mockClear()
  window.t2 = { clipboard: vi.fn(async () => true) } as unknown as typeof window.t2
})

afterEach(() => { cleanup(); hold = null })

const ask = async (text: string): Promise<void> => {
  const input = screen.getByLabelText('AI question')
  fireEvent.change(input, { target: { value: text } })
  fireEvent.keyDown(input, { key: 'Enter' })
}

const chatCalls = () => calls.filter((c) => c.method === 'ai.chat')

describe('AI chat', () => {
  it('renders operator and AI bubbles with sanitized markdown', async () => {
    reply = {
      text: '**bold** <img src=x onerror="alert(1)"><script>bad()</script>'
    }
    render(<Ai onToast={() => undefined} />)
    await ask('hello')
    await waitFor(() => expect(screen.getByText('bold')).toBeTruthy())
    expect(document.querySelector('.ai-msg .markdown script')).toBeNull()
    const img = document.querySelector('.ai-msg .markdown img')!
    expect(img.getAttribute('onerror')).toBeNull()
    expect(screen.getByText('hello')).toBeTruthy()
    expect(screen.getByText('you')).toBeTruthy()
  })

  it('sends the visible history as a role-mapped transcript', async () => {
    reply = { text: 'first answer' }
    render(<Ai onToast={() => undefined} />)
    await ask('first question')
    await waitFor(() => expect(screen.getByText('first answer')).toBeTruthy())
    reply = { text: 'second answer' }
    await ask('second question')
    await waitFor(() => expect(chatCalls()).toHaveLength(2))
    const transcript = chatCalls()[1]!.params.transcript as Array<Record<string, string>>
    expect(transcript[0]).toEqual({ role: 'user', content: 'first question' })
    expect(transcript[1]).toEqual({ role: 'assistant', content: 'first answer' })
    expect(transcript.length).toBeLessThanOrEqual(100)
  })

  it('stops an in-flight turn', async () => {
    hold = new Promise<Reply>(() => undefined)
    render(<Ai onToast={() => undefined} />)
    await ask('slow one')
    await waitFor(() => expect(document.querySelector('.ai-msg.pending')).toBeTruthy())
    fireEvent.click(screen.getAllByRole('button', { name: 'Stop' })[0]!)
    await waitFor(() => expect(
      calls.some((c) => c.method === 'ai.cancel')).toBe(true))
  })

  it('keeps a retry bubble after a failed turn', async () => {
    reply = { error: 'provider exploded' }
    render(<Ai onToast={() => undefined} />)
    await ask('broken')
    await waitFor(() => expect(screen.getByText('provider exploded')).toBeTruthy())
    expect(screen.getByText('failed')).toBeTruthy()
    reply = { text: 'recovered' }
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    await waitFor(() => expect(screen.getByText('recovered')).toBeTruthy())
  })

  it('marks a cancelled turn as stopped', async () => {
    reply = { text: 'partial', cancelled: true }
    render(<Ai onToast={() => undefined} />)
    await ask('cut it')
    await waitFor(() => expect(screen.getByText('partial')).toBeTruthy())
    expect(screen.getByText('stopped')).toBeTruthy()
  })

  it('has no axe violations', async () => {
    reply = { text: 'answer' }
    const { container } = render(<Ai onToast={() => undefined} />)
    await ask('question')
    await waitFor(() => expect(screen.getByText('answer')).toBeTruthy())
    const res = await axe.run(container, {
      rules: { 'color-contrast': { enabled: false } }
    })
    expect(res.violations.map((v) => v.id)).toEqual([])
  })
})
