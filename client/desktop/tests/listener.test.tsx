// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import ListenerDialog from '../src/renderer/src/features/ListenerDialog'

const invoke = vi.fn(async (method: string) => {
  if (method === 'listeners.certs') return { certs: ['a.pem'], keys: ['a.key'], cas: ['ca.pem'] }
  if (method === 'listeners.profiles') return { profiles: [{ name: 'chrome' }] }
  return { ok: true }
})

vi.mock('../src/renderer/src/hooks', () => ({
  invoke: (m: string, p: Record<string, unknown>) => invoke(m, p)
}))

afterEach(() => { cleanup(); invoke.mockClear() })

describe('listener dialog', () => {
  it('requires a name before creating', () => {
    render(<ListenerDialog editing={null} onClose={() => undefined}
      onDone={() => undefined} />)
    const create = screen.getByRole('button', { name: 'Create' }) as HTMLButtonElement
    expect(create.disabled).toBe(true)
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'edge' } })
    expect(create.disabled).toBe(false)
  })

  it('submits a normalised spec', async () => {
    const done = vi.fn()
    render(<ListenerDialog editing={null} onClose={() => undefined} onDone={done} />)
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'edge' } })
    fireEvent.change(screen.getByLabelText('Port'), { target: { value: '8443' } })
    await screen.findByText('a.pem')
    await screen.findByLabelText('Certificate')
    fireEvent.change(screen.getByLabelText('Certificate'), { target: { value: 'a.pem' } })
    fireEvent.change(screen.getByLabelText('Key'), { target: { value: 'a.key' } })
    fireEvent.click(screen.getByRole('button', { name: 'Create' }))
    await waitFor(() => expect(done).toHaveBeenCalled())
    const call = invoke.mock.calls.find((c) => c[0] === 'listener.create')
    expect(call).toBeTruthy()
    const spec = (call![1] as { spec: Record<string, unknown> }).spec
    expect(spec).toMatchObject({ type: 'http', name: 'edge', port: 8443 })
    expect(spec).toHaveProperty('tls')
  })

  it('shows WireGuard fields and validates the CIDR', async () => {
    render(<ListenerDialog editing={null} onClose={() => undefined} onDone={() => undefined} />)
    fireEvent.change(screen.getByLabelText('Type'), { target: { value: 'wireguard' } })
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'wg' } })
    fireEvent.change(screen.getByLabelText('Subnet (CIDR)'), { target: { value: 'nope' } })
    fireEvent.click(screen.getByRole('button', { name: 'Create' }))
    expect(await screen.findByText('subnet must be IPv4/CIDR')).toBeTruthy()
    expect(invoke).not.toHaveBeenCalledWith('listener.create', expect.anything())
  })

  it('hydrates an edit from listeners.get', async () => {
    invoke.mockImplementationOnce(async () => ({ certs: [], keys: [], cas: [] }))
    invoke.mockImplementationOnce(async () => ({ profiles: [] }))
    invoke.mockImplementationOnce(async () => ({
      id: 'l1', type: 'dns', name: 'dns', host: '0.0.0.0', port: 53,
      domain: 'c2.example', enabled: true, status: 'stopped'
    }))
    render(<ListenerDialog editing={{ id: 'l1', type: 'dns', name: 'dns' }}
      onClose={() => undefined} onDone={() => undefined} />)
    const domain = await screen.findByLabelText('Domain') as HTMLInputElement
    expect(domain.value).toBe('c2.example')
    expect((screen.getByLabelText('Type') as HTMLSelectElement).disabled).toBe(true)
  })

  it('requires a public IPv4 and port 0 for ICMP', async () => {
    render(<ListenerDialog editing={null} onClose={() => undefined} onDone={() => undefined} />)
    fireEvent.change(screen.getByLabelText('Type'), { target: { value: 'icmp' } })
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'ping' } })
    fireEvent.click(screen.getByRole('button', { name: 'Create' }))
    expect(await screen.findByText(/public IPv4 is required/)).toBeTruthy()
    fireEvent.change(screen.getByLabelText(/Public host/), { target: { value: '203.0.113.5' } })
    fireEvent.click(screen.getByRole('button', { name: 'Create' }))
    await waitFor(() => expect(invoke).toHaveBeenCalledWith('listener.create', {
      spec: expect.objectContaining({ type: 'icmp', port: 0,
        public_host: '203.0.113.5' })
    }))
  })

  it('locks host and port while the listener runs', async () => {
    invoke.mockImplementationOnce(async () => ({ certs: [], keys: [], cas: [] }))
    invoke.mockImplementationOnce(async () => ({ profiles: [] }))
    invoke.mockImplementationOnce(async () => ({
      id: 'l2', type: 'http', name: 'live', host: '0.0.0.0', port: 443,
      status: 'running', enabled: true, tls: { mode: 'none' }
    }))
    render(<ListenerDialog editing={{ id: 'l2', type: 'http', name: 'live', status: 'running' }}
      onClose={() => undefined} onDone={() => undefined} />)
    await waitFor(() => expect(
      (screen.getByLabelText('Bind host') as HTMLInputElement).disabled).toBe(true))
    expect((screen.getByLabelText('Port') as HTMLInputElement).disabled).toBe(true)
    expect(screen.getByText(/locked while running/)).toBeTruthy()
  })

  it('maps a server TLS error back to the certificate field', async () => {
    const original = invoke.getMockImplementation()!
    invoke.mockImplementation(async (method: string) => {
      if (method === 'listener.create') throw new Error('tls.cert_path does not exist')
      return original(method)
    })
    render(<ListenerDialog editing={null} onClose={() => undefined} onDone={() => undefined} />)
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'bad' } })
    await screen.findByText('a.pem')
    await screen.findByLabelText('Certificate')
    fireEvent.change(screen.getByLabelText('Certificate'), { target: { value: 'a.pem' } })
    fireEvent.change(screen.getByLabelText('Key'), { target: { value: 'a.key' } })
    fireEvent.click(screen.getByRole('button', { name: 'Create' }))
    expect((await screen.findAllByText(/does not exist/)).length).toBeGreaterThan(0)
    expect(document.activeElement).toBe(screen.getByLabelText('Certificate'))
    invoke.mockImplementation(original)
  })

  it('loads certificate options', async () => {
    render(<ListenerDialog editing={null} onClose={() => undefined} onDone={() => undefined} />)
    await screen.findByText('a.pem')
  })
})
