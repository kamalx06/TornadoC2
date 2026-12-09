import { useCallback, useEffect, useState } from 'react'
import { invoke } from '../hooks'
import { Confirm } from '../ui/Prompt'
import StatusPill from '../ui/StatusPill'
import { Toolbar, ToolbarSpacer, ToolbarTitle } from '../ui/Toolbar'

type Status = {
  status?: Record<string, unknown> | string
  halt_mode?: string
  shred_mode?: string
  error?: string
}

function flat(v: unknown): string {
  if (v == null) return '—'
  if (typeof v !== 'object') return String(v)
  return Object.entries(v as Record<string, unknown>)
    .map(([k, x]) => `${k}=${String(x)}`).join(' · ')
}

export default function Deadman(props: {
  caps?: string[]
  onToast: (t: string, k?: 'ok' | 'err' | 'info') => void
}): JSX.Element {
  const can = (c: string): boolean => (props.caps ?? []).includes(c)
  const [status, setStatus] = useState<Status | null>(null)
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState('')
  const [duration, setDuration] = useState('30m')
  const [fractions, setFractions] = useState('')
  const [halt, setHalt] = useState(false)

  const load = useCallback(async () => {
    try {
      setStatus(await invoke('deadman', { op: 'status' }) as Status)
      setErr('')
    } catch (e) { setErr((e as Error).message) }
  }, [])

  useEffect(() => { void load() }, [load])

  const call = async (op: string, params: Record<string, unknown> = {}): Promise<void> => {
    setBusy(op)
    try {
      const r = await invoke('deadman', { op, ...params }, 120_000)
      props.onToast(`${op} ok`, 'ok')
      setStatus((s) => ({ ...(s ?? {}), ...(r as Status) }))
    } catch (e) {
      props.onToast((e as Error).message, 'err')
    } finally { setBusy('') }
  }

  const armed = Boolean(status?.status)

  return (
    <div className="view">
      <Toolbar label="Dead-man switch">
        <ToolbarTitle>Deadman</ToolbarTitle>
        {status && (
          <StatusPill tone={status.error ? 'err' : armed ? 'warn' : 'ok'}>
            {status.error ? 'unavailable' : armed ? 'armed' : 'idle'}
          </StatusPill>
        )}
        <ToolbarSpacer />
        <button className="btn tiny" onClick={() => void load()}>↻</button>
      </Toolbar>
      {err && <div className="banner err" role="alert">{err}</div>}
      <div className="tool-body">
        <dl className="diag-facts">
          <dt>window</dt><dd>{flat(status?.status)}</dd>
          <dt>halt mode</dt><dd>{status?.halt_mode ?? '—'}</dd>
          <dt>shred mode</dt><dd>{status?.shred_mode ?? '—'}</dd>
        </dl>
        {can('deadman.arm') && (
          <div className="quick">
            <label className="small">arm
              <input className="ui-input" value={duration} style={{ width: 90 }}
                onChange={(e) => setDuration(e.target.value)} aria-label="Arm duration" />
            </label>
            <button className="btn" disabled={busy !== ''}
              onClick={() => void call('arm', { duration })}>Arm</button>
            <button className="btn" disabled={busy !== ''}
              onClick={() => void call('reset', { duration })}>Reset</button>
            <button className="btn" disabled={busy !== ''}
              onClick={() => void call('disable')}>Disable</button>
          </div>
        )}
        {can('deadman.arm') && (
          <div className="quick">
            <label className="small">warn fractions
              <input className="ui-input" value={fractions}
                placeholder="0.5,0.1 or none"
                onChange={(e) => setFractions(e.target.value)}
                aria-label="Warn fractions" />
            </label>
            <button className="btn" disabled={busy !== ''}
              onClick={() => void call('warn', { fractions })}>Set warnings</button>
          </div>
        )}
        <div className="quick">
          <label className="small">halt mode
            <select className="ui-input" defaultValue={status?.halt_mode ?? ''}
              aria-label="Halt mode"
              onChange={(e) => void call('halt-mode', { mode: e.target.value })}>
              <option value="">—</option>
              <option value="none">none</option>
              <option value="stop">stop</option>
              <option value="shutdown">shutdown</option>
            </select>
          </label>
          <label className="small">shred mode
            <select className="ui-input" defaultValue={status?.shred_mode ?? ''}
              aria-label="Shred mode"
              onChange={(e) => void call('shred-mode', { mode: e.target.value })}>
              <option value="">—</option>
              <option value="fast">fast</option>
              <option value="thorough">thorough</option>
            </select>
          </label>
        </div>
        {can('deadman.halt') && (
          <div className="quick">
            <button className="btn primary" disabled={busy !== ''}
              onClick={() => setHalt(true)}>Halt teamserver…</button>
          </div>
        )}
        <p className="foot-note">
          The switch runs on the server. Arming never disconnects live
          operators; halting stops listeners and runs the wipe.
        </p>
      </div>
      {halt && (
        <Confirm title="Halt the teamserver?" yes="Halt"
          body="Listeners stop and the configured shutdown sequence runs. Connected operators lose the server."
          onYes={() => { setHalt(false); void call('halt') }}
          onClose={() => setHalt(false)} />
      )}
    </div>
  )
}
