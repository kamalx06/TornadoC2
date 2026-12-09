import { useCallback, useEffect, useState } from 'react'
import { invoke } from '../hooks'
import StatusPill from '../ui/StatusPill'
import { Toolbar, ToolbarSpacer, ToolbarTitle } from '../ui/Toolbar'

type Status = { plaintext?: string[]; count?: number; migrated?: boolean }

export default function AtRest(props: {
  onToast: (t: string, k?: 'ok' | 'err' | 'info') => void
}): JSX.Element {
  const [s, setS] = useState<Status | null>(null)
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    try {
      setS(await invoke('atrest', { action: 'status' }) as Status)
      setErr('')
    } catch (e) { setErr((e as Error).message) }
  }, [])

  useEffect(() => { void load() }, [load])

  const migrate = async (): Promise<void> => {
    setBusy(true)
    try {
      await invoke('atrest', { action: 'migrate' }, 300_000)
      props.onToast('migration finished', 'ok')
      await load()
    } catch (e) {
      props.onToast((e as Error).message, 'err')
    } finally { setBusy(false) }
  }

  return (
    <div className="view">
      <Toolbar label="At-rest encryption">
        <ToolbarTitle>At-rest</ToolbarTitle>
        {s && (
          <StatusPill tone={s.count ? 'warn' : 'ok'}>
            {s.count ? `${s.count} plaintext` : 'clean'}
          </StatusPill>
        )}
        <ToolbarSpacer />
        <button className="btn tiny" onClick={() => void load()}>↻</button>
      </Toolbar>
      {err && <div className="banner err" role="alert">{err}</div>}
      <div className="tool-body">
        <p className="muted small">
          Scans the server log tree for values that should be sealed.
          Migration re-runs the at-rest pass; a backup is taken first.
        </p>
        <div className="quick">
          <button className="btn primary" disabled={busy}
            onClick={() => void migrate()}>
            {busy ? 'migrating…' : 'Run migration'}
          </button>
          <span className="small muted">
            migrated: {s?.migrated ? 'yes' : 'no'}
          </span>
        </div>
        {s?.plaintext?.length ? (
          <ul className="mono small">
            {s.plaintext.slice(0, 200).map((p) => <li key={p}>{p}</li>)}
          </ul>
        ) : <p className="muted small">No plaintext leftovers reported.</p>}
      </div>
    </div>
  )
}
