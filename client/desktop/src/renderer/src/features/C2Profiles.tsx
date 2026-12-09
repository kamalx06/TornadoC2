import { useCallback, useEffect, useState } from 'react'
import { invoke } from '../hooks'
import CopyButton from '../ui/CopyButton'
import EmptyState from '../ui/EmptyState'
import { Toolbar, ToolbarSpacer, ToolbarTitle } from '../ui/Toolbar'

type Profile = {
  name: string
  description?: string
  user_agent?: string
  paths?: string[]
  shaped?: boolean
}

export default function C2Profiles(props: {
  onToast: (t: string, k?: 'ok' | 'err' | 'info') => void
}): JSX.Element {
  const [rows, setRows] = useState<Profile[]>([])
  const [raw, setRaw] = useState<{ name: string; text: string } | null>(null)
  const [err, setErr] = useState('')

  const load = useCallback(async () => {
    try {
      const r = await invoke('c2profiles') as { profiles?: Profile[] }
      setRows(r.profiles ?? [])
      setErr('')
    } catch (e) { setErr((e as Error).message) }
  }, [])

  useEffect(() => { void load() }, [load])

  const show = async (p: Profile): Promise<void> => {
    try {
      const r = await invoke('c2profiles', { name: p.name }) as {
        profile?: unknown
      }
      setRaw({ name: p.name, text: JSON.stringify(r.profile ?? r, null, 2) })
    } catch (e) { props.onToast((e as Error).message, 'err') }
  }

  return (
    <div className="view">
      <Toolbar label="C2 profiles">
        <ToolbarTitle>C2 Profiles</ToolbarTitle>
        <span className="pill">{rows.length}</span>
        <ToolbarSpacer />
        <button className="btn tiny" onClick={() => void load()}>↻</button>
      </Toolbar>
      {err && <div className="banner err" role="alert">{err}</div>}
      <div className="tool-body">
        {rows.length === 0 ? (
          <EmptyState glyph="⌁" title="No profiles"
            hint="the server expose list is empty" />
        ) : (
          <table className="ops-table">
            <thead>
              <tr><th scope="col">Name</th><th scope="col">UA</th>
                <th scope="col">Shaped</th><th scope="col">Paths</th>
                <th scope="col">Actions</th></tr>
            </thead>
            <tbody>
              {rows.map((p) => (
                <tr key={p.name}>
                  <td className="mono">{p.name}</td>
                  <td className="mono small">{p.user_agent ?? '—'}</td>
                  <td>{p.shaped ? 'yes' : 'no'}</td>
                  <td className="mono small">{(p.paths ?? []).join(' · ') || '—'}</td>
                  <td className="ops-actions">
                    <button className="btn tiny" onClick={() => void show(p)}>
                      View JSON
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {raw && (
          <div className="profile-raw">
            <div className="quick">
              <b className="mono">{raw.name}</b>
              <CopyButton value={raw.text} label="Copy profile JSON" />
              <button className="btn tiny" onClick={() => setRaw(null)}>Close</button>
            </div>
            <pre className="mono small">{raw.text}</pre>
          </div>
        )}
        {rows[0]?.description && (
          <p className="muted small">{rows[0].description}</p>
        )}
      </div>
    </div>
  )
}
