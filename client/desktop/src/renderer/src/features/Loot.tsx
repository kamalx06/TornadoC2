import { useCallback, useEffect, useState } from 'react'
import { invoke } from '../hooks'
import EmptyState from '../ui/EmptyState'
import { Confirm } from '../ui/Prompt'
import { Toolbar, ToolbarSpacer, ToolbarTitle } from '../ui/Toolbar'

type Row = {
  sha256: string
  name: string
  size: number
  ts: number
  added_by?: string
  source_path?: string
  source_beacon?: number
}

function ago(ts: number): string {
  const s = Math.max(0, Math.floor(Date.now() / 1000 - ts))
  if (s < 3600) return `${Math.floor(s / 60)}m ago`
  if (s < 86_400) return `${Math.floor(s / 3600)}h ago`
  return `${Math.floor(s / 86_400)}d ago`
}

function size(n: number): string {
  if (n < 1024) return `${n} B`
  if (n < 1 << 20) return `${(n / 1024).toFixed(1)} KiB`
  if (n < 1 << 30) return `${(n / (1 << 20)).toFixed(1)} MiB`
  return `${(n / (1 << 30)).toFixed(2)} GiB`
}

export default function Loot(props: {
  onToast: (t: string, k?: 'ok' | 'err' | 'info') => void
}): JSX.Element {
  const [rows, setRows] = useState<Row[]>([])
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState('')
  const [remove, setRemove] = useState<Row | null>(null)

  const load = useCallback(async () => {
    try {
      const r = await invoke('loot', { op: 'list' }) as { files?: Row[] }
      setRows(r.files ?? [])
      setErr('')
    } catch (e) { setErr((e as Error).message) }
  }, [])

  useEffect(() => { void load() }, [load])

  const download = async (r: Row): Promise<void> => {
    const path = await window.t2.pickPath(r.name)
    if (!path) return
    setBusy(r.sha256)
    try {
      await invoke('loot', { op: 'get', sha256: r.sha256, path }, 300_000)
      props.onToast(`saved ${path}`, 'ok')
    } catch (e) { props.onToast((e as Error).message, 'err') } finally { setBusy('') }
  }

  const upload = async (): Promise<void> => {
    const path = await window.t2.pickOpen()
    if (!path) return
    setBusy('upload')
    try {
      await invoke('loot', { op: 'upload', path }, 300_000)
      props.onToast('file uploaded', 'ok')
      await load()
    } catch (e) { props.onToast((e as Error).message, 'err') } finally { setBusy('') }
  }

  const del = async (): Promise<void> => {
    if (!remove) return
    try {
      await invoke('loot', { op: 'delete', sha256: remove.sha256 })
      props.onToast(`${remove.name} deleted`, 'ok')
      setRemove(null)
      await load()
    } catch (e) { props.onToast((e as Error).message, 'err') }
  }

  return (
    <div className="view">
      <Toolbar label="Loot">
        <ToolbarTitle>Loot</ToolbarTitle>
        <span className="pill">{rows.length}</span>
        <ToolbarSpacer />
        <button className="btn tiny" disabled={busy !== ''}
          onClick={() => void upload()}>Upload local</button>
        <button className="btn tiny" onClick={() => void load()}>↻</button>
      </Toolbar>
      {err && <div className="banner err" role="alert">{err}</div>}
      <div className="tool-body">
        {rows.length === 0 ? (
          <EmptyState glyph="⤓" title="Loot store is empty"
            hint="beacon downloads land here when loot is enabled" />
        ) : (
          <table className="ops-table">
            <thead>
              <tr><th scope="col">Name</th><th scope="col">Size</th>
                <th scope="col">Source</th><th scope="col">By</th>
                <th scope="col">When</th><th scope="col">Actions</th></tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.sha256}>
                  <td className="mono">{r.name}</td>
                  <td className="mono small">{size(r.size)}</td>
                  <td className="mono small">{r.source_path ?? (r.source_beacon ? `#${r.source_beacon}` : '—')}</td>
                  <td className="mono small">{r.added_by ?? '—'}</td>
                  <td className="mono small">{ago(r.ts)}</td>
                  <td className="ops-actions">
                    <button className="btn tiny" disabled={busy !== ''}
                      onClick={() => void download(r)}>Get</button>
                    <button className="btn tiny" onClick={() => setRemove(r)}>Delete</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <p className="foot-note">
          Files are keyed by SHA-256 and re-verified after download.
        </p>
      </div>
      {remove && (
        <Confirm title={`Delete ${remove.name}?`} yes="Delete"
          body="Only the first uploader may delete. Other operators lose access to this blob."
          onYes={() => void del()} onClose={() => setRemove(null)} />
      )}
    </div>
  )
}
