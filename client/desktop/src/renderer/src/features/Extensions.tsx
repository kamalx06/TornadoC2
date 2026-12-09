import { useState } from 'react'
import type { Beacon } from '../../../shared/ipc'
import { invoke } from '../hooks'
import EmptyState from '../ui/EmptyState'
import Field from '../ui/Field'
import { Toolbar, ToolbarSpacer, ToolbarTitle } from '../ui/Toolbar'

type Result = { text?: string; error?: string; task_id?: string }

export default function Extensions(props: {
  beacon: Beacon | null
  onToast: (t: string, k?: 'ok' | 'err' | 'info') => void
}): JSX.Element {
  const [name, setName] = useState('')
  const [args, setArgs] = useState('')
  const [out, setOut] = useState('')
  const [busy, setBusy] = useState('')
  const id = props.beacon?.id

  const call = async (op: string): Promise<void> => {
    if (!id) return
    setBusy(op)
    setOut('')
    try {
      const r = await invoke('extension', {
        id, op, name: name.trim(),
        args: args.trim() ? args.trim().split(/\s+/) : []
      }, 120_000) as Result
      setOut(r.error ?? r.text ??
        (r.task_id ? `queued ${r.task_id}` : JSON.stringify(r, null, 2)))
      props.onToast(`${op} queued`, 'ok')
    } catch (e) {
      setOut((e as Error).message)
      props.onToast((e as Error).message, 'err')
    } finally { setBusy('') }
  }

  return (
    <div className="view">
      <Toolbar label="Extensions">
        <ToolbarTitle>Extensions</ToolbarTitle>
        <span className="muted small">{props.beacon ? `#${props.beacon.id}` : 'no target'}</span>
        <ToolbarSpacer />
      </Toolbar>
      {!id ? (
        <EmptyState glyph="⌗" title="No target selected" hint="attach a beacon first" />
      ) : (
        <div className="tool-body">
          <div className="quick">
            <Field label="Name" value={name} fieldClassName="inline-field"
              onChange={(e) => setName(e.target.value)} />
            <Field label="Args" value={args} fieldClassName="inline-field"
              onChange={(e) => setArgs(e.target.value)} />
          </div>
          <div className="quick">
            <button className="btn" disabled={busy !== ''}
              onClick={() => void call('list')}>List</button>
            <button className="btn" disabled={busy !== '' || !name}
              onClick={() => void call('info')}>Info</button>
            <button className="btn" disabled={busy !== '' || !name}
              onClick={() => void call('call')}>Call</button>
            <button className="btn" disabled={busy !== '' || !name}
              onClick={() => void call('unload')}>Unload</button>
          </div>
          <p className="muted small">
            Loading needs a local .wasm file; use the terminal for
            `extension load &lt;path&gt;`.
          </p>
          {out && <pre className="mono small profile-raw">{out}</pre>}
        </div>
      )}
    </div>
  )
}
