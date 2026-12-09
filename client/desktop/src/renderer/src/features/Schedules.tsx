import { useCallback, useEffect, useState } from 'react'
import type { Beacon } from '../../../shared/ipc'
import { invoke } from '../hooks'
import EmptyState from '../ui/EmptyState'
import Field from '../ui/Field'
import { Toolbar, ToolbarSpacer, ToolbarTitle } from '../ui/Toolbar'

type Row = {
  id: string
  verb: string
  args: string[]
  interval: number
  runs: number
  outputs: number
  next_in: number
}

export default function Schedules(props: {
  beacon: Beacon | null
  onToast: (t: string, k?: 'ok' | 'err' | 'info') => void
}): JSX.Element {
  const [rows, setRows] = useState<Row[]>([])
  const [err, setErr] = useState('')
  const [verb, setVerb] = useState('')
  const [args, setArgs] = useState('')
  const [interval, setInterval] = useState('5m')
  const [keep, setKeep] = useState('5')
  const [output, setOutput] = useState<{ id: string; text: string } | null>(null)
  const id = props.beacon?.id

  const load = useCallback(async () => {
    if (!id) { setRows([]); return }
    try {
      const r = await invoke('schedule', { id, op: 'list' }) as { schedules?: Row[] }
      setRows(r.schedules ?? [])
      setErr('')
    } catch (e) { setErr((e as Error).message) }
  }, [id])

  useEffect(() => { void load() }, [load])

  const add = async (): Promise<void> => {
    if (!id) return
    try {
      await invoke('schedule', {
        id, op: 'add', verb: verb.trim(),
        args: args.trim() ? args.trim().split(/\s+/) : [],
        interval, keep: Number(keep) || 0
      })
      props.onToast('schedule added', 'ok')
      setVerb('')
      setArgs('')
      await load()
    } catch (e) { props.onToast((e as Error).message, 'err') }
  }

  const remove = async (r: Row): Promise<void> => {
    if (!id) return
    try {
      await invoke('schedule', { id, op: 'remove', sid: r.id })
      await load()
    } catch (e) { props.onToast((e as Error).message, 'err') }
  }

  const showOutput = async (r: Row): Promise<void> => {
    if (!id) return
    try {
      const res = await invoke('schedule', { id, op: 'output', sid: r.id }) as {
        outputs?: string[]
      }
      setOutput({ id: r.id, text: (res.outputs ?? []).join('\n\n') || '(no output yet)' })
    } catch (e) { props.onToast((e as Error).message, 'err') }
  }

  return (
    <div className="view">
      <Toolbar label="Schedules">
        <ToolbarTitle>Schedules</ToolbarTitle>
        <span className="pill">{rows.length}</span>
        <span className="muted small">{props.beacon ? `#${props.beacon.id}` : 'no target'}</span>
        <ToolbarSpacer />
        <button className="btn tiny" onClick={() => void load()}>↻</button>
      </Toolbar>
      {err && <div className="banner err" role="alert">{err}</div>}
      {!id ? (
        <EmptyState glyph="⇅" title="No target selected" hint="attach a beacon first" />
      ) : (
        <div className="tool-body">
          <div className="quick">
            <Field label="Verb" value={verb} fieldClassName="inline-field"
              onChange={(e) => setVerb(e.target.value)} />
            <Field label="Args" value={args} fieldClassName="inline-field"
              onChange={(e) => setArgs(e.target.value)} />
            <Field label="Every" value={interval} fieldClassName="inline-field"
              hint="30s / 5m / 2h / 1d"
              onChange={(e) => setInterval(e.target.value)} />
            <Field label="Keep" value={keep} fieldClassName="inline-field"
              onChange={(e) => setKeep(e.target.value)} />
            <button className="btn primary" disabled={!verb.trim()}
              onClick={() => void add()}>Add</button>
          </div>
          {rows.length === 0 ? (
            <p className="muted small">No schedules on this beacon.</p>
          ) : (
            <table className="ops-table">
              <thead>
                <tr><th scope="col">Verb</th><th scope="col">Every</th>
                  <th scope="col">Runs</th><th scope="col">Next</th>
                  <th scope="col">Output</th><th scope="col">Actions</th></tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.id}>
                    <td className="mono">{r.verb} {r.args.join(' ')}</td>
                    <td className="mono small">{r.interval}s</td>
                    <td>{r.runs}</td>
                    <td className="mono small">{r.next_in}s</td>
                    <td><button className="btn tiny"
                      onClick={() => void showOutput(r)}>
                      {r.outputs} runs
                    </button></td>
                    <td><button className="btn tiny" onClick={() => void remove(r)}>Remove</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {output && (
            <div className="profile-raw">
              <div className="quick">
                <b className="mono">output {output.id}</b>
                <button className="btn tiny" onClick={() => setOutput(null)}>Close</button>
              </div>
              <pre className="mono small">{output.text}</pre>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
