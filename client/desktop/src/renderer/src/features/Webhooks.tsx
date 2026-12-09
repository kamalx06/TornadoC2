import { useCallback, useEffect, useState } from 'react'
import { invoke } from '../hooks'
import EmptyState from '../ui/EmptyState'
import Field from '../ui/Field'
import { Confirm } from '../ui/Prompt'
import SideSheet from '../ui/SideSheet'
import StatusPill from '../ui/StatusPill'
import { Toolbar, ToolbarSpacer, ToolbarTitle } from '../ui/Toolbar'

type Hook = {
  id: string
  name: string
  kind: string
  url: string
  events?: string[]
  min_severity?: string
  added_by?: string
}

type Form = { name: string; kind: string; url: string; events: string; min_severity: string }

export default function Webhooks(props: {
  onToast: (t: string, k?: 'ok' | 'err' | 'info') => void
}): JSX.Element {
  const [rows, setRows] = useState<Hook[]>([])
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState('')
  const [open, setOpen] = useState(false)
  const [form, setForm] = useState<Form>({
    name: '', kind: 'slack', url: '', events: 'new-beacon', min_severity: 'info'
  })
  const [formErr, setFormErr] = useState('')
  const [remove, setRemove] = useState<Hook | null>(null)

  const load = useCallback(async () => {
    try {
      const r = await invoke('webhooks', { op: 'list' }) as { webhooks?: Hook[] }
      setRows(r.webhooks ?? [])
      setErr('')
    } catch (e) { setErr((e as Error).message) }
  }, [])

  useEffect(() => { void load() }, [load])

  const submit = async (): Promise<void> => {
    setFormErr('')
    if (!form.name.trim() || !form.url.trim()) {
      setFormErr('name and URL are required')
      return
    }
    setBusy('add')
    try {
      await invoke('webhooks', {
        op: 'add', name: form.name.trim(), kind: form.kind,
        url: form.url.trim(),
        events: form.events.split(',').map((e) => e.trim()).filter(Boolean),
        min_severity: form.min_severity
      }, 60_000)
      props.onToast('webhook added', 'ok')
      setOpen(false)
      setForm({ name: '', kind: 'slack', url: '', events: 'new-beacon', min_severity: 'info' })
      await load()
    } catch (e) { setFormErr((e as Error).message) } finally { setBusy('') }
  }

  const act = async (op: string, h: Hook): Promise<void> => {
    setBusy(`${op}:${h.id}`)
    try {
      await invoke('webhooks', { op, id: h.id }, 60_000)
      props.onToast(`${h.name}: ${op} ok`, 'ok')
      if (op === 'remove') setRemove(null)
      await load()
    } catch (e) { props.onToast((e as Error).message, 'err') } finally { setBusy('') }
  }

  return (
    <div className="view">
      <Toolbar label="Webhooks">
        <ToolbarTitle>Webhooks</ToolbarTitle>
        <span className="pill">{rows.length}</span>
        <ToolbarSpacer />
        <button className="btn tiny" onClick={() => setOpen(true)}>+ Add</button>
        <button className="btn tiny" onClick={() => void load()}>↻</button>
      </Toolbar>
      {err && <div className="banner err" role="alert">{err}</div>}
      <div className="tool-body">
        {rows.length === 0 ? (
          <EmptyState glyph="⇗" title="No webhooks"
            hint="notify Slack, Discord or a generic URL on events" />
        ) : (
          <table className="ops-table">
            <thead>
              <tr><th scope="col">Name</th><th scope="col">Kind</th>
                <th scope="col">Events</th><th scope="col">Severity</th>
                <th scope="col">By</th><th scope="col">Actions</th></tr>
            </thead>
            <tbody>
              {rows.map((h) => (
                <tr key={h.id}>
                  <td className="mono">{h.name}</td>
                  <td>{h.kind}</td>
                  <td className="small">{(h.events ?? []).join(', ')}</td>
                  <td><StatusPill tone="idle">{h.min_severity ?? 'info'}</StatusPill></td>
                  <td className="mono small">{h.added_by ?? '—'}</td>
                  <td className="ops-actions">
                    <button className="btn tiny" disabled={busy !== ''}
                      onClick={() => void act('test', h)}>Test</button>
                    <button className="btn tiny" disabled={busy !== ''}
                      onClick={() => setRemove(h)}>Remove</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <p className="foot-note">URLs are stored sealed; the URL is not echoed back.</p>
      </div>

      {open && (
        <SideSheet title="Add webhook" dirty={Boolean(form.name || form.url)}
          label="Add webhook" onClose={() => setOpen(false)}
          footer={
            <>
              <button className="btn" onClick={() => setOpen(false)}>Cancel</button>
              <button className="btn primary" disabled={busy !== ''}
                onClick={() => void submit()}>Add</button>
            </>
          }>
          {formErr && <div className="banner err" role="alert">{formErr}</div>}
          <Field label="Name" value={form.name} autoFocus
            onChange={(e) => setForm({ ...form, name: e.target.value })} />
          <label className="ui-field"><span>Kind</span>
            <select className="ui-input" value={form.kind}
              onChange={(e) => setForm({ ...form, kind: e.target.value })}>
              {['slack', 'discord', 'generic'].map((k) => <option key={k}>{k}</option>)}
            </select>
          </label>
          <Field label="URL" value={form.url} type="url"
            onChange={(e) => setForm({ ...form, url: e.target.value })} />
          <Field label="Events" value={form.events}
            hint="comma separated, e.g. new-beacon, finding"
            onChange={(e) => setForm({ ...form, events: e.target.value })} />
          <label className="ui-field"><span>Minimum severity</span>
            <select className="ui-input" value={form.min_severity}
              onChange={(e) => setForm({ ...form, min_severity: e.target.value })}>
              {['info', 'warn', 'err'].map((s) => <option key={s}>{s}</option>)}
            </select>
          </label>
        </SideSheet>
      )}
      {remove && (
        <Confirm title={`Remove ${remove.name}?`} yes="Remove"
          body="Deliveries to this hook stop immediately."
          onYes={() => void act('remove', remove)}
          onClose={() => setRemove(null)} />
      )}
    </div>
  )
}
