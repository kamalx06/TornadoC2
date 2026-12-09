import { useCallback, useEffect, useState } from 'react'
import { invoke } from '../hooks'
import EmptyState from '../ui/EmptyState'
import Field from '../ui/Field'
import IconButton from '../ui/IconButton'
import { Confirm } from '../ui/Prompt'
import SideSheet from '../ui/SideSheet'
import StatusPill from '../ui/StatusPill'
import { Toolbar, ToolbarSpacer, ToolbarTitle } from '../ui/Toolbar'

type Operator = {
  name: string
  role: string
  revoked?: boolean
  added?: number
}

type ExportResult = {
  name: string
  role: string
  config_b64: string
  sha256: string
  bytes: number
  ca_sha256?: string | null
  cert_sha256?: string | null
  signed?: boolean
}

type AddForm = {
  name: string
  role: string
  password: string
  confirm: string
}

const ROLES = ['viewer', 'guardian', 'operator', 'admin'] as const
const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/

function ago(ts?: number): string {
  if (!ts) return '—'
  const s = Math.max(0, Math.floor(Date.now() / 1000 - ts))
  if (s < 60) return `${s}s ago`
  if (s < 3600) return `${Math.floor(s / 60)}m ago`
  if (s < 86_400) return `${Math.floor(s / 3600)}h ago`
  return `${Math.floor(s / 86_400)}d ago`
}

function fp(value?: string | null): string {
  return value ? `${value.slice(0, 16)}…${value.slice(-8)}` : '—'
}

export default function Operators(props: {
  caps?: string[]
  me?: string
  onToast: (t: string, k?: 'ok' | 'err' | 'info') => void
}): JSX.Element {
  const caps = props.caps ?? []
  const can = (c: string): boolean => caps.includes(c)
  const canAdd = can('operator.add')
  const canRemove = can('operator.remove')
  const canRole = can('operator.set_role')
  const canPasswdOther = can('operator.passwd.other')
  const canExportOther = can('operator.export.other')
  const canExportAdmin = can('operator.export.other.admin')
  const canPasswdAdmin = can('operator.passwd.other.admin')

  const [rows, setRows] = useState<Operator[]>([])
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState('')
  const [addOpen, setAddOpen] = useState(false)
  const [form, setForm] = useState<AddForm>({ name: '', role: 'operator', password: '', confirm: '' })
  const [formErr, setFormErr] = useState<Partial<Record<keyof AddForm, string>>>({})
  const [passwdFor, setPasswdFor] = useState<Operator | null>(null)
  const [passwd, setPasswd] = useState('')
  const [passwdConfirm, setPasswdConfirm] = useState('')
  const [passwdErr, setPasswdErr] = useState('')
  const [exported, setExported] = useState<ExportResult | null>(null)
  const [remove, setRemove] = useState<Operator | null>(null)

  const load = useCallback(async () => {
    try {
      const r = await invoke('operators.list') as { operators?: Operator[] }
      setRows(r.operators ?? [])
      setErr('')
    } catch (e) {
      setErr((e as Error).message)
    }
  }, [])

  useEffect(() => { void load() }, [load])

  const run = async (key: string, method: string,
    params: Record<string, unknown> = {}): Promise<unknown | null> => {
    setBusy(key)
    setErr('')
    try {
      return await invoke(method, params, 120_000)
    } catch (e) {
      setErr((e as Error).message)
      return null
    } finally {
      setBusy('')
    }
  }

  const exportConfig = async (op: Operator): Promise<void> => {
    const r = await run(`export:${op.name}`, 'operators.export', { name: op.name })
    if (!r) return
    const res = r as ExportResult
    if (!res.config_b64) {
      setErr('server returned no config blob')
      return
    }
    setExported(res)
  }

  const saveCfg = async (): Promise<void> => {
    if (!exported) return
    try {
      const bytes = atob(exported.config_b64)
      const p = await window.t2.saveFile(`${exported.name}.cfg`, bytes)
      if (p) props.onToast(`saved ${p}`, 'ok')
    } catch (e) {
      props.onToast((e as Error).message, 'err')
    }
  }

  const copyCfg = async (): Promise<void> => {
    if (!exported) return
    try {
      await window.t2.clipboard(atob(exported.config_b64), 60_000)
      props.onToast('config copied — clear the clipboard when done', 'ok')
    } catch (e) {
      props.onToast((e as Error).message, 'err')
    }
  }

  const submitAdd = async (): Promise<void> => {
    const next: Partial<Record<keyof AddForm, string>> = {}
    const name = form.name.trim()
    if (!name) next.name = 'name is required'
    else if (!NAME_RE.test(name)) {
      next.name = '1–64 chars, start alphanumeric, then . _ - only'
    }
    if (form.password !== form.confirm) next.confirm = 'passwords do not match'
    setFormErr(next)
    if (Object.keys(next).length) return
    const r = await run('add', 'operators.add', {
      name, role: form.role, password: form.password
    }) as { export?: ExportResult; export_error?: string } | null
    if (!r) return
    setAddOpen(false)
    setForm({ name: '', role: 'operator', password: '', confirm: '' })
    await load()
    if (r.export && r.export.config_b64) {
      setExported({ ...r.export, name })
      props.onToast(`${name} added and exported`, 'ok')
    } else if (r.export) {
      props.onToast(
        `${name} added; config written on the server only`, 'ok')
    } else {
      props.onToast(`${name} added without an export`, 'info')
    }
  }

  const setRole = async (op: Operator, role: string): Promise<void> => {
    if (role === op.role) return
    const r = await run(`role:${op.name}`, 'operators.setRole', { name: op.name, role })
    if (r) {
      props.onToast(`${op.name} is now ${role}`, 'ok')
      await load()
    }
  }

  const submitPasswd = async (): Promise<void> => {
    if (!passwdFor) return
    if (passwd !== passwdConfirm) {
      setPasswdErr('passwords do not match')
      return
    }
    setPasswdErr('')
    const r = await run(`passwd:${passwdFor.name}`, 'operators.passwd', {
      name: passwdFor.name, password: passwd
    }) as { config_b64?: string; config_sha256?: string } | null
    if (!r) return
    const target = passwdFor
    setPasswdFor(null)
    setPasswd('')
    setPasswdConfirm('')
    props.onToast(passwd
      ? `password set for ${target.name}`
      : `second factor cleared for ${target.name}`, 'ok')
    if (r.config_b64) {
      setExported({
        name: target.name,
        role: target.role,
        config_b64: r.config_b64,
        sha256: r.config_sha256 ?? '',
        bytes: atob(r.config_b64).length
      })
    }
  }

  const submitRemove = async (): Promise<void> => {
    if (!remove) return
    const r = await run(`remove:${remove.name}`, 'operators.remove', { name: remove.name })
    if (r) {
      props.onToast(`${remove.name} removed`, 'ok')
      setRemove(null)
      await load()
    }
  }

  const adminBlocked = (op: Operator): boolean => op.role === 'admin'
  const self = rows.find((r) => r.name === props.me)
  const others = rows.filter((r) => r.name !== props.me)

  return (
    <div className="view operators">
      <Toolbar label="Operators">
        <ToolbarTitle>Operators</ToolbarTitle>
        <span className="pill">{rows.length}</span>
        <ToolbarSpacer />
        {canAdd && (
          <button className="btn tiny" onClick={() => setAddOpen(true)}>
            + Add operator
          </button>
        )}
        <IconButton label="Refresh operators" onClick={() => void load()}>↻</IconButton>
      </Toolbar>

      {err && <div className="banner err" role="alert">{err}</div>}

      <div className="ops-scroll">
        {self && (
          <div className="ops-self">
            <div>
              <b>{self.name}</b> <StatusPill tone="ok">{self.role}</StatusPill>
              <span className="muted small"> you</span>
            </div>
            <div className="ops-self-actions">
              <button className="btn tiny" disabled={busy !== ''}
                onClick={() => void exportConfig(self)}>
                {busy === `export:${self.name}` ? 'exporting…' : 'Export my config'}
              </button>
              <button className="btn tiny" onClick={() => {
                setPasswdFor(self); setPasswd(''); setPasswdConfirm(''); setPasswdErr('')
              }}>Change my password</button>
            </div>
          </div>
        )}

        {rows.length === 0 ? (
          <EmptyState glyph="◎" title="No operators"
            hint={canAdd ? 'add the first operator' : 'operator.list is required for the roster'} />
        ) : (
          <table className="ops-table">
            <thead>
              <tr>
                <th scope="col">Name</th>
                <th scope="col">Role</th>
                <th scope="col">Added</th>
                <th scope="col">State</th>
                <th scope="col">Actions</th>
              </tr>
            </thead>
            <tbody>
              {others.map((op) => {
                const admin = adminBlocked(op)
                const canExport = canExportOther && !op.revoked &&
                  (!admin || canExportAdmin)
                const canPass = canPasswdOther && (!admin || canPasswdAdmin)
                return (
                  <tr key={op.name} data-revoked={op.revoked || undefined}>
                    <td className="mono">{op.name}</td>
                    <td>
                      {canRole && !admin && op.name !== props.me ? (
                        <select className="ui-input compact-select"
                          aria-label={`Role for ${op.name}`}
                          value={op.role}
                          disabled={busy !== ''}
                          onChange={(e) => void setRole(op, e.target.value)}>
                          {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
                        </select>
                      ) : (
                        <StatusPill tone={admin ? 'warn' : 'idle'}>{op.role}</StatusPill>
                      )}
                    </td>
                    <td className="mono muted small">{ago(op.added)}</td>
                    <td>
                      {op.revoked
                        ? <StatusPill tone="err">revoked</StatusPill>
                        : <StatusPill tone="ok">active</StatusPill>}
                    </td>
                    <td className="ops-actions">
                      <button className="btn tiny" disabled={!canExport || busy !== ''}
                        title={op.revoked ? 'revoked targets cannot be exported'
                          : !canExport
                            ? 'exporting this account requires the local console'
                            : undefined}
                        onClick={() => void exportConfig(op)}>
                        Export
                      </button>
                      <button className="btn tiny" disabled={!canPass || busy !== ''}
                        title={!canPass
                          ? 'resetting this password requires the local console'
                          : undefined}
                        onClick={() => {
                          setPasswdFor(op); setPasswd(''); setPasswdConfirm('')
                          setPasswdErr('')
                        }}>
                        Password
                      </button>
                      <button className="btn tiny"
                        disabled={!canRemove || admin || op.name === props.me || busy !== ''}
                        title={admin
                          ? 'removing an admin requires the local console'
                          : op.name === props.me ? 'cannot remove yourself' : undefined}
                        onClick={() => setRemove(op)}>
                        Remove
                      </button>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        )}
        <p className="foot-note">
          Admin accounts are minted on the team server’s local console; remote
          actions on an admin are marked.
        </p>
      </div>

      {addOpen && (
        <SideSheet title="Add operator" dirty={Boolean(form.name || form.password)}
          label="Add operator"
          onClose={() => { setAddOpen(false); setFormErr({}) }}
          footer={
            <>
              <button className="btn" onClick={() => setAddOpen(false)}>Cancel</button>
              <button className="btn primary" disabled={busy !== ''}
                onClick={() => void submitAdd()}>
                {busy === 'add' ? 'Adding…' : 'Add and export'}
              </button>
            </>
          }>
          <Field label="Name" value={form.name} autoFocus
            placeholder="alice" error={formErr.name}
            hint="1–64 chars; starts with a letter or digit"
            onChange={(e) => setForm({ ...form, name: e.target.value })} />
          <Field label="Password (optional)" type="password" autoComplete="new-password"
            value={form.password}
            hint="adds the HMAC second factor; blank keeps cert-only auth"
            onChange={(e) => setForm({ ...form, password: e.target.value })} />
          <Field label="Confirm password" type="password" autoComplete="new-password"
            value={form.confirm} error={formErr.confirm}
            onChange={(e) => setForm({ ...form, confirm: e.target.value })} />
          <label className="ui-field">
            <span>Role</span>
            <select className="ui-input" value={form.role}
              onChange={(e) => setForm({ ...form, role: e.target.value })}>
              {ROLES.map((r) => (
                <option key={r} value={r} disabled={r === 'admin'}>
                  {r}{r === 'admin' ? ' — local console only' : ''}
                </option>
              ))}
            </select>
            <span className="ui-hint">adding an admin requires the server console</span>
          </label>
          <p className="muted small">
            A fresh config is written on the server and, when the caller may
            export other operators, returned here for hand-off.
          </p>
        </SideSheet>
      )}

      {passwdFor && (
        <SideSheet title={`Password for ${passwdFor.name}`}
          dirty={Boolean(passwd)} label="Set operator password"
          onClose={() => setPasswdFor(null)}
          footer={
            <>
              <button className="btn" onClick={() => setPasswdFor(null)}>Cancel</button>
              <button className="btn primary" disabled={busy !== ''}
                onClick={() => void submitPasswd()}>
                {busy.startsWith('passwd:') ? 'Saving…' : 'Set password'}
              </button>
            </>
          }>
          <Field label="New password" type="password" autoComplete="new-password"
            value={passwd} autoFocus
            hint="blank clears the second factor (cert-only auth)"
            onChange={(e) => setPasswd(e.target.value)} />
          <Field label="Confirm password" type="password" autoComplete="new-password"
            value={passwdConfirm} error={passwdErr}
            onChange={(e) => setPasswdConfirm(e.target.value)} />
          {passwdFor.name === props.me && (
            <p className="muted small">
              Changing your own password returns a fresh config — save it or
              reconnect with it.
            </p>
          )}
        </SideSheet>
      )}

      {exported && (
        <SideSheet title={`Export ${exported.name}`} label="Exported config"
          onClose={() => setExported(null)}
          footer={
            <>
              <button className="btn" onClick={() => void copyCfg()}>Copy config</button>
              <button className="btn primary" onClick={() => void saveCfg()}>Save .cfg</button>
            </>
          }>
          <div className="banner warn">
            This file carries the client key. Anyone holding it can act as
            <b> {exported.name}</b> — hand it over over an authenticated channel
            and delete stray copies.
          </div>
          <dl className="ops-export">
            <dt>Role</dt><dd>{exported.role}</dd>
            <dt>Size</dt><dd className="mono">{exported.bytes || '—'} bytes</dd>
            <dt>SHA-256</dt><dd className="mono">{exported.sha256 || '—'}</dd>
            <dt>CA fingerprint</dt><dd className="mono">{fp(exported.ca_sha256)}</dd>
            <dt>Cert fingerprint</dt><dd className="mono">{fp(exported.cert_sha256)}</dd>
            <dt>Signed</dt>
            <dd>{exported.signed ? 'yes' : 'no'}</dd>
          </dl>
          <p className="muted small">
            Compare the fingerprints with the server console before trusting
            the hand-off. The config is mode 0600 on the server.
          </p>
        </SideSheet>
      )}

      {remove && (
        <Confirm title={`Remove ${remove.name}?`}
          body={`The registry entry and its cert/key files are deleted. ${remove.name} must be re-added to reconnect.`}
          yes="Remove" onYes={() => void submitRemove()}
          onClose={() => setRemove(null)} />
      )}
    </div>
  )
}
