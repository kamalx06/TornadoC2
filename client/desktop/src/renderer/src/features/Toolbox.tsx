import { useCallback, useEffect, useState } from 'react'
import type { Beacon } from '../../../shared/ipc'
import { invoke } from '../hooks'
import CopyButton from '../ui/CopyButton'
import EmptyState from '../ui/EmptyState'
import Field from '../ui/Field'
import { Toolbar, ToolbarSpacer, ToolbarTitle } from '../ui/Toolbar'

type Tab = 'verbs' | 'notes' | 'history'

type Verb = {
  verb: string
  label: string
  fields: Array<{ key: string; label: string; hint?: string }>
}

const VERBS: Verb[] = [
  { verb: 'migrate', label: 'Migrate', fields: [{ key: 'path', label: 'Path', hint: 'process to inject' }] },
  { verb: 'execmem', label: 'Exec in memory', fields: [{ key: 'path', label: 'Path' }] },
  { verb: 'spawnto', label: 'Spawn-to', fields: [{ key: 'path', label: 'Path' }] },
  { verb: 'privesc', label: 'Privesc', fields: [{ key: 'action', label: 'Action', hint: 'e.g. check' }] },
  { verb: 'persist', label: 'Persist', fields: [{ key: 'method', label: 'Method', hint: 'cron/systemd/profile' }] },
  { verb: 'make_token', label: 'Make token', fields: [
    { key: 'user', label: 'User' }, { key: 'domain', label: 'Domain' },
    { key: 'password', label: 'Password' }] },
  { verb: 'runas', label: 'Run as', fields: [
    { key: 'user', label: 'User' }, { key: 'domain', label: 'Domain' },
    { key: 'password', label: 'Password' }] },
  { verb: 'enablepriv', label: 'Enable privilege', fields: [{ key: 'name', label: 'Privilege' }] },
  { verb: 'hashdump', label: 'Hashdump', fields: [] },
  { verb: 'lsassdump', label: 'LSASS dump', fields: [] },
  { verb: 'rev2self', label: 'Rev2self', fields: [] }
]

type Note = { id: string; author?: string; text: string; tags?: string[]; ts?: number }
type History = { lines?: string[]; total?: number }

export default function Toolbox(props: {
  beacon: Beacon | null
  onToast: (t: string, k?: 'ok' | 'err' | 'info') => void
}): JSX.Element {
  const [tab, setTab] = useState<Tab>('verbs')
  const [open, setOpen] = useState<string>('')
  const [args, setArgs] = useState<Record<string, Record<string, string>>>({})
  const [notes, setNotes] = useState<Note[]>([])
  const [note, setNote] = useState('')
  const [search, setSearch] = useState('')
  const [history, setHistory] = useState<string[]>([])

  const loadNotes = useCallback(async (term = ''): Promise<void> => {
    try {
      const r = term
        ? await invoke('notes.search', { term }) as { notes?: Note[] }
        : await invoke('notes.list') as { notes?: Note[] }
      setNotes(r.notes ?? [])
    } catch (e) { props.onToast((e as Error).message, 'err') }
  }, [props])

  const loadHistory = useCallback(async (): Promise<void> => {
    try {
      const r = await invoke('history.list', { limit: 200 }) as History
      setHistory(r.lines ?? [])
    } catch (e) { props.onToast((e as Error).message, 'err') }
  }, [props])

  useEffect(() => {
    if (tab === 'notes') void loadNotes(search)
    if (tab === 'history') void loadHistory()
  }, [tab]) // eslint-disable-line react-hooks/exhaustive-deps

  const run = async (v: Verb): Promise<void> => {
    if (!props.beacon) return
    const values = args[v.verb] ?? {}
    const list = v.fields.map((f) => values[f.key] ?? '')
    try {
      const r = await invoke('task', {
        id: props.beacon.id, verb: v.verb, args: list
      }) as { task_id?: string }
      props.onToast(`${v.label} queued${r.task_id ? ` (${r.task_id})` : ''}`, 'ok')
    } catch (e) { props.onToast((e as Error).message, 'err') }
  }

  const addNote = async (): Promise<void> => {
    const text = note.trim()
    if (!text) return
    try {
      await invoke('notes.add', { text })
      setNote('')
      await loadNotes(search)
    } catch (e) { props.onToast((e as Error).message, 'err') }
  }

  return (
    <div className="view">
      <Toolbar label="Toolbox">
        <ToolbarTitle>Toolbox</ToolbarTitle>
        {props.beacon && <span className="muted small">#{props.beacon.id}</span>}
        <ToolbarSpacer />
        <div className="quick" role="tablist" aria-label="Toolbox sections">
          {(['verbs', 'notes', 'history'] as Tab[]).map((t) => (
            <button key={t} className="btn tiny" role="tab"
              aria-selected={tab === t} onClick={() => setTab(t)}>{t}</button>
          ))}
        </div>
      </Toolbar>

      {tab === 'verbs' && (
        !props.beacon
          ? <EmptyState glyph="⚒" title="No target selected" hint="attach a beacon first" />
          : (
            <div className="tool-body">
              {VERBS.map((v) => (
                <div key={v.verb} className="recipe">
                  <button className="recipe-head" aria-expanded={open === v.verb}
                    onClick={() => setOpen(open === v.verb ? '' : v.verb)}>
                    <b>{v.label}</b><span className="muted small">{v.verb}</span>
                  </button>
                  {open === v.verb && (
                    <div className="recipe-body">
                      {v.fields.map((f) => (
                        <Field key={f.key} label={f.label} hint={f.hint}
                          fieldClassName="inline-field"
                          value={args[v.verb]?.[f.key] ?? ''}
                          onChange={(e) => setArgs({
                            ...args,
                            [v.verb]: { ...(args[v.verb] ?? {}), [f.key]: e.target.value }
                          })} />
                      ))}
                      <button className="btn primary" onClick={() => void run(v)}>
                        Run {v.label}
                      </button>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )
      )}

      {tab === 'notes' && (
        <div className="tool-body">
          <div className="quick">
            <Field label="Search notes" value={search} fieldClassName="inline-field"
              onChange={(e) => setSearch(e.target.value)}
              onKeyDown={(e) => { if (e.key === 'Enter') void loadNotes(search) }} />
            <button className="btn" onClick={() => void loadNotes(search)}>Search</button>
          </div>
          <div className="quick">
            <Field label="New note" value={note} fieldClassName="inline-field"
              onChange={(e) => setNote(e.target.value)}
              onKeyDown={(e) => { if (e.key === 'Enter') void addNote() }} />
            <button className="btn primary" onClick={() => void addNote()}>Add</button>
          </div>
          {notes.length === 0
            ? <p className="muted small">No engagement notes.</p>
            : (
              <ul className="note-list">
                {notes.map((n) => (
                  <li key={n.id} className="note">
                    <div className="small muted">
                      {n.author ?? '?'} · {n.ts ? new Date(n.ts * 1000).toLocaleString() : '—'}
                    </div>
                    <p>{n.text}</p>
                    {(n.tags ?? []).map((t) => <span key={t} className="pill">{t}</span>)}
                  </li>
                ))}
              </ul>
            )}
        </div>
      )}

      {tab === 'history' && (
        <div className="tool-body">
          <div className="quick">
            <button className="btn tiny" onClick={() => void loadHistory()}>↻</button>
            <CopyButton value={history.join('\n')} label="Copy history" />
          </div>
          {history.length === 0
            ? <p className="muted small">History is empty.</p>
            : (
              <ol className="mono small history-list">
                {history.map((l, i) => <li key={i}>{l}</li>)}
              </ol>
            )}
        </div>
      )}
    </div>
  )
}
