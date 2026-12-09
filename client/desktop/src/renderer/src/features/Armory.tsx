import { useCallback, useEffect, useState } from 'react'
import { invoke } from '../hooks'
import DataGrid, { type Column } from '../ui/DataGrid'
import IconButton from '../ui/IconButton'
import { Confirm } from '../ui/Prompt'
import StatusPill from '../ui/StatusPill'

type Meta = {
  name: string
  format?: string
  description?: string
  version?: string
  installed?: boolean
  installed_version?: string
  sha256?: string
}
type Catalogue = {
  repo: string
  branch: string
  commit?: string
  fetched_at?: number
  stale?: boolean
  error?: string
  catalogue: Meta[]
}

function ago(ts?: number): string {
  if (!ts) return 'never'
  const s = Math.max(0, Math.floor(Date.now() / 1000 - ts))
  if (s < 60) return `${s}s ago`
  if (s < 3600) return `${Math.floor(s / 60)}m ago`
  return `${Math.floor(s / 3600)}h ago`
}

export default function Armory(props: {
  caps?: string[]
  onToast: (t: string, k?: 'ok' | 'err' | 'info') => void
}): JSX.Element {
  const [cat, setCat] = useState<Catalogue | null>(null)
  const [rows, setRows] = useState<Meta[]>([])
  const [err, setErr] = useState('')
  const [lineErr, setLineErr] = useState<Record<string, string>>({})
  const [busy, setBusy] = useState('')
  const [remove, setRemove] = useState<Meta | null>(null)
  const manage = (props.caps ?? []).includes('armory.manage')

  const load = useCallback(async (refresh = false) => {
    try {
      const r = (await invoke('armory.list', { refresh })) as Catalogue
      setCat(r)
      setRows(r.catalogue ?? [])
      setErr(r.error ?? '')
    } catch (e) {
      setErr((e as Error).message)
    }
  }, [])

  useEffect(() => { void load() }, [load])

  const act = useCallback(async (method: string, row: Meta) => {
    setBusy(row.name)
    setLineErr((old) => ({ ...old, [row.name]: '' }))
    try {
      const r = (await invoke(method, {
        names: [row.name], replace: true
      })) as { failed?: Array<{ error: string }> }
      const fail = r.failed?.[0]
      if (fail) throw new Error(fail.error)
      props.onToast(
        method === 'armory.uninstall' ? `removed ${row.name}`
          : method === 'armory.update' ? `updated ${row.name}`
            : `installed ${row.name}`, 'ok')
      await load(true)
    } catch (e) {
      const msg = (e as Error).message
      setLineErr((old) => ({ ...old, [row.name]: msg }))
      props.onToast(msg, 'err')
      await load()
    } finally { setBusy('') }
  }, [load, props])

  const updateIndex = useCallback(async () => {
    setBusy('*')
    try {
      const r = (await invoke('armory.update', {})) as { count?: number }
      props.onToast(`index: ${r.count ?? 0} entries`, 'ok')
      await load()
    } catch (e) {
      props.onToast((e as Error).message, 'err')
    } finally { setBusy('') }
  }, [load, props])

  const updateAll = useCallback(async () => {
    setBusy('all')
    try {
      const r = (await invoke('armory.update', { all: true })) as {
        done?: unknown[]; failed?: unknown[]
      }
      props.onToast(
        `updated ${r.done?.length ?? 0}, failed ${r.failed?.length ?? 0}`, 'ok')
      await load()
    } catch (e) {
      props.onToast((e as Error).message, 'err')
    } finally { setBusy('') }
  }, [load, props])

  const source = cat?.repo ?? 'https://github.com/kamalx06/tornadoc2-armory'
  const installed = rows.filter((r) => r.installed).length
  const columns: Array<Column<Meta>> = [
    { key: 'name', label: 'NAME', width: 'minmax(130px, 0.9fr)', mono: true,
      sort: (a, b) => a.name.localeCompare(b.name), render: (r) => r.name },
    { key: 'format', label: 'FORMAT', width: '80px', render: (r) => r.format ?? '—' },
    { key: 'version', label: 'VERSION', width: '76px', mono: true,
      render: (r) => r.version || '—' },
    { key: 'state', label: 'STATE', width: '90px',
      render: (r) => r.installed
        ? <StatusPill tone={r.installed_version === r.version ? 'ok' : 'warn'}>
            {r.installed_version === r.version ? 'current' : 'stale'}
          </StatusPill>
        : <span className="muted">available</span> },
    { key: 'desc', label: 'DESCRIPTION', width: 'minmax(150px, 1.5fr)',
      render: (r) => <span className="muted ellipsis">{r.description ?? ''}</span> },
    { key: 'err', label: 'ERROR', width: 'minmax(110px, 1fr)',
      render: (r) => lineErr[r.name]
        ? <span className="errc ellipsis" title={lineErr[r.name]}>{lineErr[r.name]}</span>
        : '—' }
  ]

  const actions = [
    { id: 'install', label: 'Install', onSelect: (r: Meta) => void act('armory.install', r),
      disabled: (r: Meta) => !manage || Boolean(busy) || Boolean(r.installed) },
    { id: 'update', label: 'Update', onSelect: (r: Meta) => void act('armory.update', r),
      disabled: (r: Meta) => !manage || Boolean(busy) || !r.installed ||
        r.installed_version === r.version },
    { id: 'remove', label: 'Remove', onSelect: (r: Meta) => setRemove(r),
      disabled: (r: Meta) => !manage || Boolean(busy) || !r.installed }
  ]

  return (
    <div className="view armory">
      <DataGrid<Meta> label="Armory" rows={rows} columns={columns}
        getKey={(r) => r.name} rowText={(r) =>
          `${r.name} ${r.format ?? ''} ${r.version ?? ''} ${r.description ?? ''}`}
        actions={actions}
        rowClass={(r) => (r.installed ? 'armory-installed' : '')}
        onRefresh={() => void load(true)} busy={Boolean(busy)}
        error={err && !rows.length ? err : undefined}
        headerAction={
          <span className="quick">
            <button className="btn tiny" disabled={!manage || Boolean(busy)}
              onClick={() => void updateAll()}>Update all</button>
            <IconButton label="Update index" disabled={Boolean(busy)}
              onClick={() => void updateIndex()}>↻</IconButton>
            <StatusPill tone="idle">{installed} installed</StatusPill>
          </span>
        }
        emptyTitle="Catalogue is empty"
        emptyHint="Update the index from the locked source"
        hint={`locked source · ${source} · ${cat?.branch ?? 'main'} · fetched ${ago(cat?.fetched_at)}`} />

      <div className="armory-source mono small">
        <span className="muted">source:</span> {source}
        {cat?.branch ? <span className="muted"> · {cat.branch}</span> : null}
        {cat?.commit ? <span className="muted"> · {cat.commit.slice(0, 12)}</span> : null}
        <span className="muted"> · locked</span>
        {cat?.stale && <span className="warnc"> · cached {ago(cat.fetched_at)}</span>}
      </div>

      {err && rows.length > 0 && (
        <div className={`banner ${cat?.stale ? 'warn' : 'err'}`} role="alert">
          {cat?.stale ? 'offline — cached index: ' : ''}{err}
        </div>
      )}

      {remove && (
        <Confirm title="Remove extension" yes="Remove"
          body={`Remove ${remove.name} from the installed armory?`}
          onClose={() => setRemove(null)}
          onYes={() => { setRemove(null); void act('armory.uninstall', remove) }} />
      )}
    </div>
  )
}
