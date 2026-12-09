import { useCallback, useEffect, useState } from 'react'
import { invoke } from '../hooks'
import CopyButton from '../ui/CopyButton'
import EmptyState from '../ui/EmptyState'
import { Toolbar, ToolbarSpacer, ToolbarTitle } from '../ui/Toolbar'

type Line = { label: string; command: string }
type Recipe = {
  name: string
  title: string
  category: string
  summary: string
  lines: Line[]
}

export default function Recipes(props: {
  onRun?: (command: string) => void
  onToast: (t: string, k?: 'ok' | 'err' | 'info') => void
}): JSX.Element {
  const [rows, setRows] = useState<Recipe[]>([])
  const [open, setOpen] = useState<string>('')
  const [err, setErr] = useState('')

  const load = useCallback(async () => {
    try {
      const r = await invoke('recipes.list') as { recipes?: Recipe[] }
      setRows(r.recipes ?? [])
      setErr('')
    } catch (e) { setErr((e as Error).message) }
  }, [])

  useEffect(() => { void load() }, [load])

  return (
    <div className="view">
      <Toolbar label="Recipes">
        <ToolbarTitle>Recipes</ToolbarTitle>
        <span className="pill">{rows.length}</span>
        <ToolbarSpacer />
        <button className="btn tiny" onClick={() => void load()}>↻</button>
      </Toolbar>
      {err && <div className="banner err" role="alert">{err}</div>}
      <div className="tool-body">
        {rows.length === 0 && (
          <EmptyState glyph="≡" title="No recipes" hint="recipes ship with the client" />
        )}
        {rows.map((r) => (
          <div key={r.name} className="recipe">
            <button className="recipe-head" aria-expanded={open === r.name}
              onClick={() => setOpen(open === r.name ? '' : r.name)}>
              <span className="muted small">{r.category}</span>
              <b>{r.title}</b>
            </button>
            {open === r.name && (
              <div className="recipe-body">
                <p className="muted small">{r.summary}</p>
                {r.lines.map((ln) => (
                  <div key={ln.label} className="recipe-line">
                    <span className="muted small">{ln.label}</span>
                    <code className="mono small">{ln.command}</code>
                    <CopyButton value={ln.command} label={`Copy ${ln.label}`} />
                    {props.onRun && (
                      <button className="btn tiny" onClick={() => props.onRun!(ln.command)}>
                        Run
                      </button>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  )
}
