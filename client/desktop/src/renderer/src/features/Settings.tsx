import { useEffect, useState } from 'react'
import { invoke } from '../hooks'
import { buildDiagnostics } from '../lib/diagnostics'
import { snapshot } from '../lib/events'
import { PANEL_IDS } from '../workspace/panels'

export default function Settings(props: {
  paletteKey: string
  onPaletteKey: (k: string) => void
  config: string
  theme: 'dark' | 'light'
  density: 'cozy' | 'compact' | 'dense'
  onTheme: (t: 'dark' | 'light') => void
  onDensity: (d: 'cozy' | 'compact' | 'dense') => void
  platform: string
  bridge: string
  conn: string
  ident: { name: string; role: string } | null
  caps: string[]
  workspace: string
  version: string
}): JSX.Element {
  const [armory, setArmory] = useState<{ repo?: string; branch?: string } | null>(null)
  const [diagMsg, setDiagMsg] = useState('')
  const [mp, setMp] = useState<boolean | null>(null)

  useEffect(() => {
    void invoke('armory.installed')
      .then((r) => setArmory(r as { repo?: string; branch?: string }))
      .catch(() => setArmory(null))
    void invoke('multiplayer', { op: 'status' })
      .then((r) => setMp(Boolean((r as { enabled?: boolean }).enabled)))
      .catch(() => setMp(null))
  }, [])

  const toggleMp = async (): Promise<void> => {
    if (mp === null) return
    try {
      await invoke('multiplayer', { op: 'toggle', enabled: !mp })
      setMp(!mp)
    } catch (e) { setDiagMsg((e as Error).message) }
  }

  const diagnostics = (): string => buildDiagnostics({
    version: props.version,
    platform: props.platform,
    bridge: props.bridge,
    conn: props.conn,
    theme: props.theme,
    density: props.density,
    ident: props.ident,
    caps: props.caps,
    config: props.config,
    workspace: props.workspace,
    panels: PANEL_IDS.length,
    armory
  }, snapshot())

  const copyDiag = async (): Promise<void> => {
    try {
      await window.t2.clipboard(diagnostics(), 60_000)
      setDiagMsg('copied')
    } catch (e) { setDiagMsg((e as Error).message) }
  }

  const saveDiag = async (): Promise<void> => {
    try {
      const p = await window.t2.saveFile(
        'tornadoc2-diagnostics.txt', diagnostics())
      if (p) setDiagMsg(`saved ${p}`)
    } catch (e) { setDiagMsg((e as Error).message) }
  }

  return (
    <div className="view">
      <div className="pane-head"><span className="pane-title">SETTINGS</span></div>
      <div className="settings">
        <h3>Appearance</h3>
        <div className="quick" role="group" aria-label="Theme">
          {(['dark', 'light'] as const).map((t) => (
            <button key={t} className="btn" aria-pressed={props.theme === t}
              onClick={() => props.onTheme(t)}>{t}</button>
          ))}
        </div>
        <div className="quick" role="group" aria-label="Density">
          {(['cozy', 'compact', 'dense'] as const).map((d) => (
            <button key={d} className="btn" aria-pressed={props.density === d}
              onClick={() => props.onDensity(d)}>{d}</button>
          ))}
        </div>
        <h3>Connection</h3>
        <p className="mono small">{props.config || 'no config'}</p>
        <dl className="diag-facts">
          <dt>operator</dt><dd>{props.ident?.name ?? '—'}</dd>
          <dt>role</dt><dd>{props.ident?.role ?? '—'}</dd>
          <dt>bridge</dt><dd>{props.bridge}</dd>
          <dt>capabilities</dt><dd>{props.caps.length}</dd>
        </dl>
        <p className="muted small">
          Certificates, password HMAC and all HTTP live in the Python
          bridge. The renderer never holds PEM material.
        </p>

        <h3>Diagnostics</h3>
        <p className="muted small">
          Build, transport, identity, workspace and the last 40 events.
          No keys, PEM or passwords.
        </p>
        <div className="quick">
          <button className="btn" onClick={() => void copyDiag()}>
            Copy diagnostics
          </button>
          <button className="btn" onClick={() => void saveDiag()}>
            Save diagnostics…
          </button>
          {diagMsg && <span className="small muted" role="status">{diagMsg}</span>}
        </div>

        <h3>Armory source</h3>
        <p className="mono small">
          {armory?.repo ?? 'https://github.com/kamalx06/tornadoc2-armory'}
          {' · '}{armory?.branch ?? 'main'}
        </p>
        <p className="muted small">
          Read-only and pinned in the bridge. The archive and index are
          fetched from this origin only.
        </p>

        <h3>Multiplayer</h3>
        <div className="quick">
          <span className="status-pill" data-tone={mp ? 'ok' : 'idle'}>
            {mp === null ? 'unavailable' : mp ? 'enabled' : 'disabled'}
          </span>
          {props.ident?.role === 'admin' && mp !== null && (
            <button className="btn" onClick={() => void toggleMp()}>
              {mp ? 'Disable remote operators' : 'Enable remote operators'}
            </button>
          )}
        </div>

        <h3>AI provider</h3>
        <AiForm />

        <h3>Shortcuts</h3>
        <label className="small muted">Palette key (⌘/Ctrl + key)
          <input className="field" style={{ width: 60 }} maxLength={1}
            defaultValue={props.paletteKey}
            onChange={(e) => props.onPaletteKey(e.target.value)} />
        </label>
        <dl className="keys">
          <dt>⌘/Ctrl + {props.paletteKey.toUpperCase()}</dt><dd>Command palette</dd>
          <dt>Alt + P</dt><dd>Open the Panels menu</dd>
          <dt>Alt + W</dt><dd>Focus the workspace selector</dd>
          <dt>Enter</dt><dd>Attach to selection</dd>
          <dt>Esc</dt><dd>Close menu / dialog</dd>
          <dt>Alt + ←/→</dt><dd>Move active tab between panes</dd>
          <dt>Alt + 1–4</dt><dd>Move active tab to pane 1–4</dd>
          <dt>Alt + Shift + M</dt><dd>Maximise / restore pane</dd>
          <dt>Delete</dt><dd>Close active tab</dd>
        </dl>
      </div>
    </div>
  )
}


const AI_PRESETS = [
  { provider: 'anthropic', model: 'claude-sonnet-4-5', hint: 'Anthropic API key' },
  { provider: 'openai', model: 'gpt-5.4-mini', hint: 'OpenAI API key' },
  { provider: 'gemini', model: 'gemini-3.5-flash', hint: 'Google AI Studio key' },
  { provider: 'groq', model: 'openai/gpt-oss-120b', hint: 'Groq API key' },
  { provider: 'openrouter', model: 'nvidia/nemotron-3.5-lightning:free', hint: 'OpenRouter key' },
  { provider: 'ollama', model: 'llama3.3', hint: 'no key — local daemon' },
  { provider: 'claude_code', model: '', hint: 'local `claude` CLI — no key' }
] as const

function AiForm(): JSX.Element {
  const [f, setF] = useState<Record<string, string>>({})
  const [keySet, setKeySet] = useState(false)
  const [msg, setMsg] = useState('')
  const [busy, setBusy] = useState(false)
  const [saved, setSaved] = useState(false)

  useEffect(() => {
    void invoke('ai.config.get').then((r) => {
      const c = r as { provider?: string; model?: string; base_url?: string; key_set?: boolean }
      setF({ provider: c.provider ?? '', model: c.model ?? '', base_url: c.base_url ?? '' })
      setKeySet(Boolean(c.key_set))
    }).catch(() => undefined)
  }, [])

  const preset = AI_PRESETS.find((p) => p.provider === f.provider)

  const save = async (): Promise<boolean> => {
    setMsg('')
    try {
      await invoke('ai.config.set', f)
      setSaved(true)
      setKeySet(keySet || Boolean(f.api_key))
      setMsg('saved')
      return true
    } catch (e) {
      setMsg((e as Error).message)
      return false
    }
  }

  const test = async (): Promise<void> => {
    setBusy(true)
    setMsg('')
    try {
      const r = await invoke('ai.test', {}, 60_000) as {
        ms?: number; sample?: string
      }
      setMsg(`ok · ${r.ms ?? '?'} ms${r.sample ? ` · ${r.sample}` : ''}`)
    } catch (e) {
      setMsg((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="ai-form">
      <div className="quick" role="group" aria-label="Provider presets">
        {AI_PRESETS.map((p) => (
          <button key={p.provider} className="btn tiny"
            title={p.hint}
            aria-pressed={f.provider === p.provider}
            onClick={() => setF({ ...f, provider: p.provider, model: p.model })}>
            {p.provider}
          </button>
        ))}
      </div>
      <label>Provider
        <select value={f.provider ?? ''}
          onChange={(e) => setF({ ...f, provider: e.target.value })}>
          <option value="">—</option>
          {AI_PRESETS.map((p) => <option key={p.provider}>{p.provider}</option>)}
        </select>
      </label>
      <label>Model
        <input className="field" value={f.model ?? ''} list="ai-model-hints"
          placeholder={preset?.model ?? 'model id'}
          onChange={(e) => setF({ ...f, model: e.target.value })} />
      </label>
      <datalist id="ai-model-hints">
        {AI_PRESETS.filter((p) => p.provider === f.provider && p.model)
          .map((p) => <option key={p.model} value={p.model} />)}
      </datalist>
      <label>API key{' '}
        <span className={keySet ? 'ai-key set' : 'ai-key'}>
          {keySet ? '· set — leave blank to keep' : '· not set'}
        </span>
        <input className="field" type="password" autoComplete="off"
          placeholder={keySet ? 'unchanged' : (preset?.hint ?? '')}
          onChange={(e) => setF({ ...f, api_key: e.target.value })} />
      </label>
      <label>Base URL
        <input className="field" value={f.base_url ?? ''}
          placeholder="provider default"
          onChange={(e) => setF({ ...f, base_url: e.target.value })} />
      </label>
      <div className="quick">
        <button className="btn primary" onClick={() => void save()}>Save AI settings</button>
        <button className="btn" disabled={busy || (!saved && !keySet && !f.api_key)}
          onClick={() => void test()}>
          {busy ? 'testing…' : 'Test connection'}
        </button>
        {msg && <span className="small muted" role="status">{msg}</span>}
      </div>
      <p className="muted small">
        The key is written 0600 to the workstation config and is never
        echoed back to this form.
      </p>
    </div>
  )
}
