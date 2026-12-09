import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { invoke } from '../hooks'
import CopyButton from '../ui/CopyButton'
import EmptyState from '../ui/EmptyState'
import IconButton from '../ui/IconButton'
import Markdown from '../ui/Markdown'
import Skeleton from '../ui/Skeleton'
import { Toolbar, ToolbarSpacer, ToolbarTitle } from '../ui/Toolbar'

type Role = 'you' | 'ai'
type State = 'ok' | 'pending' | 'error' | 'stopped'

type Turn = {
  id: number
  role: Role
  text: string
  ts: number
  state: State
  provider?: string
}

type AiConfig = {
  provider?: string
  model?: string
  key_set?: boolean
}

type Reply = {
  text?: string
  cancelled?: boolean
  error?: string | null
  elapsed_ms?: number
}

const MAX_TURNS = 100
const MAX_CONTEXT = 100
const MAX_QUESTION = 4000
const TIMEOUT = 180_000

let seq = 1

function dayKey(ts: number): string {
  return new Date(ts).toDateString()
}

function dayLabel(ts: number): string {
  const d = new Date(ts)
  const today = new Date()
  const yesterday = new Date(Date.now() - 86_400_000)
  if (d.toDateString() === today.toDateString()) return 'Today'
  if (d.toDateString() === yesterday.toDateString()) return 'Yesterday'
  return d.toLocaleDateString(undefined, {
    weekday: 'short', month: 'short', day: 'numeric'
  })
}

function elapsed(since: number): string {
  const s = Math.max(0, (Date.now() - since) / 1000)
  return s < 1 ? '<1s' : `${s.toFixed(1)}s`
}

export default function Ai(props: {
  onToast: (t: string, k?: 'ok' | 'err' | 'info') => void
  onOpenSettings?: () => void
}): JSX.Element {
  const [turns, setTurns] = useState<Turn[]>([])
  const [q, setQ] = useState('')
  const [busy, setBusy] = useState(false)
  const [cfg, setCfg] = useState<AiConfig>({})
  const [tick, setTick] = useState(0)
  const logRef = useRef<HTMLDivElement>(null)
  const input = useRef<HTMLTextAreaElement>(null)
  const busyRef = useRef(false)

  const reloadCfg = useCallback(() => {
    void invoke<AiConfig>('ai.config.get').then((r) => setCfg(r ?? {}))
      .catch(() => setCfg({}))
  }, [])

  useEffect(() => { reloadCfg() }, [reloadCfg])

  useEffect(() => {
    if (!busy) return
    const t = setInterval(() => setTick((v) => v + 1), 500)
    return () => clearInterval(t)
  }, [busy])

  const pendingAt = useMemo(() => {
    const last = turns[turns.length - 1]
    return last && last.state === 'pending' ? last.ts : 0
  }, [turns])

  const scrollEnd = useCallback((force = false) => {
    const el = logRef.current
    if (!el) return
    const near = el.scrollHeight - el.scrollTop - el.clientHeight < 80
    if (force || near) el.scrollTop = el.scrollHeight
  }, [])

  useEffect(() => {
    scrollEnd()
  }, [turns, tick, scrollEnd])

  const grow = (): void => {
    const el = input.current
    if (!el) return
    el.style.height = 'auto'
    el.style.height = `${Math.min(el.scrollHeight, 160)}px`
  }

  const remember = (turn: Turn): void => {
    setTurns((t) => [...t, turn].slice(-MAX_TURNS))
  }

  const patch = (id: number, next: Partial<Turn>): void => {
    setTurns((t) => t.map((x) => (x.id === id ? { ...x, ...next } : x)))
  }

  const payload = useCallback((skipId?: number): Array<{ role: string; content: string }> => {
    return turns
      .filter((t) => t.id !== skipId && t.text &&
        (t.state === 'ok' || t.state === 'stopped'))
      .slice(-MAX_CONTEXT)
      .map((t) => ({ role: t.role === 'you' ? 'user' : 'assistant', content: t.text }))
  }, [turns])

  const run = useCallback(async (question: string, appendUser: boolean): Promise<void> => {
    if (busyRef.current) return
    const text = question.trim()
    if (!text) return
    busyRef.current = true
    setBusy(true)
    if (appendUser) {
      remember({ id: seq++, role: 'you', text, ts: Date.now(), state: 'ok' })
    }
    const placeholder: Turn = {
      id: seq++, role: 'ai', text: '', ts: Date.now(), state: 'pending'
    }
    remember(placeholder)
    setQ('')
    if (input.current) input.current.style.height = 'auto'
    scrollEnd(true)

    try {
      const r = await invoke<Reply>('ai.chat', {
        question: text,
        transcript: payload(placeholder.id)
      }, TIMEOUT)
      if (r?.cancelled) {
        patch(placeholder.id, {
          state: 'stopped',
          text: r.text || '(stopped before an answer was produced)'
        })
      } else if (r?.error) {
        patch(placeholder.id, { state: 'error', text: r.error })
      } else {
        patch(placeholder.id, { state: 'ok', text: r?.text || '(empty)' })
      }
    } catch (e) {
      patch(placeholder.id, { state: 'error', text: (e as Error).message })
    } finally {
      busyRef.current = false
      setBusy(false)
      input.current?.focus()
    }
  }, [payload, scrollEnd])

  const retry = (turn: Turn): void => {
    const idx = turns.findIndex((t) => t.id === turn.id)
    const before = idx > 0 ? turns[idx - 1] : undefined
    const question = before?.role === 'you' ? before.text : turn.text
    setTurns((t) => t.filter((x) => x.id !== turn.id))
    void run(question, false)
  }

  const stop = (): void => {
    void invoke('ai.cancel').catch(() => undefined)
  }

  const reset = (): void => {
    setTurns([])
    setQ('')
    input.current?.focus()
  }

  const rows = useMemo(() => {
    const out: Array<
      { kind: 'day'; key: string; label: string } | { kind: 'turn'; key: string; t: Turn }
    > = []
    let day = ''
    for (const t of turns) {
      const k = dayKey(t.ts)
      if (k !== day) {
        out.push({ kind: 'day', key: `d:${k}:${t.id}`, label: dayLabel(t.ts) })
        day = k
      }
      out.push({ kind: 'turn', key: `t:${t.id}`, t })
    }
    return out
  }, [turns])

  const configured = Boolean(cfg.provider && cfg.model) &&
    (cfg.key_set || cfg.provider === 'ollama' || cfg.provider === 'claude_code')

  return (
    <div className="view ai-chat">
      <Toolbar label="AI chat">
        <ToolbarTitle>AI</ToolbarTitle>
        <span className="ai-provider mono small" title="AI provider">
          {cfg.provider ? `${cfg.provider}/${cfg.model || '?'}` : 'not configured'}
        </span>
        {!configured && (
          <button className="btn tiny" onClick={props.onOpenSettings}>
            Configure
          </button>
        )}
        <ToolbarSpacer />
        <IconButton label="Reset conversation" onClick={reset}>⌫</IconButton>
        <IconButton label="Refresh provider settings" onClick={reloadCfg}>↻</IconButton>
      </Toolbar>

      {!configured && (
        <div className="banner">
          AI provider is not configured.
          {props.onOpenSettings && (
            <> <button className="btn tiny" onClick={props.onOpenSettings}>Open settings</button></>
          )}
        </div>
      )}

      <div className="chat-scroll ai-scroll" ref={logRef} role="log"
        aria-live="polite" aria-busy={busy} aria-label="AI conversation">
        {rows.length === 0 && (
          <EmptyState glyph="✧" title="Ask about the engagement"
            hint="the agent can call read tools and gated actions" />
        )}
        {rows.map((row) => {
          if (row.kind === 'day') {
            return <div key={row.key} className="chat-day"><span>{row.label}</span></div>
          }
          const t = row.t
          const mine = t.role === 'you'
          return (
            <div key={row.key} className={`ai-msg ${t.role} ${t.state}`}>
              <div className="ai-meta">
                <b>{mine ? 'you' : 'ai'}</b>
                <time className="mono"
                  dateTime={new Date(t.ts).toISOString()}>
                  {new Date(t.ts).toLocaleTimeString([], { hour12: false })}
                </time>
                {t.state === 'stopped' && <span className="ai-state">stopped</span>}
                {t.state === 'error' && <span className="ai-state err">failed</span>}
                {t.state === 'pending' && (
                  <span className="ai-state">thinking · {elapsed(t.ts)}</span>
                )}
              </div>
              <div className="ai-bubble">
                {t.state === 'pending' && !t.text
                  ? <Skeleton lines={2} label="AI is thinking" />
                  : mine
                    ? <p>{t.text}</p>
                    : <Markdown source={t.text} />}
              </div>
              <div className="ai-actions">
                {t.state === 'error' && (
                  <button className="btn tiny" onClick={() => retry(t)}>Retry</button>
                )}
                {t.state === 'pending' && busy && (
                  <button className="btn tiny" onClick={stop}>Stop</button>
                )}
                {!mine && t.text && t.state !== 'pending' && (
                  <CopyButton value={t.text} label="Copy answer" />
                )}
              </div>
            </div>
          )
        })}
      </div>

      <form className="chat-compose" onSubmit={(e) => { e.preventDefault(); void run(q, true) }}>
        <textarea ref={input} className="ui-input chat-input ai-input" rows={2}
          value={q} maxLength={MAX_QUESTION}
          placeholder="ask · Enter sends · Shift+Enter newline"
          aria-label="AI question"
          onChange={(e) => { setQ(e.target.value); grow() }}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && !e.shiftKey) {
              e.preventDefault()
              void run(q, true)
            } else if (e.key === 'Escape' && busy) {
              e.preventDefault()
              stop()
            }
          }} />
        <div className="chat-send">
          <span className="muted small">{q.length}/{MAX_QUESTION}</span>
          {busy
            ? <button type="button" className="btn" onClick={stop}>Stop</button>
            : (
              <button className="btn primary" disabled={!q.trim() || busy}>
                Send
              </button>
            )}
        </div>
      </form>
    </div>
  )
}
