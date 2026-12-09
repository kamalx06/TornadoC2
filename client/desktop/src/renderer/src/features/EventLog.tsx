import { useEffect, useMemo, useRef, useState } from 'react'
import { useVirtualizer } from '@tanstack/react-virtual'
import type { AuditRow } from '../../../shared/ipc'
import { usePoll } from '../hooks'
import { useEvents } from '../lib/useEvents'
import {
  clear, exportText, pushAudit, type Event, type Level, type Source
} from '../lib/events'
import EmptyState from '../ui/EmptyState'
import IconButton from '../ui/IconButton'
import { Toolbar, ToolbarSpacer, ToolbarTitle } from '../ui/Toolbar'

const LEVELS: Array<[Level | 'all', string]> = [
  ['all', 'all levels'], ['err', 'errors'], ['warn', 'warnings'],
  ['task', 'tasks'], ['info', 'info']
]
const SOURCES: Array<[Source | 'all', string]> = [
  ['all', 'all sources'], ['http', 'http'], ['server', 'server'],
  ['bridge', 'bridge'], ['task', 'task'], ['audit', 'audit'],
  ['operator', 'operator'], ['system', 'system']
]

const SOURCE_GLYPH: Record<Source, string> = {
  http: '⇄', server: '▤', bridge: '⇆', task: '›', audit: '§',
  operator: '◎', system: '⚙'
}

function glyph(level: Level): string {
  if (level === 'err') return '■'
  if (level === 'warn') return '▲'
  if (level === 'task') return '›'
  return '·'
}

function clock(ts: number): string {
  return new Date(ts).toLocaleTimeString([], { hour12: false })
}

export default function EventLog(props: {
  enabled?: boolean
  onToast: (text: string, kind?: 'ok' | 'err' | 'info') => void
}): JSX.Element {
  const events = useEvents()
  const [level, setLevel] = useState<Level | 'all'>('all')
  const [source, setSource] = useState<Source | 'all'>('all')
  const [needle, setNeedle] = useState('')
  const [paused, setPaused] = useState(false)
  const [frozen, setFrozen] = useState<Event[]>([])
  const [follow, setFollow] = useState(true)
  const [open, setOpen] = useState<Set<number>>(() => new Set())
  const scroller = useRef<HTMLDivElement>(null)

  const audit = usePoll<AuditRow[]>('audit', { limit: 50 }, 15_000,
    props.enabled ?? true)
  useEffect(() => {
    if (audit.data?.length) pushAudit(audit.data)
  }, [audit.data])

  const all = paused ? frozen : events
  const rows = useMemo(() => {
    const q = needle.trim().toLowerCase()
    return all.filter((e) =>
      (level === 'all' || e.level === level) &&
      (source === 'all' || e.source === source) &&
      (!q || e.text.toLowerCase().includes(q) || e.source.includes(q)))
  }, [all, level, source, needle])

  const virt = useVirtualizer({
    count: rows.length,
    getScrollElement: () => scroller.current,
    estimateSize: () => 22,
    getItemKey: (i) => rows[i]?.id ?? i,
    overscan: 24
  })

  useEffect(() => {
    if (follow && rows.length) {
      virt.scrollToIndex(rows.length - 1, { align: 'end' })
    }
  }, [rows.length, follow]) // eslint-disable-line react-hooks/exhaustive-deps

  const scrollBottom = (): void => {
    const el = scroller.current
    if (el) el.scrollTop = el.scrollHeight
  }

  const onScroll = (): void => {
    const el = scroller.current
    if (!el || el.clientHeight === 0) return
    const bottom = el.scrollHeight - el.scrollTop - el.clientHeight
    // Scrolling up freezes follow: reading back is the operator's
    // signal they no longer want new rows pushed under the cursor.
    setFollow(bottom < 24)
  }

  const pause = (): void => {
    if (!paused) setFrozen(events)
    setPaused((p) => !p)
  }

  const toggle = (id: number): void => {
    setOpen((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  const save = async (): Promise<void> => {
    try {
      const p = await window.t2.saveFile('events.log', exportText(rows))
      if (p) props.onToast(`saved ${p}`, 'ok')
    } catch (e) { props.onToast((e as Error).message, 'err') }
  }

  return (
    <div className="view events">
      <Toolbar label="Event log">
        <ToolbarTitle>Events</ToolbarTitle>
        <span className="pill">{rows.length}</span>
        {paused && <span className="paused-tag">paused</span>}
        {!follow && !paused && <span className="paused-tag">held</span>}
        <ToolbarSpacer />
        <select className="ui-input compact-select" value={level}
          aria-label="Level filter"
          onChange={(e) => setLevel(e.target.value as Level | 'all')}>
          {LEVELS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
        <select className="ui-input compact-select" value={source}
          aria-label="Source filter"
          onChange={(e) => setSource(e.target.value as Source | 'all')}>
          {SOURCES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
        <input className="ui-input dock-filter" value={needle}
          onChange={(e) => setNeedle(e.target.value)} placeholder="search"
          aria-label="Search events" />
        <IconButton label={paused ? 'Resume events' : 'Pause events'}
          on={paused} onClick={pause}>{paused ? '▶' : '❚❚'}</IconButton>
        <IconButton label={follow ? 'Hold output' : 'Follow output'}
          on={follow} onClick={() => { setFollow(true); scrollBottom() }}>⇣</IconButton>
        <IconButton label="Save visible events" onClick={() => void save()}>⤓</IconButton>
        <IconButton label="Clear events" onClick={() => { clear(); setFrozen([]); setOpen(new Set()) }}>⌫</IconButton>
      </Toolbar>

      {audit.error && (
        <div className="banner">audit stream: {audit.error}</div>
      )}

      <div className="log event-scroll" ref={scroller} role="log"
        aria-live={paused || !follow ? 'off' : 'polite'}
        aria-label="Merged event log" onScroll={onScroll}>
        {rows.length === 0 && (
          <EmptyState title={needle ? 'No matching events' : 'No events yet'}
            hint={needle ? 'clear the filters' : 'bridge, task, audit and server output appears here'} />
        )}
        <div style={{ height: virt.getTotalSize(), position: 'relative' }}>
          {virt.getVirtualItems().map((v) => {
            const e = rows[v.index]
            if (!e) return null
            const expanded = open.has(e.id)
            return (
              <div key={e.id} className="event-row" data-index={v.index}
                ref={virt.measureElement}
                style={{
                  position: 'absolute', left: 0, right: 0,
                  transform: `translateY(${v.start}px)`
                }}>
                <button type="button"
                  className={`event-line ${e.level}${expanded ? ' open' : ''}`}
                  aria-expanded={expanded}
                  aria-label={`${e.level} ${e.source} ${e.text}`}
                  onClick={() => toggle(e.id)}
                  onKeyDown={(ev) => {
                    if (ev.key === 'Enter' || ev.key === ' ') {
                      ev.preventDefault()
                      toggle(e.id)
                    }
                  }}>
                  <span className="event-mark" aria-hidden="true">{glyph(e.level)}</span>
                  <time className="mono event-time"
                    dateTime={new Date(e.ts).toISOString()}>
                    {clock(e.ts)}
                  </time>
                  <span className={`event-source ${e.source}`}>
                    <span aria-hidden="true">{SOURCE_GLYPH[e.source]} </span>{e.source}
                  </span>
                  <span className="event-text">{e.text}</span>
                </button>
                {expanded && (
                  <div className="event-detail" role="group"
                    aria-label="Event detail">
                    <span><b>level</b> {e.level}</span>
                    <span><b>source</b> {e.source}</span>
                    <span><b>seq</b> {e.id}</span>
                    {e.detail?.method && <span><b>method</b> {e.detail.method}</span>}
                    {e.detail?.path && <span><b>path</b> {e.detail.path}</span>}
                    {e.detail?.status !== undefined && e.detail.status > 0 && (
                      <span><b>status</b> {e.detail.status}</span>
                    )}
                    {e.detail?.ms !== undefined && (
                      <span><b>duration</b> {e.detail.ms.toFixed(1)}ms</span>
                    )}
                    {e.detail?.cn && <span><b>cn</b> {e.detail.cn}</span>}
                    <span className="event-detail-text">{e.text}</span>
                  </div>
                )}
              </div>
            )
          })}
        </div>
      </div>
      <div className="foot-note">
        ring {events.length}/2000 · audit merged · pause freezes the view,
        scrolling up holds follow — collection never stops
      </div>
    </div>
  )
}
