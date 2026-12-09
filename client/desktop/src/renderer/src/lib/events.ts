// Capped event ring shared by the log pane. Bridge, task, audit and
// server producers all write here; the pane only filters and renders.

export type Level = 'info' | 'warn' | 'err' | 'task'
export type Source =
  | 'bridge' | 'task' | 'audit' | 'operator' | 'system' | 'server' | 'http'

export type EventDetail = {
  method?: string
  path?: string
  status?: number
  ms?: number
  cn?: string
}

export type Event = {
  id: number
  ts: number
  level: Level
  source: Source
  text: string
  key?: string
  detail?: EventDetail
}

const MAX = 2000
const MAX_TEXT = 2000
const MAX_SERVER_TEXT = 500
const seenAudit = new Set<string>()
let seq = 1
let ring: Event[] = []
const listeners = new Set<() => void>()

function emit(): void {
  for (const fn of listeners) fn()
}

export function push(
  level: Level, source: Source, text: string, key?: string,
  detail?: EventDetail, max = MAX_TEXT
): Event {
  const event: Event = {
    id: seq++, ts: Date.now(), level, source,
    text: text.replace(/\n$/, '').slice(0, max), key, detail
  }
  ring = [...ring.slice(-(MAX - 1)), event]
  emit()
  return event
}

export function classify(line: string): Level {
  if (/\b(error|failed|failure|denied|refused|traceback)\b/i.test(line)) return 'err'
  if (/\b(warn|warning|degraded|timeout|retry)\b/i.test(line)) return 'warn'
  if (/^\[task\]/i.test(line)) return 'task'
  return 'info'
}

/**
 * `METHOD path status duration cn` — the shape the bridge writes for
 * completed HTTP requests. Anything else stays a prose server event.
 */
const HTTP_LINE = /^([A-Z]{1,10})\s+(\S+)\s+(\d{3}|-)\s+([\d.]+)ms\s+(.+)$/

export function pushServer(level: Level, text: string): void {
  const clean = text.replace(/\n$/, '')
  if (!clean) return
  const m = HTTP_LINE.exec(clean)
  if (m) {
    const status = m[3] === '-' ? 0 : Number(m[3])
    push(level, 'http', clean, undefined, {
      method: m[1]!.slice(0, 10),
      path: m[2]!.slice(0, 300),
      status,
      ms: Number(m[4]),
      cn: m[5]!.slice(0, 120)
    }, MAX_SERVER_TEXT)
    return
  }
  push(level, 'server', clean, undefined, undefined, MAX_SERVER_TEXT)
}

export function pushBridge(line: string): void {
  const clean = line.replace(/\n$/, '')
  if (!clean) return
  const server = /^\[srv:(info|warn|err)\]\s(.*)$/s.exec(clean)
  if (server) {
    pushServer(server[1] as Level, server[2]!)
    return
  }
  push(classify(clean), 'bridge', clean)
}

export function pushTask(text: string, level: Level = 'task'): void {
  push(level, 'task', text)
}

export function pushAudit(rows: Array<{
  id?: string; ts?: string; operator?: string; action?: string;
  target?: string; outcome?: string; detail?: string
}>): void {
  for (const row of rows.slice().reverse()) {
    const key = row.id ?? `${row.ts}:${row.action}`
    if (seenAudit.has(key)) continue
    seenAudit.add(key)
    if (seenAudit.size > 5000) seenAudit.clear()
    const text = [
      row.operator ?? '?', row.action ?? '?', row.target ?? '',
      row.outcome ?? '', row.detail ?? ''
    ].filter(Boolean).join(' · ')
    const level: Level =
      row.outcome === 'denied' || row.outcome === 'error' ? 'err' : 'info'
    push(level, 'audit', text, key, {
      cn: row.operator ? row.operator.slice(0, 120) : undefined
    })
  }
}

export function snapshot(): Event[] {
  return ring
}

export function subscribe(fn: () => void): () => void {
  listeners.add(fn)
  return () => { listeners.delete(fn) }
}

export function clear(): void {
  ring = []
  emit()
}

export function exportText(rows: Event[]): string {
  return rows.map((e) => {
    const detail = e.detail
      ? ` [${e.detail.method ?? ''} ${e.detail.path ?? ''} ${e.detail.status ?? ''} ${e.detail.ms ?? ''}ms ${e.detail.cn ?? ''}]`
      : ''
    return `${new Date(e.ts).toISOString()} ${e.level.toUpperCase()} ${e.source}${detail} ${e.text}`
  }).join('\n')
}
