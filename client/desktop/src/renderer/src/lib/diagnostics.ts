// Diagnostics bundle for support and bug reports. Everything here is
// already visible to the operator; no PEM, key or password is included.

export type DiagnosticInput = {
  version: string
  platform: string
  bridge: string
  conn: string
  theme: string
  density: string
  ident: { name: string; role: string } | null
  caps: string[]
  config: string
  workspace: string
  panels: number
  armory: { repo?: string; branch?: string } | null
}

const MAX_EVENTS = 40
const MAX_TEXT = 200

function baseName(path: string): string {
  const clean = path.replace(/\\/g, '/')
  return clean.split('/').pop() || '(none)'
}

export function buildDiagnostics(
  input: DiagnosticInput,
  events: Array<{ ts: number; level: string; source: string; text: string }>
): string {
  const lines = [
    '# TornadoC2 diagnostics',
    `generated: ${new Date().toISOString()}`,
    '',
    '## Build',
    `version: ${input.version}`,
    `platform: ${input.platform}`,
    '',
    '## Transport',
    `bridge: ${input.bridge}`,
    `connection: ${input.conn}`,
    `config: ${baseName(input.config)}`,
    '',
    '## Identity',
    `operator: ${input.ident?.name ?? '(not connected)'}`,
    `role: ${input.ident?.role ?? '-'}`,
    `capabilities (${input.caps.length}): ${input.caps.slice().sort().join(', ') || '-'}`,
    '',
    '## Workspace',
    `active: ${input.workspace}`,
    `panels: ${input.panels}`,
    `theme: ${input.theme}`,
    `density: ${input.density}`,
    '',
    '## Armory',
    `source: ${input.armory?.repo ?? '(unavailable)'}`,
    `branch: ${input.armory?.branch ?? '-'} (locked)`,
    '',
    `## Recent events (${Math.min(events.length, MAX_EVENTS)})`
  ]
  for (const e of events.slice(-MAX_EVENTS)) {
    lines.push(
      `${new Date(e.ts).toISOString()} ${e.level.toUpperCase()} ${e.source} ` +
      e.text.replace(/\s+/g, ' ').slice(0, MAX_TEXT))
  }
  return lines.join('\n') + '\n'
}
