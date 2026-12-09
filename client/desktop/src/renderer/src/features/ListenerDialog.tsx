import { useEffect, useRef, useState } from 'react'
import type { Listener } from '../../../shared/ipc'
import { invoke } from '../hooks'
import Field from '../ui/Field'
import SideSheet from '../ui/SideSheet'
import StatusPill from '../ui/StatusPill'

type Certs = { certs: string[]; keys: string[]; cas: string[] }
type Profiles = Array<{ name: string; description?: string }>
type Full = Omit<Listener, 'tls'> & {
  enabled?: boolean
  tls?: { mode?: string; cert_path?: string; key_path?: string; ca_path?: string } | string
  domain?: string
  subnet?: string
  server_tunnel_ip?: string
  server_ip?: string
  interface?: string
}

type Form = {
  type: string
  name: string
  host: string
  port: string
  publicHost: string
  tlsMode: string
  cert: string
  key: string
  ca: string
  profiles: string[]
  domain: string
  subnet: string
  tunnelIp: string
  iface: string
  enabled: boolean
}
type Errs = Partial<Record<keyof Form, string>>

const TYPES = [
  ['http', 'HTTP'], ['quic', 'QUIC'], ['websocket', 'WebSocket'],
  ['dns', 'DNS'], ['icmp', 'ICMP'], ['wireguard', 'WireGuard']
]
const TLS_TYPES = ['http', 'quic', 'websocket']
const IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}$/
const CIDR = /^(?:\d{1,3}\.){3}\d{1,3}\/\d{1,2}$/

function base(e: Listener | null): Form {
  return {
    type: e?.type ?? 'http',
    name: e?.name ?? '',
    host: e?.host ?? '0.0.0.0',
    port: String(e?.port ?? (e?.type === 'dns' ? 53 : e?.type === 'wireguard' ? 51820 : e?.type === 'icmp' ? 0 : 443)),
    publicHost: '', tlsMode: 'server', cert: '', key: '', ca: '',
    profiles: [], domain: '', subnet: '10.99.0.0/24',
    tunnelIp: '10.99.0.1', iface: '', enabled: true
  }
}

export default function ListenerDialog(props: {
  editing: Listener | null
  onClose: () => void
  onDone: (msg: string) => void
  onDelete?: () => void
}): JSX.Element {
  const e = props.editing
  const running = e?.status === 'running'
  const [f, setF] = useState<Form>(() => base(e))
  const [initial, setInitial] = useState(() => JSON.stringify(base(e)))
  const [certs, setCerts] = useState<Certs>({ certs: [], keys: [], cas: [] })
  const [profiles, setProfiles] = useState<Profiles>([])
  const [errs, setErrs] = useState<Errs>({})
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)
  const [loading, setLoading] = useState(Boolean(e))
  const firstInvalid = useRef<HTMLInputElement | null>(null)

  useEffect(() => {
    void invoke<Certs>('listeners.certs').then(setCerts).catch(() => undefined)
    void invoke<{ profiles: Profiles }>('listeners.profiles')
      .then((r) => setProfiles(r.profiles ?? [])).catch(() => undefined)
  }, [])

  useEffect(() => {
    if (!e) { setLoading(false); return }
    let live = true
    void invoke<Full>('listeners.get', { id: e.id }).then((full) => {
      if (!live) return
      const tls = typeof full.tls === 'object' ? full.tls : {}
      const next: Form = {
        type: full.type ?? 'http',
        name: full.name ?? '',
        host: full.host ?? '0.0.0.0',
        port: String(full.port ?? 0),
        publicHost: (full as { public_host?: string }).public_host ?? '',
        tlsMode: tls.mode ?? 'server',
        cert: tls.cert_path ?? '',
        key: tls.key_path ?? '',
        ca: tls.ca_path ?? '',
        profiles: (full as { profiles?: string[] }).profiles ?? [],
        domain: full.domain ?? '',
        subnet: full.subnet ?? '10.99.0.0/24',
        tunnelIp: full.server_tunnel_ip ?? full.server_ip ?? '10.99.0.1',
        iface: full.interface ?? '',
        enabled: full.enabled !== false
      }
      setF(next)
      setInitial(JSON.stringify(next))
      setLoading(false)
    }).catch((x) => {
      if (!live) return
      setErr((x as Error).message)
      setLoading(false)
    })
    return () => { live = false }
  }, [e])

  const set = <K extends keyof Form>(key: K, val: Form[K]): void => {
    setF((old) => ({ ...old, [key]: val }))
    setErrs((old) => ({ ...old, [key]: undefined }))
  }

  const chooseType = (type: string): void => {
    const port = type === 'dns' ? '53' : type === 'icmp' ? '0'
      : type === 'wireguard' ? '51820' : '443'
    setF((old) => ({ ...old, type, port, profiles: [] }))
    setErrs({})
  }

  const validate = (): Errs => {
    const out: Errs = {}
    if (!f.name.trim()) out.name = 'name is required'
    else if (f.name.length > 64) out.name = 'max 64 characters'
    else if (!/^[A-Za-z0-9._-]+$/.test(f.name)) {
      out.name = 'letters, digits, dot, underscore and dash only'
    }
    if (!f.host.trim()) out.host = 'bind host is required'
    const port = Number(f.port)
    if (f.type === 'icmp') {
      if (port !== 0) out.port = 'ICMP uses port 0'
    } else if (!Number.isInteger(port) || port < 1 || port > 65535) {
      out.port = 'port must be 1-65535'
    }
    if (f.publicHost.trim() && !IPV4.test(f.publicHost.trim())) {
      out.publicHost = 'public host must be an IPv4 address'
    }
    if (f.type === 'icmp' && !f.publicHost.trim()) {
      out.publicHost = 'public IPv4 is required for ICMP'
    }
    if (TLS_TYPES.includes(f.type)) {
      if (f.tlsMode !== 'none' && !f.cert) out.cert = 'certificate is required'
      if (f.tlsMode !== 'none' && !f.key) out.key = 'key is required'
      if (f.tlsMode === 'mtls' && !f.ca) out.ca = 'CA is required for mTLS'
    }
    if (f.type === 'dns') {
      if (!f.domain.trim()) out.domain = 'domain is required for DNS'
      if (f.profiles.length > 1) out.profiles = 'DNS uses one profile'
    }
    if (f.type === 'icmp' && f.profiles.length > 1) {
      out.profiles = 'ICMP uses one profile'
    }
    if (f.type === 'wireguard') {
      if (!CIDR.test(f.subnet.trim())) out.subnet = 'subnet must be IPv4/CIDR'
      if (!IPV4.test(f.tunnelIp.trim())) out.tunnelIp = 'server tunnel IP must be IPv4'
      if (f.iface && f.iface.length > 15) out.iface = 'interface max 15 characters'
    }
    return out
  }

  const submit = async (): Promise<void> => {
    const found = validate()
    setErrs(found)
    const first = Object.keys(found)[0]
    if (first) {
      const el = first === 'publicHost' ? 'public_host'
        : first === 'tunnelIp' ? 'tunnel_ip' : first
      ;(document.getElementById(`listener-${el}`) as HTMLInputElement | null)?.focus()
      return
    }
    setBusy(true)
    setErr('')
    const spec: Record<string, unknown> = {
      type: f.type, name: f.name.trim(), host: f.host.trim(),
      port: Number(f.port), profiles: f.profiles, enabled: f.enabled
    }
    if (f.publicHost.trim()) spec.public_host = f.publicHost.trim()
    if (f.type === 'dns') spec.domain = f.domain.trim()
    if (TLS_TYPES.includes(f.type)) {
      const tls: Record<string, string> = { mode: f.tlsMode }
      if (f.cert) tls.cert_path = f.cert
      if (f.key) tls.key_path = f.key
      if (f.ca) tls.ca_path = f.ca
      spec.tls = tls
    }
    if (f.type === 'wireguard') {
      spec.subnet = f.subnet.trim()
      spec.server_tunnel_ip = f.tunnelIp.trim()
      spec.server_ip = f.tunnelIp.trim()
      if (f.iface.trim()) spec.interface = f.iface.trim()
    }
    try {
      if (e) await invoke('listener.update', { id: e.id, patch: spec }, 60_000)
      else await invoke('listener.create', { spec }, 60_000)
      props.onDone(e ? `updated ${f.name}` : `created ${f.name}`)
    } catch (x) {
      const msg = (x as Error).message
      setErr(msg)
      const map: Array<[RegExp, keyof Form]> = [
        [/name/i, 'name'], [/port/i, 'port'], [/host/i, 'host'],
        [/domain/i, 'domain'], [/subnet/i, 'subnet'],
        [/interface/i, 'iface'], [/cert/i, 'cert'], [/key/i, 'key'],
        [/ca_path|CA\b/i, 'ca'], [/public/i, 'publicHost']
      ]
      const hit = map.find(([re]) => re.test(msg))
      if (hit) {
        setErrs({ [hit[1]]: msg })
        ;(document.getElementById(`listener-${hit[1]}`) as HTMLInputElement | null)?.focus()
      }
    } finally { setBusy(false) }
  }

  const dirty = JSON.stringify(f) !== initial
  const oneProfile = f.type === 'dns' || f.type === 'icmp'

  return (
    <SideSheet title={e ? `Edit ${e.name}` : 'New listener'}
      label={e ? 'Edit listener' : 'Create listener'}
      onClose={props.onClose} dirty={dirty} width={500}
      footer={<>
        {e && props.onDelete && (
          <button type="button" className="btn" onClick={props.onDelete}>Delete</button>
        )}
        <span className="grow" />
        <button type="button" className="btn" onClick={props.onClose}>Cancel</button>
        <button type="button" className="btn primary"
          disabled={busy || loading || !f.name.trim()}
          onClick={() => void submit()}>
          {busy ? 'saving…' : e ? 'Save' : 'Create'}
        </button>
      </>}>

      {loading ? <p className="muted small">Loading current spec…</p> : (
        <div className="listener-form">
          <label className="field-label" htmlFor="listener-type">Type
            <select id="listener-type" aria-label="Type" className="ui-input" value={f.type} disabled={Boolean(e)}
              onChange={(ev) => chooseType(ev.target.value)}>
              {TYPES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </select>
          </label>
          <Field id="listener-name" label="Name" value={f.name}
            maxLength={64} error={errs.name}
            onChange={(ev) => set('name', ev.target.value)} />
          <div className="form-grid2">
            <Field id="listener-host" label="Bind host" value={f.host}
              disabled={running} error={errs.host}
              onChange={(ev) => set('host', ev.target.value)} />
            <Field id="listener-port" label="Port" type="number" inputMode="numeric"
              value={f.port} disabled={running || f.type === 'icmp'}
              error={errs.port} onChange={(ev) => set('port', ev.target.value)} />
          </div>
          {running && <p className="hint-note">Host and port are locked while running.</p>}
          <Field id="listener-public_host" label="Public host (optional)"
            value={f.publicHost} error={errs.publicHost}
            hint={f.type === 'icmp' ? 'required: the target-facing IPv4' : undefined}
            onChange={(ev) => set('publicHost', ev.target.value)} />

          {TLS_TYPES.includes(f.type) && (
            <fieldset className="form-group">
              <legend>TLS</legend>
              <label className="field-label" htmlFor="listener-tls-mode">Mode
                <select id="listener-tls-mode" aria-label="TLS mode" className="ui-input" value={f.tlsMode}
                  onChange={(ev) => set('tlsMode', ev.target.value)}>
                  <option value="server">server (self-signed)</option>
                  <option value="mtls">mTLS</option>
                  <option value="none">none</option>
                </select>
              </label>
              {f.tlsMode !== 'none' && (
                <>
                  <label className="field-label" htmlFor="listener-cert">Certificate
                    <select id="listener-cert" aria-label="Certificate" className="ui-input" value={f.cert}
                      onChange={(ev) => set('cert', ev.target.value)}>
                      <option value="">—</option>
                      {certs.certs.map((c) => <option key={c}>{c}</option>)}
                    </select>
                    {errs.cert && <span className="ui-hint err">{errs.cert}</span>}
                  </label>
                  <label className="field-label" htmlFor="listener-key">Key
                    <select id="listener-key" aria-label="Key" className="ui-input" value={f.key}
                      onChange={(ev) => set('key', ev.target.value)}>
                      <option value="">—</option>
                      {certs.keys.map((k) => <option key={k}>{k}</option>)}
                    </select>
                    {errs.key && <span className="ui-hint err">{errs.key}</span>}
                  </label>
                </>
              )}
              {f.tlsMode === 'mtls' && (
                <label className="field-label" htmlFor="listener-ca">CA
                  <select id="listener-ca" aria-label="CA" className="ui-input" value={f.ca}
                    onChange={(ev) => set('ca', ev.target.value)}>
                    <option value="">—</option>
                    {certs.cas.map((c) => <option key={c}>{c}</option>)}
                  </select>
                  {errs.ca && <span className="ui-hint err">{errs.ca}</span>}
                </label>
              )}
              <p className="hint-note">Files resolve under tls_certs/ or mtls_certs/.</p>
            </fieldset>
          )}

          {f.type === 'dns' && (
            <Field id="listener-domain" label="Domain" value={f.domain}
              error={errs.domain} hint="single DNS-capable profile below"
              onChange={(ev) => set('domain', ev.target.value)} />
          )}

          {f.type === 'icmp' && (
            <div className="hint-note warn">
              ICMP is Linux-only and needs CAP_NET_RAW. Port is 0.
            </div>
          )}

          {f.type === 'wireguard' && (
            <fieldset className="form-group">
              <legend>WireGuard</legend>
              <div className="hint-note warn">
                Linux only; needs CAP_NET_ADMIN. Server and agent tunnel
                addresses must match the build.
              </div>
              <Field id="listener-subnet" label="Subnet (CIDR)" value={f.subnet}
                error={errs.subnet} onChange={(ev) => set('subnet', ev.target.value)} />
              <Field id="listener-tunnel_ip" label="Server tunnel IP" value={f.tunnelIp}
                error={errs.tunnelIp} onChange={(ev) => set('tunnelIp', ev.target.value)} />
              <Field id="listener-iface" label="Interface (optional)" value={f.iface}
                maxLength={15} error={errs.iface}
                onChange={(ev) => set('iface', ev.target.value)} />
            </fieldset>
          )}

          {(TLS_TYPES.includes(f.type) || f.type === 'dns' || f.type === 'icmp') && (
            <fieldset className="form-group">
              <legend>C2 profiles</legend>
              {profiles.length === 0 && <p className="muted small">none available</p>}
              <div className="chips">
                {profiles.map((p) => (
                  <label key={p.name} className="chip" title={p.description}>
                    <input type={oneProfile ? 'radio' : 'checkbox'}
                      name="listener-profile"
                      checked={f.profiles.includes(p.name)}
                      onChange={(ev) => {
                        if (oneProfile) set('profiles', ev.target.checked ? [p.name] : [])
                        else set('profiles', ev.target.checked
                          ? [...f.profiles, p.name]
                          : f.profiles.filter((x) => x !== p.name))
                      }} />
                    {p.name}
                  </label>
                ))}
              </div>
              {errs.profiles && <span className="ui-hint err">{errs.profiles}</span>}
            </fieldset>
          )}

          <label className="check-row">
            <input type="checkbox" checked={f.enabled}
              onChange={(ev) => set('enabled', ev.target.checked)} />
            Enabled
          </label>

          {f.type === 'websocket' && (
            <p className="hint-note">WebSocket cannot be packed into a DLL build.</p>
          )}

          <details className="spec-preview">
            <summary>Spec preview</summary>
            <pre>{JSON.stringify({
              type: f.type, name: f.name, host: f.host, port: Number(f.port) || 0,
              public_host: f.publicHost, profiles: f.profiles,
              tls: TLS_TYPES.includes(f.type) ? { mode: f.tlsMode } : undefined,
              domain: f.type === 'dns' ? f.domain : undefined,
              subnet: f.type === 'wireguard' ? f.subnet : undefined,
              server_tunnel_ip: f.type === 'wireguard' ? f.tunnelIp : undefined
            }, null, 2)}</pre>
          </details>

          {err && <div className="gate-error" role="alert">{err}</div>}
        </div>
      )}
    </SideSheet>
  )
}
