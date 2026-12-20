import { useState } from 'react';
import { api, useApi, tenantPath } from '../lib/api';
import { useRange, useSession } from '../lib/session';
import { ago, compact, sourceLabel, bytes } from '../lib/format';
import { PageHead, useTenant } from '../components/Shell';
import { Panel, Status, Loading, ErrorNote, Button, Input, Modal, Field, Copyable, Table, Segmented, Select, toast, Mono, Empty, Textarea } from '../components/ui';
import { Link } from 'react-router-dom';

interface ConnType { type: string; name: string; vendor: string; category: string; description: string; multi_tenant: boolean; org_label?: string;
  fields: { key: string; label: string; secret: boolean; required: boolean; default?: string; help?: string }[]; permissions?: string[]; default_interval_sec: number }

function AddCollector({ tenant, onClose, onDone }: { tenant: string; onClose: () => void; onDone: () => void }) {
  const [name, setName] = useState('');
  const [site, setSite] = useState('');
  const [res, setRes] = useState<{ token: string; install: { docker: string; lxc: string } } | null>(null);
  const [err, setErr] = useState('');
  return (
    <Modal open onClose={onClose} title={res ? 'Install the collector' : 'Add a collector'} footer={res ? <Button kind="primary" onClick={() => { onDone(); onClose(); }}>Done</Button> : (
      <Button kind="primary" disabled={!name} onClick={async () => {
        try { setRes(await api(`/api/v1/tenants/${tenant}/collectors`, { method: 'POST', body: { name, site } })); } catch (e: any) { setErr(e.message); }
      }}>Create collector</Button>)}>
      {!res ? (
        <>
          <p className="text-[13.5px] text-ink-2">A collector runs on the client's network (Docker or a Proxmox LXC) and forwards syslog, NetFlow and agent logs to Logged. It buffers to disk if the internet connection drops.</p>
          <Field label="Name"><Input value={name} onChange={(e) => setName(e.target.value)} placeholder="hq-collector" /></Field>
          <Field label="Site" hint="Where it runs. Shown on dashboards."><Input value={site} onChange={(e) => setSite(e.target.value)} placeholder="Chicago HQ, server room" /></Field>
          {err && <p role="alert" className="text-sev-critical text-[13px]">{err}</p>}
        </>
      ) : (
        <>
          <p className="text-[13.5px]">Copy the token now. It's shown only once; you can rotate it later.</p>
          <Copyable value={res.token} />
          <p className="text-[13px] text-ink-2 mt-2">Docker host:</p>
          <Copyable value={res.install.docker} />
          <p className="text-[13px] text-ink-2 mt-2">Debian or Ubuntu LXC / VM:</p>
          <Copyable value={res.install.lxc} />
          <p className="text-[13px] text-ink-2 mt-2">Then point devices at the collector: syslog on UDP/TCP 514 (TLS 6514), NetFlow/IPFIX on UDP 2055, and JSON over HTTP on 8088.</p>
        </>
      )}
    </Modal>
  );
}

const CATEGORY: [string, string][] = [
  ['identity', 'Identity and sign-in'], ['edr', 'Endpoint detection'], ['mdr', 'Managed detection'], ['email', 'Email security'],
  ['cloud', 'Cloud and network'], ['rmm', 'IT management'], ['monitoring', 'Monitoring'], ['generic', 'Anything else'],
];

/** Step one: pick a source from the catalog, grouped by what it watches. */
function ConnectorCatalog({ types, onPick }: { types: ConnType[]; onPick: (t: ConnType) => void }) {
  const [q, setQ] = useState('');
  const match = (t: ConnType) => !q || `${t.name} ${t.vendor} ${t.description}`.toLowerCase().includes(q.toLowerCase());
  const known = new Set(CATEGORY.map(([k]) => k));
  const groups = [...CATEGORY, ...[...new Set(types.map((t) => t.category))].filter((c) => !known.has(c)).map((c) => [c, c] as [string, string])];
  return (
    <div className="flex flex-col gap-4">
      <Input aria-label="Find a source" placeholder="Find a source, e.g. CrowdStrike" value={q} onChange={(e) => setQ(e.target.value)} autoFocus />
      {groups.map(([cat, label]) => {
        const list = types.filter((t) => t.category === cat && match(t));
        if (!list.length) return null;
        return (
          <section key={cat}>
            <h3 className="text-[13px] text-ink-2 mb-1.5">{label}</h3>
            <ul className="grid sm:grid-cols-2 gap-2">
              {list.map((t) => (
                <li key={t.type}>
                  <button onClick={() => onPick(t)} className="w-full h-full flex flex-col justify-start text-left rounded border border-line bg-deck hover:border-line-strong hover:bg-console px-3 py-2.5">
                    <span className="flex items-baseline justify-between gap-2"><span className="text-[14px] font-medium">{t.name}</span>{t.multi_tenant && <span className="text-[11.5px] text-ink-3 whitespace-nowrap">Multi-client</span>}</span>
                    <span title={t.description} className="text-[12.5px] text-ink-2 mt-0.5 line-clamp-2">{t.description}</span>
                  </button>
                </li>
              ))}
            </ul>
          </section>
        );
      })}
    </div>
  );
}

const orgWord = (l?: string) => (!l ? 'organization' : l === l.toUpperCase() ? l : l.toLowerCase());

function ConnectorModal({ types, onClose, onDone, tenants }: { types: ConnType[]; onClose: () => void; onDone: () => void; tenants: { ID: string; Name: string }[] }) {
  const [type, setType] = useState('');
  const spec = types.find((t) => t.type === type);
  const [scope, setScope] = useState<'provider' | 'tenant'>('provider');
  const [tenant, setTenant] = useState(tenants[0]?.ID ?? '');
  const [vals, setVals] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const create = async () => {
    if (!spec) return;
    setBusy(true);
    const config: Record<string, string> = {};
    const secrets: Record<string, string> = {};
    for (const f of spec.fields) {
      const v = vals[f.key] ?? '';
      if (!v) continue;
      (f.secret ? secrets : config)[f.key] = v;
    }
    try {
      await api('/api/v1/connectors', { method: 'POST', body: { type, name: vals.__name || spec.name, tenant_id: scope === 'tenant' || !spec.multi_tenant ? tenant : '', config, secrets } });
      toast(`${spec.name} connected; first sync is running`);
      onDone();
      onClose();
    } catch (e: any) { toast(e.message, 'err'); } finally { setBusy(false); }
  };
  if (!spec) {
    return (
      <Modal open onClose={onClose} title="Connect a cloud source">
        <ConnectorCatalog types={types} onPick={(t) => { setType(t.type); setVals({}); setScope(t.multi_tenant ? 'provider' : 'tenant'); }} />
      </Modal>
    );
  }
  return (
    <Modal open onClose={onClose} title={`Connect ${spec.name}`} footer={<>
      <Button kind="quiet" onClick={() => setType('')}>Back to sources</Button>
      <Button kind="primary" disabled={busy} onClick={create}>{busy ? 'Connecting' : 'Connect'}</Button>
    </>}>
      <p className="text-[13px] text-ink-2">{spec.description}</p>
      {spec.permissions && <p className="text-[12.5px] text-ink-3">Needs: {spec.permissions.join('; ')}</p>}
      {spec.multi_tenant && (
        <Field label="Covers" hint={scope === 'provider' ? `One BlackHawk credential for many clients. You'll map each ${orgWord(spec.org_label)} to a client after the first sync.` : undefined}>
          <div><Segmented label="Connector scope" value={scope} onChange={setScope} options={[{ value: 'provider', label: 'All BlackHawk clients' }, { value: 'tenant', label: 'One client' }]} /></div>
        </Field>
      )}
      {(scope === 'tenant' || !spec.multi_tenant) && (
        <Field label="Client"><Select value={tenant} onChange={setTenant} options={tenants.map((t) => ({ value: t.ID, label: t.Name }))} /></Field>
      )}
      <Field label="Name"><Input value={vals.__name ?? ''} placeholder={spec.name} onChange={(e) => setVals({ ...vals, __name: e.target.value })} /></Field>
      {spec.fields.map((f) => (
        <Field key={f.key} label={f.label + (f.required ? '' : ' (optional)')} hint={f.help}>
          {f.key === 'service_account'
            ? <Textarea rows={4} className="font-mono" placeholder="Paste the JSON key file" value={vals[f.key] ?? ''} onChange={(e) => setVals({ ...vals, [f.key]: e.target.value })} />
            : <Input type={f.secret ? 'password' : 'text'} autoComplete="off" placeholder={f.default} value={vals[f.key] ?? ''} onChange={(e) => setVals({ ...vals, [f.key]: e.target.value })} />}
        </Field>
      ))}
    </Modal>
  );
}

function MapOrgs({ conn, tenants, onDone }: { conn: any; tenants: { ID: string; Name: string }[]; onDone: () => void }) {
  const [map, setMap] = useState<Record<string, string>>({ ...(conn.tenant_map ?? {}) });
  const orgs = { ...(conn.unmapped_orgs ?? {}) } as Record<string, string>;
  Object.keys(map).forEach((k) => { if (!(k in orgs)) orgs[k] = k; });
  const save = async () => {
    const clean = Object.fromEntries(Object.entries(map).filter(([, v]) => v));
    try { await api(`/api/v1/connectors/${conn.id}`, { method: 'PATCH', body: { tenant_map: clean } }); toast('Mapping saved'); onDone(); } catch (e: any) { toast(e.message, 'err'); }
  };
  return (
    <div className="mt-2 border-t border-line pt-2">
      <Table dense rows={Object.entries(orgs).map(([id, name]) => ({ id, name }))} cols={[
        { key: 'name', label: 'Vendor organization', render: (r) => <div>{r.name}<div className="text-[12px] text-ink-3"><Mono className="text-ink-3">{r.id}</Mono></div></div> },
        { key: 'tenant', label: 'Logged client', render: (r) => (
          <Select label={`Client for ${r.name}`} value={map[r.id] ?? ''} onChange={(v) => setMap({ ...map, [r.id]: v })}
            options={[{ value: '', label: 'Not mapped (ignored)' }, ...tenants.map((t) => ({ value: t.ID, label: t.Name }))]} />
        ) },
      ]} />
      <div className="flex justify-end mt-2"><Button kind="primary" onClick={save}>Save mapping</Button></div>
    </div>
  );
}

export default function Sources() {
  const tenant = useTenant();
  const [range] = useRange();
  const { me, isProvider, can, tenantName } = useSession();
  const [tab, setTab] = useState<'devices' | 'collectors' | 'connectors'>('devices');
  const { data, error, loading, reload } = useApi<{ sources: any[]; collectors: any[]; connectors: any[] }>(`/api/v1/tenants/${tenant}/sources?range=${range === '15m' || range === '1h' ? '24h' : range}`, [], 30000);
  const { data: types } = useApi<{ types: ConnType[] }>(isProvider ? '/api/v1/connector-types' : null);
  const [addCol, setAddCol] = useState(false);
  const [addConn, setAddConn] = useState(false);
  const [mapping, setMapping] = useState<string | null>(null);
  const [cfgEdit, setCfgEdit] = useState<any>(null);
  const [scanEdit, setScanEdit] = useState<any | null>(null);
  const [updEdit, setUpdEdit] = useState<any | null>(null);
  const [rollout, setRollout] = useState(false);
  const tenants = (me?.tenants ?? []).map((t) => ({ ID: t.ID, Name: t.Name }));
  const write = can('sources:write');

  return (
    <div>
      <PageHead title="Data sources" sub={`Devices, on-site collectors and cloud connectors feeding ${tenantName(tenant)}.`}
        actions={<>
          <Segmented label="Source type" value={tab} onChange={setTab} options={[{ value: 'devices', label: `Devices (${data?.sources.length ?? 0})` }, { value: 'collectors', label: `Collectors (${data?.collectors?.length ?? 0})` }, { value: 'connectors', label: `Cloud connectors (${data?.connectors?.length ?? 0})` }]} />
          {isProvider && tab === 'collectors' && <Button onClick={() => setRollout(true)}>Collector versions</Button>}
          {write && tab === 'collectors' && tenant !== 'all' && <Button kind="primary" onClick={() => setAddCol(true)}>Add collector</Button>}
          {write && tab === 'connectors' && isProvider && <Button kind="primary" onClick={() => setAddConn(true)}>Connect a source</Button>}
        </>} />
      <ErrorNote error={error} />
      <Loading loading={loading && !!data}>
        {tab === 'devices' && (
          <Panel pad={false}><div className="px-4 pt-2">
            <Table rows={data?.sources ?? []} empty={<Empty title="No devices have sent logs in this range">Add a collector and point firewall, switch and server syslog at it.</Empty>} cols={[
              { key: 'status', label: 'Status', render: (r) => <Status s={r.status} /> },
              { key: 'source_type', label: 'Type', render: (r) => sourceLabel(r.source_type) },
              { key: 'host', label: 'Device', render: (r) => r.host || <span className="text-ink-3">{r.source_ip ? 'Sensor' : 'Cloud service'}</span> },
              { key: 'source_ip', label: 'Sent from', render: (r) => <Mono>{r.source_ip || 'API'}</Mono> },
              ...(tenant === 'all' ? [{ key: 'tenant_id', label: 'Client', render: (r: any) => tenantName(r.tenant_id) }] : []),
              { key: 'events', label: 'Events', align: 'right', render: (r) => compact(r.events) },
              { key: 'eps', label: 'Per second', align: 'right', render: (r) => r.eps.toFixed(2) },
              { key: 'last_seen', label: 'Last event', render: (r) => <span className="text-ink-2 whitespace-nowrap">{ago(r.last_seen)}</span> },
            ]} />
          </div></Panel>
        )}
        {tab === 'collectors' && (
          <Panel pad={false}><div className="px-4 pt-2">
            <Table rows={data?.collectors ?? []} empty={<Empty title="No collectors yet">{tenant === 'all' ? 'Pick a client to add a collector.' : 'Add one to start receiving on-premises logs.'}</Empty>} cols={[
              { key: 'status', label: 'Status', render: (r) => <Status s={r.status} /> },
              { key: 'name', label: 'Collector', render: (r) => <div>{r.collector.name}<div className="text-[12px] text-ink-3">{r.collector.site}</div></div> },
              ...(tenant === 'all' ? [{ key: 'tenant', label: 'Client', render: (r: any) => <Link className="hover:text-sky" to={tenantPath(r.collector.tenant_id)}>{tenantName(r.collector.tenant_id)}</Link> }] : []),
              { key: 'host', label: 'Host', render: (r) => <div>{r.collector.hostname || '–'}<div className="text-[12px] text-ink-3 font-mono">{r.collector.ip}</div></div> },
              { key: 'eps', label: 'Per second', align: 'right', render: (r) => (r.collector.stats?.eps ?? 0).toFixed(1) },
              { key: 'fwd', label: 'Forwarded', align: 'right', render: (r) => compact(r.collector.stats?.forwarded) },
              { key: 'spool', label: 'Buffered', align: 'right', render: (r) => r.collector.stats?.spooled_bytes ? bytes(r.collector.stats.spooled_bytes) : '–' },
              { key: 'scan', label: 'Network scanning', render: (r) => <ScanCell c={r.collector} /> },
              { key: 'ver', label: 'Version', render: (r) => <VersionCell c={r.collector} u={r.update} /> },
              { key: 'seen', label: 'Last heartbeat', render: (r) => <span className="text-ink-2 whitespace-nowrap">{ago(r.collector.last_seen)}</span> },
              { key: 'act', label: '', render: (r) => write ? <span className="flex gap-1 justify-end">
                <Button kind="quiet" onClick={() => setCfgEdit(r.collector)}>Inputs</Button>
                <Button kind="quiet" onClick={() => setScanEdit(r.collector)}>Scanning</Button>
                {isProvider && <Button kind="quiet" onClick={() => setUpdEdit(r)}>Updates</Button>}
                <Button kind="quiet" onClick={async () => { if (!confirm(`Rotate the token for ${r.collector.name}? The current token stops working.`)) return; const x = await api<any>(`/api/v1/tenants/${r.collector.tenant_id}/collectors/${r.collector.id}/rotate`, { method: 'POST' }); prompt('New collector token (shown once):', x.token); }}>Rotate token</Button>
              </span> : null },
            ]} />
          </div></Panel>
        )}
        {tab === 'connectors' && (
          <div className="flex flex-col gap-3">
            {(data?.connectors ?? []).map(({ connector: c, healthy }: any) => (
              <Panel key={c.id}>
                <div className="pt-3 flex flex-wrap items-start gap-4">
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="text-[15px] font-semibold">{c.name}</span>
                      <Status s={c.enabled ? (healthy ? 'healthy' : c.last_error ? 'error' : 'pending') : 'disabled'} label={c.enabled ? (healthy ? 'Healthy' : c.last_error ? 'Error' : 'Waiting for first sync') : 'Paused'} />
                    </div>
                    <div className="text-[13px] text-ink-2 mt-0.5">{sourceLabel(c.type)}, {c.tenant_id ? tenantName(c.tenant_id) : `${Object.keys(c.tenant_map ?? {}).length} mapped clients`}, every {Math.round(c.interval_sec / 60)} min</div>
                    {c.last_error && <p className="text-[12.5px] text-sev-critical mt-1 font-mono break-all">{c.last_error}</p>}
                    {!!Object.keys(c.unmapped_orgs ?? {}).length && <p className="text-[13px] text-sev-medium mt-1">{Object.keys(c.unmapped_orgs).length} vendor organization(s) aren't mapped to a client yet, so their events are ignored.</p>}
                  </div>
                  <div className="text-right text-[13px]">
                    <div>Last sync {ago(c.last_success)}</div>
                    <div className="text-ink-2">{compact(c.total_count)} events total, {c.last_count} last run</div>
                  </div>
                  {write && isProvider && (
                    <div className="flex gap-1">
                      {!c.tenant_id && <Button kind="quiet" onClick={() => setMapping(mapping === c.id ? null : c.id)}>Map clients</Button>}
                      <Button kind="quiet" onClick={async () => { const r = await api<any>(`/api/v1/connectors/${c.id}/run`, { method: 'POST' }); toast(r.ok ? 'Sync complete' : `Sync failed: ${r.error}`, r.ok ? 'ok' : 'err'); reload(); }}>Sync now</Button>
                      <Button kind="quiet" onClick={async () => { await api(`/api/v1/connectors/${c.id}`, { method: 'PATCH', body: { enabled: !c.enabled } }); reload(); }}>{c.enabled ? 'Pause' : 'Resume'}</Button>
                    </div>
                  )}
                </div>
                {mapping === c.id && <MapOrgs conn={c} tenants={tenants} onDone={() => { setMapping(null); reload(); }} />}
              </Panel>
            ))}
            {!data?.connectors?.length && <Panel><Empty title="No cloud connectors">Connect SentinelOne, Huntress, NinjaOne, Check Point Harmony, Entra ID / Defender or Zabbix to pull their alerts and logs.</Empty></Panel>}
          </div>
        )}
      </Loading>
      {addCol && <AddCollector tenant={tenant} onClose={() => setAddCol(false)} onDone={reload} />}
      {addConn && types && <ConnectorModal types={types.types} tenants={tenants} onClose={() => setAddConn(false)} onDone={reload} />}
      {cfgEdit && <CollectorInputs c={cfgEdit} onClose={() => setCfgEdit(null)} onDone={reload} />}
      {scanEdit && <ScanSettings c={scanEdit} onClose={() => setScanEdit(null)} onDone={reload} />}
      {updEdit && <CollectorUpdate row={updEdit} onClose={() => setUpdEdit(null)} onDone={reload} />}
      {rollout && <Rollout tenant={tenant} onClose={() => setRollout(false)} onDone={reload} />}
    </div>
  );
}

function CollectorInputs({ c, onClose, onDone }: { c: any; onClose: () => void; onDone: () => void }) {
  const [cfg, setCfg] = useState<string>(c.config || 'inputs:\n  - {name: syslog-udp, type: syslog, protocol: udp, listen: "0.0.0.0:514"}\n  - {name: netflow, type: netflow, listen: "0.0.0.0:2055"}\n');
  return (
    <Modal open onClose={onClose} title={`Managed inputs for ${c.name}`} footer={<Button kind="primary" onClick={async () => {
      try { await api(`/api/v1/tenants/${c.tenant_id}/collectors/${c.id}`, { method: 'PATCH', body: { config: cfg } }); toast('Saved. The collector applies it on its next heartbeat (within 30 seconds).'); onDone(); onClose(); } catch (e: any) { toast(e.message, 'err'); }
    }}>Save and push</Button>}>
      <p className="text-[13px] text-ink-2">These listeners are pushed to the collector remotely and run alongside any inputs in its local config file. Version {c.config_version}.</p>
      <Textarea rows={12} value={cfg} onChange={(e) => setCfg(e.target.value)} spellCheck={false} className="font-mono text-[12.5px]" aria-label="Collector inputs YAML" />
    </Modal>
  );
}

type ScanForm = {
  enabled: boolean; targets: string; exclude: string; ports: string; customPorts: string; interval: string; window: string;
  rate: number; allow_public: boolean; skip_udp: boolean; nuclei: boolean; nuclei_severity: string;
};

function scanSummary(st: any): string {
  if (!st) return '';
  if (st.running && st.progress) {
    const p = st.progress;
    const pct = p.total ? Math.round((p.done / p.total) * 100) : 0;
    const phase = ({ discovery: 'finding hosts', ports: 'checking ports', services: 'identifying services', nuclei: 'running Nuclei', starting: 'starting' } as Record<string, string>)[p.phase] ?? p.phase;
    return `Scanning: ${phase}${p.total ? ` ${pct}%` : ''}`;
  }
  return '';
}

function ScanCell({ c }: { c: any }) {
  const st = c.stats?.scan;
  if (!c.scan?.enabled) return <span className="text-ink-3">Off</span>;
  if (st?.running) return <span className="text-sky">{scanSummary(st)}</span>;
  const next = st?.next_run ? new Date(st.next_run) : null;
  return (
    <div className="text-[13px]">
      {st?.last_finished ? <>Last {ago(st.last_finished)}, {st.last_hosts_up} hosts</> : <span className="text-ink-2">Not scanned yet</span>}
      <div className="text-[12px] text-ink-3">{st?.last_error ? <span className="text-sev-medium" title={st.last_error}>Last scan reported a problem</span> : next ? `Next ${next.toLocaleString('en-US', { weekday: 'short', hour: '2-digit', minute: '2-digit', hour12: false })}` : ''}</div>
    </div>
  );
}

function ScanSettings({ c, onClose, onDone }: { c: any; onClose: () => void; onDone: () => void }) {
  const cur = c.scan ?? {};
  const preset = ['', 'common', 'extended'].includes(cur.ports ?? '') ? (cur.ports || 'common') : 'custom';
  const [f, setF] = useState<ScanForm>({
    enabled: cur.enabled ?? true, targets: (cur.targets ?? []).join('\n'), exclude: (cur.exclude ?? []).join('\n'),
    ports: preset, customPorts: preset === 'custom' ? cur.ports : '', interval: cur.interval || '24h', window: cur.window ?? '01:00-05:00',
    rate: cur.rate || 100, allow_public: !!cur.allow_public, skip_udp: !!cur.skip_udp, nuclei: !!cur.nuclei?.enabled, nuclei_severity: cur.nuclei?.severity || 'medium,high,critical',
  });
  const set = (k: keyof ScanForm, v: any) => setF((x) => ({ ...x, [k]: v }));
  const st = c.stats?.scan;
  const lines = (v: string) => v.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean);
  const save = async (enabled: boolean) => {
    const body = {
      enabled, targets: lines(f.targets), exclude: lines(f.exclude), ports: f.ports === 'custom' ? f.customPorts.trim() : f.ports,
      interval: f.interval, window: f.window.trim(), rate: Number(f.rate) || 100, allow_public: f.allow_public, skip_udp: f.skip_udp,
      ...(f.nuclei ? { nuclei: { enabled: true, severity: f.nuclei_severity } } : {}),
    };
    try {
      await api(`/api/v1/tenants/${c.tenant_id}/collectors/${c.id}`, { method: 'PATCH', body: { scan: body } });
      toast(enabled ? 'Saved. The collector picks up the new settings within 30 seconds.' : 'Scanning turned off.');
      onDone(); onClose();
    } catch (e: any) { toast(e.message, 'err'); }
  };
  const scanNow = async () => {
    try { await api(`/api/v1/tenants/${c.tenant_id}/collectors/${c.id}/scan`, { method: 'POST' }); toast('Scan requested. It starts on the next heartbeat.'); onDone(); }
    catch (e: any) { toast(e.message, 'err'); }
  };
  return (
    <Modal open onClose={onClose} title={`Network scanning from ${c.name}`} footer={<>
      {cur.enabled && <Button onClick={scanNow}>Scan now</Button>}
      {cur.enabled && <Button onClick={() => save(false)}>Turn off</Button>}
      <Button kind="primary" onClick={() => save(f.enabled)}>Save and push</Button>
    </>}>
      <p className="text-[13px] text-ink-2">
        The collector connects to each address, identifies what answers and runs read-only checks. Nothing is exploited and no passwords are tried,
        apart from the published defaults for read-only SNMP and anonymous FTP. Findings appear under Vulnerabilities.
      </p>
      {st?.running && <p className="text-[13px] text-sky mt-2">{scanSummary(st)}</p>}
      {st?.last_error && <p className="text-[13px] text-sev-medium mt-2">Last scan: {st.last_error}</p>}
      <div className="grid gap-3 mt-3">
        <label className="flex items-center gap-2 text-[13.5px]"><input type="checkbox" checked={f.enabled} onChange={(e) => set('enabled', e.target.checked)} /> Scan on a schedule</label>
        <Field label="Targets" hint="One per line: an address, a CIDR (10.10.0.0/22) or a range (10.10.1.10-10.10.1.80). Private ranges only, unless public scanning is allowed below.">
          <Textarea rows={4} value={f.targets} onChange={(e) => set('targets', e.target.value)} className="font-mono text-[12.5px]" aria-label="Targets" spellCheck={false} />
        </Field>
        <Field label="Never scan" hint="Fragile devices (medical, OT, old printers) and anything the client asked to exclude.">
          <Textarea rows={2} value={f.exclude} onChange={(e) => set('exclude', e.target.value)} className="font-mono text-[12.5px]" aria-label="Exclusions" spellCheck={false} />
        </Field>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <Field label="Ports">
            <Select label="Ports" value={f.ports} onChange={(v) => set('ports', v)} options={[{ value: 'common', label: 'Common (about 85)' }, { value: 'extended', label: 'Extended (about 260)' }, { value: 'custom', label: 'Custom list' }]} />
            {f.ports === 'custom' && <Input className="mt-2 font-mono" value={f.customPorts} onChange={(e) => set('customPorts', e.target.value)} placeholder="22,80,443,8000-8100" aria-label="Custom ports" />}
          </Field>
          <Field label="How often">
            <Select label="Interval" value={f.interval} onChange={(v) => set('interval', v)} options={[{ value: '12h', label: 'Twice a day' }, { value: '24h', label: 'Daily' }, { value: '3d', label: 'Every 3 days' }, { value: '7d', label: 'Weekly' }]} />
          </Field>
          <Field label="Only between" hint="Collector's local time. Leave empty for any time. Scan now ignores this.">
            <Input value={f.window} onChange={(e) => set('window', e.target.value)} placeholder="01:00-05:00" className="font-mono" aria-label="Window" />
          </Field>
          <Field label="Connections per second" hint="100 is gentle on busy networks; lower it for fragile sites.">
            <Input type="number" min={1} max={2000} value={f.rate} onChange={(e) => set('rate', e.target.value)} aria-label="Rate" />
          </Field>
        </div>
        <label className="flex items-center gap-2 text-[13.5px]"><input type="checkbox" checked={!f.skip_udp} onChange={(e) => set('skip_udp', !e.target.checked)} /> Check SNMP for default community strings</label>
        <label className="flex items-center gap-2 text-[13.5px]"><input type="checkbox" checked={f.nuclei} onChange={(e) => set('nuclei', e.target.checked)} /> Run Nuclei on web services (needs nuclei installed on the collector host)</label>
        <label className="flex items-center gap-2 text-[13.5px]"><input type="checkbox" checked={f.allow_public} onChange={(e) => set('allow_public', e.target.checked)} /> Allow public addresses (the client's own internet-facing IPs, with their written authorization)</label>
      </div>
    </Modal>
  );
}

// ---------------------------------------------------------------------------
// Collector self-update (provider staff)

interface Ring { name: string; version: string }
interface Release { version: string; arches: string[]; verified: boolean; bundled: boolean }
interface Rollout { rings: Ring[]; releases: Release[]; tenants: { id: string; name: string; update_ring?: string; update_version?: string }[]; keys: string[] | null; uploads: boolean }

const UPDATE_STATE: Record<string, string> = {
  downloading: 'Downloading', restarting: 'Restarting', updated: 'Updated', rolled_back: 'Rolled back', failed: 'Update failed', image_update_needed: 'Image update needed',
};
const TARGET_SOURCE: Record<string, string> = {
  collector: 'pinned on this collector', collector_ring: 'collector ring', client: 'pinned for the client', client_ring: 'client ring', default_ring: 'default ring',
};

function VersionCell({ c, u }: { c: any; u?: any }) {
  const st = c.update;
  const target = u?.target;
  const behind = target && c.version && target !== c.version;
  let note: React.ReactNode = null;
  if (st?.mode === 'disabled' && behind) note = <span className="text-sev-medium" title={st.reason}>Self-update off</span>;
  else if (st?.state && (st.state !== 'updated' || st.to !== c.version || behind)) {
    const bad = st.state === 'rolled_back' || st.state === 'failed';
    const label = st.state === 'failed' && !st.blocked ? 'Update failed, retrying' : UPDATE_STATE[st.state] ?? st.state;
    note = <span className={bad ? 'text-sev-high' : st.state === 'image_update_needed' ? 'text-sev-medium' : 'text-sky'} title={st.error || ''}>{label}{st.to && st.state !== 'updated' ? ` to ${st.to}` : ''}</span>;
  } else if (behind) note = u.available ? <span className="text-sky">Update to {target} pending</span> : <span className="text-sev-medium" title={`No signed ${target} build for ${c.arch || 'this collector'} on the headend`}>{target} not on headend</span>;
  return (
    <div className="text-[13px]">
      <Mono>{c.version || '–'}</Mono>
      {note && <div className="text-[12px]">{note}</div>}
    </div>
  );
}

function ringOptions(rings: Ring[], inherit: string) {
  return [{ value: '', label: inherit }, ...rings.map((r) => ({ value: r.name, label: `${r.name} (${r.version || 'hold'})` }))];
}
function versionOptions(rels: Release[], none: string) {
  return [{ value: '', label: none }, ...rels.map((r) => ({ value: r.version, label: `${r.version}${r.verified ? '' : ' (unverified)'}` }))];
}

function CollectorUpdate({ row, onClose, onDone }: { row: any; onClose: () => void; onDone: () => void }) {
  const c = row.collector;
  const { data } = useApi<Rollout>('/api/v1/collector-updates');
  const [ring, setRing] = useState<string>(c.update_ring ?? '');
  const [ver, setVer] = useState<string>(c.update_version ?? '');
  const st = c.update;
  const u = row.update;
  const patch = async (body: any, msg: string) => {
    try { await api(`/api/v1/tenants/${c.tenant_id}/collectors/${c.id}`, { method: 'PATCH', body }); toast(msg); onDone(); onClose(); }
    catch (e: any) { toast(e.message, 'err'); }
  };
  return (
    <Modal open onClose={onClose} title={`Updates for ${c.name}`} footer={<>
      <Button kind="quiet" onClick={onClose}>Cancel</Button>
      <Button kind="primary" onClick={() => patch({ update_ring: ring, update_version: ver }, 'Saved. The collector picks it up on its next heartbeat.')}>Save</Button>
    </>}>
      <div className="flex flex-col gap-3 text-[13.5px]">
        <div className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
          <span className="text-ink-2">Running</span><span><Mono>{c.version || '–'}</Mono>{c.arch && <span className="text-ink-3"> ({c.os || 'linux'}/{c.arch})</span>}</span>
          <span className="text-ink-2">Target</span><span>{u?.target ? <><Mono>{u.target}</Mono> <span className="text-ink-3">from the {TARGET_SOURCE[u.source] ?? u.source}{u.ring ? ` "${u.ring}"` : ''}</span></> : <span className="text-ink-3">None: stays on its current version</span>}</span>
          <span className="text-ink-2">Self-update</span><span>{st?.mode === 'self' ? 'On (signed builds only)' : st?.mode === 'container' ? 'Docker: update the image' : st?.mode === 'disabled' ? <span className="text-sev-medium">Off: {st.reason}</span> : <span className="text-ink-3">Not reported (older collector)</span>}</span>
          {st?.state && <><span className="text-ink-2">Last update</span><span>{UPDATE_STATE[st.state] ?? st.state}{st.from && st.to ? ` (${st.from} → ${st.to})` : ''} {st.at && <span className="text-ink-3">{ago(st.at)}</span>}{st.error && <div className="text-[12.5px] font-mono text-sev-high break-all">{st.error}</div>}</span></>}
        </div>
        <Field label="Rollout ring" hint="Overrides the client's ring for this collector.">
          <Select label="Rollout ring" value={ring} onChange={setRing} options={ringOptions(data?.rings ?? [], 'Same as the client')} />
        </Field>
        <Field label="Pinned version" hint="Overrides every ring. Use it to hold one collector back or try a build on it first.">
          <Select label="Pinned version" value={ver} onChange={setVer} options={versionOptions(data?.releases ?? [], 'Not pinned')} />
        </Field>
        {st?.blocked && (
          <div className="flex items-center gap-3 rounded border border-line p-3">
            <span className="flex-1 text-[13px] text-ink-2">The collector won't try {st.to} again on its own after a rollback or a refused build.</span>
            <Button onClick={() => patch({ update_retry: true }, `Retry of ${st.to} requested.`)}>Retry {st.to}</Button>
          </div>
        )}
      </div>
    </Modal>
  );
}

function Rollout({ tenant, onClose, onDone }: { tenant: string; onClose: () => void; onDone: () => void }) {
  const { can, tenantName } = useSession();
  const { data, error, reload } = useApi<Rollout>('/api/v1/collector-updates');
  const [rings, setRings] = useState<Ring[] | null>(null);
  const [newRing, setNewRing] = useState('');
  const cur = rings ?? data?.rings ?? [];
  const client = data?.tenants?.find((t) => t.id === tenant);
  const [cRing, setCRing] = useState<string | null>(null);
  const [cVer, setCVer] = useState<string | null>(null);
  const platform = can('platform:write');
  const setRing = (i: number, v: Partial<Ring>) => setRings(cur.map((r, j) => (j === i ? { ...r, ...v } : r)));
  const save = async () => {
    try {
      if (rings) await api('/api/v1/collector-updates', { method: 'PUT', body: { rings } });
      if (client && (cRing !== null || cVer !== null)) {
        await api(`/api/v1/tenants/${tenant}/collector-update`, { method: 'PUT', body: { update_ring: cRing ?? client.update_ring ?? '', update_version: cVer ?? client.update_version ?? '' } });
      }
      toast('Saved. Collectors pick up their target on the next heartbeat.');
      onDone(); onClose();
    } catch (e: any) { toast(e.message, 'err'); reload(); }
  };
  return (
    <Modal open onClose={onClose} title="Collector versions" footer={<>
      <Button kind="quiet" onClick={onClose}>Cancel</Button>
      <Button kind="primary" onClick={save}>Save</Button>
    </>}>
      <ErrorNote error={error} />
      <div className="flex flex-col gap-4 text-[13.5px]">
        <p className="text-ink-2">
          Each ring has a target version; a ring with no version holds its collectors where they are. A collector follows, in order:
          its pinned version, its ring, its client's pinned version, its client's ring, then the <b>all</b> ring.
          Collectors only install builds signed with the release key{data?.keys?.length ? <> (<Mono>{data.keys.join(', ')}</Mono>)</> : ''} and roll back on their own if the new version can't reach Logged.
        </p>
        <div>
          <div className="text-[13px] font-semibold mb-1.5">Rings</div>
          <div className="flex flex-col gap-2">
            {cur.map((r, i) => (
              <div key={r.name} className="flex items-center gap-2">
                <span className="w-24 font-mono text-[13px]">{r.name}</span>
                <Select className="flex-1" label={`Version for ring ${r.name}`} value={r.version} onChange={(v) => setRing(i, { version: v })} options={versionOptions(data?.releases ?? [], 'Hold (no update)')} />
                {platform && r.name !== 'all' && <Button kind="quiet" aria-label={`Remove ring ${r.name}`} onClick={() => setRings(cur.filter((_, j) => j !== i))}>Remove</Button>}
              </div>
            ))}
            {platform && (
              <div className="flex items-center gap-2">
                <Input className="w-40" placeholder="new ring" value={newRing} onChange={(e) => setNewRing(e.target.value.toLowerCase())} aria-label="New ring name" />
                <Button disabled={!newRing || cur.some((r) => r.name === newRing)} onClick={() => { setRings([...cur.filter((r) => r.name !== 'all'), { name: newRing, version: '' }, ...cur.filter((r) => r.name === 'all')]); setNewRing(''); }}>Add ring</Button>
              </div>
            )}
            {!platform && <p className="text-[12.5px] text-ink-3">Only BlackHawk administrators can change ring versions.</p>}
          </div>
        </div>
        {client && (
          <div>
            <div className="text-[13px] font-semibold mb-1.5">{tenantName(tenant)}</div>
            <div className="grid grid-cols-2 gap-3">
              <Field label="Ring"><Select label="Client ring" value={cRing ?? client.update_ring ?? ''} onChange={setCRing} options={ringOptions(cur, 'all (default)')} /></Field>
              <Field label="Pinned version"><Select label="Client pinned version" value={cVer ?? client.update_version ?? ''} onChange={setCVer} options={versionOptions(data?.releases ?? [], 'Not pinned')} /></Field>
            </div>
          </div>
        )}
        {!client && tenant === 'all' && <p className="text-[12.5px] text-ink-3">Pick a client to set its ring or pin its version.</p>}
        <div>
          <div className="text-[13px] font-semibold mb-1.5">Builds on this headend</div>
          {(data?.releases ?? []).length === 0 ? <p className="text-ink-3">No signed collector builds yet. The server image ships one when it is built with the release key; others can be uploaded to <Mono>POST /api/v1/collector-releases</Mono>.</p> : (
            <Table dense rows={data?.releases ?? []} cols={[
              { key: 'version', label: 'Version', render: (r: Release) => <Mono>{r.version}</Mono> },
              { key: 'arches', label: 'Architectures', render: (r: Release) => r.arches.join(', ') },
              { key: 'sig', label: 'Signature', render: (r: Release) => r.verified ? <span className="text-good">Verified</span> : <span className="text-sev-medium" title="The signature does not verify against this server's release key. Collectors will refuse it.">Not verified</span> },
              { key: 'src', label: '', render: (r: Release) => r.bundled ? <span className="text-ink-3">bundled</span> : null },
            ]} />
          )}
        </div>
      </div>
    </Modal>
  );
}
