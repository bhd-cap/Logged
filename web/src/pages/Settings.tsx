import { useState } from 'react';
import { NavLink, Navigate, Route, Routes } from 'react-router-dom';
import { api, useApi } from '../lib/api';
import { useSession } from '../lib/session';
import { ago, bytes, compact, stamp, titleCase } from '../lib/format';
import { PageHead } from '../components/Shell';
import { Panel, Button, Input, Field, Modal, Table, Status, Select, Copyable, toast, Textarea, ErrorNote, Mono, cx, Empty } from '../components/ui';

const ROLES = [
  ['mssp_admin', 'BlackHawk admin'], ['mssp_analyst', 'BlackHawk analyst'], ['mssp_viewer', 'BlackHawk viewer'],
  ['tenant_admin', 'Client admin'], ['tenant_analyst', 'Client analyst'], ['tenant_viewer', 'Client viewer'],
];
const roleName = (r: string) => ROLES.find(([k]) => k === r)?.[1] ?? r;

function ClientEditor({ t, onClose, onDone }: { t: any | null; onClose: () => void; onDone: () => void }) {
  const [v, setV] = useState({
    name: t?.name ?? '', tier: t?.tier ?? '', retention_days: t?.retention_days ?? 395, entra: (t?.entra_tenant_ids ?? []).join('\n'),
    domains: (t?.email_domains ?? []).join(', '), networks: (t?.networks ?? []).join('\n'), allow_jit: t?.allow_jit ?? false, default_role: t?.default_role ?? 'tenant_viewer', contact: t?.contact ?? '',
    onevision: t?.external_refs?.onevision ?? '',
  });
  const save = async () => {
    const body: any = { name: v.name, tier: v.tier, retention_days: Number(v.retention_days), entra_tenant_ids: v.entra.split(/\s+/).filter(Boolean),
      email_domains: v.domains.split(/[,\s]+/).filter(Boolean), networks: v.networks.split(/\s+/).filter(Boolean), allow_jit: v.allow_jit, default_role: v.default_role, contact: v.contact,
      external_refs: { ...(t?.external_refs ?? {}), ...(v.onevision ? { onevision: v.onevision } : {}) } };
    try {
      if (t) await api(`/api/v1/tenants/${t.id}`, { method: 'PATCH', body });
      else await api('/api/v1/tenants', { method: 'POST', body });
      toast(t ? 'Client updated' : 'Client added');
      onDone();
      onClose();
    } catch (e: any) { toast(e.message, 'err'); }
  };
  return (
    <Modal open onClose={onClose} title={t ? `Edit ${t.name}` : 'Add a client'} footer={<Button kind="primary" onClick={save}>{t ? 'Save client' : 'Add client'}</Button>}>
      <Field label="Name"><Input value={v.name} onChange={(e) => setV({ ...v, name: e.target.value })} /></Field>
      <Field label="Service tier"><Input value={v.tier} placeholder="SIEM + NDR + MDR" onChange={(e) => setV({ ...v, tier: e.target.value })} /></Field>
      <Field label="Log retention (days)" hint="At least 365 days (contract minimum). Changing it re-stamps stored events."><Input type="number" min={365} max={3650} value={v.retention_days} onChange={(e) => setV({ ...v, retention_days: Number(e.target.value) })} /></Field>
      <Field label="Client Entra directory IDs" hint="One per line. Users from these Microsoft Entra tenants can sign in to this client's view."><Textarea rows={2} className="font-mono" value={v.entra} onChange={(e) => setV({ ...v, entra: e.target.value })} /></Field>
      <Field label="Allowed email domains" hint="Optional. Restricts sign-in to these domains."><Input value={v.domains} placeholder="client.com, client.org" onChange={(e) => setV({ ...v, domains: e.target.value })} /></Field>
      <Field label="Owned networks" hint="The client's public IP addresses and ranges, one per line. Traffic to them counts as inbound, and they're excluded from cross-alert correlation."><Textarea rows={2} className="font-mono" value={v.networks} placeholder="203.0.113.0/29" onChange={(e) => setV({ ...v, networks: e.target.value })} /></Field>
      <label className="flex items-center gap-2 text-[13.5px]"><input type="checkbox" checked={v.allow_jit} onChange={(e) => setV({ ...v, allow_jit: e.target.checked })} /> Create accounts automatically when a user from the directory first signs in</label>
      <Field label="Role for new users"><Select value={v.default_role} onChange={(x) => setV({ ...v, default_role: x })} options={ROLES.slice(3).map(([k, l]) => ({ value: k, label: l }))} /></Field>
      <Field label="OneVision tenant ID" hint="Links this client to its BlackHawk OneVision tenant."><Input className="font-mono" value={v.onevision} onChange={(e) => setV({ ...v, onevision: e.target.value })} /></Field>
      <Field label="Contact"><Input value={v.contact} onChange={(e) => setV({ ...v, contact: e.target.value })} /></Field>
    </Modal>
  );
}

function Clients() {
  const { data, error, reload } = useApi<{ tenants: any[] }>('/api/v1/tenants');
  const [edit, setEdit] = useState<any>(null);
  return (
    <Panel title="Clients" aside={<Button kind="primary" onClick={() => setEdit('new')}>Add client</Button>}>
      <ErrorNote error={error} />
      <Table rows={data?.tenants ?? []} onRow={(t) => setEdit(t)} cols={[
        { key: 'name', label: 'Client', render: (t) => <div>{t.name}<div className="text-[12px] text-ink-3 font-mono">{t.id}</div></div> },
        { key: 'tier', label: 'Tier' },
        { key: 'status', label: 'Status', render: (t) => <Status s={t.status} /> },
        { key: 'retention_days', label: 'Retention', align: 'right', render: (t) => `${t.retention_days} days` },
        { key: 'entra', label: 'Microsoft sign-in', render: (t) => t.entra_tenant_ids?.length ? `${t.entra_tenant_ids.length} directory${t.entra_tenant_ids.length > 1 ? 'ies' : ''}${t.allow_jit ? ', auto-provision' : ''}` : <span className="text-ink-3">Not set up</span> },
        { key: 'ov', label: 'OneVision', render: (t) => t.external_refs?.onevision ? <Mono className="text-ink-2">{String(t.external_refs.onevision).slice(0, 13)}</Mono> : <span className="text-ink-3">Not linked</span> },
      ]} />
      {edit && <ClientEditor t={edit === 'new' ? null : edit} onClose={() => setEdit(null)} onDone={reload} />}
    </Panel>
  );
}

function Users() {
  const { me, isProvider } = useSession();
  const { data, reload } = useApi<{ users: any[] }>('/api/v1/users');
  const [inv, setInv] = useState(false);
  const [v, setV] = useState({ email: '', name: '', role: isProvider ? 'mssp_analyst' : 'tenant_viewer', tenant_id: '' });
  const tenants = me?.tenants ?? [];
  return (
    <Panel title="Users" aside={<Button kind="primary" onClick={() => setInv(true)}>Invite user</Button>}>
      <p className="text-[13px] text-ink-2 mb-3">People sign in with Microsoft. Invited users get the role set here; roles assigned as Entra app roles (Logged.MSSP.* or Logged.Tenant.*) take precedence.</p>
      <Table rows={data?.users ?? []} cols={[
        { key: 'email', label: 'User', render: (u) => <div>{u.name || u.email}<div className="text-[12px] text-ink-3">{u.email}</div></div> },
        { key: 'role', label: 'Role', render: (u) => roleName(u.role) },
        { key: 'tenant_id', label: 'Organization', render: (u) => u.tenant_id ? tenants.find((t) => t.ID === u.tenant_id)?.Name ?? u.tenant_id : 'BlackHawk Data' },
        { key: 'source', label: 'Added by', render: (u) => titleCase(u.source || 'invited') },
        { key: 'last_login', label: 'Last sign-in', render: (u) => <span className="text-ink-2">{ago(u.last_login)}</span> },
        { key: 'x', label: '', render: (u) => u.id !== me?.principal.id && <Button kind="quiet" onClick={async () => { await api(`/api/v1/users/${u.id}`, { method: 'PATCH', body: { disabled: !u.disabled } }); reload(); }}>{u.disabled ? 'Enable' : 'Disable'}</Button> },
      ]} />
      <Modal open={inv} onClose={() => setInv(false)} title="Invite a user" footer={<Button kind="primary" onClick={async () => {
        try { await api('/api/v1/users', { method: 'POST', body: v }); toast('User invited'); setInv(false); reload(); } catch (e: any) { toast(e.message, 'err'); }
      }}>Invite</Button>}>
        <Field label="Work email"><Input type="email" value={v.email} onChange={(e) => setV({ ...v, email: e.target.value })} /></Field>
        <Field label="Name"><Input value={v.name} onChange={(e) => setV({ ...v, name: e.target.value })} /></Field>
        <Field label="Role"><Select value={v.role} onChange={(r) => setV({ ...v, role: r })} options={(isProvider ? ROLES : ROLES.slice(3)).map(([k, l]) => ({ value: k, label: l }))} /></Field>
        {isProvider && v.role.startsWith('tenant') && <Field label="Client"><Select value={v.tenant_id} onChange={(x) => setV({ ...v, tenant_id: x })} options={[{ value: '', label: 'Choose a client' }, ...tenants.map((t) => ({ value: t.ID, label: t.Name }))]} /></Field>}
      </Modal>
    </Panel>
  );
}

function Keys() {
  const { me, isProvider } = useSession();
  const { data, reload } = useApi<{ api_keys: any[] }>('/api/v1/api-keys');
  const [open, setOpen] = useState(false);
  const [tok, setTok] = useState('');
  const [v, setV] = useState({ name: '', tenant_id: '', scopes: ['read'] as string[], ttl_days: 365 });
  const scopes = [['read', 'Read events, alerts and dashboards'], ['write', 'Triage alerts and incidents'], ['ingest', 'Send events'], ['onevision', 'OneVision client summaries'], ...(isProvider ? [['admin', 'Manage rules, sources and channels']] : [])];
  return (
    <Panel title="API keys" aside={<Button kind="primary" onClick={() => { setTok(''); setOpen(true); }}>Create key</Button>}>
      <p className="text-[13px] text-ink-2 mb-3">For XDR, SOAR, cloud log shippers and BlackHawk OneVision. Send as <Mono>Authorization: Bearer lgd_…</Mono>. API reference: <a className="text-sky" href="/api/v1/openapi.yaml">openapi.yaml</a>.</p>
      <Table rows={data?.api_keys ?? []} cols={[
        { key: 'name', label: 'Key', render: (k) => <div>{k.name}<div className="text-[12px] text-ink-3 font-mono">lgd_{k.prefix}_…</div></div> },
        { key: 'scopes', label: 'Allows', render: (k) => k.scopes.join(', ') },
        { key: 'tenant_id', label: 'Client', render: (k) => k.tenant_id ? me?.tenants.find((t) => t.ID === k.tenant_id)?.Name ?? k.tenant_id : 'All clients' },
        { key: 'last_used', label: 'Last used', render: (k) => <span className="text-ink-2">{ago(k.last_used)}</span> },
        { key: 'expires_at', label: 'Expires', render: (k) => <span className="text-ink-2">{k.expires_at && !k.expires_at.startsWith('0001') ? stamp(k.expires_at) : 'Never'}</span> },
        { key: 'x', label: '', render: (k) => <Button kind="danger" onClick={async () => { if (confirm(`Revoke ${k.name}?`)) { await api(`/api/v1/api-keys/${k.id}`, { method: 'DELETE' }); reload(); } }}>Revoke</Button> },
      ]} />
      <Modal open={open} onClose={() => setOpen(false)} title={tok ? 'Copy your key' : 'Create an API key'} footer={tok ? <Button kind="primary" onClick={() => setOpen(false)}>Done</Button> : <Button kind="primary" onClick={async () => {
        try { const r = await api<any>('/api/v1/api-keys', { method: 'POST', body: v }); setTok(r.token); reload(); } catch (e: any) { toast(e.message, 'err'); }
      }}>Create key</Button>}>
        {tok ? <><p className="text-[13.5px]">This is the only time the key is shown.</p><Copyable value={tok} /></> : <>
          <Field label="Name"><Input value={v.name} placeholder="OneVision production" onChange={(e) => setV({ ...v, name: e.target.value })} /></Field>
          {isProvider && <Field label="Client"><Select value={v.tenant_id} onChange={(x) => setV({ ...v, tenant_id: x })} options={[{ value: '', label: 'All clients (provider key)' }, ...(me?.tenants ?? []).map((t) => ({ value: t.ID, label: t.Name }))]} /></Field>}
          <fieldset className="flex flex-col gap-1.5"><legend className="text-[13px] text-ink-2 mb-1">Allows</legend>
            {scopes.map(([k, l]) => <label key={k} className="flex items-center gap-2 text-[13.5px]"><input type="checkbox" checked={v.scopes.includes(k)} onChange={(e) => setV({ ...v, scopes: e.target.checked ? [...v.scopes, k] : v.scopes.filter((s) => s !== k) })} />{l}</label>)}
          </fieldset>
          <Field label="Expires after (days, 0 = never)"><Input type="number" value={v.ttl_days} onChange={(e) => setV({ ...v, ttl_days: Number(e.target.value) })} /></Field>
        </>}
      </Modal>
    </Panel>
  );
}

function Channels() {
  const { me, isProvider } = useSession();
  const { data, reload } = useApi<{ notifications: any[] }>('/api/v1/notifications');
  const [open, setOpen] = useState(false);
  const [v, setV] = useState({ name: '', type: 'teams', url: '', secret: '', min_severity: 4, tenant_id: '', events: ['incident.created', 'incident.updated'] });
  return (
    <Panel title="Notifications" aside={<Button kind="primary" onClick={() => setOpen(true)}>Add channel</Button>}>
      <Table rows={data?.notifications ?? []} cols={[
        { key: 'name', label: 'Channel', render: (n) => <div>{n.name}<div className="text-[12px] text-ink-3">{n.url_hint}</div></div> },
        { key: 'type', label: 'Type', render: (n) => titleCase(n.type) },
        { key: 'min', label: 'Sends', render: (n) => `${titleCase((n.events ?? ['incidents']).join(', ').replace(/\./g, ' '))}, severity ${({ 2: 'low', 3: 'medium', 4: 'high', 5: 'critical' } as any)[n.min_severity] ?? 'any'} and above` },
        { key: 'tenant', label: 'Client', render: (n) => n.tenant_id ? me?.tenants.find((t) => t.ID === n.tenant_id)?.Name : 'All clients' },
        { key: 'last', label: 'Last sent', render: (n) => n.last_error ? <span className="text-sev-critical">{n.last_error}</span> : <span className="text-ink-2">{ago(n.last_sent)}</span> },
        { key: 'x', label: '', render: (n) => <span className="flex gap-1 justify-end">
          <Button kind="quiet" onClick={async () => { const r = await api<any>(`/api/v1/notifications/${n.id}/test`, { method: 'POST' }); toast(r.ok ? 'Test sent' : `Test failed: ${r.error}`, r.ok ? 'ok' : 'err'); }}>Send test</Button>
          <Button kind="quiet" onClick={async () => { await api(`/api/v1/notifications/${n.id}`, { method: 'DELETE' }); reload(); }}>Remove</Button></span> },
      ]} empty={<Empty title="No channels">Send incidents to a Microsoft Teams channel, Slack, or a signed webhook for your PSA, SOAR or ticketing system.</Empty>} />
      <Modal open={open} onClose={() => setOpen(false)} title="Add a notification channel" footer={<Button kind="primary" onClick={async () => {
        try { await api('/api/v1/notifications', { method: 'POST', body: v }); toast('Channel added'); setOpen(false); reload(); } catch (e: any) { toast(e.message, 'err'); }
      }}>Add channel</Button>}>
        <Field label="Type"><Select value={v.type} onChange={(x) => setV({ ...v, type: x })} options={[{ value: 'teams', label: 'Microsoft Teams (workflow webhook)' }, { value: 'slack', label: 'Slack (incoming webhook)' }, { value: 'webhook', label: 'Signed webhook (JSON)' }]} /></Field>
        <Field label="Name"><Input value={v.name} onChange={(e) => setV({ ...v, name: e.target.value })} placeholder="SOC on-call" /></Field>
        <Field label="Webhook URL" hint="Stored encrypted; only the host is shown afterwards."><Input value={v.url} onChange={(e) => setV({ ...v, url: e.target.value })} placeholder="https://" /></Field>
        {v.type === 'webhook' && <Field label="Signing secret" hint="Requests carry X-Logged-Signature: sha256=HMAC(timestamp.body)."><Input value={v.secret} onChange={(e) => setV({ ...v, secret: e.target.value })} /></Field>}
        <Field label="Minimum severity"><Select value={String(v.min_severity)} onChange={(x) => setV({ ...v, min_severity: Number(x) })} options={[{ value: '5', label: 'Critical' }, { value: '4', label: 'High and above' }, { value: '3', label: 'Medium and above' }, { value: '2', label: 'Low and above' }]} /></Field>
        <label className="flex items-center gap-2 text-[13.5px]"><input type="checkbox" checked={v.events.includes('alert.created')} onChange={(e) => setV({ ...v, events: e.target.checked ? [...v.events, 'alert.created'] : v.events.filter((x) => x !== 'alert.created') })} /> Also send individual alerts (not only incidents)</label>
        {isProvider && <Field label="Client"><Select value={v.tenant_id} onChange={(x) => setV({ ...v, tenant_id: x })} options={[{ value: '', label: 'All clients' }, ...(me?.tenants ?? []).map((t) => ({ value: t.ID, label: t.Name }))]} /></Field>}
      </Modal>
    </Panel>
  );
}

function Intel() {
  const { data, reload } = useApi<{ indicators: any[]; loaded: number }>('/api/v1/intel?limit=1000');
  const [text, setText] = useState('');
  const [source, setSource] = useState('');
  return (
    <div className="grid grid-cols-1 xl:grid-cols-[1fr_380px] gap-4">
      <Panel title="Threat intelligence" aside={<span>{data?.loaded ?? 0} active indicators</span>}>
        <Table dense rows={data?.indicators ?? []} cols={[
          { key: 'type', label: 'Type' }, { key: 'value', label: 'Indicator', render: (i) => <Mono>{i.value}</Mono> },
          { key: 'source', label: 'Source' }, { key: 'description', label: 'Note', render: (i) => <span className="text-ink-2">{i.description}</span> },
          { key: 'x', label: '', render: (i) => <Button kind="quiet" onClick={async () => { await api(`/api/v1/intel/${i.id}`, { method: 'DELETE' }); reload(); }}>Remove</Button> },
        ]} />
      </Panel>
      <Panel title="Add indicators">
        <form className="flex flex-col gap-2" onSubmit={async (e) => {
          e.preventDefault();
          try { const r = await api<any>('/api/v1/intel', { method: 'POST', body: { text, source: source || 'manual', expires_days: 90 } }); toast(`Added ${r.added}${r.rejected?.length ? `, rejected ${r.rejected.length}` : ''}`); setText(''); reload(); } catch (x: any) { toast(x.message, 'err'); }
        }}>
          <Textarea rows={8} value={text} onChange={(e) => setText(e.target.value)} className="font-mono" placeholder={'One per line: IPs, CIDRs, domains, URLs or file hashes\n203.0.113.66\nbad-domain.example'} aria-label="Indicators" />
          <Input value={source} onChange={(e) => setSource(e.target.value)} placeholder="Source, e.g. CISA AIS" aria-label="Source" />
          <p className="text-[12.5px] text-ink-3">Indicators match every new event across all clients and expire after 90 days.</p>
          <Button kind="primary" className="self-end">Add indicators</Button>
        </form>
      </Panel>
    </div>
  );
}

function Audit() {
  const { data } = useApi<{ entries: any[] }>('/api/v1/audit?range=30d&limit=500');
  return (
    <Panel title="Audit log" aside={<span>Last 30 days</span>}>
      <Table dense rows={data?.entries ?? []} cols={[
        { key: 'at', label: 'When', render: (e) => <span className="tnum text-ink-2 whitespace-nowrap">{stamp(e.at, true)}</span> },
        { key: 'user_email', label: 'Who' }, { key: 'action', label: 'Action', render: (e) => titleCase(e.action) },
        { key: 'resource', label: 'What', render: (e) => `${titleCase(e.resource)}${e.detail ? `: ${e.detail}` : ''}` },
        { key: 'tenant_id', label: 'Client' }, { key: 'ip', label: 'From', render: (e) => <Mono className="text-ink-2">{e.ip}</Mono> },
      ]} />
    </Panel>
  );
}

function Usage() {
  const { tenantName } = useSession();
  const { data } = useApi<{ totals: any[]; from: string; to: string }>('/api/v1/usage?range=30d');
  return (
    <Panel title="Ingest volume" aside={<span>Last 30 days, for billing and capacity</span>}>
      <Table rows={[...(data?.totals ?? [])].sort((a, b) => b.events - a.events)} cols={[
        { key: 'tenant_id', label: 'Client', render: (t) => tenantName(t.tenant_id) },
        { key: 'events', label: 'Events', align: 'right', render: (t) => compact(t.events) },
        { key: 'avg_events_per_day', label: 'Per day', align: 'right', render: (t) => compact(t.avg_events_per_day) },
        { key: 'bytes', label: 'Raw volume', align: 'right', render: (t) => bytes(t.bytes) },
        { key: 'avg_gb_per_day', label: 'GB per day', align: 'right', render: (t) => t.avg_gb_per_day.toFixed(3) },
        { key: 'by_source', label: 'Largest sources', render: (t) => Object.entries(t.by_source).sort((a: any, b: any) => b[1] - a[1]).slice(0, 3).map(([k]) => k).join(', ') },
      ]} />
    </Panel>
  );
}

export default function Settings() {
  const { isProvider, can } = useSession();
  const tabs: [string, string, boolean][] = [
    ['clients', 'Clients', isProvider && can('tenants:write')], ['users', 'Users', can('users:read')], ['keys', 'API keys', can('apikeys:write')],
    ['notifications', 'Notifications', can('notifications:write')], ['intel', 'Threat intel', can('rules:read')], ['audit', 'Audit log', can('audit:read')],
    ['usage', 'Usage', can('usage:read')],
  ];
  const visible = tabs.filter(([, , ok]) => ok);
  return (
    <div>
      <PageHead title="Settings" />
      <nav className="flex flex-wrap gap-1 mb-4 border-b border-line" aria-label="Settings sections">
        {visible.map(([k, l]) => (
          <NavLink key={k} to={`/settings/${k}`} className={({ isActive }) => cx('px-3 py-2 text-[14px] -mb-px border-b-2', isActive ? 'border-sky text-ink' : 'border-transparent text-ink-2 hover:text-ink')}>{l}</NavLink>
        ))}
      </nav>
      <Routes>
        <Route index element={<Navigate to={visible[0]?.[0] ?? 'users'} replace />} />
        <Route path="clients" element={<Clients />} />
        <Route path="users" element={<Users />} />
        <Route path="keys" element={<Keys />} />
        <Route path="notifications" element={<Channels />} />
        <Route path="intel" element={<Intel />} />
        <Route path="audit" element={<Audit />} />
        <Route path="usage" element={<Usage />} />
      </Routes>
    </div>
  );
}
