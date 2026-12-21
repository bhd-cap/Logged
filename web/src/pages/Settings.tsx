import { useState } from 'react';
import { NavLink, Navigate, Route, Routes } from 'react-router-dom';
import { api, useApi } from '../lib/api';
import { useSession } from '../lib/session';
import { ago, bytes, compact, stamp, titleCase, validTime } from '../lib/format';
import { PageHead } from '../components/Shell';
import { Intel } from './Intel';
import { resetAssistant } from '../components/assistant';
import { Panel, Button, Input, Field, Modal, Table, Status, Select, Copyable, toast, Textarea, ErrorNote, Mono, cx, Empty, Segmented } from '../components/ui';

const ROLES = [
  ['mssp_admin', 'BlackHawk admin'], ['mssp_analyst', 'BlackHawk analyst'], ['mssp_viewer', 'BlackHawk viewer'],
  ['tenant_admin', 'Client admin'], ['tenant_analyst', 'Client analyst'], ['tenant_viewer', 'Client viewer'],
];
const roleName = (r: string) => ROLES.find(([k]) => k === r)?.[1] ?? r;

function ClientEditor({ t, onClose, onDone }: { t: any | null; onClose: () => void; onDone: () => void }) {
  const [v, setV] = useState({
    name: t?.name ?? '', tier: t?.tier ?? '', retention_days: t?.retention_days ?? 395, entra: (t?.entra_tenant_ids ?? []).join('\n'),
    domains: (t?.email_domains ?? []).join(', '), networks: (t?.networks ?? []).join('\n'), dns: (t?.dns_servers ?? []).join('\n'), allow_jit: t?.allow_jit ?? false, default_role: t?.default_role ?? 'tenant_viewer', contact: t?.contact ?? '',
    onevision: t?.external_refs?.onevision ?? '',
  });
  const save = async () => {
    const body: any = { name: v.name, tier: v.tier, retention_days: Number(v.retention_days), entra_tenant_ids: v.entra.split(/\s+/).filter(Boolean),
      email_domains: v.domains.split(/[,\s]+/).filter(Boolean), networks: v.networks.split(/\s+/).filter(Boolean), dns_servers: v.dns.split(/[,\s]+/).filter(Boolean), allow_jit: v.allow_jit, default_role: v.default_role, contact: v.contact,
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
      <Field label="Internal DNS servers" hint="Up to 5, one per line (address or address:port). The client's collector asks them for the names of internal addresses in incidents, so analysts see ws-17.corp.local instead of 10.1.2.3. Needs a collector online at the client."><Textarea rows={2} className="font-mono" value={v.dns} placeholder={'10.0.0.10\n10.0.0.11'} onChange={(e) => setV({ ...v, dns: e.target.value })} /></Field>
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

const SIGN_IN = [
  { value: '', label: 'Best available' },
  { value: 'entra', label: 'Microsoft work account' },
  { value: 'local', label: 'Password and authenticator app' },
];

type SSOConn = { id: string; type: string; name: string; tenant_id: string; domains: string[] };

function signInLabel(u: any, conns: SSOConn[] = []) {
  if (u.source === 'demo') return 'Demo sign-in';
  if (u.sign_in?.startsWith('sso:')) {
    const c = conns.find((x) => 'sso:' + x.id === u.sign_in);
    return c ? (c.type === 'google' ? 'Google' : c.type === 'okta' ? 'Okta' : c.name) : 'Single sign-on';
  }
  if (u.sign_in === 'local' || (!u.sign_in && u.has_password)) return u.mfa ? 'Password + authenticator' : u.has_password ? 'Password only' : 'Password + authenticator';
  return 'Microsoft';
}

function userState(u: any) {
  if (u.disabled) return <Status s="disabled" label="Disabled" />;
  if (u.invite_pending) {
    const expired = new Date(u.invite_expires).getTime() < Date.now();
    return expired ? <Status s="error" label="Invitation expired" /> : <span title={`Expires ${stamp(u.invite_expires)}`}><Status s="new" label="Invited" /></span>;
  }
  return <Status s="active" label="Active" />;
}

/** Shown when an invitation couldn't be emailed: the admin passes the link on. */
function InviteLink({ res }: { res: any }) {
  return (
    <div className="flex flex-col gap-2">
      <p className="text-[13.5px]">{res.error ? res.error + '. ' : "Email isn't set up yet, so the invitation wasn't sent. "}Send this link to the person yourself. It works once and expires {stamp(res.expires)}.</p>
      <Copyable value={res.link} />
      <p className="text-[12.5px] text-ink-3">Anyone with the link can claim the account, so send it only to them. BlackHawk admins can set up email under Settings, Email.</p>
    </div>
  );
}

function Users() {
  const { me, isProvider, can } = useSession();
  const { data, reload } = useApi<{ users: any[] }>('/api/v1/users');
  const { data: sso } = useApi<{ connections: SSOConn[] }>('/api/v1/sso/connections');
  const conns = sso?.connections ?? [];
  const blank = { email: '', name: '', role: isProvider ? 'mssp_analyst' : 'tenant_viewer', tenant_id: '', sign_in: '' };
  const [inv, setInv] = useState(false);
  const [v, setV] = useState(blank);
  const [link, setLink] = useState<any>(null);
  const tenants = me?.tenants ?? [];
  const done = (res: any, email: string) => {
    if (res?.sent) toast(`Invitation sent to ${email}`);
    else if (res?.link) setLink(res);
    reload();
  };
  const resend = async (u: any) => {
    const reset = !u.invite_pending && u.has_password;
    if (reset && !confirm(`Send ${u.email} a link to set a new password and authenticator? Their current password stops working once they use it.`)) return;
    try { const r = await api<any>(`/api/v1/users/${u.id}/invite`, { method: 'POST', body: {} }); done(r.invite, u.email); } catch (e: any) { toast(e.message, 'err'); }
  };
  return (
    <Panel title="Users" aside={<Button kind="primary" onClick={() => { setV(blank); setInv(true); }}>Invite user</Button>}>
      <p className="text-[13px] text-ink-2 mb-3 max-w-[90ch]">
        Invited people get an email with a one-time link. With a Microsoft work account they sign in through Entra ID, and roles assigned as Entra app roles (Logged.MSSP.* or Logged.Tenant.*) take precedence over the role set here.
        Anyone else sets a Logged password and an authenticator app.
      </p>
      <Table rows={data?.users ?? []} cols={[
        { key: 'email', label: 'User', render: (u) => <div>{u.name || u.email}<div className="text-[12px] text-ink-3">{u.email}</div></div> },
        { key: 'role', label: 'Role', render: (u) => roleName(u.role) },
        { key: 'tenant_id', label: 'Organization', render: (u) => u.tenant_id ? tenants.find((t) => t.ID === u.tenant_id)?.Name ?? u.tenant_id : 'BlackHawk Data' },
        { key: 'sign_in', label: 'Signs in with', render: (u) => <span className={cx(signInLabel(u, conns) === 'Password only' && 'text-sev-medium')}>{signInLabel(u, conns)}</span> },
        { key: 'state', label: 'Status', render: userState },
        { key: 'last_login', label: 'Last sign-in', render: (u) => <span className="text-ink-2">{ago(u.last_login)}</span> },
        { key: 'x', label: '', render: (u) => u.id !== me?.principal.id && can('users:write') && (
          <div className="flex justify-end gap-1">
            {!u.disabled && (u.invite_pending || signInLabel(u, conns).startsWith('Password') || (u.mfa && conns.some((c) => c.type === 'ad' && 'sso:' + c.id === u.sign_in))) && (
              <Button kind="quiet" onClick={() => resend(u)}>{u.invite_pending ? 'Resend invitation' : 'Reset sign-in'}</Button>
            )}
            <Button kind="quiet" onClick={async () => { await api(`/api/v1/users/${u.id}`, { method: 'PATCH', body: { disabled: !u.disabled } }); reload(); }}>{u.disabled ? 'Enable' : 'Disable'}</Button>
          </div>
        ) },
      ]} />
      <Modal open={inv} onClose={() => setInv(false)} title="Invite a user" footer={<Button kind="primary" onClick={async () => {
        try { const r = await api<any>('/api/v1/users', { method: 'POST', body: v }); setInv(false); done(r.invite, r.user.email); } catch (e: any) { toast(e.message, 'err'); }
      }}>Send invitation</Button>}>
        <Field label="Work email"><Input type="email" value={v.email} onChange={(e) => setV({ ...v, email: e.target.value })} /></Field>
        <Field label="Name"><Input value={v.name} onChange={(e) => setV({ ...v, name: e.target.value })} /></Field>
        <Field label="Role"><Select value={v.role} onChange={(r) => setV({ ...v, role: r })} options={(isProvider ? ROLES : ROLES.slice(3)).map(([k, l]) => ({ value: k, label: l }))} /></Field>
        {isProvider && v.role.startsWith('tenant') && <Field label="Client"><Select value={v.tenant_id} onChange={(x) => setV({ ...v, tenant_id: x })} options={[{ value: '', label: 'Choose a client' }, ...tenants.map((t) => ({ value: t.ID, label: t.Name }))]} /></Field>}
        <Field label="Signs in with" hint="Best available uses the organization's Google, Okta or other single sign-on for the email's domain, then Microsoft when Entra ID is set up, then a password with an authenticator app.">
          <Select value={v.sign_in} onChange={(x) => setV({ ...v, sign_in: x })} options={[...SIGN_IN,
            ...conns.filter((c) => c.tenant_id === (isProvider ? (v.role.startsWith('tenant') ? v.tenant_id : '') : c.tenant_id))
              .map((c) => ({ value: 'sso:' + c.id, label: `${c.name} (${c.domains.join(', ')})` }))]} />
        </Field>
      </Modal>
      <Modal open={!!link} onClose={() => setLink(null)} title="Send the invitation link" footer={<Button kind="primary" onClick={() => setLink(null)}>Done</Button>}>
        {link && <InviteLink res={link} />}
      </Modal>
    </Panel>
  );
}

function Email() {
  const { me } = useSession();
  const { data, reload } = useApi<any>('/api/v1/settings/email');
  const [v, setV] = useState<any>(null);
  const [to, setTo] = useState('');
  const [busy, setBusy] = useState(false);
  const c = v ?? { provider: 'smtp', port: 587, security: 'starttls', ...(data?.config ?? {}) };
  const set = (k: string, x: any) => setV({ ...c, [k]: x });
  const save = async () => {
    setBusy(true);
    try { await api('/api/v1/settings/email', { method: 'PUT', body: c }); toast('Email settings saved'); setV(null); reload(); } catch (e: any) { toast(e.message, 'err'); } finally { setBusy(false); }
  };
  const test = async () => {
    setBusy(true);
    try {
      const r = await api<any>('/api/v1/settings/email/test', { method: 'POST', body: { to: to || me?.principal.email } });
      r.ok ? toast(`Test email sent to ${r.to}`) : toast(r.error, 'err');
    } catch (e: any) { toast(e.message, 'err'); } finally { setBusy(false); }
  };
  if (!data) return null;
  return (
    <Panel title="Email" aside={data.configured ? <Status s="active" label={data.source === 'environment' ? 'Set by server environment' : 'Set up'} /> : <Status s="pending" label="Not set up" />}>
      <div className="max-w-[640px] flex flex-col gap-3">
        <p className="text-[13px] text-ink-2">Logged sends invitations and sign-in reset links from this address. Alert notifications use the channels under Notifications.</p>
        {data.source === 'environment' && <p className="text-[13px] text-ink-2">These values come from the server's LOGGED_SMTP_* environment variables. Saving here takes precedence.</p>}
        <div><Segmented value={c.provider} onChange={(x) => set('provider', x)} label="Send with" options={[{ value: 'smtp', label: 'SMTP server' }, { value: 'graph', label: 'Microsoft 365 (Graph API)' }]} /></div>
        {c.provider === 'smtp' ? (
          <>
            <div className="grid grid-cols-[1fr_110px] gap-3">
              <Field label="SMTP server"><Input value={c.host ?? ''} placeholder="smtp.office365.com" onChange={(e) => set('host', e.target.value)} /></Field>
              <Field label="Port"><Input type="number" value={c.port ?? 587} onChange={(e) => set('port', Number(e.target.value))} /></Field>
            </div>
            <Field label="Encryption"><Select value={c.security ?? 'starttls'} onChange={(x) => set('security', x)} options={[{ value: 'starttls', label: 'STARTTLS (port 587)' }, { value: 'tls', label: 'TLS from the start (port 465)' }, { value: 'none', label: 'None (internal relay only)' }]} /></Field>
            <div className="grid sm:grid-cols-2 gap-3">
              <Field label="Username" hint="Leave blank for a relay that doesn't need sign-in."><Input autoComplete="off" value={c.username ?? ''} onChange={(e) => set('username', e.target.value)} /></Field>
              <Field label="Password" hint={data.password_set ? 'Saved. Leave blank to keep it.' : undefined}><Input type="password" autoComplete="new-password" value={c.password ?? ''} onChange={(e) => set('password', e.target.value)} /></Field>
            </div>
          </>
        ) : (
          <>
            <p className="text-[13px] text-ink-2">Register an app in the BlackHawk Entra tenant with the Microsoft Graph <span className="text-ink">Mail.Send</span> application permission, then limit it to the sending mailbox with an application access policy.</p>
            <div className="grid sm:grid-cols-2 gap-3">
              <Field label="Directory (tenant) ID"><Input className="font-mono" value={c.tenant_id ?? ''} onChange={(e) => set('tenant_id', e.target.value)} /></Field>
              <Field label="Application (client) ID"><Input className="font-mono" value={c.client_id ?? ''} onChange={(e) => set('client_id', e.target.value)} /></Field>
            </div>
            <Field label="Client secret" hint={data.client_secret_set ? 'Saved. Leave blank to keep it.' : undefined}><Input type="password" autoComplete="new-password" value={c.client_secret ?? ''} onChange={(e) => set('client_secret', e.target.value)} /></Field>
          </>
        )}
        <div className="grid sm:grid-cols-2 gap-3">
          <Field label={c.provider === 'graph' ? 'Send as mailbox' : 'From address'}><Input type="email" value={c.from ?? ''} placeholder="soc@example.com" onChange={(e) => set('from', e.target.value)} /></Field>
          <Field label="From name"><Input value={c.from_name ?? ''} placeholder="BlackHawk SOC" onChange={(e) => set('from_name', e.target.value)} /></Field>
        </div>
        <div className="flex flex-wrap items-end gap-2 pt-1">
          <Button kind="primary" disabled={busy} onClick={save}>Save email settings</Button>
          {data.configured && <>
            <span className="flex-1" />
            <Input aria-label="Send a test to" className="w-56" type="email" placeholder={me?.principal.email} value={to} onChange={(e) => setTo(e.target.value)} />
            <Button disabled={busy || !!v} title={v ? 'Save your changes first' : undefined} onClick={test}>Send test email</Button>
          </>}
        </div>
        {data.configured && data.source === 'settings' && (
          <p className="text-[12.5px] text-ink-3">To stop sending email, <button className="text-sky" onClick={async () => { if (confirm('Remove the email settings? Invitations will show a link to pass on instead.')) { await api('/api/v1/settings/email', { method: 'PUT', body: { clear: true } }); setV(null); reload(); } }}>remove these settings</button>.</p>
        )}
      </div>
    </Panel>
  );
}

const SSO_TYPES = [{ value: 'ad', label: 'Active Directory' }, { value: 'google', label: 'Google Workspace' }, { value: 'okta', label: 'Okta' }, { value: 'oidc', label: 'Other OpenID Connect' }];

function ConnectionEditor({ c, google, redirect, onClose, onDone }: { c: any | null; google: boolean; redirect: string; onClose: () => void; onDone: () => void }) {
  const { me } = useSession();
  const tenants = me?.tenants ?? [];
  const [v, setV] = useState({
    type: c?.type ?? 'ad', name: c?.name ?? '', tenant_id: c?.tenant_id ?? '', domains: (c?.domains ?? []).join(', '),
    issuer: c?.issuer ?? '', client_id: c?.client_id ?? '', client_secret: '', scopes: c?.scopes ?? '',
    allow_jit: c?.allow_jit ?? false, default_role: c?.default_role ?? '', enabled: c?.enabled ?? true,
  });
  const [ad, setAd] = useState({
    urls: (c?.ldap?.urls ?? []).join('\n'), base_dn: c?.ldap?.base_dn ?? '', bind_as: c?.ldap?.bind_as || 'upn', netbios: c?.ldap?.netbios ?? '',
    dn_template: c?.ldap?.dn_template ?? '', start_tls: c?.ldap?.start_tls ?? false, ca_cert: c?.ldap?.ca_cert ?? '', skip_verify: c?.ldap?.skip_verify ?? false,
    collector_ids: (c?.collector_ids ?? []) as string[], mfa_optional: c?.mfa_optional ?? false,
    sync_enabled: c?.sync_enabled ?? false, sync_bind_dn: c?.sync_bind_dn ?? '', sync_password: '',
  });
  const { data: cols } = useApi<{ collectors: { collector: any; status: string }[] }>('/api/v1/collectors');
  const orgCollectors = (cols?.collectors ?? []).filter((x) => !v.tenant_id || x.collector.tenant_id === v.tenant_id);
  const setA = (k: string, x: any) => setAd({ ...ad, [k]: x });
  const [maps, setMaps] = useState<[string, string][]>(Object.entries(c?.role_map ?? {}));
  const [busy, setBusy] = useState(false);
  const roles = (v.tenant_id ? ROLES.slice(3) : ROLES.slice(0, 3)).map(([k, l]) => ({ value: k, label: l }));
  const set = (k: string, x: any) => setV({ ...v, [k]: x });
  const save = async () => {
    setBusy(true);
    const body: any = { ...v, domains: v.domains.split(/[,\s]+/).filter(Boolean), role_map: Object.fromEntries(maps.filter(([g]) => g.trim())),
      default_role: v.allow_jit ? v.default_role || roles[roles.length - 1].value : '' };
    if (v.type === 'ad') {
      Object.assign(body, {
        ldap: { urls: ad.urls.split(/[\s,]+/).filter(Boolean), base_dn: ad.base_dn, bind_as: ad.bind_as, netbios: ad.netbios, dn_template: ad.dn_template,
          start_tls: ad.start_tls, ca_cert: ad.ca_cert, skip_verify: ad.skip_verify },
        collector_ids: ad.collector_ids, mfa_optional: ad.mfa_optional, sync_enabled: ad.sync_enabled, sync_bind_dn: ad.sync_bind_dn, sync_password: ad.sync_password,
      });
    }
    try {
      if (c) await api(`/api/v1/settings/sso/connections/${c.id}`, { method: 'PUT', body });
      else await api('/api/v1/settings/sso/connections', { method: 'POST', body });
      toast(c ? 'Connection saved' : 'Connection added');
      onDone();
      onClose();
    } catch (e: any) { toast(e.message, 'err'); } finally { setBusy(false); }
  };
  return (
    <Modal open onClose={onClose} title={c ? `Edit ${c.name}` : 'Add a sign-in connection'} footer={<>
      {c && <Button kind="danger" onClick={async () => { if (confirm(`Remove ${c.name}? People who used it keep their accounts and can be invited with another sign-in.`)) { await api(`/api/v1/settings/sso/connections/${c.id}`, { method: 'DELETE' }); onDone(); onClose(); } }}>Remove</Button>}
      <span className="flex-1" />
      <Button kind="primary" disabled={busy} onClick={save}>{busy ? 'Checking…' : c ? 'Save connection' : 'Add connection'}</Button>
    </>}>
      <div><Segmented label="Provider" value={v.type} onChange={(x) => set('type', x)} options={SSO_TYPES} /></div>
      {v.type === 'google' && !google && <p className="text-[13px] text-sev-medium">Set up BlackHawk's Google app above first.</p>}
      <div className="grid sm:grid-cols-2 gap-3">
        <Field label="Name" hint="Shown on the sign-in page and in invitations."><Input value={v.name} placeholder={v.type === 'ad' ? 'Acme Active Directory' : v.type === 'google' ? 'Acme Google' : 'Acme Okta'} onChange={(e) => set('name', e.target.value)} /></Field>
        <Field label="Organization"><Select value={v.tenant_id} onChange={(x) => setV({ ...v, tenant_id: x, default_role: '' })} options={[{ value: '', label: 'BlackHawk Data (staff)' }, ...tenants.map((t) => ({ value: t.ID, label: t.Name }))]} /></Field>
      </div>
      <Field label="Email domains" hint="People with these addresses are sent to this provider from the sign-in page, and only they can use it."><Input value={v.domains} placeholder="acme.com, acme.co.uk" onChange={(e) => set('domains', e.target.value)} /></Field>
      {v.type === 'ad' && <>
        <p className="text-[12.5px] text-ink-3">The client's on-site collectors check passwords against its domain controllers, so nothing needs to be opened to the internet. Choose collectors on a network that reaches the domain controllers on port 636 (LDAPS) or 389 (StartTLS).</p>
        <Field label="Domain controllers" hint="One per line, tried in order: ldaps://dc01.corp.example.com, or ldap://… with StartTLS below.">
          <Textarea rows={2} className="font-mono" value={ad.urls} placeholder={'ldaps://dc01.corp.example.com\nldaps://dc02.corp.example.com'} onChange={(e) => setA('urls', e.target.value)} />
        </Field>
        <div className="grid sm:grid-cols-2 gap-3">
          <Field label="Base DN"><Input className="font-mono" value={ad.base_dn} placeholder="DC=corp,DC=example,DC=com" onChange={(e) => setA('base_dn', e.target.value)} /></Field>
          <Field label="Sign in as">
            <Select value={ad.bind_as} onChange={(x) => setA('bind_as', x)} options={[{ value: 'upn', label: 'name@domain (UPN)' }, { value: 'netbios', label: 'DOMAIN\\name' }, { value: 'dn', label: 'DN template (other LDAP)' }]} />
          </Field>
        </div>
        {ad.bind_as === 'netbios' && <Field label="NetBIOS domain"><Input className="font-mono" value={ad.netbios} placeholder="CORP" onChange={(e) => setA('netbios', e.target.value)} /></Field>}
        {ad.bind_as === 'dn' && <Field label="DN template" hint="{user} is the part of the email before @."><Input className="font-mono" value={ad.dn_template} placeholder="uid={user},ou=people,dc=example,dc=com" onChange={(e) => setA('dn_template', e.target.value)} /></Field>}
        <label className="flex items-center gap-2 text-[13.5px]"><input type="checkbox" checked={ad.start_tls} onChange={(e) => setA('start_tls', e.target.checked)} /> Use StartTLS on ldap:// URLs</label>
        <Field label="Internal CA certificate (optional)" hint="PEM of the CA that issued the domain controllers' certificates, if it isn't publicly trusted.">
          <Textarea rows={2} className="font-mono" value={ad.ca_cert} placeholder="-----BEGIN CERTIFICATE-----" onChange={(e) => setA('ca_cert', e.target.value)} />
        </Field>
        <label className="flex items-center gap-2 text-[13.5px]"><input type="checkbox" checked={ad.skip_verify} onChange={(e) => setA('skip_verify', e.target.checked)} /> Don't verify the certificate <span className="text-sev-high">(testing only)</span></label>
        <fieldset className="flex flex-col gap-1.5">
          <legend className="text-[13px] text-ink-2 mb-1">Collectors that check passwords</legend>
          {orgCollectors.length === 0 && <p className="text-[12.5px] text-ink-3">{v.tenant_id ? 'This client has no collectors yet. Add one under Data sources.' : 'Choose an organization first.'}</p>}
          {orgCollectors.map(({ collector: col, status }) => (
            <label key={col.id} className="flex items-center gap-2 text-[13.5px]">
              <input type="checkbox" checked={ad.collector_ids.includes(col.id)} onChange={(e) => setA('collector_ids', e.target.checked ? [...ad.collector_ids, col.id] : ad.collector_ids.filter((x) => x !== col.id))} />
              {col.name}{col.site ? `, ${col.site}` : ''} <Status s={status} />
            </label>
          ))}
          <span className="text-[12px] text-ink-3">The first one chosen also runs the directory sync.</span>
        </fieldset>
        <label className="flex items-start gap-2 text-[13.5px]"><input type="checkbox" className="mt-1" checked={!ad.mfa_optional} onChange={(e) => setA('mfa_optional', !e.target.checked)} />
          <span>Require an authenticator code<span className="block text-[12.5px] text-ink-3">People set up an authenticator app at their first sign-in. Strongly recommended: a password alone is a weak lock on a portal on the internet.</span></span></label>
        <fieldset className="flex flex-col gap-2 rounded border border-line p-3">
          <legend className="text-[13px] px-1">Directory sync (identity source)</legend>
          <label className="flex items-start gap-2 text-[13.5px]"><input type="checkbox" className="mt-1" checked={ad.sync_enabled} onChange={(e) => setA('sync_enabled', e.target.checked)} />
            <span>Read users and admin groups every 6 hours<span className="block text-[12.5px] text-ink-3">Marks members of Domain Admins, Enterprise Admins and other built-in admin groups (nested groups included) as privileged. Incidents involving them score higher.</span></span></label>
          {ad.sync_enabled && <div className="grid sm:grid-cols-2 gap-3">
            <Field label="Read-only service account" hint="A DN or name@domain with default read access."><Input className="font-mono" value={ad.sync_bind_dn} placeholder="svc-logged@corp.example.com" onChange={(e) => setA('sync_bind_dn', e.target.value)} /></Field>
            <Field label="Its password" hint={c?.sync_secret_set ? 'Saved. Leave blank to keep it.' : undefined}><Input type="password" autoComplete="new-password" value={ad.sync_password} onChange={(e) => setA('sync_password', e.target.value)} /></Field>
          </div>}
          {c?.sync_at && validTime(c.sync_at) && <p className="text-[12.5px] text-ink-3">{c.sync_error ? <span className="text-sev-critical">Last sync failed: {c.sync_error}</span> : `Last sync ${ago(c.sync_at)}: ${c.sync_count} accounts.`}</p>}
        </fieldset>
      </>}
      {v.type !== 'google' && v.type !== 'ad' && <>
        <Field label="Issuer URL" hint={v.type === 'okta' ? 'Your Okta address, such as https://acme.okta.com, or a custom authorization server such as https://acme.okta.com/oauth2/default.' : "The provider's OpenID Connect issuer. Logged reads /.well-known/openid-configuration from it."}>
          <Input value={v.issuer} placeholder={v.type === 'okta' ? 'https://acme.okta.com' : 'https://sso.example.com'} onChange={(e) => set('issuer', e.target.value)} />
        </Field>
        <div className="grid sm:grid-cols-2 gap-3">
          <Field label="Client ID"><Input className="font-mono" value={v.client_id} onChange={(e) => set('client_id', e.target.value)} /></Field>
          <Field label="Client secret" hint={c?.secret_set ? 'Saved. Leave blank to keep it.' : undefined}><Input type="password" autoComplete="new-password" value={v.client_secret} onChange={(e) => set('client_secret', e.target.value)} /></Field>
        </div>
        <Field label="Sign-in redirect URI" hint="Add this to the app in the provider."><Copyable value={redirect} /></Field>
      </>}
      <label className="flex items-center gap-2 text-[13.5px]"><input type="checkbox" checked={v.allow_jit} onChange={(e) => set('allow_jit', e.target.checked)} /> Create an account the first time someone signs in, without an invitation</label>
      {v.allow_jit && <Field label="Role for new accounts"><Select value={v.default_role || roles[roles.length - 1].value} onChange={(x) => set('default_role', x)} options={roles} /></Field>}
      {v.type !== 'google' && (
        <fieldset className="flex flex-col gap-2">
          <legend className="text-[13px] text-ink-2 mb-1">Group to role mapping (optional)</legend>
          <p className="text-[12.5px] text-ink-3">When someone's groups match, they get the highest mapped role at every sign-in, and an account is created if needed. {v.type === 'okta' ? 'In Okta, add a groups claim to the app (Sign On, OpenID Connect ID Token) filtered to these groups.' : v.type === 'ad' ? 'Use AD group names (CN), such as Logged-Admins; nested membership counts.' : 'The provider must send a "groups" claim in the ID token.'}</p>
          {maps.map(([g, r], i) => (
            <div key={i} className="flex gap-2">
              <Input aria-label="Group name" className="flex-1" value={g} placeholder="Logged-Admins" onChange={(e) => setMaps(maps.map((m, j) => (j === i ? [e.target.value, m[1]] : m)))} />
              <Select label="Role" value={r} onChange={(x) => setMaps(maps.map((m, j) => (j === i ? [m[0], x] : m)))} options={roles} />
              <Button kind="quiet" onClick={() => setMaps(maps.filter((_, j) => j !== i))}>Remove</Button>
            </div>
          ))}
          <Button className="self-start" onClick={() => setMaps([...maps, ['', roles[roles.length - 1].value]])}>Add mapping</Button>
        </fieldset>
      )}
      {c && <label className="flex items-center gap-2 text-[13.5px]"><input type="checkbox" checked={v.enabled} onChange={(e) => set('enabled', e.target.checked)} /> On</label>}
    </Modal>
  );
}

function EntraApp() {
  const { data, reload } = useApi<any>('/api/v1/settings/entra');
  const [v, setV] = useState<any>(null);
  if (!data) return null;
  const c = v ?? { client_id: data.client_id ?? '', provider_tenant_id: data.provider_tenant_id ?? '', client_secret: '' };
  const set = (k: string, x: string) => setV({ ...c, [k]: x });
  const save = async (body: any, msg: string) => {
    try { await api('/api/v1/settings/entra', { method: 'PUT', body }); toast(msg); setV(null); reload(); } catch (e: any) { toast(e.message, 'err'); }
  };
  return (
    <Panel title="Microsoft Entra ID" aside={data.source === 'environment' ? <Status s="active" label="Set by server environment" /> : data.source ? <Status s="active" label="Set up" /> : <Status s="pending" label="Not set up" />}>
      <div className="max-w-[760px] flex flex-col gap-3">
        <p className="text-[13px] text-ink-2">One multi-tenant app in BlackHawk's Entra tenant signs in BlackHawk staff and the users of every client listed below, and reads client sign-in, audit and directory data through Microsoft Graph after a client admin consents. Register it under Entra ID, App registrations, with <span className="text-ink">Accounts in any organizational directory</span>, and add this web redirect URI:</p>
        <Copyable value={data.redirect_uri} />
        <div className="grid sm:grid-cols-3 gap-3">
          <Field label="Application (client) ID"><Input className="font-mono" value={c.client_id} onChange={(e) => set('client_id', e.target.value)} /></Field>
          <Field label="BlackHawk directory (tenant) ID"><Input className="font-mono" value={c.provider_tenant_id} onChange={(e) => set('provider_tenant_id', e.target.value)} /></Field>
          <Field label="Client secret" hint={data.secret_set && data.source === 'settings' ? 'Saved. Leave blank to keep it.' : undefined}><Input type="password" autoComplete="new-password" value={c.client_secret} onChange={(e) => set('client_secret', e.target.value)} /></Field>
        </div>
        <div className="flex gap-2">
          <Button kind="primary" onClick={() => save(c, 'Microsoft Entra ID saved')}>Save Entra app</Button>
          {data.source === 'settings' && <Button kind="quiet" onClick={() => confirm('Remove the Entra app? Microsoft sign-in stops for everyone using it.') && save({ client_id: '' }, 'Entra app removed')}>Remove</Button>}
        </div>
        {data.client_id && <p className="text-[12.5px] text-ink-3">Client admin consent link: <span className="font-mono text-ink-2 break-all">https://login.microsoftonline.com/organizations/adminconsent?client_id={data.client_id}</span></p>}
        <div>
          <h3 className="text-[13px] text-ink-2 mb-1">Clients signing in with Entra</h3>
          {(data.clients ?? []).length === 0 ? <p className="text-[12.5px] text-ink-3">None yet. Add a client's Entra directory ID on its record under Clients.</p> : (
            <ul className="text-[13px] flex flex-col gap-0.5">
              {data.clients.map((t: any) => <li key={t.id}>{t.name} <span className="text-ink-3 font-mono text-[12px]">{t.directories.join(', ')}</span>{t.allow_jit && <span className="text-ink-3">, accounts created on first sign-in</span>}</li>)}
            </ul>
          )}
        </div>
      </div>
    </Panel>
  );
}

function SignIn() {
  const { tenantName } = useSession();
  const { data, reload } = useApi<any>('/api/v1/settings/sso');
  const [g, setG] = useState({ client_id: '', client_secret: '' });
  const [edit, setEdit] = useState<any>(null);
  if (!data) return null;
  const gid = g.client_id || data.google_client_id;
  return (
    <div className="flex flex-col gap-4">
      <EntraApp />
      <Panel title="Google app" aside={data.google_client_id ? <Status s="active" label="Set up" /> : <Status s="pending" label="Not set up" />}>
        <div className="max-w-[720px] flex flex-col gap-3">
          <p className="text-[13px] text-ink-2">One Google OAuth client, owned by BlackHawk, signs in people from every Google Workspace organization you add below. In Google Cloud console, create an OAuth client of type <span className="text-ink">Web application</span>, make the consent screen <span className="text-ink">External</span> so other Workspace domains can use it, and add this redirect URI:</p>
          <Copyable value={data.redirect_uri} />
          <div className="grid sm:grid-cols-2 gap-3">
            <Field label="Client ID"><Input className="font-mono" value={gid} placeholder="….apps.googleusercontent.com" onChange={(e) => setG({ ...g, client_id: e.target.value })} /></Field>
            <Field label="Client secret" hint={data.google_secret_set ? 'Saved. Leave blank to keep it.' : undefined}><Input type="password" autoComplete="new-password" value={g.client_secret} onChange={(e) => setG({ ...g, client_secret: e.target.value })} /></Field>
          </div>
          <div><Button kind="primary" onClick={async () => {
            try { await api('/api/v1/settings/sso/google', { method: 'PUT', body: { client_id: gid, client_secret: g.client_secret } }); toast('Google app saved'); setG({ client_id: '', client_secret: '' }); reload(); } catch (e: any) { toast(e.message, 'err'); }
          }}>Save Google app</Button></div>
        </div>
      </Panel>
      <Panel title="Single sign-on" aside={<Button kind="primary" onClick={() => setEdit('new')}>Add connection</Button>}>
        <p className="text-[13px] text-ink-2 mb-3 max-w-[96ch]">Each connection lets one organization's people sign in with their own identity provider. They type their work email on the sign-in page and are sent to it; invitations for those domains use it too. Microsoft Entra ID is set up separately (Clients, Entra directory IDs).</p>
        <Table rows={data.connections} onRow={(c) => setEdit(c)} empty={<Empty title="No connections yet">Add Google Workspace for a client on Google, or Okta for a client on Okta.</Empty>} cols={[
          { key: 'name', label: 'Connection', render: (c) => <div>{c.name}<div className="text-[12px] text-ink-3">{SSO_TYPES.find((t) => t.value === c.type)?.label}{c.sync_enabled && c.sync_count ? `, ${c.sync_count} accounts synced` : ''}</div></div> },
          { key: 'tenant_id', label: 'Organization', render: (c) => (c.tenant_id ? tenantName(c.tenant_id) : 'BlackHawk Data') },
          { key: 'domains', label: 'Domains', render: (c) => c.domains.join(', ') },
          { key: 'jit', label: 'New people', render: (c) => <span className="text-ink-2">{c.allow_jit ? `Created as ${roleName(c.default_role)}` : Object.keys(c.role_map ?? {}).length ? 'By group' : 'Invitation only'}</span> },
          { key: 'enabled', label: 'Status', render: (c) => <Status s={c.enabled ? 'active' : 'disabled'} label={c.enabled ? 'On' : 'Off'} /> },
        ]} />
      </Panel>
      {edit && <ConnectionEditor c={edit === 'new' ? null : edit} google={!!data.google_client_id} redirect={data.redirect_uri} onClose={() => setEdit(null)} onDone={reload} />}
    </div>
  );
}

const AI_PROVIDERS = [{ value: 'anthropic', label: 'Claude (Anthropic)' }, { value: 'openrouter', label: 'OpenRouter' }, { value: 'local', label: 'Local model' }];
const EFFORTS = [['', 'Model default'], ['low', 'Low'], ['medium', 'Medium'], ['high', 'High'], ['xhigh', 'Extra high'], ['max', 'Max']].map(([value, label]) => ({ value, label }));

function AISettings() {
  const { me } = useSession();
  const { data, reload } = useApi<any>('/api/v1/settings/ai');
  const [v, setV] = useState<any>(null);
  const [key, setKey] = useState('');
  const [models, setModels] = useState<{ id: string; name?: string }[] | null>(null);
  const [busy, setBusy] = useState('');
  if (!data) return null;
  const c = v ?? { enabled: true, provider: 'anthropic', include_events: true, client_access: false, excluded_tenants: [], ...(data.source === 'demo' ? {} : data.config ?? {}) };
  const set = (k: string, x: any) => setV({ ...c, [k]: x });
  const base = c.base_url || data.defaults.base_url[c.provider];
  const pick = (p: string) => { setV({ ...c, provider: p, model: '', base_url: '', effort: p === 'anthropic' ? c.effort : '' }); setModels(null); setKey(''); };
  const body = () => ({ ...c, api_key: key || undefined });
  const save = async () => {
    setBusy('save');
    try { await api('/api/v1/settings/ai', { method: 'PUT', body: body() }); toast('Assistant settings saved'); setV(null); setKey(''); resetAssistant(); reload(); } catch (e: any) { toast(e.message, 'err'); } finally { setBusy(''); }
  };
  const load = async () => {
    setBusy('models');
    try { const r = await api<any>('/api/v1/settings/ai/models', { method: 'POST', body: body() }); setModels(r.models); if (!r.models.length) toast('That endpoint lists no models'); } catch (e: any) { toast(e.message, 'err'); } finally { setBusy(''); }
  };
  const test = async () => {
    setBusy('test');
    try { const r = await api<any>('/api/v1/settings/ai/test', { method: 'POST' }); r.ok ? toast(`${r.model} answered in ${(r.ms / 1000).toFixed(1)} s`) : toast(r.error, 'err'); } catch (e: any) { toast(e.message, 'err'); } finally { setBusy(''); }
  };
  const excluded: string[] = c.excluded_tenants ?? [];
  return (
    <Panel title="AI assistant" aside={data.source === 'demo' ? <Status s="pending" label="Demo assistant" /> : data.configured && data.config?.enabled ? <Status s="active" label="On" /> : <Status s="disabled" label="Off" />}>
      <div className="max-w-[700px] flex flex-col gap-3">
        <p className="text-[13px] text-ink-2">The assistant summarizes incidents and turns plain-English questions into search queries. It only writes text for people to read: it doesn't change incidents or run anything by itself.</p>
        {data.source === 'environment' && <p className="text-[13px] text-ink-2">These values come from the server's LOGGED_AI_* environment variables. Saving here takes precedence.</p>}
        <label className="flex items-center gap-2 text-[13.5px]"><input type="checkbox" checked={!!c.enabled} onChange={(e) => set('enabled', e.target.checked)} /> Turn on the assistant</label>
        <div><Segmented label="Model provider" value={c.provider} onChange={pick} options={AI_PROVIDERS} /></div>
        {c.provider === 'anthropic' && <p className="text-[12.5px] text-ink-3">Uses Claude Opus 5.5 unless you choose another model. Create a key in the Claude Console (platform.claude.com), under API keys.</p>}
        {c.provider === 'openrouter' && <p className="text-[12.5px] text-ink-3">One key reaches hundreds of models from many companies. Create it at openrouter.ai, under Keys.</p>}
        {c.provider === 'local' && (
          <Field label="Server URL" hint="An OpenAI-compatible endpoint the Logged server can reach: Ollama http://host:11434/v1, LM Studio http://host:1234/v1, vLLM http://host:8000/v1. Nothing leaves your network.">
            <Input className="font-mono" value={c.base_url ?? ''} placeholder={data.defaults.base_url.local} onChange={(e) => set('base_url', e.target.value)} />
          </Field>
        )}
        <Field label={c.provider === 'local' ? 'API key (optional)' : 'API key'} hint={data.api_key_set && !v?.provider ? 'Saved. Leave blank to keep it.' : undefined}>
          <Input type="password" autoComplete="new-password" value={key} onChange={(e) => setKey(e.target.value)} />
        </Field>
        <Field label="Model" hint={c.provider === 'anthropic' ? 'Blank uses claude-opus-5-5.' : 'Load the list from the provider, or type the model ID.'}>
          <div className="flex gap-2">
            <Input className="flex-1 font-mono" value={c.model ?? ''} placeholder={data.defaults.model[c.provider] ?? ''} list="ai-models" onChange={(e) => set('model', e.target.value)} />
            <Button type="button" disabled={busy === 'models'} onClick={load}>{busy === 'models' ? 'Loading' : 'Load models'}</Button>
          </div>
          {models && <datalist id="ai-models">{models.map((m) => <option key={m.id} value={m.id}>{m.name}</option>)}</datalist>}
          {models && <span className="text-[12px] text-ink-3">{models.length} models available; start typing to pick one.</span>}
        </Field>
        {c.provider === 'anthropic' && (
          <div className="grid sm:grid-cols-2 gap-3">
            <Field label="Effort" hint="How much Claude thinks before answering. Opus 5.5 defaults to medium."><Select value={c.effort ?? ''} onChange={(x) => set('effort', x)} options={EFFORTS} /></Field>
            <Field label="API URL" hint="Change only for an API gateway in front of Anthropic."><Input className="font-mono" value={c.base_url ?? ''} placeholder={base} onChange={(e) => set('base_url', e.target.value)} /></Field>
          </div>
        )}
        <fieldset className="flex flex-col gap-2 mt-3">
          <legend className="text-[14px] font-medium mb-2">What the assistant sees and who can use it</legend>
          <label className="flex items-start gap-2 text-[13.5px]"><input type="checkbox" className="mt-1" checked={!!c.include_events} onChange={(e) => set('include_events', e.target.checked)} />
            <span>Include up to 25 evidence events with incident summaries<span className="block text-[12.5px] text-ink-3">Normalized fields such as addresses, users, hosts and command lines, never raw log lines. Off sends only the incident and its alerts.</span></span></label>
          <label className="flex items-center gap-2 text-[13.5px]"><input type="checkbox" checked={!!c.client_access} onChange={(e) => set('client_access', e.target.checked)} /> Let client analysts and admins use it on their own data</label>
          <span className="text-[13px] text-ink-2 mt-1">Never send these clients' data</span>
          <div className="grid sm:grid-cols-2 gap-x-4 gap-y-1">
            {(me?.tenants ?? []).map((t) => (
              <label key={t.ID} className="flex items-center gap-2 text-[13.5px]"><input type="checkbox" checked={excluded.includes(t.ID)} onChange={(e) => set('excluded_tenants', e.target.checked ? [...excluded, t.ID] : excluded.filter((x) => x !== t.ID))} />{t.Name}</label>
            ))}
          </div>
        </fieldset>
        <div className="flex gap-2 pt-1">
          <Button kind="primary" disabled={!!busy} onClick={save}>{busy === 'save' ? 'Checking' : 'Save assistant settings'}</Button>
          {data.configured && <Button disabled={!!busy || !!v} title={v ? 'Save your changes first' : undefined} onClick={test}>{busy === 'test' ? 'Waiting for the model' : 'Send a test request'}</Button>}
        </div>
      </div>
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
    ['clients', 'Clients', isProvider && can('tenants:write')], ['users', 'Users', can('users:read')], ['sign-in', 'Sign-in', can('platform:write')], ['email', 'Email', can('platform:write')], ['ai', 'AI', can('platform:write')], ['keys', 'API keys', can('apikeys:write')],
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
        <Route path="sign-in" element={<SignIn />} />
        <Route path="email" element={<Email />} />
        <Route path="ai" element={<AISettings />} />
        <Route path="keys" element={<Keys />} />
        <Route path="notifications" element={<Channels />} />
        <Route path="intel" element={<Intel />} />
        <Route path="audit" element={<Audit />} />
        <Route path="usage" element={<Usage />} />
      </Routes>
    </div>
  );
}
