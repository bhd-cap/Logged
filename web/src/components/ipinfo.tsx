import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ChevronDown, ChevronRight } from 'lucide-react';
import { api, tenantPath } from '../lib/api';
import { useSession } from '../lib/session';
import { AllowEditor, type AllowEntry } from './allowlist';
import { ago, bytes, compact } from '../lib/format';
import { Panel, Mono, Status, Tag, KV, cx } from './ui';

/** What Logged knows about one address (GET …/ip/{ip}, POST …/ip-details). */
export interface IPDetail {
  ip: string;
  private: boolean;
  names?: string[];
  name_source?: string;
  owner?: { org?: string; net_name?: string; handle?: string; range?: string; country?: string; abuse_email?: string; registry?: string; registered?: string; updated?: string; link?: string };
  network?: { kind: string; name?: string; note?: string };
  country?: string;
  city?: string;
  intel?: { source: string; threat?: string; description?: string; severity: number; value: string; type: string; ref?: string; confidence?: number };
  allowlist?: AllowEntry[];
  asset?: { id: string; hostname?: string; os?: string; ports?: string[]; findings?: Record<string, number>; kev?: boolean; last_seen?: string };
  activity?: {
    days: number; events: number; first_seen?: string; last_seen?: string; actions?: Record<string, number>; bytes_out?: number; bytes_in?: number;
    ports?: { dst_port: string; count: number }[]; hosts?: { host: string; count: number }[]; users?: { user: string; count: number }[]; query: string;
  };
  incidents: { id: string; tenant_id: string; number: number; title: string; severity: number; status: string; last_seen: string }[];
  notes: { level: 'bad' | 'warn' | 'info' | 'good'; text: string }[];
  errors?: string[];
}

const KIND_LABEL: Record<string, string> = { cloud: 'Cloud', cdn: 'CDN', saas: 'SaaS', hosting: 'Hosting provider' };
const LEVEL: Record<string, { color: string; word: string }> = {
  bad: { color: 'var(--color-sev-critical)', word: 'Threat' },
  warn: { color: 'var(--color-sev-high)', word: 'Check' },
  info: { color: 'var(--color-ink-3)', word: 'Note' },
  good: { color: 'var(--color-good)', word: 'Expected' },
};

/** Loads details for a set of addresses (at most 30 per request). */
export function useIPDetails(tenant: string | undefined, ips: string[], exclude?: string) {
  const key = ips.slice(0, 30).join(',');
  const [data, setData] = useState<IPDetail[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  useEffect(() => {
    if (!tenant || !key) { setData([]); return; }
    const ctl = new AbortController();
    setLoading(true);
    setError(null);
    api<{ ips: IPDetail[] }>(`/api/v1/tenants/${tenant}/ip-details`, { method: 'POST', body: { ips: key.split(','), ...(exclude ? { exclude_incident: exclude } : {}) }, signal: ctl.signal })
      .then((r) => setData(r.ips))
      .catch((e) => { if (e.name !== 'AbortError') setError(e.message); })
      .finally(() => setLoading(false));
    return () => ctl.abort();
  }, [tenant, key, exclude]);
  return { data, error, loading };
}

/** The worst observation decides an address's marker; the note says why. */
export function worst(d: IPDetail) {
  return d.notes[0]?.level ?? 'info';
}

function Marker({ level }: { level: string }) {
  return <span aria-hidden className="mt-[7px] w-2 h-2 rounded-full shrink-0" style={{ background: LEVEL[level]?.color }} />;
}

/** One-line description: who owns it, or what the client calls it. */
export function ipHeadline(d: IPDetail): string {
  if (d.private) {
    if (d.asset?.os) return `Internal${d.asset.hostname ? `: ${d.asset.hostname}` : ''}, ${d.asset.os}`;
    return d.names?.length ? 'Internal host' : 'Internal address, no name found';
  }
  const who = d.owner?.org || d.owner?.net_name || 'Owner unknown';
  return [who, d.city, d.country].filter(Boolean).join(', ');
}

export function IPRow({ d, tenant, exclude, open: startOpen = false }: { d: IPDetail; tenant: string; exclude?: string; open?: boolean }) {
  const [open, setOpen] = useState(startOpen);
  const lv = worst(d);
  const others = d.incidents.filter((i) => i.id !== exclude);
  const a = d.activity;
  const blocked = (a?.actions?.block ?? 0) + (a?.actions?.deny ?? 0) + (a?.actions?.drop ?? 0);
  const name = d.names?.[0];
  return (
    <li className="border-b border-line/70 last:border-0">
      <button type="button" onClick={() => setOpen(!open)} aria-expanded={open}
        className="w-full text-left flex gap-3 px-4 py-2.5 hover:bg-console/50 focus-visible:outline focus-visible:outline-sky">
        <Marker level={lv} />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
            <Mono className="text-[13px]">{d.ip}</Mono>
            {name && <span className="text-[13.5px] truncate max-w-[42ch]" title={`${name} (${d.name_source})`}>{name}</span>}
            {d.intel && <span className="text-[12px] rounded border border-sev-critical/60 text-sev-critical px-1.5 py-[0px] truncate max-w-[32ch]">{d.intel.threat || d.intel.description || 'Threat intel match'}</span>}
            {d.network && <Tag title={d.network.note}>{KIND_LABEL[d.network.kind] ?? d.network.kind}{d.network.name && d.network.kind !== 'hosting' ? `: ${d.network.name}` : ''}</Tag>}
            {d.private && <Tag>Internal</Tag>}
            {!!d.allowlist?.length && <span title={d.allowlist.map((e) => `${e.name}${e.reason ? ': ' + e.reason : ''}`).join('\n')}
              className="text-[12px] rounded border border-good/60 text-good px-1.5">Allowlisted</span>}
            {d.asset?.kev && <span className="text-[12px] rounded border border-sev-critical/60 text-sev-critical px-1.5">Known-exploited CVE</span>}
          </div>
          <div className="text-[12.5px] text-ink-2 truncate">{ipHeadline(d)}</div>
          {d.notes.slice(0, open ? 0 : 2).map((n, i) => (
            <div key={i} className="text-[12.5px] mt-0.5 flex gap-1.5">
              <span className="shrink-0" style={{ color: LEVEL[n.level]?.color }}>{LEVEL[n.level]?.word}:</span>
              <span className="text-ink-2 min-w-0">{n.text}</span>
            </div>
          ))}
        </div>
        <div className="hidden sm:flex flex-col items-end text-[12.5px] text-ink-2 shrink-0 tnum">
          {a && a.events > 0 ? <><span>{compact(a.events)} events</span><span className="text-ink-3">{blocked ? `${compact(blocked)} blocked` : `last ${ago(a.last_seen)}`}</span></> : <span className="text-ink-3">{a ? 'No other activity' : ''}</span>}
        </div>
        <span className="text-ink-3 pt-0.5">{open ? <ChevronDown size={16} /> : <ChevronRight size={16} />}</span>
      </button>
      {open && <IPBody d={d} tenant={tenant} others={others} />}
    </li>
  );
}

function IPBody({ d, tenant, others }: { d: IPDetail; tenant: string; others: IPDetail['incidents'] }) {
  const { can } = useSession();
  const [allow, setAllow] = useState<AllowEntry | 'new' | null>(null);
  const [allowed, setAllowed] = useState(false);
  const mine = d.allowlist?.find((e) => e.tenant_id === tenant) ?? d.allowlist?.[0];
  const a = d.activity;
  const ruleLink = '/detections?' + new URLSearchParams([['new', '1'], ['tenant', tenant === 'all' ? '' : tenant], ['match', 'any'], ['category', 'network'],
    ['name', `Traffic with ${d.names?.[0] ?? d.ip}`], ['c', `src_ip:eq:${d.ip}`], ['c', `dst_ip:eq:${d.ip}`]]).toString();
  const o = d.owner;
  return (
    <div className="px-4 pb-4 pl-9 flex flex-col gap-3">
      {!!d.notes.length && (
        <ul className="flex flex-col gap-1">
          {d.notes.map((n, i) => (
            <li key={i} className="text-[13px] flex gap-2"><Marker level={n.level} /><span><span style={{ color: LEVEL[n.level]?.color }}>{LEVEL[n.level]?.word}: </span>{n.text}</span></li>
          ))}
        </ul>
      )}
      <dl className="grid grid-cols-1 lg:grid-cols-2 gap-x-6">
        <div>
          {!!d.names?.length && <KV k="Name">{d.names.join(', ')} <span className="text-ink-3">({d.name_source})</span></KV>}
          {o && <KV k="Registered to">{o.org || o.net_name}{o.net_name && o.org && <span className="text-ink-3">{' '}({o.net_name})</span>}</KV>}
          {o?.range && <KV k="Network"><Mono>{o.range}</Mono></KV>}
          {(d.country || d.city) && <KV k="Location">{[d.city, d.country].filter(Boolean).join(', ')}</KV>}
          {o?.abuse_email && <KV k="Abuse contact"><a className="text-sky hover:underline" href={`mailto:${o.abuse_email}`}>{o.abuse_email}</a></KV>}
          {o?.registered && <KV k="Registered">{new Date(o.registered).toLocaleDateString()}{o.registry ? ` with ${o.registry.toUpperCase()}` : ''}</KV>}
          {d.intel && <KV k="Threat intel">{d.intel.source}: {d.intel.threat || d.intel.description || 'listed'} <span className="text-ink-3">({d.intel.type} {d.intel.value})</span>
            {/^https?:\/\//i.test(d.intel.ref ?? '') && <> <a className="text-sky hover:underline" href={d.intel.ref} target="_blank" rel="noreferrer">Reference</a></>}</KV>}
          {!!d.allowlist?.length && <KV k="Allowlist">{d.allowlist.map((e) => (
            <div key={e.id}>{e.name}{e.reason && <span className="text-ink-2">: {e.reason}</span>}
              <span className="text-ink-3"> ({e.tenant_id ? 'this client' : 'every client'}{e.rules?.length ? `, ${e.rules.length} detection${e.rules.length > 1 ? 's' : ''}` : ''}{e.expires_at ? `, until ${new Date(e.expires_at).toLocaleDateString()}` : ''})</span></div>))}</KV>}
          {d.asset && <>
            <KV k="Scanner">{d.asset.hostname || 'Unnamed host'}{d.asset.os && <span className="text-ink-2">, {d.asset.os}</span>}</KV>
            {!!d.asset.ports?.length && <KV k="Open ports"><span className="font-mono text-[12.5px]">{d.asset.ports.slice(0, 12).join(', ')}{d.asset.ports.length > 12 && ` +${d.asset.ports.length - 12}`}</span></KV>}
            {!!Object.keys(d.asset.findings ?? {}).length && <KV k="Open findings">{Object.entries(d.asset.findings!).map(([k, v]) => `${v} ${k}`).join(', ')}{' '}
              <Link className="text-sky hover:underline" to={tenantPath(tenant, `/vulnerabilities?asset=${encodeURIComponent(d.ip)}`)}>Findings</Link></KV>}
          </>}
        </div>
        <div>
          {a && a.events > 0 && <>
            <KV k={`Last ${a.days} days`}>{compact(a.events)} events, first {ago(a.first_seen)}, last {ago(a.last_seen)}</KV>
            {!!Object.keys(a.actions ?? {}).length && <KV k="Firewall">{Object.entries(a.actions!).sort((x, y) => y[1] - x[1]).map(([k, v]) => `${compact(v)} ${k}`).join(', ')}</KV>}
            {(a.bytes_out || a.bytes_in) ? <KV k="Data">{bytes(a.bytes_out ?? 0)} sent, {bytes(a.bytes_in ?? 0)} received</KV> : null}
            {!!a.ports?.length && <KV k="Ports">{a.ports.map((p) => p.dst_port).join(', ')}</KV>}
            {!!a.hosts?.length && <KV k="Hosts">{a.hosts.map((h) => (
              <Link key={h.host} className="mr-2 hover:text-sky" to={tenantPath(tenant, `/entities/host/${encodeURIComponent(h.host)}`)}>{h.host}</Link>))}</KV>}
            {!!a.users?.length && <KV k="Users">{a.users.map((u) => (
              <Link key={u.user} className="mr-2 hover:text-sky" to={tenantPath(tenant, `/entities/user/${encodeURIComponent(u.user)}`)}>{u.user}</Link>))}</KV>}
          </>}
          {a && !a.events && <KV k={`Last ${a.days} days`}>No other events with this address.</KV>}
          {!!others.length && <KV k="Other incidents"><ul>{others.map((i) => (
            <li key={i.id}><Link className="hover:text-sky" to={tenantPath(i.tenant_id, `/incidents/${i.id}`)}>#{i.number} {i.title}</Link> <Status s={i.status} /></li>))}</ul></KV>}
        </div>
      </dl>
      {!!d.errors?.length && <p className="text-[12.5px] text-ink-3">Couldn't complete every lookup: {d.errors.join('; ')}</p>}
      {allow && <AllowEditor entry={allow === 'new' ? null : allow} onClose={() => setAllow(null)} onSaved={() => setAllowed(true)}
        start={{ value: d.ip, tenant, name: d.names?.[0] ?? d.owner?.org ?? d.asset?.hostname ?? '' }} />}
      <div className="flex flex-wrap gap-4 text-[13px]">
        <Link className="text-sky hover:underline" to={tenantPath(tenant, `/entities/ip/${encodeURIComponent(d.ip)}`)}>Open address page</Link>
        <Link className="text-sky hover:underline" to={tenantPath(tenant, '/search') + `?q=${encodeURIComponent(`src_ip:${d.ip} OR dst_ip:${d.ip}`)}&range=30d`}>Search its events</Link>
        {/^https:\/\//i.test(o?.link ?? '') && <a className="text-sky hover:underline" href={o!.link} target="_blank" rel="noreferrer">Registry record</a>}
        {can('rules:write') && <Link className="text-sky hover:underline" to={ruleLink}>Alert on this address</Link>}
        {can('rules:write') && tenant !== 'all' && (mine
          ? <button className="text-sky hover:underline" onClick={() => setAllow(mine)}>Edit allowlist entry</button>
          : allowed ? <span className="text-good">Added to the allowlist</span>
            : <button className="text-sky hover:underline" onClick={() => setAllow('new')}>Allowlist this address</button>)}
        {!d.private && <a className="text-sky hover:underline" href={`https://www.virustotal.com/gui/ip-address/${encodeURIComponent(d.ip)}`} target="_blank" rel="noreferrer">VirusTotal</a>}
        {!d.private && <a className="text-sky hover:underline" href={`https://www.abuseipdb.com/check/${encodeURIComponent(d.ip)}`} target="_blank" rel="noreferrer">AbuseIPDB</a>}
      </div>
    </div>
  );
}

/** Addresses in an incident, the most suspicious first, each with its details. */
export function ConnectionDetails({ tenant, ips, exclude }: { tenant: string; ips: string[]; exclude?: string }) {
  const { data, error, loading } = useIPDetails(tenant, ips, exclude);
  if (!ips.length) return null;
  const order: Record<string, number> = { bad: 0, warn: 1, info: 2, good: 3 };
  const rows = [...(data ?? [])].sort((a, b) => order[worst(a)] - order[worst(b)] || Number(a.private) - Number(b.private));
  const pub = rows.filter((d) => !d.private).length;
  return (
    <Panel title="Addresses in this incident" pad={false}
      aside={<span>{data ? `${pub} external, ${rows.length - pub} internal${ips.length > 30 ? `, first 30 of ${ips.length}` : ''}` : loading ? 'Looking up…' : ''}</span>}>
      {error && <p className="px-4 pb-3 text-[13px] text-sev-critical">{error}</p>}
      {!data && loading && <p className="px-4 pb-3 text-[13px] text-ink-2">Looking up owners, names, threat intel and recent activity…</p>}
      <ul className={cx(loading && data && 'opacity-60')}>
        {rows.map((d) => <IPRow key={d.ip} d={d} tenant={tenant} exclude={exclude} />)}
      </ul>
    </Panel>
  );
}

/** The details panel for one address (its entity page). */
export function AddressDetails({ tenant, ip }: { tenant: string; ip: string }) {
  const { data, error } = useIPDetails(tenant, [ip]);
  const d = data?.[0];
  return (
    <Panel title="About this address" pad={false}>
      {error && <p className="px-4 pb-3 text-[13px] text-sev-critical">{error}</p>}
      {!d && !error && <p className="px-4 pb-3 text-[13px] text-ink-2">Looking up the owner, names and threat intel…</p>}
      {d && <ul><IPRow d={d} tenant={tenant} open /></ul>}
    </Panel>
  );
}
