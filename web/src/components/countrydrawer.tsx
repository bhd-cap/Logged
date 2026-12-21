import { useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { api, tenantPath, type Event } from '../lib/api';
import { bytes, compact, rangeLabel } from '../lib/format';
import { Drawer, Mono, Table, ErrorNote } from './ui';
import { useIPDetails, ipHeadline, worst, type IPDetail } from './ipinfo';
import { EventRow } from '../pages/Search';

/*
 * What happened with one country on a map: who signed in from it, or which
 * addresses there the client's hosts talked to (or were attacked from), with
 * the owner of each address and the events themselves.
 */

export type CountryView = 'signins' | 'outbound' | 'inbound';

const VIEW: Record<CountryView, { filter: (c: string) => string; title: string; ipField: 'src_ip' | 'dst_ip'; ipLabel: string }> = {
  signins: { filter: (c) => `category:authentication src_country:${c}`, title: 'Sign-ins from', ipField: 'src_ip', ipLabel: 'Signed in from' },
  outbound: { filter: (c) => `category:network direction:outbound dst_country:${c}`, title: 'Connections to', ipField: 'dst_ip', ipLabel: 'Destinations' },
  inbound: { filter: (c) => `category:network direction:inbound src_country:${c}`, title: 'Inbound traffic from', ipField: 'src_ip', ipLabel: 'Sources' },
};

type Rows = Record<string, any>[];

function useStats(tenant: string, q: string | null, range: string) {
  const [rows, setRows] = useState<Rows | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    if (!q) return;
    const ctl = new AbortController();
    setRows(null);
    api<{ rows?: Rows; events?: Event[] }>(`/api/v1/tenants/${tenant}/search`, { method: 'POST', body: { query: q, range, limit: 15 }, signal: ctl.signal })
      .then((r) => setRows((r.rows ?? r.events ?? []) as Rows))
      .catch((e) => { if (e.name !== 'AbortError') setError(e.message); });
    return () => ctl.abort();
  }, [tenant, q, range]);
  return { rows, error };
}

const LEVEL_COLOR: Record<string, string> = { bad: 'var(--color-sev-critical)', warn: 'var(--color-sev-high)', info: 'var(--color-ink-3)', good: 'var(--color-good)' };

export function CountryDrawer({ tenant, code, name, view, range, onClose }: {
  tenant: string; code: string; name: string; view: CountryView; range: string; onClose: () => void;
}) {
  const nav = useNavigate();
  const v = VIEW[view];
  const base = v.filter(code);
  const ips = useStats(tenant, `${base} | stats count() as count, sum(bytes_out) as bytes, dc(${view === 'signins' ? 'user' : view === 'outbound' ? 'src_ip' : 'dst_port'}) as spread by ${v.ipField} | sort -count | limit 15`, range);
  const second = useStats(tenant, view === 'signins'
    ? `${base} | stats count() as count by user, outcome | sort -count | limit 15`
    : view === 'outbound' ? `${base} | stats count() as count, sum(bytes_out) as bytes by src_ip | sort -bytes | limit 10`
      : `${base} | stats count() as count by dst_ip, dst_port, action | sort -count | limit 15`, range);
  const totals = useStats(tenant, `${base} | stats count() as count by ${view === 'signins' ? 'outcome' : 'action'}`, range);
  const recent = useStats(tenant, base, range);
  const ipList = useMemo(() => (ips.rows ?? []).map((r) => String(r[v.ipField] ?? '')).filter(Boolean).slice(0, 15), [ips.rows, v.ipField]);
  const hostList = useMemo(() => view === 'outbound' ? (second.rows ?? []).map((r) => String(r.src_ip ?? '')).filter(Boolean) : [], [second.rows, view]);
  const details = useIPDetails(tenant, ipList);
  const hosts = useIPDetails(tenant, hostList); // internal names from the client's DNS
  const byIP = useMemo(() => new Map([...(details.data ?? []), ...(hosts.data ?? [])].map((d) => [d.ip, d])), [details.data, hosts.data]);
  const search = (q: string) => nav(tenantPath(tenant, '/search') + `?q=${encodeURIComponent(q)}&range=${range}`);
  const total = (totals.rows ?? []).reduce((n, r) => n + (r.count ?? 0), 0);
  const split = (totals.rows ?? []).filter((r) => r.outcome || r.action).sort((a, b) => b.count - a.count);

  return (
    <Drawer open onClose={onClose} width={820} title={
      <div>
        <h2 className="text-[18px] font-semibold">{v.title} {name}</h2>
        <p className="text-[13px] text-ink-2">{rangeLabel(range)}: {compact(total)} events{split.length ? `, ${split.map((r) => `${compact(r.count)} ${r.outcome || r.action}`).join(', ')}` : ''}.{' '}
          <button className="text-sky hover:underline" onClick={() => search(base)}>Open in search</button></p>
      </div>}>
      <ErrorNote error={ips.error || second.error} />
      <div className="flex flex-col gap-5">
        <section>
          <h3 className="text-[14px] font-semibold mb-1">{v.ipLabel}</h3>
          <p className="text-[12.5px] text-ink-2 mb-2">Who owns each address, what it's known for, and how much it was used.</p>
          <Table dense rows={ips.rows ?? []} empty={<p className="text-[13px] text-ink-2 py-3">{ips.rows ? 'No events.' : 'Loading…'}</p>}
            onRow={(r) => nav(tenantPath(tenant, `/entities/ip/${encodeURIComponent(r[v.ipField])}`))}
            cols={[
              { key: v.ipField, label: 'Address', render: (r) => <IPCell ip={r[v.ipField]} d={byIP.get(r[v.ipField])} /> },
              { key: 'count', label: view === 'signins' ? 'Sign-ins' : 'Events', align: 'right', render: (r) => compact(r.count) },
              { key: 'spread', label: view === 'signins' ? 'Users' : view === 'outbound' ? 'Hosts' : 'Ports', align: 'right', render: (r) => compact(r.spread) },
              ...(view === 'signins' ? [] : [{ key: 'bytes', label: 'Sent', align: 'right' as const, render: (r: any) => bytes(r.bytes) }]),
            ]} />
        </section>

        <section>
          <h3 className="text-[14px] font-semibold mb-2">{view === 'signins' ? 'Accounts' : view === 'outbound' ? 'Internal hosts' : 'What was targeted'}</h3>
          <Table dense rows={second.rows ?? []} empty={<p className="text-[13px] text-ink-2 py-3">{second.rows ? 'No events.' : 'Loading…'}</p>}
            onRow={(r) => view === 'signins' ? nav(tenantPath(tenant, `/entities/user/${encodeURIComponent(r.user)}`))
              : view === 'outbound' ? nav(tenantPath(tenant, `/entities/ip/${encodeURIComponent(r.src_ip)}`))
                : nav(tenantPath(tenant, `/entities/ip/${encodeURIComponent(r.dst_ip)}`))}
            cols={view === 'signins' ? [
              { key: 'user', label: 'User' },
              { key: 'outcome', label: 'Outcome', render: (r) => <span className={r.outcome === 'failure' ? 'text-sev-high' : r.outcome === 'success' ? 'text-ink' : 'text-ink-2'}>{r.outcome}</span> },
              { key: 'count', label: 'Sign-ins', align: 'right', render: (r) => compact(r.count) },
            ] : view === 'outbound' ? [
              { key: 'src_ip', label: 'Address', render: (r) => <Mono>{r.src_ip}</Mono> },
              { key: 'name', label: 'Name', render: (r) => byIP.get(r.src_ip)?.names?.[0] ?? <span className="text-ink-3">{byIP.get(r.src_ip) ? 'No DNS name' : ''}</span> },
              { key: 'count', label: 'Connections', align: 'right', render: (r) => compact(r.count) },
              { key: 'bytes', label: 'Sent', align: 'right', render: (r) => bytes(r.bytes) },
            ] : [
              { key: 'dst_ip', label: 'Address', render: (r) => <Mono>{r.dst_ip}</Mono> },
              { key: 'dst_port', label: 'Port', align: 'right' },
              { key: 'action', label: 'Firewall', render: (r) => <span className={r.action === 'allow' ? 'text-sev-high' : 'text-ink-2'}>{r.action || 'unknown'}</span> },
              { key: 'count', label: 'Attempts', align: 'right', render: (r) => compact(r.count) },
            ]} />
        </section>

        <section>
          <div className="flex items-baseline justify-between mb-1">
            <h3 className="text-[14px] font-semibold">Latest events</h3>
            <button className="text-[13px] text-sky hover:underline" onClick={() => search(base)}>All {compact(total)} in search</button>
          </div>
          <div className="border border-line rounded">
            {(recent.rows as Event[] | null)?.map((e) => <EventRow key={e.id} e={e} tenant={e.tenant_id} />)}
            {recent.rows && !recent.rows.length && <p className="text-[13px] text-ink-2 p-3">No events.</p>}
            {!recent.rows && <p className="text-[13px] text-ink-2 p-3">Loading…</p>}
          </div>
        </section>
        <p className="text-[12.5px] text-ink-3">Country comes from GeoIP on each address. VPNs, proxies and cloud providers can make a connection look like it comes from somewhere else; the owner column says who really runs it.</p>
      </div>
    </Drawer>
  );
}

function IPCell({ ip, d }: { ip: string; d?: IPDetail }) {
  if (!d) return <Mono>{ip}</Mono>;
  const lv = worst(d);
  return (
    <div className="flex gap-2 min-w-0">
      <span aria-hidden className="mt-[7px] w-2 h-2 rounded-full shrink-0" style={{ background: LEVEL_COLOR[lv] }} />
      <div className="min-w-0">
        <div className="flex flex-wrap items-baseline gap-x-2">
          <Mono>{ip}</Mono>
          {d.names?.[0] && <span className="text-[12.5px] truncate max-w-[30ch]">{d.names[0]}</span>}
          {d.intel && <span className="text-[12px] text-sev-critical">{d.intel.threat || 'Threat intel match'}</span>}
        </div>
        <div className="text-[12px] text-ink-2 truncate max-w-[52ch]">{ipHeadline(d)}{d.network?.kind === 'hosting' ? ', hosting provider' : ''}</div>
      </div>
    </div>
  );
}
