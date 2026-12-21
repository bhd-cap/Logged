import { lazy, Suspense, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useApi, tenantPath, type Hist, type Alert } from '../lib/api';
import { useRange, useSession } from '../lib/session';
import { bytes, compact, stamp, sourceLabel, rangeLabel, ago } from '../lib/format';
import { PageHead, useTenant } from '../components/Shell';
import { Panel, Loading, ErrorNote, Mono, Sev, Table } from '../components/ui';
import { Lines, RankBars, SLOTS, StackedColumns } from '../components/charts';
import { CountryDrawer, type CountryView } from '../components/countrydrawer';

const WorldMap = lazy(() => import('../components/WorldMap'));

interface NDR {
  traffic: Hist | null; denied: Hist | null; dns: Hist | null; top_talkers: any[]; top_destinations: any[]; top_ports: any[]; protocols: any[];
  applications: any[]; dst_countries: any[]; src_countries_inbound: any[]; top_denied_sources: any[]; directions: any[]; top_dns_domains: any[];
  top_web_domains: any[]; largest_flows: any[]; alerts: Alert[];
}

const DIRECTION_HUE: Record<string, string> = { outbound: SLOTS[0], inbound: SLOTS[1], internal: SLOTS[2], external: SLOTS[6] };

const PORTS: Record<string, string> = { '443': 'HTTPS', '80': 'HTTP', '53': 'DNS', '22': 'SSH', '3389': 'RDP', '445': 'SMB', '25': 'SMTP', '123': 'NTP', '389': 'LDAP', '88': 'Kerberos', '135': 'RPC', '1433': 'MSSQL', '8443': 'HTTPS-alt', '5900': 'VNC', '23': 'Telnet', '8080': 'HTTP-alt' };

export default function Network() {
  const tenant = useTenant();
  const [range] = useRange();
  const { tenantName } = useSession();
  const nav = useNavigate();
  const { data, error, loading } = useApi<NDR>(`/api/v1/tenants/${tenant}/ndr?range=${range}`, [], 60000);
  const search = (q: string) => nav(tenantPath(tenant, '/search') + `?q=${encodeURIComponent(q)}&range=${range}`);
  const entity = (kind: string, v: string) => nav(tenantPath(tenant, `/entities/${kind}/${encodeURIComponent(v)}`));
  const [country, setCountry] = useState<{ code: string; name: string; view: CountryView } | null>(null);
  const dirs = data?.directions ?? [];
  const totalOut = dirs.reduce((a, d) => a + (d.bytes_out ?? 0), 0);

  return (
    <div>
      <PageHead title="Network" sub={`Traffic, destinations and detections from firewalls, NetFlow and sensors for ${tenantName(tenant)}, ${rangeLabel(range).toLowerCase()}`} />
      <ErrorNote error={error} />
      <Loading loading={loading && !!data}>
        <div className="bg-deck border border-line rounded-md grid grid-cols-2 md:grid-cols-4 divide-x divide-line mb-4">
          {['outbound', 'inbound', 'internal'].map((d) => {
            const r = dirs.find((x) => x.direction === d);
            return (
              <button key={d} onClick={() => search(`direction:${d}`)} className="px-4 py-3 text-left hover:bg-console/50">
                <div className="text-[13px] text-ink-2">{({ outbound: 'Outbound', inbound: 'Inbound', internal: 'Internal' } as Record<string, string>)[d]} connections</div>
                <div className="text-[24px] font-semibold mt-0.5">{compact(r?.count ?? 0)}</div>
                <div className="text-[12.5px] text-ink-2">{bytes(r?.bytes_out ?? 0)} sent</div>
              </button>
            );
          })}
          <div className="px-4 py-3">
            <div className="text-[13px] text-ink-2">Data sent</div>
            <div className="text-[24px] font-semibold mt-0.5">{bytes(totalOut)}</div>
          </div>
        </div>

        <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
          <Panel title="Bytes sent by direction">
            <Lines hist={data?.traffic ?? null} colors={(n) => DIRECTION_HUE[n] ?? '#55627a'} fmt={(v) => bytes(v)} height={210} />
          </Panel>
          <Panel title="Blocked connections">
            <StackedColumns hist={data?.denied ?? null} colors={(n) => DIRECTION_HUE[n] ?? '#55627a'} height={210} />
          </Panel>
          <Panel title="Where traffic goes" aside={<span>Outbound, by destination country. Click a country for details</span>}>
            <Suspense fallback={<div className="h-[300px]" />}>
              <WorldMap rows={(data?.dst_countries ?? []).filter((r) => r.dst_country).map((r) => ({ code: r.dst_country, value: r.count }))} label="connections"
                onPick={(code, name) => setCountry({ code, name, view: 'outbound' })} />
            </Suspense>
          </Panel>
          <Panel title="Where inbound traffic comes from" aside={<span>Allowed and blocked, by source country. Click a country for details</span>}>
            <Suspense fallback={<div className="h-[300px]" />}>
              <WorldMap rows={(data?.src_countries_inbound ?? []).filter((r) => r.src_country).map((r) => ({ code: r.src_country, value: r.count }))} label="inbound attempts"
                onPick={(code, name) => setCountry({ code, name, view: 'inbound' })} />
            </Suspense>
          </Panel>
          <Panel title="Top talkers" aside={<span>Internal hosts by data sent</span>}>
            <RankBars rows={data?.top_talkers ?? []} label={(r) => <Mono>{r.src_ip}</Mono>} sub={(r) => `${r.peers} peers`} value={(r) => r.bytes_out} fmt={bytes} onPick={(r) => entity('ip', r.src_ip)} />
          </Panel>
          <Panel title="Top destinations" aside={<span>External addresses by data received</span>}>
            <RankBars rows={data?.top_destinations ?? []} label={(r) => <Mono>{r.dst_ip}</Mono>} sub={(r) => `${r.dst_country || 'unknown'}, ${r.hosts} host${r.hosts === 1 ? '' : 's'}`}
              value={(r) => r.bytes_out} fmt={bytes} onPick={(r) => entity('ip', r.dst_ip)} />
          </Panel>
          <Panel title="Most-blocked sources">
            <RankBars rows={data?.top_denied_sources ?? []} label={(r) => <Mono>{r.src_ip}</Mono>} sub={(r) => `${r.ports} ports`} value={(r) => r.count} onPick={(r) => entity('ip', r.src_ip)} color={SLOTS[1]} />
          </Panel>
          <Panel title="Destination ports">
            <RankBars rows={data?.top_ports ?? []} label={(r) => <><Mono>{r.dst_port}</Mono> <span className="text-ink-3">{PORTS[r.dst_port] ?? ''}</span></>} value={(r) => r.count} onPick={(r) => search(`dst_port:${r.dst_port}`)} />
          </Panel>
          <Panel title="Applications">
            <RankBars rows={data?.applications ?? []} label={(r) => r.app} value={(r) => r.bytes_out} fmt={bytes} onPick={(r) => search(`app:"${r.app}"`)} />
          </Panel>
          <Panel title="DNS" aside={<span>Most-queried base domains</span>}>
            <RankBars rows={data?.top_dns_domains ?? []} label={(r) => <Mono>{r['attrs.dns_base_domain']}</Mono>} sub={(r) => `${r.clients} clients`} value={(r) => r.count}
              onPick={(r) => search(`category:dns dns_base_domain:${r['attrs.dns_base_domain']}`)} />
          </Panel>
        </div>

        <Panel title="Network detections" className="mt-4" aside={<Link to={tenantPath(tenant, '/alerts')} className="text-sky hover:underline">All alerts</Link>}>
          <Table rows={data?.alerts ?? []} empty={<p className="text-[13px] text-ink-2 py-3">No beaconing, scanning, tunneling, exfiltration or intel hits in this range.</p>}
            onRow={(a) => nav(tenantPath(a.tenant_id, a.incident_id ? `/incidents/${a.incident_id}` : `/alerts?id=${a.id}`))} cols={[
              { key: 'severity', label: 'Severity', render: (a) => <Sev s={a.severity} /> },
              { key: 'title', label: 'Detection' },
              { key: 'source', label: 'Source', render: (a) => sourceLabel(a.source) },
              { key: 'last_seen', label: 'Last seen', render: (a) => <span className="text-ink-2 whitespace-nowrap">{ago(a.last_seen)}</span> },
            ]} />
        </Panel>

        <Panel title="Largest outbound flows" className="mt-4">
          <Table dense rows={data?.largest_flows ?? []} cols={[
            { key: 'ts', label: 'Time', render: (r) => <span className="tnum text-ink-2 whitespace-nowrap">{stamp(r.ts)}</span> },
            { key: 'src_ip', label: 'Source', render: (r) => <button onClick={() => entity('ip', r.src_ip)} className="hover:text-sky"><Mono>{r.src_ip}</Mono></button> },
            { key: 'dst_ip', label: 'Destination', render: (r) => <button onClick={() => entity('ip', r.dst_ip)} className="hover:text-sky"><Mono>{r.dst_ip}:{r.dst_port}</Mono></button> },
            { key: 'dst_country', label: 'Country' },
            { key: 'app', label: 'Application' },
            { key: 'bytes_out', label: 'Sent', align: 'right', render: (r) => bytes(r.bytes_out) },
            { key: 'source_type', label: 'Seen by', render: (r) => sourceLabel(r.source_type) },
          ]} />
        </Panel>
      </Loading>
      {country && <CountryDrawer tenant={tenant} code={country.code} name={country.name} view={country.view} range={range} onClose={() => setCountry(null)} />}
    </div>
  );
}
