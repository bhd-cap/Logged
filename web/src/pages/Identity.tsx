import { lazy, Suspense, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import { useApi, tenantPath, type Hist, type Alert } from '../lib/api';
import { useRange, useSession } from '../lib/session';
import { compact, stamp, sourceLabel, rangeLabel, titleCase, ago } from '../lib/format';
import { PageHead, useTenant } from '../components/Shell';
import { Panel, Loading, ErrorNote, Mono, Sev, Table, Status, Empty, Segmented } from '../components/ui';
import { AddressDetails } from '../components/ipinfo';
import { CountryDrawer } from '../components/countrydrawer';
import { Lines, RankBars, SLOTS, StackedColumns, categoryColor, foldCategories } from '../components/charts';

const WorldMap = lazy(() => import('../components/WorldMap'));
const OUTCOME_HUE: Record<string, string> = { success: SLOTS[0], failure: SLOTS[1], unknown: '#55627a' };

interface IdentityData {
  outcomes: Hist | null; top_failed_users: any[]; top_failed_sources: any[]; success_countries: any[]; failure_countries: any[];
  applications: any[]; sources: any[]; risky_signins: any[]; iam_changes: any[]; unique_users: number;
}

export function Identity() {
  const tenant = useTenant();
  const [range] = useRange();
  const { tenantName } = useSession();
  const nav = useNavigate();
  const { data, error, loading } = useApi<IdentityData>(`/api/v1/tenants/${tenant}/identity?range=${range}`, [], 60000);
  const entity = (kind: string, v: string) => nav(tenantPath(tenant, `/entities/${kind}/${encodeURIComponent(v)}`));
  const [country, setCountry] = useState<{ code: string; name: string } | null>(null);
  const [mapOf, setMapOf] = useState<'success' | 'failure'>('success');
  const fails = (data?.outcomes?.series ?? []).find((s) => s.name === 'failure')?.total ?? 0;
  const oks = (data?.outcomes?.series ?? []).find((s) => s.name === 'success')?.total ?? 0;
  return (
    <div>
      <PageHead title="Identity" sub={`Sign-ins, account changes and risky access for ${tenantName(tenant)}, ${rangeLabel(range).toLowerCase()}`} />
      <ErrorNote error={error} />
      <Loading loading={loading && !!data}>
        <div className="bg-deck border border-line rounded-md grid grid-cols-2 md:grid-cols-4 divide-x divide-line mb-4">
          {[['Successful sign-ins', compact(oks)], ['Failed sign-ins', compact(fails)], ['Distinct users signed in', compact(data?.unique_users)],
            ['Risky sign-ins', compact((data?.risky_signins ?? []).reduce((a, r) => a + r.count, 0))]].map(([k, v]) => (
            <div key={k} className="px-4 py-3"><div className="text-[13px] text-ink-2">{k}</div><div className="text-[24px] font-semibold mt-0.5">{v}</div></div>
          ))}
        </div>
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
          <Panel title="Sign-in outcomes" className="xl:col-span-2">
            <Lines hist={data?.outcomes ?? null} colors={(n) => OUTCOME_HUE[n] ?? '#55627a'} height={200} />
          </Panel>
          <Panel title="Accounts with the most failures">
            <RankBars rows={data?.top_failed_users ?? []} label={(r) => r.user} sub={(r) => `${r.sources} source${r.sources === 1 ? '' : 's'}`} value={(r) => r.count} color={SLOTS[1]} onPick={(r) => entity('user', r.user)} />
          </Panel>
          <Panel title="Sources of failed sign-ins">
            <RankBars rows={data?.top_failed_sources ?? []} label={(r) => <Mono>{r.src_ip}</Mono>} sub={(r) => `${r.src_country || 'unknown'}, ${r.users} account${r.users === 1 ? '' : 's'}`} value={(r) => r.count} color={SLOTS[1]} onPick={(r) => entity('ip', r.src_ip)} />
          </Panel>
          <Panel title="Where users sign in from" aside={<>
            <span className="hidden md:inline text-[12.5px] text-ink-3">Click a country for details</span>
            <Segmented label="Sign-ins to map" value={mapOf} onChange={setMapOf} options={[{ value: 'success', label: 'Successful' }, { value: 'failure', label: 'Failed' }]} />
          </>}>
            <Suspense fallback={<div className="h-[300px]" />}>
              <WorldMap rows={((mapOf === 'success' ? data?.success_countries : data?.failure_countries) ?? []).filter((r) => r.src_country).map((r) => ({ code: r.src_country, value: r.count }))}
                label={mapOf === 'success' ? 'successful sign-ins' : 'failed sign-ins'} onPick={(code, name) => setCountry({ code, name })} />
            </Suspense>
          </Panel>
          <Panel title="Risky sign-ins" aside={<span>Flagged by Entra ID Protection</span>}>
            <Table dense rows={data?.risky_signins ?? []} empty={<p className="text-[13px] text-ink-2 py-3">No risky sign-ins in this range.</p>}
              onRow={(r) => entity('user', r.user)} cols={[
                { key: 'user', label: 'User' }, { key: 'attrs.risk_level', label: 'Risk', render: (r) => titleCase(r['attrs.risk_level']) },
                { key: 'count', label: 'Sign-ins', align: 'right' },
              ]} />
          </Panel>
          <Panel title="Applications">
            <RankBars rows={data?.applications ?? []} label={(r) => r.app} value={(r) => r.count} />
          </Panel>
          <Panel title="Identity sources">
            <RankBars rows={data?.sources ?? []} label={(r) => sourceLabel(r.source_type)} value={(r) => r.count} />
          </Panel>
        </div>
        {tenant !== 'all' && <DirectoryAccounts tenant={tenant} onPick={(u) => entity('user', u)} />}
        <Panel title="Account and group changes" className="mt-4">
          <Table dense rows={data?.iam_changes ?? []} empty={<p className="text-[13px] text-ink-2 py-3">No account, group or role changes in this range.</p>} cols={[
            { key: 'ts', label: 'Time', render: (r) => <span className="tnum text-ink-2 whitespace-nowrap">{stamp(r.ts)}</span> },
            { key: 'action', label: 'Change', render: (r) => <span>{titleCase(r.action)}{r.privileged && <span className="ml-2"><Status s="error" label="Privileged" /></span>}</span> },
            { key: 'target_user', label: 'Account', render: (r) => r.target_user ? <button className="hover:text-sky" onClick={() => entity('user', r.target_user)}>{r.target_user}</button> : '–' },
            { key: 'group', label: 'Group or role', render: (r) => r.group || r.role || '–' },
            { key: 'user', label: 'Changed by' },
            { key: 'source_type', label: 'Source', render: (r) => sourceLabel(r.source_type) },
          ]} />
        </Panel>
      </Loading>
      {country && <CountryDrawer tenant={tenant} code={country.code} name={country.name} view="signins" range={range} onClose={() => setCountry(null)} />}
    </div>
  );
}

interface EntityData {
  kind: string; value: string; summary: { events?: number; first_seen?: string; last_seen?: string }; activity: Hist | null;
  top_users: any[]; top_hosts: any[]; top_src_ips: any[]; top_dst_ips: any[]; top_ports: any[]; top_sources: any[]; top_actions: any[]; alerts: Alert[]; query: string;
}

export function Entity() {
  const tenant = useTenant();
  const { kind = 'ip', value = '' } = useParams();
  const [range] = useRange('7d');
  const nav = useNavigate();
  const { can } = useSession();
  const { data, error, loading } = useApi<EntityData>(`/api/v1/tenants/${tenant}/entities/${kind}/${encodeURIComponent(value)}?range=${range}`);
  const go = (k: string, v: string) => nav(tenantPath(tenant, `/entities/${k}/${encodeURIComponent(v)}`) + `?range=${range}`);
  const label: Record<string, string> = { ip: 'IP address', user: 'User', host: 'Host', domain: 'Domain', hash: 'File hash' };
  const hist = foldCategories(data?.activity);
  const lists: [string, string, any[] | undefined, string][] = [
    ['Users', 'user', data?.top_users, 'user'], ['Hosts', 'host', data?.top_hosts, 'host'], ['Source addresses', 'src_ip', data?.top_src_ips, 'ip'],
    ['Destination addresses', 'dst_ip', data?.top_dst_ips, 'ip'], ['Destination ports', 'dst_port', data?.top_ports, ''], ['Seen by', 'source_type', data?.top_sources, ''],
    ['Actions', 'action', data?.top_actions, ''],
  ];
  return (
    <div>
      <PageHead title={<span className="break-all">{kind === 'ip' || kind === 'hash' ? <span className="font-mono text-[20px]">{value}</span> : value}</span>}
        sub={`${label[kind] ?? kind}, ${rangeLabel(range).toLowerCase()}${data?.summary.first_seen ? `. First seen ${ago(data.summary.first_seen)}, last seen ${ago(data.summary.last_seen)}.` : ''}`}
        actions={can('events:read') && data ? <button className="text-sky text-[13px] hover:underline" onClick={() => nav(tenantPath(tenant, '/search') + `?q=${encodeURIComponent(data.query)}&range=${range}`)}>Search these events</button> : null} />
      <ErrorNote error={error} />
      {kind === 'ip' && <div className="mb-4"><AddressDetails tenant={tenant} ip={value} /></div>}
      <Loading loading={loading && !!data}>
        {data && !data.summary.events && !data.alerts?.length ? <Empty title={`No activity for this ${label[kind]?.toLowerCase() ?? 'entity'}`}>Try a longer time range. Hosts and users match partially, addresses and hashes exactly.</Empty> : (
          <div className="grid grid-cols-1 xl:grid-cols-[1fr_380px] gap-4">
            <div className="flex flex-col gap-4 min-w-0">
              <Panel title={`${compact(data?.summary.events ?? 0)} events`}>
                <StackedColumns hist={hist} colors={categoryColor} height={180} />
              </Panel>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {lists.filter(([, , rows]) => rows && rows.length).map(([title, field, rows, ek]) => (
                  <Panel key={title} title={title}>
                    <RankBars rows={rows!} label={(r) => field === 'source_type' ? sourceLabel(r[field]) : <Mono>{String(r[field])}</Mono>} value={(r) => r.count}
                      onPick={ek ? (r) => go(ek, String(r[field])) : undefined} max={8} />
                  </Panel>
                ))}
              </div>
            </div>
            <Panel title="Related alerts" aside={<span>{data?.alerts?.length ?? 0}</span>}>
              <ul>
                {(data?.alerts ?? []).map((a) => (
                  <li key={a.id} className="border-b border-line/60 last:border-0">
                    <button onClick={() => nav(tenantPath(a.tenant_id, a.incident_id ? `/incidents/${a.incident_id}` : `/alerts?id=${a.id}`))} className="w-full text-left py-2 hover:bg-console/60 -mx-2 px-2 rounded">
                      <div className="flex items-center gap-2 text-[12.5px] text-ink-2"><Sev s={a.severity} /><span className="ml-auto">{ago(a.last_seen)}</span></div>
                      <div className="text-[13.5px]">{a.title}</div>
                    </button>
                  </li>
                ))}
                {!data?.alerts?.length && <li className="text-[13px] text-ink-2 py-4">No alerts involve this {label[kind]?.toLowerCase()}.</li>}
              </ul>
            </Panel>
          </div>
        )}
      </Loading>
    </div>
  );
}

const SOURCE_NAME: Record<string, string> = { entra: 'Entra ID', ad: 'Active Directory' };

/** Accounts synced from Entra ID and Active Directory, privileged ones first. */
function DirectoryAccounts({ tenant, onPick }: { tenant: string; onPick: (u: string) => void }) {
  const [priv, setPriv] = useState(true);
  const [q, setQ] = useState('');
  const { data } = useApi<any>(`/api/v1/tenants/${tenant}/identities?limit=200${priv ? '&privileged=1' : ''}${q ? '&q=' + encodeURIComponent(q) : ''}`, [priv, q]);
  if (!data) return null;
  const s = data.summary ?? {};
  if (!s.accounts) {
    return (
      <Panel title="Directory accounts" className="mt-4">
        <Empty title="No directory synced yet">Turn on directory sync for this client's Entra ID connector (collect "directory") or its Active Directory sign-in connection. Logged then knows which accounts are admins, and raises incidents that involve them.</Empty>
      </Panel>
    );
  }
  const stale = Date.now() - 90 * 864e5;
  return (
    <Panel title="Directory accounts" className="mt-4" aside={<span>{(data.directories ?? []).map((d: any) => `${SOURCE_NAME[d.source] ?? d.source} ${d.directory}`).join(', ')}</span>}>
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-3">
        {[['Accounts', s.accounts], ['Privileged', s.privileged], ['Privileged, unused 90+ days', s.privileged_stale], ['Privileged but disabled', s.privileged_disabled]].map(([k, v]) => (
          <div key={k as string} className="rounded border border-line px-3 py-2"><div className="text-[12.5px] text-ink-2">{k}</div><div className="text-[20px] font-semibold">{compact(v as number)}</div></div>
        ))}
      </div>
      <div className="flex flex-wrap items-center gap-2 mb-2">
        <label className="flex items-center gap-2 text-[13px]"><input type="checkbox" checked={priv} onChange={(e) => setPriv(e.target.checked)} /> Privileged only</label>
        <input aria-label="Find an account" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Find an account" className="h-8 w-60 rounded border border-line bg-console px-2.5 text-[13px] outline-none focus:border-sky" />
        <span className="text-[12.5px] text-ink-3">{compact(data.matched)} shown</span>
      </div>
      <Table dense rows={data.identities ?? []} onRow={(i) => onPick(i.upn || i.sam)} empty={<p className="text-[13px] text-ink-2 py-3">No accounts match.</p>} cols={[
        { key: 'upn', label: 'Account', render: (i) => <div>{i.display_name || i.upn || i.sam}<div className="text-[12px] text-ink-3">{i.upn || i.sam}</div></div> },
        { key: 'source', label: 'Directory', render: (i) => SOURCE_NAME[i.source] ?? i.source },
        { key: 'privileged_via', label: 'Admin through', render: (i) => i.privileged ? (i.privileged_via ?? []).join(', ') : <span className="text-ink-3">Not privileged</span> },
        { key: 'enabled', label: 'Status', render: (i) => !i.enabled ? <Status s="disabled" label="Disabled" /> : i.last_logon && new Date(i.last_logon).getTime() < stale ? <Status s="partial" label="Unused 90+ days" /> : <Status s="active" label="Active" /> },
        { key: 'last_logon', label: 'Last sign-in', render: (i) => <span className="text-ink-2 whitespace-nowrap">{i.last_logon ? ago(i.last_logon) : 'Unknown'}</span> },
      ]} />
    </Panel>
  );
}
