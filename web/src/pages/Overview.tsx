import { useMemo } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useApi, tenantPath, type Hist, type Incident } from '../lib/api';
import { useRange, useSession } from '../lib/session';
import { compact, rangeLabel, sevFromName, sourceLabel, ago } from '../lib/format';
import { PageHead, useTenant } from '../components/Shell';
import { Panel, Sev, Status, Loading, ErrorNote, SevStripe, cx } from '../components/ui';
import { StackedColumns, foldCategories, categoryColor, RankBars, SeverityBar, KillChain } from '../components/charts';

interface Dash {
  from: string; to: string;
  kpis: { events: number; events_prev: number; eps: number; open_alerts: number; new_alerts: number; open_incidents: number;
    denied_connections: number; auth_failures: number; collectors_online: number; collectors_total: number };
  volume: Hist | null; by_category: any[]; by_source: any[]; alerts_by_severity: Record<string, number>;
  top_rules: { rule_id: string; rule_name: string; count: number }[]; kill_chain: { tactic: string; count: number }[]; incidents: Incident[];
}

function Delta({ cur, prev }: { cur: number; prev: number }) {
  if (!prev) return null;
  const d = ((cur - prev) / prev) * 100;
  if (Math.abs(d) < 1) return <span className="text-ink-3 text-[12.5px]">flat vs prior period</span>;
  return <span className="text-ink-2 text-[12.5px] tnum">{d > 0 ? '+' : ''}{d.toFixed(0)}% vs prior period</span>;
}

export default function Overview() {
  const tenant = useTenant();
  const [range] = useRange();
  const { tenantName } = useSession();
  const nav = useNavigate();
  const { data, error, loading } = useApi<Dash>(`/api/v1/tenants/${tenant}/dashboard?range=${range}`, [], 30000);
  const vol = useMemo(() => foldCategories(data?.volume), [data]);
  const sevCounts = useMemo(() => {
    const m: Record<number, number> = {};
    for (const [k, v] of Object.entries(data?.alerts_by_severity ?? {})) m[sevFromName(k)] = v;
    return m;
  }, [data]);
  const k = data?.kpis;
  const searchFor = (q: string) => nav(tenantPath(tenant, '/search') + `?q=${encodeURIComponent(q)}&range=${range}`);

  return (
    <div>
      <PageHead title={tenantName(tenant)} sub={`Security overview, ${rangeLabel(range).toLowerCase()}`} />
      <ErrorNote error={error} />
      <Loading loading={loading && !!data}>
        <div className="bg-deck border border-line rounded-md grid grid-cols-2 lg:grid-cols-[1.3fr_repeat(5,1fr)] divide-x divide-line mb-4">
          <Link to={tenantPath(tenant, '/incidents')} className="px-5 py-4 col-span-2 lg:col-span-1 hover:bg-console/50 rounded-l-md">
            <div className="text-[13px] text-ink-2">Open incidents</div>
            <div className="text-[52px] font-semibold leading-none mt-1">{k ? k.open_incidents : '–'}</div>
            <div className="text-[12.5px] text-ink-2 mt-1">{k ? `${k.open_alerts} open alerts behind them` : ''}</div>
          </Link>
          <div className="px-4 py-4">
            <div className="text-[13px] text-ink-2">Events</div>
            <div className="text-[24px] font-semibold mt-1">{compact(k?.events)}</div>
            {k && <Delta cur={k.events} prev={k.events_prev} />}
          </div>
          <div className="px-4 py-4">
            <div className="text-[13px] text-ink-2">Events per second</div>
            <div className="text-[24px] font-semibold mt-1">{k ? k.eps.toFixed(2) : '–'}</div>
          </div>
          <div className="px-4 py-4">
            <div className="text-[13px] text-ink-2">New alerts</div>
            <div className="text-[24px] font-semibold mt-1">{compact(k?.new_alerts)}</div>
          </div>
          <button className="px-4 py-4 text-left hover:bg-console/50" onClick={() => searchFor('category:network action:deny')}>
            <div className="text-[13px] text-ink-2">Blocked connections</div>
            <div className="text-[24px] font-semibold mt-1">{compact(k?.denied_connections)}</div>
          </button>
          <button className="px-4 py-4 text-left hover:bg-console/50 rounded-r-md" onClick={() => searchFor('category:authentication outcome:failure')}>
            <div className="text-[13px] text-ink-2">Failed sign-ins</div>
            <div className="text-[24px] font-semibold mt-1">{compact(k?.auth_failures)}</div>
          </button>
        </div>

        <div className="grid grid-cols-1 xl:grid-cols-[1fr_400px] gap-4">
          <div className="flex flex-col gap-4 min-w-0">
            <Panel title="Event volume by category">
              <StackedColumns hist={vol} colors={categoryColor} height={230} />
            </Panel>
            <Panel title="Attack stages" aside={<span>Alerts by ATT&amp;CK tactic, in kill-chain order</span>}>
              <KillChain rows={data?.kill_chain ?? []} onPick={() => nav(tenantPath(tenant, '/alerts') + `?range=${range}`)} />
            </Panel>
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <Panel title="Top detections">
                <RankBars rows={data?.top_rules ?? []} label={(r) => r.rule_name} value={(r) => r.count}
                  onPick={(r) => nav(tenantPath(tenant, '/alerts') + `?rule_id=${encodeURIComponent(r.rule_id)}&range=${range}`)} />
              </Panel>
              <Panel title="Data sources">
                <RankBars rows={data?.by_source ?? []} label={(r) => sourceLabel(r.source_type)} value={(r) => r.count}
                  onPick={(r) => searchFor(`source_type:${r.source_type}`)} />
              </Panel>
            </div>
          </div>

          <div className="flex flex-col gap-4 min-w-0">
            <Panel title="New alerts by severity">
              <SeverityBar counts={sevCounts} />
            </Panel>
            <Panel title="Open incidents" aside={<Link to={tenantPath(tenant, '/incidents')} className="text-sky hover:underline">View all</Link>}>
              <ul>
                {(data?.incidents ?? []).map((i) => (
                  <li key={i.id} className="border-b border-line/70 last:border-0">
                    <Link to={tenantPath(i.tenant_id, `/incidents/${i.id}`)} className="flex gap-3 py-2.5 -mx-2 px-2 rounded hover:bg-console/60">
                      <SevStripe s={i.severity} />
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-2 text-[12.5px] text-ink-2">
                          <Sev s={i.severity} /><span>#{i.number}</span><Status s={i.status} /><span className="ml-auto">{ago(i.last_seen)}</span>
                        </div>
                        <div className="text-[13.5px] mt-0.5 line-clamp-2">{i.title}</div>
                        <div className="text-[12px] text-ink-3 mt-0.5">Score {i.score}, {i.alert_ids.length} alert{i.alert_ids.length === 1 ? '' : 's'} from {(i.sources ?? []).filter((s) => s !== 'rule').map(sourceLabel).join(', ')}</div>
                      </div>
                    </Link>
                  </li>
                ))}
                {data && !data.incidents.length && <li className="py-6 text-[13px] text-ink-2">No open incidents for this client.</li>}
              </ul>
            </Panel>
            <Panel title="Event categories">
              <ul className="flex flex-col gap-1">
                {(data?.by_category ?? []).map((c) => (
                  <li key={c.category}>
                    <button onClick={() => searchFor(`category:${c.category}`)} className="w-full flex items-center gap-2 text-[13px] py-1 rounded hover:bg-console px-1 -mx-1">
                      <span aria-hidden className="w-2.5 h-2.5 rounded-[2px]" style={{ background: categoryColor(c.category) }} />
                      <span className={cx('flex-1 text-left capitalize')}>{c.category}</span>
                      <span className="tnum">{compact(c.count)}</span>
                    </button>
                  </li>
                ))}
              </ul>
            </Panel>
          </div>
        </div>
      </Loading>
    </div>
  );
}
