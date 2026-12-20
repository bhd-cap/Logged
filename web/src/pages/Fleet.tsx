import { useMemo } from 'react';
import { Link } from 'react-router-dom';
import { useApi, tenantPath, type Hist, type Incident } from '../lib/api';
import { useRange } from '../lib/session';
import { ago, compact, SEV_NAME, rangeLabel } from '../lib/format';
import { PageHead } from '../components/Shell';
import { Panel, Sev, Status, Loading, ErrorNote, SevStripe, cx } from '../components/ui';
import { Lane, StackedColumns, entityPalette, foldTop } from '../components/charts';
import { RiskTag } from './Incidents';

interface FleetRow {
  ID: string; Name: string; Status: string; Tier: string; Events: number; Sources: number; EPS: number; LastEvent?: string;
  OpenIncidents: number; IncidentsBySev: Record<string, number>; OpenAlerts: number; CollectorsOnline: number; CollectorsTotal: number;
  ConnErrs: number; Health: number; RetentionDays: number; TopIncident: string;
}
interface Overview {
  from: string; to: string; tenants: FleetRow[]; volume: Hist | null; recent_incidents: Incident[];
  totals: { tenants: number; events: number; eps: number; open_incidents: number; open_alerts: number; incidents_by_severity: Record<string, number>;
    collectors_online: number; collectors_total: number; connector_errors: number };
}

function healthTone(h: number) {
  if (h >= 85) return { label: 'Healthy', color: '#0aac23' };
  if (h >= 60) return { label: 'Watch', color: '#fbb315' };
  return { label: 'Needs attention', color: '#dc3c3d' };
}

function HealthMeter({ h }: { h: number }) {
  const t = healthTone(h);
  return (
    <div className="w-[120px]">
      <div className="flex items-baseline justify-between text-[12.5px]">
        <span className="text-ink">{t.label}</span>
        <span className="tnum text-ink-2">{h}</span>
      </div>
      <div className="h-[6px] mt-1 rounded-full bg-console overflow-hidden" role="meter" aria-valuenow={h} aria-valuemin={0} aria-valuemax={100} aria-label="Health score">
        <div className="h-full rounded-full" style={{ width: `${h}%`, background: t.color }} />
      </div>
    </div>
  );
}

export default function Fleet() {
  const [range] = useRange();
  const { data, error, loading } = useApi<Overview>(`/api/v1/overview?range=${range}`, [], 30000);
  const start = data ? new Date(data.from).getTime() : 0;
  const end = data ? new Date(data.to).getTime() : 1;
  const volumeByTenant = useMemo(() => {
    const m = new Map<string, number[]>();
    for (const s of data?.volume?.series ?? []) m.set(s.name, s.values);
    return m;
  }, [data]);
  const incByTenant = useMemo(() => {
    const m = new Map<string, Incident[]>();
    for (const i of data?.recent_incidents ?? []) m.set(i.tenant_id, [...(m.get(i.tenant_id) ?? []), i]);
    return m;
  }, [data]);
  const needAttention = data?.tenants.filter((t) => t.Health < 60).length ?? 0;
  const folded = useMemo(() => foldTop(data?.volume ?? null, 7), [data]);
  const palette = entityPalette((folded?.series ?? []).map((s) => s.name));
  const names = new Map((data?.tenants ?? []).map((t) => [t.ID, t.Name]));
  const tot = data?.totals;

  return (
    <div>
      <PageHead title="Clients" sub={`${rangeLabel(range)} across every client BlackHawk monitors. Worst first.`} />
      <ErrorNote error={error} />
      <Loading loading={loading && !!data}>
        {/* Headline strip: one hero number, the rest as quiet supporting figures */}
        <div className="bg-deck border border-line rounded-md grid grid-cols-2 md:grid-cols-[1.4fr_repeat(5,1fr)] divide-x divide-line mb-4">
          <div className="px-5 py-4 col-span-2 md:col-span-1">
            <div className="text-[13px] text-ink-2">Clients needing attention</div>
            <div className="flex items-baseline gap-3">
              <span className="text-[52px] font-semibold leading-none mt-1" style={{ color: needAttention ? '#ffb39a' : undefined }}>{data ? needAttention : '–'}</span>
              <span className="text-ink-2 text-[14px]">of {tot?.tenants ?? '–'}</span>
            </div>
          </div>
          {[
            ['Open incidents', compact(tot?.open_incidents)],
            ['Open alerts', compact(tot?.open_alerts)],
            ['Events', compact(tot?.events)],
            ['Events per second', tot ? tot.eps.toFixed(1) : '–'],
            ['Collectors online', tot ? `${tot.collectors_online} / ${tot.collectors_total}` : '–'],
          ].map(([k, v]) => (
            <div key={k} className="px-4 py-4">
              <div className="text-[13px] text-ink-2">{k}</div>
              <div className="text-[24px] font-semibold mt-1">{v}</div>
            </div>
          ))}
        </div>

        <div className="grid grid-cols-1 min-[1880px]:grid-cols-[1fr_420px] gap-4">
          {/* The watch board */}
          <Panel title="Watch board" aside={<span>Incident ticks are placed at their last activity</span>} pad={false}>
            <div className="overflow-x-auto scroll-thin">
              <table className="w-full text-[13px] border-collapse min-w-[980px]">
                <thead>
                  <tr className="text-ink-2 text-left border-y border-line">
                    <th className="w-[3px] p-0" aria-hidden />
                    <th scope="col" className="font-medium px-3 py-2">Client</th>
                    <th scope="col" className="font-medium px-3 py-2">Health</th>
                    <th scope="col" className="font-medium px-3 py-2 w-[26%]">Activity</th>
                    <th scope="col" className="font-medium px-3 py-2">Open incidents</th>
                    <th scope="col" className="font-medium px-3 py-2 text-right">Alerts</th>
                    <th scope="col" className="font-medium px-3 py-2 text-right">EPS</th>
                    <th scope="col" className="font-medium px-3 py-2">Collectors</th>
                    <th scope="col" className="font-medium px-3 py-2">Last event</th>
                  </tr>
                </thead>
                <tbody>
                  {(data?.tenants ?? []).map((t) => {
                    const worst = [5, 4, 3, 2].find((s) => t.IncidentsBySev[SEV_NAME[s].toLowerCase()]) ?? 0;
                    const ticks = (incByTenant.get(t.ID) ?? []).map((i) => ({ t: new Date(i.last_seen).getTime(), sev: i.severity, title: `#${i.number} ${i.title}` }));
                    const silent = !t.LastEvent || Date.now() - new Date(t.LastEvent).getTime() > 3600_000;
                    return (
                      <tr key={t.ID} className="border-b border-line/70 hover:bg-console/60 group">
                        <td className="p-0">{worst ? <SevStripe s={worst} /> : null}</td>
                        <td className="px-3 py-2.5 min-w-[210px]">
                          <Link to={tenantPath(t.ID)} className="font-medium text-[14px] hover:text-sky">{t.Name}</Link>
                          <div className="text-[12px] text-ink-3">{t.Tier ? `${t.Tier}, ` : ''}{t.RetentionDays}-day retention</div>
                        </td>
                        <td className="px-3 py-2.5"><HealthMeter h={t.Health} /></td>
                        <td className="px-3 py-2"><Lane values={volumeByTenant.get(t.ID) ?? []} ticks={ticks} start={start} end={end} /></td>
                        <td className="px-3 py-2.5">
                          {t.OpenIncidents === 0 ? <span className="text-ink-3">None</span> : (
                            <Link to={tenantPath(t.ID, '/incidents')} className="flex flex-col gap-0.5 hover:text-sky">
                              <span className="flex gap-3">{[5, 4, 3].map((s) => t.IncidentsBySev[SEV_NAME[s].toLowerCase()] ? (
                                <span key={s} className="inline-flex items-center gap-1"><Sev s={s} compact /><span className="tnum">{t.IncidentsBySev[SEV_NAME[s].toLowerCase()]}</span></span>
                              ) : null)}</span>
                              <span className="text-[12px] text-ink-2 truncate max-w-[260px]">{t.TopIncident}</span>
                            </Link>
                          )}
                        </td>
                        <td className="px-3 py-2.5 text-right tnum">{t.OpenAlerts}</td>
                        <td className="px-3 py-2.5 text-right tnum">{t.EPS.toFixed(1)}</td>
                        <td className="px-3 py-2.5">
                          <span className={cx('tnum', t.CollectorsTotal > t.CollectorsOnline && 'text-sev-medium')}>{t.CollectorsOnline}/{t.CollectorsTotal}</span>
                          {t.ConnErrs > 0 && <span className="ml-2"><Status s="error" label={`${t.ConnErrs} connector error${t.ConnErrs > 1 ? 's' : ''}`} /></span>}
                        </td>
                        <td className={cx('px-3 py-2.5 whitespace-nowrap', silent ? 'text-sev-medium' : 'text-ink-2')}>{ago(t.LastEvent)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </Panel>

          <Panel title="Incident queue" aside={<span title="Highest score first; the score includes how vulnerable the hosts involved are">{tot?.open_incidents ?? 0} open, by score</span>}>
            <ul className="flex flex-col">
              {(data?.recent_incidents ?? []).map((i) => (
                <li key={i.id} className="border-b border-line/70 last:border-0">
                  <Link to={tenantPath(i.tenant_id, `/incidents/${i.id}`)} className="flex gap-3 py-2.5 hover:bg-console/60 -mx-2 px-2 rounded">
                    <SevStripe s={i.severity} />
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2 text-[12.5px] text-ink-2">
                        <Sev s={i.severity} /><span>#{i.number}</span><span className="truncate">{names.get(i.tenant_id) ?? i.tenant_id}</span>
                        <span className="ml-auto whitespace-nowrap">{ago(i.last_seen)}</span>
                      </div>
                      <div className="text-[13.5px] mt-0.5 line-clamp-2">{i.title}{!!i.host_risk?.length && <span className="ml-2 align-[1px]"><RiskTag hr={i.host_risk} /></span>}</div>
                    </div>
                    <div className="w-9 shrink-0 text-right pt-0.5" title="Incident score">
                      <div className="text-[17px] font-semibold leading-none tnum">{i.score}</div>
                      <div className="text-[11px] text-ink-3 mt-0.5">score</div>
                    </div>
                  </Link>
                </li>
              ))}
              {!data?.recent_incidents?.length && <li className="text-ink-2 text-[13px] py-6">No open incidents. The queue is clear.</li>}
            </ul>
          </Panel>
        </div>

        <Panel title="Event volume by client" className="mt-4">
          <StackedColumns hist={folded} colors={(n) => palette[n] ?? '#55627a'} height={200} nameOf={(n) => names.get(n) ?? n}
            fmt={(v) => compact(v)} />
          <p className="sr-only">{[...names.entries()].map(([id, n]) => `${id} is ${n}`).join('; ')}</p>
        </Panel>
      </Loading>
    </div>
  );
}
