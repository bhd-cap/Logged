import { useState } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { api, useApi, tenantPath, KILL_CHAIN, hostRiskPoints, type Alert, type Incident, type Event, type HostRisk } from '../lib/api';
import { tacticLabel, TACTIC_SHORT } from '../lib/api';
import { useSession } from '../lib/session';
import { ago, stamp, sourceLabel, titleCase, duration, validTime, SEV_NAME } from '../lib/format';
import { PageHead, useTenant } from '../components/Shell';
import { Panel, Sev, SevStripe, Status, Loading, ErrorNote, Button, Segmented, Select, Textarea, Empty, toast, Table, cx, Mono } from '../components/ui';
import { EventRow } from './Search';
import { IncidentAssistant, useAssistant } from '../components/assistant';
import { ConnectionDetails } from '../components/ipinfo';

const STATUSES = ['open', 'investigating', 'contained', 'resolved', 'false_positive'];

export function IncidentList() {
  const tenant = useTenant();
  const { tenantName } = useSession();
  const [sp, setSp] = useSearchParams();
  const status = sp.get('status') ?? 'active';
  const order = (sp.get('order') ?? 'score') as 'score' | 'recent';
  const statusQ = status === 'active' ? 'open,investigating,contained' : status;
  const { data, error, loading } = useApi<{ incidents: Incident[]; total: number }>(`/api/v1/tenants/${tenant}/incidents?status=${statusQ}&limit=300`, [], 30000);
  const nav = useNavigate();
  return (
    <div>
      <PageHead title="Incidents" sub="Related alerts grouped by the users, hosts and addresses they share."
        actions={<div className="flex flex-wrap gap-2">
          <Segmented label="Order" value={order} onChange={(v) => { const n = new URLSearchParams(sp); n.set('order', v); setSp(n); }}
            options={[{ value: 'score', label: 'Highest score' }, { value: 'recent', label: 'Most recent' }]} />
          <Segmented label="Status" value={status} onChange={(v) => { const n = new URLSearchParams(sp); n.set('status', v); setSp(n); }}
            options={[{ value: 'active', label: 'Active' }, { value: 'resolved', label: 'Resolved' }, { value: 'false_positive', label: 'False positive' }, { value: 'all', label: 'All' }]} />
        </div>} />
      <ErrorNote error={error} />
      <Loading loading={loading && !!data}>
        <Panel pad={false}>
          {data && !data.incidents.length ? (
            <div className="px-4"><Empty title={status === 'active' ? 'No active incidents' : 'No incidents with this status'}>When correlated alerts point to the same user, host or address, they appear here as one incident.</Empty></div>
          ) : (
            <ul>
              {[...(data?.incidents ?? [])].sort((a, b) => order === 'score' ? b.score - a.score || +new Date(b.last_seen) - +new Date(a.last_seen) : 0).map((i) => (
                <li key={i.id} className="border-b border-line/70 last:border-0">
                  <button onClick={() => nav(tenantPath(i.tenant_id, `/incidents/${i.id}`))} className="w-full flex gap-4 px-4 py-3 text-left hover:bg-console/60">
                    <SevStripe s={i.severity} />
                    <div className="w-[92px] shrink-0">
                      <Sev s={i.severity} />
                      <div className="text-[12px] text-ink-3 mt-0.5">#{i.number}</div>
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="text-[14px] font-medium">{i.title}{!!i.host_risk?.length && <span className="ml-2 align-[1px]"><RiskTag hr={i.host_risk} /></span>}</div>
                      <div className="text-[12.5px] text-ink-2 mt-0.5 line-clamp-1">{i.summary}</div>
                      <div className="flex flex-wrap gap-1.5 mt-1.5">
                        {(i.tactics ?? []).sort((a, b) => KILL_CHAIN.indexOf(a) - KILL_CHAIN.indexOf(b)).map((t) => (
                          <span key={t} className="text-[11.5px] rounded bg-console px-1.5 py-[1px] text-ink-2">{tacticLabel(t)}</span>
                        ))}
                      </div>
                    </div>
                    <div className="hidden md:block w-[150px] shrink-0 text-[12.5px]">
                      {tenant === 'all' && <div className="text-ink truncate">{tenantName(i.tenant_id)}</div>}
                      <div className="text-ink-2">{i.assignee ? `Assigned to ${i.assignee.split('@')[0]}` : 'Unassigned'}</div>
                    </div>
                    <div className="w-[120px] shrink-0 text-right text-[12.5px]">
                      <Status s={i.status} />
                      <div className="text-ink-2 mt-1">{ago(i.last_seen)}</div>
                    </div>
                    <div className="w-[52px] shrink-0 text-right">
                      <div className="text-[18px] font-semibold tnum leading-none">{i.score}</div>
                      <div className="text-[11.5px] text-ink-3">score</div>
                    </div>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </Loading>
    </div>
  );
}

function EntityChips({ entities, tenant }: { entities?: Record<string, string[]>; tenant: string }) {
  const kinds: [string, string][] = [['user', 'Users'], ['host', 'Hosts'], ['ip', 'IP addresses'], ['domain', 'Domains'], ['hash', 'File hashes']];
  return (
    <dl className="flex flex-col gap-3">
      {kinds.filter(([k]) => entities?.[k]?.length).map(([k, label]) => (
        <div key={k}>
          <dt className="text-[12.5px] text-ink-2 mb-1">{label}</dt>
          <dd className="flex flex-wrap gap-1.5">
            {entities![k].map((v) => (
              <Link key={v} to={tenantPath(tenant, `/entities/${k}/${encodeURIComponent(v)}`)}
                className="rounded border border-line bg-console px-2 py-[2px] text-[12.5px] hover:border-sky max-w-full truncate">
                {k === 'hash' ? <Mono>{v.slice(0, 16)}…</Mono> : k === 'ip' ? <Mono>{v}</Mono> : v}
              </Link>
            ))}
          </dd>
        </div>
      ))}
    </dl>
  );
}

export function IncidentDetail() {
  const tenant = useTenant();
  const { id } = useParams();
  const { me, can, tenantName } = useSession();
  const nav = useNavigate();
  const { data, error, loading, reload } = useApi<{ incident: Incident; alerts: Alert[]; events?: Event[] }>(`/api/v1/tenants/${tenant}/incidents/${id}`);
  const [comment, setComment] = useState('');
  const [tab, setTab] = useState<'story' | 'evidence' | 'activity'>('story');
  const inc = data?.incident;
  const assistant = useAssistant(inc?.tenant_id);
  if (error) return <ErrorNote error={error} />;
  if (!inc) return <p className="text-ink-2">Loading…</p>;
  const triage = can('alerts:write');
  const patch = async (body: any, msg: string) => {
    try {
      await api(`/api/v1/tenants/${inc.tenant_id}/incidents/${inc.id}`, { method: 'PATCH', body });
      toast(msg);
      reload();
    } catch (e: any) { toast(e.message, 'err'); }
  };
  const alerts = [...(data?.alerts ?? [])].sort((a, b) => +new Date(a.first_seen) - +new Date(b.first_seen));
  const tactics = new Set(inc.tactics ?? []);
  const opened = validTime(inc.first_seen) || validTime(inc.created_at);
  const acked = validTime(inc.acked_at);
  const mtta = acked && opened && acked >= opened ? (acked - opened) / 60000 : 0;
  const huntQuery = [
    ...(inc.entities?.user ?? []).map((u) => `user:*${u}*`),
    ...(inc.entities?.host ?? []).map((h) => `host:*${h}*`),
    ...(inc.entities?.ip ?? []).filter((ip) => !/^10\.|^192\.168\.|^172\.(1[6-9]|2\d|3[01])\./.test(ip)).map((ip) => `src_ip:${ip} OR dst_ip:${ip}`),
  ].slice(0, 6).join(' OR ');

  return (
    <div>
      <div className="text-[13px] text-ink-2 mb-2"><Link to={tenantPath(tenant, '/incidents')} className="hover:text-ink">Incidents</Link> <span className="text-ink-3">/</span> #{inc.number}</div>
      <div className="flex flex-wrap items-start gap-4 mb-4">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-3 text-[13px]">
            <Sev s={inc.severity} />
            <Status s={inc.status} />
            <span className="text-ink-2">{tenantName(inc.tenant_id)}</span>
            <span className="text-ink-2">Opened {ago(inc.first_seen || inc.created_at)}, last activity {ago(inc.last_seen)}</span>
          </div>
          <h1 className="text-[24px] font-semibold leading-tight mt-1.5 max-w-[80ch]">{inc.title}</h1>
          <p className="text-ink-2 text-[13.5px] mt-1 max-w-[100ch]">{inc.summary}</p>
        </div>
        <div className="flex items-stretch gap-0 bg-deck border border-line rounded-md divide-x divide-line">
          <div className="px-4 py-2.5"><div className="text-[12.5px] text-ink-2">Score</div><div className="text-[26px] font-semibold leading-tight">{inc.score}</div>
            {hostRiskPoints(inc.host_risk) > 0 && <div className="text-[12px] text-sev-high">+{hostRiskPoints(inc.host_risk)} host risk</div>}</div>
          <div className="px-4 py-2.5"><div className="text-[12.5px] text-ink-2">Alerts</div><div className="text-[26px] font-semibold leading-tight">{inc.alert_ids.length}</div></div>
          <div className="px-4 py-2.5"><div className="text-[12.5px] text-ink-2">Time to acknowledge</div><div className="text-[26px] font-semibold leading-tight">{acked ? (mtta > 0 ? duration(mtta) : '<1m') : 'Pending'}</div></div>
        </div>
      </div>

      {triage && (
        <div className="flex flex-wrap items-center gap-2 mb-4">
          <Select label="Status" value={inc.status} onChange={(v) => patch({ status: v }, `Status set to ${v.replace('_', ' ')}`)}
            options={STATUSES.map((s) => ({ value: s, label: titleCase(s) }))} />
          {inc.assignee !== me?.principal.email && (
            <Button onClick={() => patch({ assignee: me?.principal.email }, 'Assigned to you')}>Assign to me</Button>
          )}
          <Select label="Severity" value={String(inc.severity)} onChange={(v) => patch({ severity: Number(v) }, 'Severity updated')}
            options={[5, 4, 3, 2, 1].map((s) => ({ value: String(s), label: `Severity: ${SEV_NAME[s]}` }))} />
          {can('events:read') && huntQuery && (
            <Button kind="quiet" onClick={() => nav(tenantPath(inc.tenant_id, '/search') + `?q=${encodeURIComponent(huntQuery)}&range=7d`)}>Hunt for these entities</Button>
          )}
          <span className="text-[12.5px] text-ink-2 ml-auto">{inc.assignee ? `Assigned to ${inc.assignee}` : 'Unassigned'}</span>
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-[1fr_360px] gap-4">
        <div className="min-w-0 flex flex-col gap-4">
          <Panel>
            <div className="pt-3 flex flex-col gap-3">
              <div className="text-[13px] text-ink-2">Kill-chain progression</div>
              <ol className="grid gap-[2px]" style={{ gridTemplateColumns: `repeat(${KILL_CHAIN.length}, minmax(0,1fr))` }}>
                {KILL_CHAIN.map((t) => (
                  <li key={t} title={tacticLabel(t)} aria-label={`${tacticLabel(t)}${tactics.has(t) ? ': seen' : ''}`} className={cx('h-10 rounded-[3px] px-1 py-1 text-[10.5px] leading-tight flex items-end', tactics.has(t) ? 'bg-[#2370cd] text-ink' : 'bg-console text-ink-3')}>
                    {TACTIC_SHORT[t]}
                  </li>
                ))}
              </ol>
            </div>
          </Panel>
          {can('events:read') && !!inc.entities?.ip?.length && <ConnectionDetails tenant={inc.tenant_id} ips={inc.entities.ip} exclude={inc.id} />}
          <div className="flex items-center gap-2">
            <Segmented label="Incident view" value={tab} onChange={setTab}
              options={[{ value: 'story', label: `Story (${alerts.length})` }, { value: 'evidence', label: `Evidence (${data?.events?.length ?? 0})` }, { value: 'activity', label: 'Activity' }]} />
          </div>
          <Loading loading={loading}>
            {tab === 'story' && (
              <Panel pad={false}>
                <ol className="relative">
                  {alerts.map((a) => (
                    <li key={a.id} className="flex gap-4 px-4 py-3 border-b border-line/70 last:border-0">
                      <div className="w-[96px] shrink-0 text-[12.5px] text-ink-2 tnum pt-0.5">{stamp(a.first_seen)}</div>
                      <div className="flex flex-col items-center pt-1.5" aria-hidden>
                        <span className="w-2.5 h-2.5 rounded-full" style={{ background: ({ 5: '#dc3c3d', 4: '#f18a59', 3: '#fbb315', 2: '#6e8bb5', 1: '#66738a' } as any)[a.severity] }} />
                        <span className="flex-1 w-px bg-line mt-1" />
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2 text-[12.5px] text-ink-2">
                          <Sev s={a.severity} /><span>{sourceLabel(a.source)}</span>
                          {(a.source_types ?? []).filter((s) => s && s !== a.source.replace('vendor:', '')).map((s) => <span key={s}>{sourceLabel(s)}</span>)}
                          {a.count > 1 && <span>{a.count} occurrences</span>}
                        </div>
                        <div className="text-[14px] mt-0.5">{a.title}</div>
                        {a.description && <p className="text-[12.5px] text-ink-2 mt-0.5 whitespace-pre-line max-w-[90ch]">{a.description}</p>}
                        <div className="flex flex-wrap gap-1.5 mt-1.5">
                          {(a.tactics ?? []).map((t) => <span key={t} className="text-[11.5px] rounded bg-console px-1.5 py-[1px] text-ink-2">{tacticLabel(t)}</span>)}
                          {(a.techniques ?? []).map((t) => (
                            <a key={t} href={`https://attack.mitre.org/techniques/${t.replace('.', '/')}/`} target="_blank" rel="noreferrer"
                              className="text-[11.5px] rounded border border-line px-1.5 py-[1px] text-ink-2 hover:text-sky">{t}</a>
                          ))}
                        </div>
                      </div>
                    </li>
                  ))}
                </ol>
              </Panel>
            )}
            {tab === 'evidence' && (
              <Panel pad={false}>
                {(data?.events ?? []).length ? (data?.events ?? []).map((e) => <EventRow key={e.id} e={e} tenant={inc.tenant_id} />) :
                  <div className="px-4"><Empty title="No evidence events available">Evidence events need log search access, and the events must still be within retention.</Empty></div>}
              </Panel>
            )}
            {tab === 'activity' && (
              <Panel>
                <Table dense rows={[...(inc.timeline ?? [])].reverse()} cols={[
                  { key: 'at', label: 'When', render: (r) => <span className="tnum text-ink-2 whitespace-nowrap">{stamp(r.at, true)}</span> },
                  { key: 'kind', label: 'Type', render: (r) => titleCase(r.kind) },
                  { key: 'text', label: 'Detail' },
                  { key: 'actor', label: 'By', render: (r) => r.actor ?? 'Logged' },
                ]} />
              </Panel>
            )}
          </Loading>
        </div>

        <div className="flex flex-col gap-4 min-w-0">
          {assistant && triage && <IncidentAssistant key={inc.id} tenant={inc.tenant_id} id={inc.id} canNote={triage} onNoted={reload} />}
          {!!inc.host_risk?.length && <HostRiskPanel hr={inc.host_risk} tenant={inc.tenant_id} />}
          {!!inc.privileged?.length && (
            <Panel title="Privileged accounts" aside={<span title="Added to the incident score">+10 score</span>}>
              <ul className="flex flex-col gap-2">
                {inc.privileged.map((p) => (
                  <li key={p.user} className="text-[13px]">
                    <Link className="hover:text-sky" to={tenantPath(inc.tenant_id, `/entities/user/${encodeURIComponent(p.user)}`)}>{p.user}</Link>
                    <span className="text-ink-2"> {p.source === 'ad' ? 'Active Directory' : 'Entra ID'}: {(p.via ?? []).join(', ')}</span>
                    {p.disabled && <span className="ml-2"><Status s="error" label="Disabled in the directory" /></span>}
                    {p.stale && !p.disabled && <span className="ml-2"><Status s="partial" label="Unused 90+ days" /></span>}
                  </li>
                ))}
              </ul>
            </Panel>
          )}
          <Panel title="Involved entities"><EntityChips entities={inc.entities} tenant={inc.tenant_id} /></Panel>
          <Panel title="Seen by">
            <ul className="flex flex-wrap gap-1.5">{(inc.sources ?? []).filter((s) => s !== 'rule').map((s) => <li key={s} className="rounded bg-console px-2 py-[2px] text-[12.5px]">{sourceLabel(s)}</li>)}</ul>
          </Panel>
          <Panel title="Notes" aside={<span>{inc.comments?.length ?? 0}</span>}>
            <ul className="flex flex-col gap-3 mb-3">
              {(inc.comments ?? []).map((c) => (
                <li key={c.id} className="text-[13px]">
                  <div className="text-ink-2 text-[12.5px]">{c.author} <span className="text-ink-3">{ago(c.at)}</span></div>
                  <p className="whitespace-pre-wrap mt-0.5">{c.text}</p>
                </li>
              ))}
            </ul>
            {triage && (
              <form onSubmit={async (e) => {
                e.preventDefault();
                if (!comment.trim()) return;
                try { await api(`/api/v1/tenants/${inc.tenant_id}/incidents/${inc.id}/comments`, { method: 'POST', body: { text: comment } }); setComment(''); reload(); toast('Note added'); } catch (x: any) { toast(x.message, 'err'); }
              }} className="flex flex-col gap-2">
                <Textarea rows={3} value={comment} onChange={(e) => setComment(e.target.value)} placeholder="What did you find? What's next?" aria-label="Add a note" />
                <Button kind="primary" className="self-end">Add note</Button>
              </form>
            )}
          </Panel>
        </div>
      </div>
    </div>
  );
}

export function RiskTag({ hr }: { hr: HostRisk[] }) {
  const targeted = hr.some((h) => h.targeted?.length);
  const kev = hr.some((h) => h.kev?.length);
  const strong = targeted || kev;
  return (
    <span title={targeted ? 'The attack targets a vulnerability that is open on the host' : kev ? 'A host in this incident has a known-exploited vulnerability' : 'A host in this incident has open critical or high vulnerabilities'}
      className={cx('inline-flex items-center rounded border px-1.5 py-[1px] text-[11.5px] font-normal whitespace-nowrap',
        strong ? 'text-sev-critical border-sev-critical/50' : 'text-sev-high border-sev-high/50')}>
      {targeted ? 'Targets an open CVE' : kev ? 'Known-exploited host' : 'Vulnerable host'}
    </span>
  );
}

function HostRiskPanel({ hr, tenant }: { hr: HostRisk[]; tenant: string }) {
  return (
    <Panel title="Vulnerable hosts" aside={<span title="Added to the incident score">+{hostRiskPoints(hr)} score</span>}>
      <p className="text-[12.5px] text-ink-2 mb-2">Open findings on hosts in this incident. Attacks on vulnerable systems are more likely to succeed, so the incident ranks higher.</p>
      <ul className="flex flex-col gap-3">
        {hr.map((h) => (
          <li key={(h.ip ?? '') + (h.host ?? '')} className="text-[13px]">
            <div className="flex items-baseline justify-between gap-2">
              <span className="min-w-0 truncate">{h.host || h.ip}{h.host && h.ip && <span className="ml-1.5 font-mono text-[12px] text-ink-3">{h.ip}</span>}</span>
              <Link className="text-[12.5px] text-sky hover:underline whitespace-nowrap" to={tenantPath(tenant, `/vulnerabilities?asset=${encodeURIComponent(h.ip || h.host || '')}`)}>Findings</Link>
            </div>
            {!!h.targeted?.length && <div className="text-[12.5px] text-sev-critical mt-1">The attack targets {h.targeted.join(', ')}, open on this host.</div>}
            <div className="flex flex-wrap gap-1.5 mt-1">
              {(h.kev ?? []).map((c) => <span key={c} className="rounded border border-sev-critical/50 text-sev-critical px-1.5 py-[1px] text-[11.5px] font-mono">{c}</span>)}
              {h.critical > 0 && <span className="rounded bg-console px-1.5 py-[1px] text-[11.5px]">{h.critical} critical</span>}
              {h.high > 0 && <span className="rounded bg-console px-1.5 py-[1px] text-[11.5px]">{h.high} high</span>}
              {(h.exposed ?? []).slice(0, 2).map((e) => <span key={e} className="rounded bg-console px-1.5 py-[1px] text-[11.5px]">{e}</span>)}
            </div>
            {!!h.accepted && <div className="text-[12px] text-ink-3 mt-1">{h.accepted} of these {h.accepted === 1 ? 'is an accepted risk' : 'are accepted risks'}; worth revisiting while this incident is open.</div>}
          </li>
        ))}
      </ul>
    </Panel>
  );
}
