import { useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { api, useApi, tenantPath, type Alert, type Event } from '../lib/api';
import { tacticLabel } from '../lib/api';
import { useRange, useSession } from '../lib/session';
import { ago, stamp, sourceLabel, titleCase } from '../lib/format';
import { PageHead, useTenant } from '../components/Shell';
import { Panel, Sev, Status, Loading, ErrorNote, Segmented, Drawer, Button, Input, KV, Empty, SevStripe, toast, Mono } from '../components/ui';
import { EventRow } from './Search';

function AlertDrawer({ tenant, id, onClose, onChange }: { tenant: string; id: string; onClose: () => void; onChange: () => void }) {
  const { can } = useSession();
  const { data, reload } = useApi<{ alert: Alert; events?: Event[] }>(`/api/v1/tenants/${tenant}/alerts/${id}`);
  const a = data?.alert;
  const set = async (status: string) => {
    try { await api(`/api/v1/tenants/${a!.tenant_id}/alerts/${a!.id}`, { method: 'PATCH', body: { status } }); toast(`Marked ${status.replace('_', ' ')}`); reload(); onChange(); } catch (e: any) { toast(e.message, 'err'); }
  };
  return (
    <Drawer open onClose={onClose} width={760} title={a ? (
      <div>
        <div className="flex items-center gap-2 text-[13px]"><Sev s={a.severity} /><Status s={a.status} /><span className="text-ink-2">{sourceLabel(a.source)}</span></div>
        <h2 className="text-[18px] font-semibold mt-1">{a.title}</h2>
      </div>
    ) : 'Loading…'}>
      {a && (
        <div className="flex flex-col gap-5">
          {can('alerts:write') && (
            <div className="flex flex-wrap gap-2">
              {a.status === 'new' && <Button onClick={() => set('acknowledged')}>Acknowledge</Button>}
              {a.status !== 'resolved' && <Button onClick={() => set('resolved')}>Resolve</Button>}
              {a.status !== 'false_positive' && <Button kind="quiet" onClick={() => set('false_positive')}>False positive</Button>}
              {a.incident_id && <Link to={tenantPath(a.tenant_id, `/incidents/${a.incident_id}`)} className="ml-auto text-sky text-[13px] self-center hover:underline">Open incident</Link>}
            </div>
          )}
          {a.description && <p className="text-[13.5px] text-ink-2 whitespace-pre-line">{a.description}</p>}
          <dl>
            <KV k="Rule">{a.rule_name} <span className="text-ink-3">({a.rule_id})</span></KV>
            <KV k="First seen">{stamp(a.first_seen, true)}</KV>
            <KV k="Last seen">{stamp(a.last_seen, true)} ({a.count} occurrence{a.count === 1 ? '' : 's'})</KV>
            {!!a.tactics?.length && <KV k="Tactics">{a.tactics.map(tacticLabel).join(', ')}</KV>}
            {!!a.techniques?.length && <KV k="Techniques">{a.techniques.map((t) => <a key={t} className="mr-2 hover:text-sky" target="_blank" rel="noreferrer" href={`https://attack.mitre.org/techniques/${t.replace('.', '/')}/`}>{t}</a>)}</KV>}
            {Object.entries(a.entities ?? {}).map(([k, vs]) => (
              <KV key={k} k={titleCase(k)}>{vs.map((v) => <Link key={v} className="mr-2 hover:text-sky" to={tenantPath(a.tenant_id, `/entities/${k}/${encodeURIComponent(v)}`)}><Mono>{v}</Mono></Link>)}</KV>
            ))}
          </dl>
          <div>
            <h3 className="text-[14px] font-semibold mb-1">Evidence</h3>
            <div className="border border-line rounded">
              {(data?.events ?? []).map((e) => <EventRow key={e.id} e={e} tenant={a.tenant_id} />)}
              {!data?.events?.length && <p className="text-[13px] text-ink-2 p-3">Evidence events are visible to users with log search access.</p>}
            </div>
          </div>
        </div>
      )}
    </Drawer>
  );
}

export default function Alerts() {
  const tenant = useTenant();
  const [range] = useRange();
  const { tenantName } = useSession();
  const [sp, setSp] = useSearchParams();
  const status = sp.get('status') ?? 'open';
  const [q, setQ] = useState('');
  const [open, setOpen] = useState<string | null>(sp.get('id'));
  const statusQ = status === 'open' ? 'new,acknowledged,in_progress' : status;
  const rule = sp.get('rule_id') ?? '';
  const { data, error, loading, reload } = useApi<{ alerts: Alert[]; total: number }>(
    `/api/v1/tenants/${tenant}/alerts?status=${statusQ}&range=${range === '15m' || range === '1h' ? '24h' : range}&limit=500${rule ? `&rule_id=${encodeURIComponent(rule)}` : ''}&q=${encodeURIComponent(q)}`, [], 30000);
  return (
    <div>
      <PageHead title="Alerts" sub="Every detection, including those not yet part of an incident."
        actions={<>
          <Input placeholder="Filter by title or rule" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Filter alerts" className="w-60" />
          <Segmented label="Status" value={status} onChange={(v) => { const n = new URLSearchParams(sp); n.set('status', v); setSp(n); }}
            options={[{ value: 'open', label: 'Open' }, { value: 'resolved', label: 'Resolved' }, { value: 'false_positive', label: 'False positive' }, { value: 'all', label: 'All' }]} />
        </>} />
      {rule && <p className="text-[13px] text-ink-2 mb-2">Showing rule <Mono>{rule}</Mono>. <button className="text-sky" onClick={() => { const n = new URLSearchParams(sp); n.delete('rule_id'); setSp(n); }}>Show all rules</button></p>}
      <ErrorNote error={error} />
      <Loading loading={loading && !!data}>
        <Panel pad={false}>
          {data && !data.alerts.length ? <div className="px-4"><Empty title="No alerts here">Try a longer time range or a different status.</Empty></div> : (
            <table className="w-full text-[13px]">
              <thead><tr className="text-left text-ink-2 border-b border-line">
                <th className="w-[3px] p-0" aria-hidden /><th className="font-medium px-3 py-2">Severity</th><th className="font-medium px-3 py-2">Alert</th>
                {tenant === 'all' && <th className="font-medium px-3 py-2">Client</th>}
                <th className="font-medium px-3 py-2">Source</th><th className="font-medium px-3 py-2 text-right">Count</th>
                <th className="font-medium px-3 py-2">Status</th><th className="font-medium px-3 py-2">Last seen</th>
              </tr></thead>
              <tbody>
                {(data?.alerts ?? []).map((a) => (
                  <tr key={a.id} tabIndex={0} onClick={() => setOpen(a.id)} onKeyDown={(e) => e.key === 'Enter' && setOpen(a.id)}
                    className="border-b border-line/60 last:border-0 hover:bg-console/60 cursor-pointer">
                    <td className="p-0"><SevStripe s={a.severity} /></td>
                    <td className="px-3 py-2"><Sev s={a.severity} /></td>
                    <td className="px-3 py-2 max-w-[560px]"><div className="truncate">{a.title}</div><div className="text-[12px] text-ink-3 truncate">{a.rule_name}{a.incident_id ? ', in an incident' : ''}</div></td>
                    {tenant === 'all' && <td className="px-3 py-2 text-ink-2">{tenantName(a.tenant_id)}</td>}
                    <td className="px-3 py-2 text-ink-2">{sourceLabel(a.source)}</td>
                    <td className="px-3 py-2 text-right tnum">{a.count}</td>
                    <td className="px-3 py-2"><Status s={a.status} /></td>
                    <td className="px-3 py-2 text-ink-2 whitespace-nowrap">{ago(a.last_seen)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Panel>
        {data && data.total > data.alerts.length && <p className="text-[12.5px] text-ink-3 mt-2">Showing {data.alerts.length} of {data.total}. Narrow the range to see older alerts.</p>}
      </Loading>
      {open && <AlertDrawer tenant={tenant} id={open} onClose={() => setOpen(null)} onChange={reload} />}
    </div>
  );
}
