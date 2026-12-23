import { useMemo, useState } from 'react';
import { api, useApi } from '../lib/api';
import { useSession } from '../lib/session';
import { ago, compact } from '../lib/format';
import { Button, Field, Input, Modal, Segmented, Select, Status, Table, Textarea, toast, Mono, cx } from './ui';

/** A known-good address or range: Logged's detections for it are suppressed. */
export interface AllowEntry {
  id: string; tenant_id: string; value: string; name: string; reason?: string; side: 'either' | 'source' | 'destination';
  rules?: string[]; expires_at?: string; created_by?: string; created_at: string; updated_at: string; hits: number; last_hit?: string;
}

const SIDE_LABEL: Record<string, string> = { either: 'Source or destination', source: 'Source only', destination: 'Destination only' };
const EXPIRY = [['', 'Never'], ['30', 'In 30 days'], ['90', 'In 90 days'], ['365', 'In a year'], ['date', 'On a date…']] as const;

const isoDate = (d: Date) => d.toISOString().slice(0, 10);
const expired = (e: AllowEntry) => !!e.expires_at && new Date(e.expires_at).getTime() <= Date.now();

/** Rule ids and names that an entry can be limited to. */
function useDetectionChoices() {
  const { data } = useApi<{ rules: { id: string; name: string; enabled: boolean }[] }>('/api/v1/rules');
  const { data: al } = useApi<{ choices: Record<string, string>; can_edit_all_clients: boolean }>('/api/v1/tenants/all/allowlist');
  const choices = useMemo(() => {
    const out: { id: string; name: string }[] = Object.entries(al?.choices ?? {}).map(([id, name]) => ({ id, name }));
    for (const r of data?.rules ?? []) out.push({ id: r.id, name: r.name });
    return out;
  }, [data, al]);
  return { choices, everyClient: !!al?.can_edit_all_clients };
}

/** Add or edit an entry. For a new one, `start` fills in the address, client and name. */
export function AllowEditor({ entry, start, onClose, onSaved }: {
  entry?: AllowEntry | null; start?: { value: string; tenant: string; name?: string; reason?: string }; onClose: () => void; onSaved: () => void;
}) {
  const { me, tenantName } = useSession();
  const { choices, everyClient } = useDetectionChoices();
  const [v, setV] = useState({
    value: entry?.value ?? start?.value ?? '',
    tenant: entry ? entry.tenant_id || 'all' : start?.tenant && start.tenant !== 'all' ? start.tenant : me?.tenants?.[0]?.ID ?? '',
    name: entry?.name ?? start?.name ?? '',
    reason: entry?.reason ?? start?.reason ?? '',
    side: entry?.side ?? 'either',
    scope: entry?.rules?.length ? 'some' : 'all',
    rules: entry?.rules ?? [],
    expiry: entry?.expires_at ? 'date' : '',
    date: entry?.expires_at ? isoDate(new Date(entry.expires_at)) : '',
  });
  const [q, setQ] = useState('');
  const [busy, setBusy] = useState(false);
  const clients = [
    ...(everyClient ? [{ value: 'all', label: 'Every client' }] : []),
    ...(me?.tenants ?? []).map((t) => ({ value: t.ID, label: t.Name })),
  ];
  const save = async () => {
    let expires = '';
    if (v.expiry === 'date') expires = v.date;
    else if (v.expiry) expires = isoDate(new Date(Date.now() + Number(v.expiry) * 864e5));
    const body: any = { name: v.name, reason: v.reason, side: v.side, rules: v.scope === 'all' ? [] : v.rules, expires_at: expires };
    if (v.scope === 'some' && !v.rules.length) { toast('Pick at least one detection, or choose every detection.', 'err'); return; }
    setBusy(true);
    try {
      if (entry) await api(`/api/v1/tenants/${entry.tenant_id || 'all'}/allowlist/${entry.id}`, { method: 'PATCH', body });
      else await api(`/api/v1/tenants/${v.tenant}/allowlist`, { method: 'POST', body: { ...body, value: v.value } });
      toast(entry ? 'Allowlist entry saved' : `${v.value} added to the allowlist`);
      onSaved();
      onClose();
    } catch (e: any) { toast(e.message, 'err'); } finally { setBusy(false); }
  };
  const shown = choices.filter((c) => (c.name + ' ' + c.id).toLowerCase().includes(q.toLowerCase()));
  return (
    <Modal open onClose={onClose} title={entry ? `Edit allowlist entry: ${entry.value}` : 'Add to the allowlist'}
      footer={<Button kind="primary" onClick={save} disabled={busy}>{entry ? 'Save entry' : 'Add to allowlist'}</Button>}>
      <p className="text-[13px] text-ink-2">Logged won't raise its own detections for events from or to this address. Alerts from security tools (SentinelOne, CrowdStrike, Huntress, Defender) still come through.</p>
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <Field label="Address or range" hint={entry ? 'To change it, delete this entry and add a new one.' : 'An address (10.0.9.5) or a range (10.0.9.0/24)'}>
          <Input className="font-mono" value={v.value} readOnly={!!entry} onChange={(e) => setV({ ...v, value: e.target.value })} placeholder="10.0.9.0/24" />
        </Field>
        <Field label="Client">
          {entry ? <Input value={entry.tenant_id ? tenantName(entry.tenant_id) : 'Every client'} readOnly /> :
            <Select label="Client" value={v.tenant} onChange={(x) => setV({ ...v, tenant: x })} options={clients} />}
        </Field>
      </div>
      <Field label="Name" hint="What it is, so the next analyst knows: Qualys scanner, Veeam backup, partner VPN">
        <Input value={v.name} maxLength={100} onChange={(e) => setV({ ...v, name: e.target.value })} />
      </Field>
      <div className="flex flex-col gap-1">
        <span className="text-[13px] text-ink-2">Matches when the address is the</span>
        <Segmented label="Matches when the address is the" value={v.side} onChange={(x) => setV({ ...v, side: x })}
          options={[{ value: 'either', label: 'Source or destination' }, { value: 'source', label: 'Source' }, { value: 'destination', label: 'Destination' }]} />
        <span className="text-[12px] text-ink-3">A scanner is usually the source; a partner server or a CDN wrongly on a threat feed is usually the destination.</span>
      </div>
      <div className="flex flex-col gap-1.5">
        <span className="text-[13px] text-ink-2">Suppress</span>
        <label className="flex items-center gap-2 text-[13.5px]"><input type="radio" checked={v.scope === 'all'} onChange={() => setV({ ...v, scope: 'all' })} /> Every Logged detection</label>
        <label className="flex items-center gap-2 text-[13.5px]"><input type="radio" checked={v.scope === 'some'} onChange={() => setV({ ...v, scope: 'some' })} /> Only these detections</label>
        {v.scope === 'some' && (
          <div className="rounded border border-line">
            <input aria-label="Find a detection" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Find a detection"
              className="w-full h-8 border-b border-line bg-transparent px-2.5 text-[13px] outline-none focus:border-sky" />
            <ul className="max-h-48 overflow-y-auto scroll-thin py-1">
              {shown.map((c) => (
                <li key={c.id}>
                  <label className="flex items-center gap-2 px-2.5 py-1 text-[13px] hover:bg-console cursor-pointer">
                    <input type="checkbox" checked={v.rules.includes(c.id)}
                      onChange={(e) => setV({ ...v, rules: e.target.checked ? [...v.rules, c.id] : v.rules.filter((x) => x !== c.id) })} />
                    <span className="min-w-0 truncate">{c.name}</span><Mono className="text-ink-3 text-[11.5px] ml-auto shrink-0">{c.id}</Mono>
                  </label>
                </li>
              ))}
              {!shown.length && <li className="px-2.5 py-1 text-[13px] text-ink-3">No detection matches.</li>}
            </ul>
            <div className="px-2.5 py-1 border-t border-line text-[12px] text-ink-3">{v.rules.length} selected</div>
          </div>
        )}
      </div>
      <Field label="Reason" hint="Why it's safe, and who confirmed it. It shows next to the address in incidents.">
        <Textarea rows={2} maxLength={500} value={v.reason} onChange={(e) => setV({ ...v, reason: e.target.value })} />
      </Field>
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <Field label="Expires" hint="Temporary entries (a pentest, a migration) should expire on their own.">
          <Select label="Expires" value={v.expiry} onChange={(x) => setV({ ...v, expiry: x, date: x === 'date' && !v.date ? isoDate(new Date(Date.now() + 30 * 864e5)) : v.date })}
            options={EXPIRY.map(([value, label]) => ({ value, label }))} />
        </Field>
        {v.expiry === 'date' && <Field label="Expiry date"><Input type="date" value={v.date} min={isoDate(new Date(Date.now() + 864e5))} onChange={(e) => setV({ ...v, date: e.target.value })} /></Field>}
      </div>
    </Modal>
  );
}

/** The allowlist for a client (or every client the user can see). */
export function AllowlistPanel({ tenant }: { tenant: string }) {
  const { can, tenantName } = useSession();
  const { data, reload, error } = useApi<{ entries: AllowEntry[]; choices: Record<string, string>; can_edit_all_clients: boolean }>(`/api/v1/tenants/${tenant}/allowlist?include_expired=1`, [tenant]);
  const [edit, setEdit] = useState<AllowEntry | 'new' | null>(null);
  const [q, setQ] = useState('');
  const write = can('rules:write');
  const rows = (data?.entries ?? []).filter((e) => (e.value + ' ' + e.name + ' ' + (e.reason ?? '')).toLowerCase().includes(q.toLowerCase()));
  const remove = async (e: AllowEntry) => {
    if (!confirm(`Remove ${e.value} (${e.name}) from the allowlist? Its detections will fire again.`)) return;
    try { await api(`/api/v1/tenants/${e.tenant_id || 'all'}/allowlist/${e.id}`, { method: 'DELETE' }); toast('Removed from the allowlist'); reload(); } catch (x: any) { toast(x.message, 'err'); }
  };
  const ruleName = (id: string) => data?.choices?.[id] ?? id;
  return (
    <section className="bg-deck border border-line rounded-md">
      <div className="flex flex-wrap gap-2 items-center px-4 py-3 border-b border-line">
        <Input placeholder="Find an address, name or reason" value={q} onChange={(e) => setQ(e.target.value)} className="w-72" aria-label="Find allowlist entries" />
        <span className="text-[13px] text-ink-2">Known-good addresses and ranges: Logged's detections for them are suppressed. Security-tool alerts still come through.</span>
        {write && <Button kind="primary" className="ml-auto" onClick={() => setEdit('new')}>Add address</Button>}
      </div>
      {error && <p className="px-4 py-3 text-[13px] text-sev-critical">{error}</p>}
      <div className="px-2">
        <Table rows={rows} empty={<p className="text-[13px] text-ink-2 p-4">{data ? 'No addresses on the allowlist. Add scanners, backup servers and other known-good systems to stop their noise.' : 'Loading…'}</p>}
          cols={[
            { key: 'value', label: 'Address', render: (e: AllowEntry) => <div><Mono>{e.value}</Mono><div className="text-[12.5px]">{e.name}</div></div> },
            { key: 'tenant_id', label: 'Client', render: (e: AllowEntry) => e.tenant_id ? tenantName(e.tenant_id) : <span className="text-ink-2">Every client</span> },
            { key: 'side', label: 'Matches', render: (e: AllowEntry) => <span className="text-ink-2">{SIDE_LABEL[e.side] ?? e.side}</span> },
            { key: 'rules', label: 'Suppresses', render: (e: AllowEntry) => e.rules?.length
              ? <span title={e.rules.map(ruleName).join('\n')}>{e.rules.length === 1 ? ruleName(e.rules[0]) : `${e.rules.length} detections`}</span>
              : 'Every detection' },
            { key: 'reason', label: 'Reason', className: 'max-w-[280px]', render: (e: AllowEntry) => <div className="text-ink-2 text-[12.5px]">{e.reason || '–'}<div className="text-ink-3">{e.created_by ? `Added by ${e.created_by}` : ''}</div></div> },
            { key: 'hits', label: 'Suppressed', align: 'right', render: (e: AllowEntry) => <div>{compact(e.hits)}<div className="text-[12px] text-ink-3">{e.last_hit ? `last ${ago(e.last_hit)}` : 'never'}</div></div> },
            { key: 'expires_at', label: 'Expires', render: (e: AllowEntry) => expired(e) ? <Status s="disabled" label="Expired" />
              : e.expires_at ? <span className="whitespace-nowrap">{new Date(e.expires_at).toLocaleDateString()}</span> : <span className="text-ink-3">Never</span> },
            { key: 'actions', label: '', render: (e: AllowEntry) => write && (e.tenant_id || data?.can_edit_all_clients) ? (
              <div className="flex gap-1 justify-end whitespace-nowrap">
                <Button kind="quiet" onClick={() => setEdit(e)}>Edit</Button>
                <Button kind="quiet" className={cx('hover:text-sev-critical')} onClick={() => remove(e)}>Remove</Button>
              </div>) : null },
          ]} />
      </div>
      {edit && <AllowEditor entry={edit === 'new' ? null : edit} start={edit === 'new' ? { value: '', tenant } : undefined} onClose={() => setEdit(null)} onSaved={reload} />}
    </section>
  );
}
