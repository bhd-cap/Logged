import { useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { ChevronRight, ChevronDown, Play, Bookmark, Plus, Minus } from 'lucide-react';
import { api, useApi, tenantPath, type Event, type Hist } from '../lib/api';
import { useRange, useSession } from '../lib/session';
import { compact, stamp, sourceLabel, bytes, full } from '../lib/format';
import { PageHead, useTenant } from '../components/Shell';
import { Panel, Sev, Button, Mono, Empty, Table, toast } from '../components/ui';
import { AskBox, useAssistant } from '../components/assistant';
import { StackedColumns, categoryColor, foldCategories, RankBars, Lines, entityPalette, foldTop } from '../components/charts';

const EXAMPLES = [
  ['Blocked inbound traffic', 'category:network action:deny direction:inbound'],
  ['Failed sign-ins by user', 'category:authentication outcome:failure | stats count() by user | sort -count'],
  ['Top talkers by bytes out', 'direction:outbound | stats sum(bytes_out) as bytes, dc(dst_ip) as peers by src_ip | sort -bytes | limit 20'],
  ['RDP or SMB from the internet', 'direction:inbound dst_port:(3389 OR 445) action:allow'],
  ['Security events over time', 'category:(ids OR alert) | timechart span=1h count() by source_type'],
  ['Privileged group changes', 'action:group_member_added tags:privileged_group'],
];

function summary(e: Event): string {
  if (e.signature && (e.category === 'ids' || e.category === 'alert')) return e.signature;
  if (e.category === 'network' || (e.src_ip && e.dst_ip && !e.message)) {
    const port = e.dst_port ? `:${e.dst_port}` : '';
    return `${e.action ?? 'flow'} ${e.src_ip ?? '?'} → ${e.dst_ip ?? '?'}${port}${e.protocol ? ' ' + e.protocol : ''}${e.app ? ' (' + e.app + ')' : ''}${e.bytes_out ? `, ${bytes(e.bytes_out)} out` : ''}`;
  }
  if (e.category === 'dns' && e.domain) return `${e.src_ip ?? ''} queried ${e.domain}`;
  if (e.category === 'authentication') return `${e.outcome === 'failure' ? 'Failed' : e.outcome === 'success' ? 'Successful' : ''} ${e.action ?? 'login'} for ${e.user ?? '?'}${e.src_ip ? ' from ' + e.src_ip : ''}${e.host ? ' on ' + e.host : ''}`;
  return e.message || e.raw?.slice(0, 200) || '(no message)';
}

const KEY_FIELDS = ['source_type', 'vendor', 'product', 'category', 'action', 'outcome', 'src_ip', 'src_port', 'dst_ip', 'dst_port', 'protocol', 'app', 'direction',
  'bytes_in', 'bytes_out', 'host', 'src_host', 'dst_host', 'user', 'target_user', 'process', 'command_line', 'file_hash', 'file_path', 'url', 'domain',
  'src_country', 'dst_country', 'rule_name', 'signature', 'signature_id', 'source_ip', 'collector_id'];
const ENTITY_FIELD: Record<string, string> = { src_ip: 'ip', dst_ip: 'ip', user: 'user', target_user: 'user', host: 'host', src_host: 'host', dst_host: 'host', domain: 'domain', file_hash: 'hash' };

export function EventRow({ e, tenant, onFilter }: { e: Event; tenant: string; onFilter?: (field: string, value: string, neg?: boolean) => void }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="border-b border-line/70 last:border-0">
      <button onClick={() => setOpen((o) => !o)} aria-expanded={open}
        className="w-full grid grid-cols-[16px_118px_104px_86px_1fr] gap-2 items-baseline px-3 py-1.5 text-left hover:bg-console/60 text-[13px]">
        {open ? <ChevronDown size={14} className="text-ink-3 self-center" /> : <ChevronRight size={14} className="text-ink-3 self-center" />}
        <span className="tnum text-ink-2 whitespace-nowrap">{stamp(e.ts, true)}</span>
        <span className="truncate text-ink-2">{sourceLabel(e.source_type)}</span>
        <span className="flex items-center gap-1.5 min-w-0"><span aria-hidden className="w-2 h-2 rounded-[2px] shrink-0" style={{ background: categoryColor(e.category) }} /><span className="truncate">{e.category}</span></span>
        <span className="flex items-center gap-2 min-w-0">
          {e.severity >= 3 && <Sev s={e.severity} compact />}
          <span className="truncate">{summary(e)}</span>
        </span>
      </button>
      {open && (
        <div className="px-3 pb-3 pl-[34px]">
          <dl className="grid grid-cols-1 md:grid-cols-2 gap-x-6 text-[12.5px] mb-2">
            {KEY_FIELDS.filter((f) => e[f] !== undefined && e[f] !== '' && e[f] !== 0).map((f) => (
              <div key={f} className="grid grid-cols-[120px_1fr_auto] gap-2 py-[3px] border-b border-line/40 group">
                <dt className="text-ink-2">{f}</dt>
                <dd className="min-w-0 break-all">
                  {ENTITY_FIELD[f] ? <Link className="hover:text-sky" to={tenantPath(tenant, `/entities/${ENTITY_FIELD[f]}/${encodeURIComponent(String(e[f]))}`)}><Mono>{String(e[f])}</Mono></Link>
                    : f.startsWith('bytes') ? `${bytes(e[f])} (${full(e[f])})` : <Mono>{String(e[f])}</Mono>}
                </dd>
                {onFilter && (
                  <span className="flex gap-0.5 opacity-60 group-hover:opacity-100">
                    <button title="Filter for this value" aria-label={`Filter ${f} equals value`} onClick={() => onFilter(f, String(e[f]))} className="p-0.5 rounded hover:bg-console"><Plus size={12} /></button>
                    <button title="Exclude this value" aria-label={`Exclude ${f} value`} onClick={() => onFilter(f, String(e[f]), true)} className="p-0.5 rounded hover:bg-console"><Minus size={12} /></button>
                  </span>
                )}
              </div>
            ))}
            {Object.entries(e.attrs ?? {}).slice(0, 60).map(([k, v]) => (
              <div key={k} className="grid grid-cols-[120px_1fr_auto] gap-2 py-[3px] border-b border-line/40 group">
                <dt className="text-ink-2 truncate" title={k}>{k}</dt>
                <dd className="min-w-0 break-all"><Mono>{v}</Mono></dd>
                {onFilter && <span className="flex gap-0.5 opacity-60 group-hover:opacity-100">
                  <button title="Filter for this value" aria-label={`Filter ${k}`} onClick={() => onFilter(k, v)} className="p-0.5 rounded hover:bg-console"><Plus size={12} /></button>
                  <button title="Exclude this value" aria-label={`Exclude ${k}`} onClick={() => onFilter(k, v, true)} className="p-0.5 rounded hover:bg-console"><Minus size={12} /></button>
                </span>}
              </div>
            ))}
          </dl>
          {e.raw && (
            <details>
              <summary className="text-[12.5px] text-ink-2 cursor-pointer select-none">Original log line</summary>
              <pre className="mt-1 whitespace-pre-wrap break-all font-mono text-[12px] text-ink bg-night border border-line rounded p-2 max-h-64 overflow-auto scroll-thin">{e.raw}</pre>
            </details>
          )}
        </div>
      )}
    </div>
  );
}

function quoteVal(v: string) {
  return /[\s()"|:]/.test(v) || v === '' ? JSON.stringify(v) : v;
}

interface Result {
  kind: 'search' | 'stats' | 'timechart';
  events?: Event[]; total?: number; took_ms: number; histogram?: Hist; columns?: string[]; rows?: Record<string, any>[];
}

export default function Search() {
  const tenant = useTenant();
  const [range] = useRange();
  const { tenantName } = useSession();
  const [sp, setSp] = useSearchParams();
  const [q, setQ] = useState(sp.get('q') ?? '');
  const assistant = useAssistant(tenant === 'all' ? undefined : tenant);
  const [res, setRes] = useState<Result | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [limit, setLimit] = useState(100);
  const { data: fields } = useApi<{ columns: { name: string }[]; attributes: string[] }>(`/api/v1/tenants/${tenant}/fields?range=1h`);
  const { data: saved, reload: reloadSaved } = useApi<{ saved_searches: { id: string; name: string; query: string }[] }>(`/api/v1/tenants/${tenant}/saved-searches`);
  const [facet, setFacet] = useState('source_type');
  const facetQ = sp.get('q') ?? '';
  const { data: facetVals } = useApi<{ values: { value: string; count: number }[] }>(
    `/api/v1/tenants/${tenant}/fields/${encodeURIComponent(facet)}?range=${range}&query=${encodeURIComponent(facetQ.split('|')[0])}`);

  const run = async (query = q, lim = limit) => {
    setBusy(true);
    setErr(null);
    try {
      const r = await api<Result>(`/api/v1/tenants/${tenant}/search`, { method: 'POST', body: { query, range, limit: lim, histogram: true } });
      setRes(r);
      const n = new URLSearchParams(sp);
      n.set('q', query);
      setSp(n, { replace: true });
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  };
  // run on load and when tenant/range change
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => { run(sp.get('q') ?? q); }, [tenant, range]);

  const addFilter = (field: string, value: string, neg = false) => {
    const [filter, ...pipes] = q.split('|');
    const clause = `${neg ? '-' : ''}${field}:${quoteVal(value)}`;
    const nq = [filter.trim() && filter.trim() !== '*' ? `${filter.trim()} ${clause}` : clause, ...pipes].join(' |');
    setQ(nq);
    run(nq);
  };
  const hist = useMemo(() => foldCategories(res?.histogram), [res]);
  const tcHist = useMemo(() => foldTop(res?.kind === 'timechart' ? res.histogram : null, 7), [res]);
  const tcPalette = entityPalette((tcHist?.series ?? []).map((s) => s.name));

  return (
    <div>
      <PageHead title="Search logs" sub={`${tenantName(tenant)}, ${range}`} />
      <form onSubmit={(e) => { e.preventDefault(); run(); }} className="bg-deck border border-line rounded-md p-3 mb-4">
        <div className="flex gap-2">
          <label className="flex-1">
            <span className="sr-only">Query</span>
            <textarea value={q} onChange={(e) => setQ(e.target.value)} rows={Math.min(4, Math.max(1, q.split('\n').length))} spellCheck={false}
              onKeyDown={(e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); run(); } }}
              placeholder="field:value AND … | stats count() by field"
              className="w-full resize-none rounded border border-line bg-night px-3 py-2 font-mono text-[13px] text-ink placeholder:text-ink-3 outline-none focus:border-sky" />
          </label>
          <Button kind="primary" disabled={busy} className="h-[38px] px-4"><Play size={14} /> {busy ? 'Running' : 'Run'}</Button>
          <Button type="button" className="h-[38px]" onClick={async () => {
            const name = prompt('Name this search');
            if (!name) return;
            try { await api(`/api/v1/tenants/${tenant}/saved-searches`, { method: 'POST', body: { name, query: q, range } }); reloadSaved(); toast('Search saved'); } catch (e: any) { toast(e.message, 'err'); }
          }}><Bookmark size={14} /> Save</Button>
        </div>
        <div className="flex flex-wrap gap-x-3 gap-y-1 mt-2 text-[12.5px]">
          <span className="text-ink-3">Try</span>
          {EXAMPLES.map(([label, ex]) => <button type="button" key={label} onClick={() => { setQ(ex); run(ex); }} className="text-ink-2 hover:text-sky">{label}</button>)}
          {(saved?.saved_searches ?? []).map((s) => <button type="button" key={s.id} onClick={() => { setQ(s.query); run(s.query); }} className="text-sky hover:underline"><Bookmark size={11} className="inline -mt-0.5" /> {s.name}</button>)}
        </div>
        {err && <p role="alert" className="mt-2 text-[13px] text-sev-critical font-mono">{err}</p>}
        {assistant && <AskBox tenant={tenant} onQuery={setQ} />}
      </form>

      <div className="grid grid-cols-1 lg:grid-cols-[260px_1fr] gap-4">
        <aside className="flex flex-col gap-4 min-w-0">
          <Panel title="Field values">
            <select aria-label="Field" value={facet} onChange={(e) => setFacet(e.target.value)} className="w-full h-8 rounded border border-line bg-console px-2 text-[13px] mb-3">
              {(fields?.columns ?? []).map((c) => <option key={c.name} value={c.name}>{c.name}</option>)}
              {(fields?.attributes ?? []).length > 0 && <optgroup label="Attributes">{fields!.attributes.map((a) => <option key={a} value={a}>{a}</option>)}</optgroup>}
            </select>
            <RankBars rows={facetVals?.values ?? []} label={(r) => <Mono>{r.value}</Mono>} value={(r) => r.count} onPick={(r) => addFilter(facet, r.value)} />
          </Panel>
        </aside>

        <div className="min-w-0 flex flex-col gap-4">
          {res?.kind === 'search' && (
            <>
              <Panel title={`${full(res.total)} events`} aside={<span className="tnum">{res.took_ms} ms</span>}>
                <StackedColumns hist={hist} colors={categoryColor} height={120} />
              </Panel>
              <Panel pad={false}>
                {(res.events ?? []).length === 0 ? (
                  <div className="px-4"><Empty title="No events match">Widen the time range, or remove a filter. Field names are case-insensitive; values match exactly unless you use * wildcards.</Empty></div>
                ) : (
                  <>
                    {(res.events ?? []).map((e) => <EventRow key={e.id} e={e} tenant={e.tenant_id} onFilter={addFilter} />)}
                    {(res.total ?? 0) > (res.events?.length ?? 0) && (
                      <div className="p-3 text-center">
                        <Button onClick={() => { const n = Math.min(limit * 3, 10000); setLimit(n); run(q, n); }}>Load more ({compact((res.total ?? 0) - (res.events?.length ?? 0))} remaining)</Button>
                      </div>
                    )}
                  </>
                )}
              </Panel>
            </>
          )}
          {res?.kind === 'stats' && (
            <Panel title={`${res.rows?.length ?? 0} rows`} aside={<span className="tnum">{res.took_ms} ms</span>}>
              {res.columns && res.rows && res.rows.length > 0 && res.columns.length === 2 && (
                <div className="mb-4"><RankBars rows={res.rows} label={(r) => <Mono>{String(r[res.columns![0]])}</Mono>} value={(r) => r[res.columns![1]]} max={15}
                  onPick={(r) => addFilter(res.columns![0].replace(/^attrs\./, ''), String(r[res.columns![0]]))} /></div>
              )}
              <Table dense rows={res.rows ?? []} cols={(res.columns ?? []).map((c) => ({
                key: c, label: c, align: typeof res.rows?.[0]?.[c] === 'number' ? 'right' as const : 'left' as const,
                render: (r: any) => typeof r[c] === 'number' ? full(r[c]) : <Mono>{String(r[c] ?? '')}</Mono>,
              }))} />
            </Panel>
          )}
          {res?.kind === 'timechart' && (
            <Panel title="Timechart" aside={<span className="tnum">{res.took_ms} ms</span>}>
              <Lines hist={tcHist} colors={(n) => tcPalette[n] ?? '#55627a'} height={280} />
            </Panel>
          )}
          {!res && !err && <p className="text-ink-2">Running…</p>}
          <details className="text-[13px] text-ink-2">
            <summary className="cursor-pointer select-none">Query language reference</summary>
            <div className="mt-2 grid md:grid-cols-2 gap-4 bg-deck border border-line rounded-md p-4">
              <div>
                <p className="text-ink mb-1">Filters</p>
                <ul className="space-y-1 font-mono text-[12.5px]">
                  <li>src_ip:10.0.0.0/8 <span className="font-sans text-ink-3">CIDR match</span></li>
                  <li>user:adm* <span className="font-sans text-ink-3">wildcards</span></li>
                  <li>dst_port:(22 OR 3389)</li>
                  <li>bytes_out&gt;1000000</li>
                  <li>NOT action:allow &nbsp; -category:dns</li>
                  <li>domain=~"^[a-z0-9]{'{'}30,{'}'}\." <span className="font-sans text-ink-3">regex</span></li>
                  <li>"exact phrase" <span className="font-sans text-ink-3">free text</span></li>
                  <li>logon_type:3 <span className="font-sans text-ink-3">any vendor attribute</span></li>
                </ul>
              </div>
              <div>
                <p className="text-ink mb-1">Pipes</p>
                <ul className="space-y-1 font-mono text-[12.5px]">
                  <li>| stats count(), sum(bytes_out), dc(user) by src_ip</li>
                  <li>| top 10 dst_port &nbsp; | rare 5 user</li>
                  <li>| sort -count | limit 20</li>
                  <li>| timechart span=1h count() by source_type</li>
                  <li>| fields ts, src_ip, dst_ip, action</li>
                </ul>
              </div>
            </div>
          </details>
        </div>
      </div>
    </div>
  );
}

export type { Result as SearchResult };
