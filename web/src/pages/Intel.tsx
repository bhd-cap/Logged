import { useMemo, useState } from 'react';
import { api, useApi } from '../lib/api';
import { useSession } from '../lib/session';
import { ago, compact, stamp } from '../lib/format';
import { Panel, Button, Input, Field, Modal, Table, Status, Select, toast, Textarea, ErrorNote, Mono, Empty, Segmented, Sev, Drawer, Tag } from '../components/ui';

const TYPE_WORD: Record<string, [string, string]> = {
  ip: ['IP', 'IPs'], cidr: ['range', 'ranges'], domain: ['domain', 'domains'], url: ['URL', 'URLs'], hash: ['hash', 'hashes'],
};
const typeSummary = (types: Record<string, number>) =>
  Object.entries(types).sort((a, b) => b[1] - a[1]).map(([t, n]) => `${compact(n)} ${TYPE_WORD[t]?.[n === 1 ? 0 : 1] ?? t}`).join(', ');

function useClients() {
  const { me, tenantName } = useSession();
  const access = me?.principal.tenant_access ?? [];
  const tenants = (me?.tenants ?? []).filter((t) => !access.length || access.includes(t.ID));
  return { tenants, everyClient: access.length === 0, tenantName };
}

function scopeText(ids: string[] | undefined, tenantName: (id: string) => string) {
  if (!ids?.length) return 'all clients';
  if (ids.length <= 2) return ids.map(tenantName).join(' and ');
  return `${ids.length} clients`;
}

/** Choose "all clients" or specific ones. */
function ClientScope({ value, onChange }: { value: string[] | null; onChange: (v: string[] | null) => void }) {
  const { tenants, everyClient } = useClients();
  const chosen = value ?? [];
  return (
    <fieldset className="flex flex-col gap-1.5">
      <legend className="text-[13px] text-ink-2 mb-1">Clients</legend>
      {everyClient && (
        <label className="flex items-center gap-2 text-[13.5px]"><input type="radio" checked={value === null} onChange={() => onChange(null)} /> All clients, including ones added later</label>
      )}
      <label className="flex items-center gap-2 text-[13.5px]"><input type="radio" checked={value !== null} onChange={() => onChange(value ?? [])} /> Chosen clients</label>
      {value !== null && (
        <div className="ml-6 grid sm:grid-cols-2 gap-x-4 gap-y-1 max-h-48 overflow-y-auto scroll-thin">
          {tenants.map((t) => (
            <label key={t.ID} className="flex items-center gap-2 text-[13.5px]">
              <input type="checkbox" checked={chosen.includes(t.ID)} onChange={(e) => onChange(e.target.checked ? [...chosen, t.ID] : chosen.filter((x) => x !== t.ID))} />{t.Name}
            </label>
          ))}
        </div>
      )}
    </fieldset>
  );
}

// ---------------------------------------------------------------------------
// top threats

function ApplyModal({ threats, count, onClose, onDone }: { threats: string[]; count: number; onClose: () => void; onDone: () => void }) {
  const { everyClient } = useClients();
  const { tenantName } = useSession();
  const [scope, setScope] = useState<string[] | null>(everyClient ? null : []);
  const [auto, setAuto] = useState(false);
  const [ttl, setTtl] = useState('');
  const [busy, setBusy] = useState(false);
  const label = scope === null ? 'Apply to all clients' : scope.length ? `Apply to ${scopeText(scope, tenantName)}` : 'Choose clients';
  const go = async () => {
    setBusy(true);
    try {
      const r = await api<any>('/api/v1/intel/apply', { method: 'POST', body: { threats, tenant_ids: scope ?? [], automatic: auto, ttl_days: Number(ttl) || 0 } });
      toast(r.background ? `Applying ${compact(r.applying)} indicators. They'll be active in a minute or two.` : `Applied ${compact(r.applied)} indicators`);
      onDone();
      onClose();
    } catch (e: any) { toast(e.message, 'err'); } finally { setBusy(false); }
  };
  return (
    <Modal open onClose={onClose} title={threats.length === 1 ? `Apply ${threats[0]}` : `Apply ${threats.length} threats`}
      footer={<Button kind="primary" disabled={busy || (scope !== null && !scope.length)} onClick={go}>{label}</Button>}>
      <p className="text-[13.5px]">{compact(count)} indicator{count === 1 ? '' : 's'} start matching new events for the clients you choose. Matches raise alerts named after the threat.</p>
      <ClientScope value={scope} onChange={setScope} />
      <Field label="Expire after (days)" hint="Blank uses each feed's setting. Re-applying, by hand or automatically, renews the date."><Input type="number" min={1} max={365} className="w-28" value={ttl} onChange={(e) => setTtl(e.target.value)} /></Field>
      {everyClient && (
        <label className="flex items-start gap-2 text-[13.5px]">
          <input type="checkbox" className="mt-1" checked={auto} onChange={(e) => setAuto(e.target.checked)} />
          <span>Keep applying new indicators for {threats.length === 1 ? 'this threat' : 'these threats'} as feeds report them<span className="block text-[12.5px] text-ink-3">Checked at every feed pull. Withdraw the threat to stop.</span></span>
        </label>
      )}
    </Modal>
  );
}

function ThreatDrawer({ threat, feedName, onClose }: { threat: any; feedName: (id: string) => string; onClose: () => void }) {
  const { tenantName } = useSession();
  const { data } = useApi<{ indicators: any[]; total: number }>(`/api/v1/intel/threats/indicators?threat=${encodeURIComponent(threat.name)}&limit=300`, [threat.name]);
  return (
    <Drawer open onClose={onClose} width={760} title={<div><h2 className="text-[17px] font-semibold">{threat.name}</h2><p className="text-[13px] text-ink-2">{typeSummary(threat.types)} from {threat.feeds.map(feedName).join(', ')}</p></div>}>
      <Table dense rows={data?.indicators ?? []} cols={[
        { key: 't', label: 'Type', render: (i) => TYPE_WORD[i.t]?.[0] ?? i.t },
        { key: 'v', label: 'Indicator', render: (i) => <Mono className="break-all">{i.v}</Mono> },
        { key: 'feed', label: 'Feed', render: (i) => feedName(i.feed) },
        { key: 'c', label: 'Confidence', align: 'right', render: (i) => i.c ? `${i.c}%` : <span className="text-ink-3">n/a</span> },
        { key: 'at', label: 'Reported', render: (i) => <span className="text-ink-2 whitespace-nowrap">{i.at ? ago(i.at) : 'Listed'}</span> },
        { key: 'applied_to', label: 'Active for', render: (i) => i.applied_to.length ? (i.applied_to.includes('') ? 'All clients' : i.applied_to.map(tenantName).join(', ')) : <span className="text-ink-3 whitespace-nowrap">Not applied</span> },
      ]} />
      {data && data.total > data.indicators.length && <p className="text-[12.5px] text-ink-3 mt-2">Showing the newest {data.indicators.length} of {compact(data.total)}.</p>}
    </Drawer>
  );
}

function threatStatus(t: any, tenantName: (id: string) => string) {
  if (t.automatic) return <span title={`Set by ${t.automatic.by}`}><Status s="active" label={`Automatic, ${scopeText(t.automatic.tenant_ids, tenantName)}`} /></span>;
  if (t.auto_by_feeds?.length) return <Status s="active" label="Feed applies it automatically" />;
  if (!t.applied) return <Status s="pending" label="Not applied" />;
  const where = t.applied_to.includes('') ? 'all clients' : scopeText(t.applied_to, tenantName);
  return <Status s={t.applied >= t.count ? 'complete' : 'partial'} label={t.applied >= t.count ? `Applied, ${where}` : `${compact(t.applied)} of ${compact(t.count)} applied, ${where}`} />;
}

function TopThreats({ feeds }: { feeds: any[] }) {
  const { tenantName } = useSession();
  const [q, setQ] = useState('');
  const [feed, setFeed] = useState('');
  const { data, error, reload } = useApi<any>(`/api/v1/intel/threats?limit=500${feed ? '&feed=' + feed : ''}`, [feed]);
  const [sel, setSel] = useState<string[]>([]);
  const [apply, setApply] = useState<string[] | null>(null);
  const [open, setOpen] = useState<any>(null);
  const rows = useMemo(() => (data?.threats ?? []).filter((t: any) => !q || t.name.toLowerCase().includes(q.toLowerCase())), [data, q]);
  const byName = useMemo(() => new Map<string, any>((data?.threats ?? []).map((t: any) => [t.name, t])), [data]);
  const countOf = (names: string[]) => names.reduce((n, x) => n + (byName.get(x)?.count ?? 0), 0);
  const feedName = (id: string) => feeds.find((f) => f.id === id)?.name ?? id;
  const pulled = Object.entries(data?.pulled ?? {}) as [string, string][];
  const newest = pulled.map(([, t]) => t).sort().pop();
  const withdraw = async (t: any) => {
    if (!confirm(`Remove all ${t.name} indicators from every client${t.automatic ? ' and stop applying it automatically' : ''}?`)) return;
    try { const r = await api<any>('/api/v1/intel/withdraw', { method: 'POST', body: { threat: t.name } }); toast(`Removed ${compact(r.removed)} indicators`); reload(); } catch (e: any) { toast(e.message, 'err'); }
  };
  return (
    <Panel title="Top threats" aside={<span>{data ? `${compact(data.indicators)} indicators in ${compact(data.total)} threats from ${pulled.length} feed${pulled.length === 1 ? '' : 's'}${newest ? `, newest pull ${ago(newest)}` : ''}` : ''}</span>}>
      <ErrorNote error={error} />
      <p className="text-[13px] text-ink-2 mb-3 max-w-[96ch]">Feeds are pulled into this list grouped by the threat they belong to. Nothing matches events until it's applied, by hand here or by a feed or threat set to apply automatically.</p>
      <div className="flex flex-wrap items-center gap-2 mb-3">
        <Input aria-label="Find a threat" placeholder="Find a threat" className="w-64" value={q} onChange={(e) => setQ(e.target.value)} />
        <Select label="Feed" value={feed} onChange={setFeed} options={[{ value: '', label: 'All feeds' }, ...feeds.filter((f) => f.staged).map((f) => ({ value: f.id, label: f.name }))]} />
        <span className="flex-1" />
        {sel.length > 0 && <>
          <span className="text-[13px] text-ink-2">{sel.length} selected, {compact(countOf(sel))} indicators</span>
          <Button kind="quiet" onClick={() => setSel([])}>Clear</Button>
          <Button kind="primary" onClick={() => setApply(sel)}>Apply selected</Button>
        </>}
      </div>
      <Table rows={rows} onRow={(t) => setOpen(t)} empty={<Empty title={pulled.length ? 'No threats match' : 'Nothing pulled yet'}>{pulled.length ? 'Try another name or feed.' : 'Turn on a feed under Feeds, or pull one now. Its indicators appear here grouped by threat.'}</Empty>} cols={[
        { key: 'sel', label: '', render: (t) => <input type="checkbox" aria-label={`Select ${t.name}`} checked={sel.includes(t.name)} onClick={(e) => e.stopPropagation()} onChange={(e) => setSel(e.target.checked ? [...sel, t.name] : sel.filter((x) => x !== t.name))} /> },
        { key: 'name', label: 'Threat', render: (t) => <div><span className="font-medium">{t.name}</span><div className="text-[12px] text-ink-3">{typeSummary(t.types)}</div></div> },
        { key: 'severity', label: 'Severity', render: (t) => <Sev s={t.severity} /> },
        { key: 'count', label: 'Indicators', align: 'right', render: (t) => <span className="tnum">{compact(t.count)}{t.new_24h > 0 && <span className="block text-[12px] text-ink-3">{compact(t.new_24h)} in 24h</span>}</span> },
        { key: 'feeds', label: 'Reported by', render: (t) => <div className="flex flex-wrap gap-1">{t.feeds.map((f: string) => <Tag key={f}>{feedName(f)}</Tag>)}</div> },
        { key: 'last_seen', label: 'Last reported', render: (t) => <span className="text-ink-2 whitespace-nowrap">{t.last_seen ? ago(t.last_seen) : 'On the current list'}</span> },
        { key: 'status', label: 'Status', render: (t) => threatStatus(t, tenantName) },
        { key: 'x', label: '', render: (t) => (
          <div className="flex justify-end gap-1" onClick={(e) => e.stopPropagation()}>
            {(t.applied > 0 || t.automatic) && <Button kind="quiet" onClick={() => withdraw(t)}>Withdraw</Button>}
            <Button onClick={() => setApply([t.name])}>Apply</Button>
          </div>
        ) },
      ]} />
      {apply && <ApplyModal threats={apply} count={countOf(apply)} onClose={() => setApply(null)} onDone={() => { setSel([]); reload(); }} />}
      {open && <ThreatDrawer threat={open} feedName={feedName} onClose={() => setOpen(null)} />}
    </Panel>
  );
}

// ---------------------------------------------------------------------------
// feeds

function FeedSettings({ f, onClose, onDone }: { f: any; onClose: () => void; onDone: () => void }) {
  const sub = f.subscription;
  const [v, setV] = useState({ enabled: sub.enabled || !sub.last_run, mode: sub.mode || 'review', interval_hours: sub.interval_hours, ttl_days: sub.ttl_days, min_confidence: sub.min_confidence ?? 0 });
  const [scope, setScope] = useState<string[] | null>(sub.tenant_ids?.length ? sub.tenant_ids : null);
  const save = async () => {
    try {
      await api(`/api/v1/intel/feeds/${f.id}`, { method: 'PUT', body: { ...v, tenant_ids: scope ?? [] } });
      toast(v.enabled ? `${f.name} is on` : `${f.name} is off`);
      onDone();
      onClose();
    } catch (e: any) { toast(e.message, 'err'); }
  };
  return (
    <Modal open onClose={onClose} title={f.name} footer={<Button kind="primary" onClick={save}>Save feed</Button>}>
      <p className="text-[13.5px] text-ink-2">{f.description} <a className="text-sky" href={f.homepage} target="_blank" rel="noreferrer">About this feed</a></p>
      <label className="flex items-center gap-2 text-[13.5px]"><input type="checkbox" checked={v.enabled} onChange={(e) => setV({ ...v, enabled: e.target.checked })} /> Pull this feed</label>
      <div className="flex flex-col gap-1">
        <span className="text-[13px] text-ink-2">When new indicators arrive</span>
        <div><Segmented label="When new indicators arrive" value={v.mode} onChange={(m) => setV({ ...v, mode: m })} options={[{ value: 'review', label: 'Hold for review' }, { value: 'auto', label: 'Apply automatically' }]} /></div>
        <span className="text-[12px] text-ink-3">{v.mode === 'review' ? 'Indicators wait in Top threats until someone applies them. Threats set to apply automatically still do.' : 'Every indicator is applied to the clients below at each pull.'}</span>
      </div>
      {v.mode === 'auto' && <ClientScope value={scope} onChange={setScope} />}
      <div className="grid grid-cols-2 gap-3">
        <Field label="Check every (hours)"><Input type="number" min={1} max={168} value={v.interval_hours} onChange={(e) => setV({ ...v, interval_hours: Number(e.target.value) })} /></Field>
        <Field label="Indicators expire after (days)"><Input type="number" min={1} max={365} value={v.ttl_days} onChange={(e) => setV({ ...v, ttl_days: Number(e.target.value) })} /></Field>
      </div>
      {f.confidence && <Field label="Minimum confidence (%)" hint="ThreatFox rates each report. 50 keeps likely and confirmed indicators."><Input type="number" min={0} max={100} className="w-28" value={v.min_confidence} onChange={(e) => setV({ ...v, min_confidence: Number(e.target.value) })} /></Field>}
    </Modal>
  );
}

function feedState(f: any, tenantName: (id: string) => string) {
  const s = f.subscription;
  if (!f.key_set) return <Status s="pending" label="Needs a key" />;
  if (!s.enabled) return <Status s="disabled" label="Off" />;
  if (s.last_error) return <Status s="error" label="Last pull failed" />;
  return s.mode === 'auto' ? <Status s="active" label={`Applies to ${scopeText(s.tenant_ids, tenantName)}`} /> : <Status s="new" label="Held for review" />;
}

function KeyRow({ id, k, onDone }: { id: string; k: any; onDone: () => void }) {
  const [val, setVal] = useState('');
  const put = async (key: string) => {
    try { await api('/api/v1/intel/feed-keys', { method: 'PUT', body: { provider: id, key } }); toast(key ? `${k.name} saved` : `${k.name} removed`); setVal(''); onDone(); } catch (e: any) { toast(e.message, 'err'); }
  };
  return (
    <div className="flex flex-wrap items-center gap-2 py-2 border-t border-line first:border-t-0">
      <div className="min-w-[260px] flex-1">
        <div className="text-[13.5px]">{k.name} {k.set && <Status s="active" label="Saved" />}</div>
        <div className="text-[12.5px] text-ink-3">{k.help} <a className="text-sky" href={k.url} target="_blank" rel="noreferrer">Get a key</a></div>
      </div>
      <Input type="password" autoComplete="off" aria-label={k.name} placeholder={k.set ? 'Replace the saved key' : 'Paste the key'} className="w-72" value={val} onChange={(e) => setVal(e.target.value)} />
      <Button disabled={!val} onClick={() => put(val)}>Save key</Button>
      {k.set && <Button kind="quiet" onClick={() => confirm(`Remove the ${k.name}? Feeds that need it stop.`) && put('')}>Remove</Button>}
    </div>
  );
}

function CustomFeed({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const [v, setV] = useState({ name: '', url: '', threat: '', severity: 3, ttl_days: 30, interval_hours: 24 });
  return (
    <Modal open onClose={onClose} title="Add a custom feed" footer={<Button kind="primary" onClick={async () => {
      try { await api('/api/v1/intel/feeds', { method: 'POST', body: v }); toast('Feed added. Turn it on to start pulling.'); onDone(); onClose(); } catch (e: any) { toast(e.message, 'err'); }
    }}>Add feed</Button>}>
      <p className="text-[13.5px] text-ink-2">A text file on the internet with one IP address, range, domain, URL or file hash per line. Lines starting with # are skipped.</p>
      <Field label="Name"><Input value={v.name} placeholder="ISAC member blocklist" onChange={(e) => setV({ ...v, name: e.target.value })} /></Field>
      <Field label="URL"><Input value={v.url} placeholder="https://feeds.example.org/blocklist.txt" onChange={(e) => setV({ ...v, url: e.target.value })} /></Field>
      <Field label="Threat name" hint="Groups its indicators in Top threats and names the alerts. Defaults to the feed name."><Input value={v.threat} onChange={(e) => setV({ ...v, threat: e.target.value })} /></Field>
      <Field label="Severity of a match"><Select value={String(v.severity)} onChange={(x) => setV({ ...v, severity: Number(x) })} options={[['2', 'Low'], ['3', 'Medium'], ['4', 'High'], ['5', 'Critical']].map(([value, label]) => ({ value, label }))} /></Field>
    </Modal>
  );
}

function Feeds({ data, reload }: { data: any; reload: () => void }) {
  const { can, tenantName } = useSession();
  const admin = can('platform:write');
  const [edit, setEdit] = useState<any>(null);
  const [custom, setCustom] = useState(false);
  const [pulling, setPulling] = useState('');
  const pull = async (f: any) => {
    setPulling(f.id);
    try {
      const r = await api<any>(`/api/v1/intel/feeds/${f.id}/pull`, { method: 'POST' });
      r.last_error ? toast(r.last_error, 'err') : toast(`${f.name}: ${compact(r.last_count)} indicators${r.last_applied ? `, ${compact(r.last_applied)} applied` : ''}`);
      reload();
    } catch (e: any) { toast(e.message, 'err'); } finally { setPulling(''); }
  };
  return (
    <div className="flex flex-col gap-4">
      {admin && (
        <Panel title="Feed keys">
          {Object.entries(data?.keys ?? {}).map(([id, k]: [string, any]) => <KeyRow key={id} id={id} k={k} onDone={reload} />)}
        </Panel>
      )}
      <Panel title="Feeds" aside={admin && <Button onClick={() => setCustom(true)}>Add custom feed</Button>}>
        <Table rows={data?.feeds ?? []} cols={[
          { key: 'name', label: 'Feed', render: (f) => <div><span className="font-medium">{f.name}</span><div className="text-[12px] text-ink-3">{f.provider}</div></div> },
          { key: 'lists', label: 'Lists', render: (f) => <div className="max-w-[340px]">{f.lists}<div className="text-[12px] text-ink-3">{f.types.map((t: string) => TYPE_WORD[t]?.[1] ?? t).join(', ')}</div></div> },
          { key: 'state', label: 'Status', render: (f) => feedState(f, tenantName) },
          { key: 'last', label: 'Last pull', render: (f) => f.subscription.last_error
            ? <span className="text-sev-critical text-[12.5px] block max-w-[300px]">{f.subscription.last_error}</span>
            : f.pulled_at ? <span className="text-ink-2">{ago(f.pulled_at)}<span className="block text-[12px] text-ink-3">{compact(f.staged)} indicators</span></span> : <span className="text-ink-3">Never</span> },
          { key: 'every', label: 'Checks', render: (f) => <span className="text-ink-2">every {f.subscription.interval_hours}h</span> },
          { key: 'x', label: '', render: (f) => (
            <div className="flex justify-end gap-1">
              <Button kind="quiet" disabled={!f.key_set || pulling === f.id || f.pulling} onClick={() => pull(f)}>{pulling === f.id || f.pulling ? 'Pulling…' : 'Pull now'}</Button>
              {admin && <Button disabled={!f.key_set} title={f.key_set ? undefined : 'Save its key first'} onClick={() => setEdit(f)}>{f.subscription.enabled ? 'Settings' : 'Turn on'}</Button>}
              {admin && f.custom && <Button kind="quiet" onClick={async () => { if (confirm(`Remove ${f.name}? Indicators already applied stay until they expire.`)) { await api(`/api/v1/intel/feeds/${f.id}`, { method: 'DELETE' }); reload(); } }}>Remove</Button>}
            </div>
          ) },
        ]} />
      </Panel>
      {edit && <FeedSettings f={edit} onClose={() => setEdit(null)} onDone={reload} />}
      {custom && <CustomFeed onClose={() => setCustom(false)} onDone={reload} />}
    </div>
  );
}

// ---------------------------------------------------------------------------
// active indicators

function Indicators() {
  const { tenantName, isProvider } = useSession();
  const [q, setQ] = useState('');
  const { data, reload } = useApi<any>(`/api/v1/intel?limit=500${q ? '&q=' + encodeURIComponent(q) : ''}`, [q]);
  const [text, setText] = useState('');
  const [source, setSource] = useState('');
  const sources = Object.entries(data?.by_source ?? {}).sort((a: any, b: any) => b[1] - a[1]) as [string, number][];
  return (
    <div className="grid grid-cols-1 xl:grid-cols-[1fr_360px] gap-4">
      <Panel title="Active indicators" aside={<span>{compact(data?.loaded ?? 0)} matching new events</span>}>
        <div className="flex flex-wrap items-center gap-2 mb-3">
          <Input aria-label="Search indicators" placeholder="Search value, threat or source" className="w-72" value={q} onChange={(e) => setQ(e.target.value)} />
          <span className="text-[12.5px] text-ink-3">{sources.slice(0, 6).map(([s, n]) => `${s} ${compact(n)}`).join(', ')}</span>
        </div>
        <Table dense rows={data?.indicators ?? []} cols={[
          { key: 'type', label: 'Type', render: (i) => TYPE_WORD[i.type]?.[0] ?? i.type },
          { key: 'value', label: 'Indicator', render: (i) => <Mono className="break-all">{i.value}</Mono> },
          { key: 'threat', label: 'Threat', render: (i) => i.threat || <span className="text-ink-2">{i.description}</span> },
          { key: 'source', label: 'Source' },
          { key: 'tenant_id', label: 'Applies to', render: (i) => i.tenant_id ? tenantName(i.tenant_id) : 'All clients' },
          { key: 'expires_at', label: 'Expires', render: (i) => <span className="text-ink-2 whitespace-nowrap">{i.expires_at ? stamp(i.expires_at) : 'Never'}</span> },
          { key: 'x', label: '', render: (i) => <Button kind="quiet" onClick={async () => { await api(`/api/v1/intel/${i.id}`, { method: 'DELETE' }); reload(); }}>Remove</Button> },
        ]} />
        {data && data.matched > data.indicators.length && <p className="text-[12.5px] text-ink-3 mt-2">Showing the newest {data.indicators.length} of {compact(data.matched)}. Search to narrow the list.</p>}
      </Panel>
      <Panel title="Add indicators">
        <form className="flex flex-col gap-2" onSubmit={async (e) => {
          e.preventDefault();
          try { const r = await api<any>('/api/v1/intel', { method: 'POST', body: { text, source: source || 'manual', expires_days: 90 } }); toast(`Added ${r.added}${r.rejected?.length ? `, rejected ${r.rejected.length}` : ''}`); setText(''); reload(); } catch (x: any) { toast(x.message, 'err'); }
        }}>
          <Textarea rows={8} value={text} onChange={(e) => setText(e.target.value)} className="font-mono" placeholder={'One per line: IPs, CIDRs, domains, URLs or file hashes\n203.0.113.66\nbad-domain.example'} aria-label="Indicators" />
          <Input value={source} onChange={(e) => setSource(e.target.value)} placeholder="Source, e.g. CISA AIS" aria-label="Source" />
          <p className="text-[12.5px] text-ink-3">{isProvider ? 'Added here, indicators match new events for every client' : 'Indicators match new events for your organization'} and expire after 90 days.</p>
          <Button kind="primary" className="self-end">Add indicators</Button>
        </form>
      </Panel>
    </div>
  );
}

export function Intel() {
  const { isProvider, can } = useSession();
  const feedsOk = isProvider && can('intel:write');
  const [view, setView] = useState<'threats' | 'feeds' | 'indicators'>(feedsOk ? 'threats' : 'indicators');
  const { data, reload } = useApi<any>(feedsOk ? '/api/v1/intel/feeds' : null, [], 15000);
  if (!feedsOk) return <Indicators />;
  return (
    <div className="flex flex-col gap-4">
      <div><Segmented label="Threat intel view" value={view} onChange={setView} options={[{ value: 'threats', label: 'Top threats' }, { value: 'feeds', label: 'Feeds' }, { value: 'indicators', label: 'Active indicators' }]} /></div>
      {view === 'threats' && <TopThreats feeds={data?.feeds ?? []} />}
      {view === 'feeds' && <Feeds data={data} reload={reload} />}
      {view === 'indicators' && <Indicators />}
    </div>
  );
}
