import { useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { api, useApi, tenantPath } from '../lib/api';
import { useSession } from '../lib/session';
import { ago, stamp } from '../lib/format';
import { PageHead, useTenant } from '../components/Shell';
import { Panel, Loading, ErrorNote, Mono, Sev, Table, Status, Empty, Segmented, Drawer, KV, Button, Modal, Textarea, Tag, toast } from '../components/ui';

type Vuln = {
  id: string; tenant_id: string; asset_ip?: string; asset_host?: string; port?: number; proto?: string; cve?: string; check?: string;
  title: string; severity: number; cvss?: number; epss?: number; kev?: boolean; product?: string; version?: string; cpe?: string;
  evidence?: string; confidence?: string; scanner: string; status: string; note?: string; solution?: string; references?: string[];
  scan_id?: string; first_seen: string; last_seen: string; fixed_at?: string;
};
type Service = { port: number; proto: string; name: string; product?: string; version?: string; banner?: string; tls?: { version: string; not_after?: string; self_signed?: boolean; legacy?: string[] }; http?: { status: number; title?: string; server?: string } };
type Asset = { id: string; tenant_id: string; ip: string; hostname?: string; os?: string; services: Service[]; open_findings: Record<string, number>; kev?: boolean; first_seen: string; last_seen: string };
type ScanRun = {
  id: string; tenant_id: string; collector_name: string; requested?: string; started: string; finished: string; received: string; targets: string[];
  ports: number; hosts_scanned: number; hosts_up: number; services: number; findings: Record<string, number>; new_findings: number; fixed_findings: number;
  partial?: boolean; status: string; error?: string;
};

const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'];

function sourceName(v: Vuln) {
  if (v.scanner === 'logged') return v.check?.startsWith('nuclei:') ? 'Nuclei' : 'Logged scanner';
  return v.scanner === 'import' ? 'Imported' : v.scanner;
}

function FindingLabel({ v }: { v: Vuln }) {
  return (
    <div className="min-w-0">
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        {v.cve ? <Mono>{v.cve}</Mono> : null}
        {v.kev && <Status s="error" label="Known exploited" />}
        {v.confidence === 'version' && <span title="Inferred from the version the service reports. Distributions often backport fixes, so confirm against the vendor's package advisory."><Tag>Version match</Tag></span>}
      </div>
      <div className={v.cve ? 'text-[12.5px] text-ink-2' : ''}>{v.title}</div>
    </div>
  );
}

export function Vulnerabilities() {
  const tenant = useTenant();
  const { tenantName, can } = useSession();
  const [tab, setTab] = useState<'findings' | 'assets' | 'scans'>('findings');
  const [params, setParams] = useSearchParams();
  const assetFilter = (params.get('asset') ?? '').toLowerCase();
  const [status, setStatus] = useState<'open' | 'accepted' | 'fixed' | 'all'>('open');
  const [open, setOpen] = useState<Vuln | null>(null);
  const [asset, setAsset] = useState<Asset | null>(null);
  const vulns = useApi<{ vulnerabilities: Vuln[]; open_by_severity: Record<string, number> }>(tab === 'findings' ? `/api/v1/tenants/${tenant}/vulnerabilities${status === 'all' ? '' : `?status=${status}`}` : null, [tab, status]);
  const counts = useApi<{ open_by_severity: Record<string, number> }>(`/api/v1/tenants/${tenant}/vulnerabilities?status=open&limit=1`);
  const assets = useApi<{ assets: Asset[] }>(tab === 'assets' ? `/api/v1/tenants/${tenant}/assets` : null, [tab]);
  const scans = useApi<{ scans: ScanRun[] }>(tab === 'scans' ? `/api/v1/tenants/${tenant}/scans` : null, [tab], 15000);
  const all = tenant === 'all';
  const write = can('vulns:write');
  const rows = useMemo(() => [...(vulns.data?.vulnerabilities ?? [])]
    .filter((v) => {
      if (!assetFilter) return true;
      const host = (v.asset_host ?? '').toLowerCase();
      if (/^[\d.:]+$/.test(assetFilter)) return v.asset_ip === assetFilter || host === assetFilter;
      return host === assetFilter || host.split('.')[0] === assetFilter.split('.')[0];
    })
    .sort((a, b) => Number(!!b.kev) - Number(!!a.kev) || b.severity - a.severity || (b.cvss ?? 0) - (a.cvss ?? 0) || (b.epss ?? 0) - (a.epss ?? 0)), [vulns.data, assetFilter]);
  const bySev = counts.data?.open_by_severity ?? {};

  return (
    <div>
      <PageHead title="Vulnerabilities"
        sub={`Findings from Logged's network scans and imported scanners for ${tenantName(tenant)}. Known-exploited issues first.`}
        actions={<Segmented label="View" value={tab} onChange={setTab} options={[{ value: 'findings', label: 'Findings' }, { value: 'assets', label: 'Assets' }, { value: 'scans', label: 'Scans' }]} />} />
      <div className="grid grid-cols-2 md:grid-cols-5 border border-line rounded-md bg-deck divide-x divide-line mb-4">
        {SEV_ORDER.map((k) => (
          <div key={k} className="px-4 py-2.5">
            <div className="text-[12.5px] text-ink-2 flex items-center gap-1.5"><Sev s={SEV_ORDER.length - SEV_ORDER.indexOf(k)} compact /> Open {k}</div>
            <div className="text-[24px] font-semibold leading-tight tnum">{bySev[k] ?? 0}</div>
          </div>
        ))}
      </div>

      {tab === 'findings' && (
        <>
          <div className="flex flex-wrap gap-3 justify-between items-center mb-2">
            <Segmented label="Status" value={status} onChange={setStatus} options={[{ value: 'open', label: 'Open' }, { value: 'accepted', label: 'Accepted' }, { value: 'fixed', label: 'Fixed' }, { value: 'all', label: 'All' }]} />
            {assetFilter && <span className="text-[13px] text-ink-2">Showing findings for <Mono>{params.get('asset')}</Mono> <Button kind="quiet" onClick={() => { params.delete('asset'); setParams(params); }}>Show all</Button></span>}
          </div>
          <ErrorNote error={vulns.error} />
          <Loading loading={vulns.loading && !!vulns.data}>
            <Panel pad={false}>
              <div className="px-4 pt-3">
                <Table rows={rows} onRow={(v) => setOpen(v)}
                  empty={<Empty title={status === 'open' ? 'No open findings' : `No ${status === 'all' ? '' : status + ' '}findings`}>
                    Turn on scanning for a collector under <Link className="text-sky" to={tenantPath(tenant, '/sources')}>Data sources → Collectors</Link>, or import findings through the API.
                  </Empty>}
                  cols={[
                    { key: 'severity', label: 'Severity', render: (v) => <Sev s={v.severity} /> },
                    { key: 'title', label: 'Finding', render: (v) => <FindingLabel v={v} /> },
                    { key: 'asset', label: 'Asset', render: (v) => <div>{v.asset_host || <span className="text-ink-3">unnamed</span>}<div className="text-[12px] text-ink-3 font-mono">{v.asset_ip}{v.port ? `:${v.port}${v.proto === 'udp' ? '/udp' : ''}` : ''}</div></div> },
                    { key: 'source', label: 'Source', render: (v) => <span className="text-ink-2 whitespace-nowrap">{sourceName(v)}</span> },
                    { key: 'cvss', label: 'CVSS', align: 'right', render: (v) => v.cvss ? v.cvss.toFixed(1) : '–' },
                    { key: 'epss', label: 'Exploit odds', align: 'right', render: (v) => v.epss ? <span title="EPSS: probability of exploitation in the next 30 days">{Math.round(v.epss * 100)}%</span> : '–' },
                    { key: 'status', label: 'Status', render: (v) => <Status s={v.status} /> },
                    { key: 'first_seen', label: 'First seen', render: (v) => <span className="text-ink-2 whitespace-nowrap">{ago(v.first_seen)}</span> },
                    ...(all ? [{ key: 'tenant_id', label: 'Client', render: (v: Vuln) => tenantName(v.tenant_id) }] : []),
                  ]} />
              </div>
            </Panel>
          </Loading>
        </>
      )}

      {tab === 'assets' && (
        <>
          <ErrorNote error={assets.error} />
          <Loading loading={assets.loading && !!assets.data}>
            <Panel pad={false}>
              <div className="px-4 pt-3">
                <Table rows={assets.data?.assets ?? []} onRow={(a) => setAsset(a)}
                  empty={<Empty title="No scanned assets yet">Assets appear after a collector's first network scan.</Empty>}
                  cols={[
                    { key: 'ip', label: 'Host', render: (a) => <div>{a.hostname || <span className="text-ink-3">unnamed</span>}<div className="text-[12px] text-ink-3 font-mono">{a.ip}</div></div> },
                    { key: 'os', label: 'System', render: (a) => <span className="text-ink-2">{a.os || '–'}</span> },
                    { key: 'services', label: 'Open services', render: (a) => <div className="flex flex-wrap gap-1 max-w-[460px]">{a.services.slice(0, 8).map((s: Service) => <Tag key={s.proto + s.port}>{s.port}{s.proto === 'udp' ? '/udp' : ''} {s.product ? `${s.product}${s.version ? ' ' + s.version : ''}` : s.name || 'unknown'}</Tag>)}{a.services.length > 8 && <span className="text-[12px] text-ink-3">+{a.services.length - 8} more</span>}</div> },
                    { key: 'findings', label: 'Open findings', render: (a) => <SevCounts c={a.open_findings} kev={a.kev} /> },
                    { key: 'last_seen', label: 'Last scanned', render: (a) => <span className="text-ink-2 whitespace-nowrap">{ago(a.last_seen)}</span> },
                    ...(all ? [{ key: 'tenant_id', label: 'Client', render: (a: Asset) => tenantName(a.tenant_id) }] : []),
                  ]} />
              </div>
            </Panel>
          </Loading>
        </>
      )}

      {tab === 'scans' && (
        <>
          <ErrorNote error={scans.error} />
          <Loading loading={scans.loading && !!scans.data}>
            <Panel pad={false}>
              <div className="px-4 pt-3">
                <Table rows={scans.data?.scans ?? []}
                  empty={<Empty title="No scans yet">Scans run on the collector's schedule, or start one with Scan now on the collector.</Empty>}
                  cols={[
                    { key: 'status', label: 'Status', render: (r) => <Status s={r.partial && r.status === 'complete' ? 'partial' : r.status} label={r.partial && r.status === 'complete' ? 'Stopped early' : undefined} /> },
                    { key: 'collector', label: 'Collector', render: (r) => <div>{r.collector_name}<div className="text-[12px] text-ink-3">{r.requested === 'scheduled' ? 'Scheduled' : 'Started manually'}</div></div> },
                    { key: 'started', label: 'Started', render: (r) => <span className="whitespace-nowrap">{stamp(r.started)}</span> },
                    { key: 'dur', label: 'Took', align: 'right', render: (r) => took(r.started, r.finished) },
                    { key: 'scope', label: 'Scope', render: (r) => <div className="text-[12.5px] font-mono text-ink-2 max-w-[220px] truncate" title={r.targets.join(', ')}>{r.targets.join(', ')}</div> },
                    { key: 'hosts', label: 'Answered', align: 'right', render: (r) => `${r.hosts_up} of ${r.hosts_scanned}` },
                    { key: 'services', label: 'Services', align: 'right', render: (r) => r.services },
                    { key: 'new', label: 'New', align: 'right', render: (r) => r.new_findings },
                    { key: 'fixed', label: 'Fixed', align: 'right', render: (r) => r.fixed_findings },
                    { key: 'err', label: '', render: (r) => r.error ? <span className="text-[12.5px] text-sev-medium" title={r.error}>Note</span> : null },
                    ...(all ? [{ key: 'tenant_id', label: 'Client', render: (r: ScanRun) => tenantName(r.tenant_id) }] : []),
                  ]} />
              </div>
            </Panel>
          </Loading>
        </>
      )}

      <FindingDrawer v={open} onClose={() => setOpen(null)} write={write} onChanged={(nv) => { setOpen(nv); vulns.reload(); counts.reload(); }} />
      <AssetDrawer a={asset} onClose={() => setAsset(null)} />
    </div>
  );
}

function took(a: string, b: string) {
  const s = Math.max(0, (new Date(b).getTime() - new Date(a).getTime()) / 1000);
  if (s < 90) return `${Math.round(s)} s`;
  if (s < 5400) return `${Math.round(s / 60)} min`;
  return `${(s / 3600).toFixed(1)} h`;
}

function SevCounts({ c, kev }: { c: Record<string, number>; kev?: boolean }) {
  const parts = SEV_ORDER.filter((k) => c?.[k]).map((k) => (
    <span key={k} className="inline-flex items-center gap-1 whitespace-nowrap"><Sev s={SEV_ORDER.length - SEV_ORDER.indexOf(k)} compact /> {c[k]}</span>
  ));
  if (!parts.length) return <span className="text-ink-3">None</span>;
  return <div className="flex flex-wrap items-center gap-x-3 gap-y-1">{parts}{kev && <Status s="error" label="Known exploited" />}</div>;
}

function FindingDrawer({ v, onClose, write, onChanged }: { v: Vuln | null; onClose: () => void; write: boolean; onChanged: (v: Vuln) => void }) {
  const [act, setAct] = useState<'accepted' | 'fixed' | 'open' | null>(null);
  const [note, setNote] = useState('');
  if (!v) return null;
  const save = async () => {
    try {
      const r = await api<{ vulnerability: Vuln }>(`/api/v1/tenants/${v.tenant_id}/vulnerabilities/${v.id}`, { method: 'PATCH', body: { status: act, ...(note.trim() ? { note } : {}) } });
      toast(act === 'accepted' ? 'Risk accepted' : act === 'fixed' ? 'Marked fixed' : 'Reopened');
      setAct(null); setNote('');
      onChanged(r.vulnerability);
    } catch (e: any) { toast(e.message, 'err'); }
  };
  return (
    <Drawer open onClose={onClose} title={<span className="flex items-center gap-2"><Sev s={v.severity} /><span className="text-ink-2">{v.cve || (v.confidence === 'confirmed' ? 'Configuration finding' : 'Finding')}</span></span>}>
      <h2 className="text-[17px] font-semibold leading-snug">{v.title}</h2>
      <div className="flex flex-wrap gap-2 mt-2">
        <Status s={v.status} />
        {v.kev && <Status s="error" label="Known exploited" />}
        {v.confidence === 'version' && <Tag>Version match</Tag>}
        {v.confidence === 'confirmed' && <Tag>Confirmed by the scanner</Tag>}
      </div>
      <div className="mt-4 grid gap-1.5">
        <KV k="Asset">{v.asset_host ? `${v.asset_host} ` : ''}<Mono>{v.asset_ip}{v.port ? `:${v.port}${v.proto === 'udp' ? '/udp' : ''}` : ''}</Mono></KV>
        {v.product && <KV k="Software">{v.product} {v.version}</KV>}
        {v.cpe && <KV k="CPE"><Mono>{v.cpe}</Mono></KV>}
        {!!v.cvss && <KV k="CVSS">{v.cvss.toFixed(1)}</KV>}
        {!!v.epss && <KV k="Exploit odds (EPSS)">{(v.epss * 100).toFixed(1)}% in the next 30 days</KV>}
        <KV k="Source">{sourceName(v)}{v.check && v.check !== 'cve' ? <span className="text-ink-3"> ({v.check})</span> : null}</KV>
        <KV k="First seen">{stamp(v.first_seen)}</KV>
        <KV k="Last seen">{stamp(v.last_seen)}</KV>
        {v.fixed_at && <KV k="Fixed">{stamp(v.fixed_at)}</KV>}
      </div>
      {v.evidence && <><h3 className="text-[13.5px] font-semibold mt-5 mb-1">What the scanner saw</h3><p className="text-[13px] text-ink-2 font-mono break-words">{v.evidence}</p></>}
      {v.solution && <><h3 className="text-[13.5px] font-semibold mt-5 mb-1">How to fix it</h3><p className="text-[13.5px] text-ink-2">{v.solution}</p></>}
      {v.note && <><h3 className="text-[13.5px] font-semibold mt-5 mb-1">Note</h3><p className="text-[13.5px] text-ink-2">{v.note}</p></>}
      {(v.cve || v.references?.length) && (
        <><h3 className="text-[13.5px] font-semibold mt-5 mb-1">References</h3>
          <ul className="text-[13px] space-y-1">
            {v.cve && <li><a className="text-sky hover:underline" target="_blank" rel="noreferrer" href={`https://nvd.nist.gov/vuln/detail/${v.cve}`}>NVD: {v.cve}</a></li>}
            {(v.references ?? []).map((r) => <li key={r} className="truncate"><a className="text-sky hover:underline" target="_blank" rel="noreferrer" href={r}>{r}</a></li>)}
          </ul></>
      )}
      {write && (
        <div className="flex flex-wrap gap-2 mt-6">
          {v.status !== 'accepted' && <Button onClick={() => setAct('accepted')}>Accept risk</Button>}
          {v.status !== 'fixed' && <Button onClick={() => setAct('fixed')}>Mark fixed</Button>}
          {v.status !== 'open' && <Button onClick={() => setAct('open')}>Reopen</Button>}
        </div>
      )}
      {act && (
        <Modal open onClose={() => setAct(null)} title={act === 'accepted' ? 'Accept this risk' : act === 'fixed' ? 'Mark as fixed' : 'Reopen finding'}
          footer={<Button kind="primary" onClick={save}>{act === 'accepted' ? 'Accept risk' : act === 'fixed' ? 'Mark fixed' : 'Reopen'}</Button>}>
          <p className="text-[13px] text-ink-2">
            {act === 'accepted' ? 'Accepted findings stay out of the open list even when scans keep seeing them. Record why, for the next review.'
              : act === 'fixed' ? 'The next scan reopens it if the issue is still there.' : 'The finding goes back to the open list.'}
          </p>
          <Textarea rows={3} value={note} onChange={(e) => setNote(e.target.value)} placeholder={act === 'accepted' ? 'Why is this acceptable, and until when?' : 'Optional note'} aria-label="Note" />
        </Modal>
      )}
    </Drawer>
  );
}

function AssetDrawer({ a, onClose }: { a: Asset | null; onClose: () => void }) {
  if (!a) return null;
  return (
    <Drawer open onClose={onClose} title={<span>{a.hostname || a.ip}</span>}>
      <div className="grid gap-1.5">
        <KV k="Address"><Mono>{a.ip}</Mono></KV>
        {a.os && <KV k="System">{a.os}</KV>}
        <KV k="Open findings"><SevCounts c={a.open_findings} kev={a.kev} /></KV>
        <KV k="First seen">{stamp(a.first_seen)}</KV>
        <KV k="Last scanned">{stamp(a.last_seen)}</KV>
      </div>
      <h3 className="text-[13.5px] font-semibold mt-5 mb-2">Services</h3>
      <Table dense rows={a.services} cols={[
        { key: 'port', label: 'Port', render: (s) => <Mono>{s.port}{s.proto === 'udp' ? '/udp' : ''}</Mono> },
        { key: 'name', label: 'Service', render: (s) => s.name || '–' },
        { key: 'product', label: 'Software', render: (s) => s.product ? `${s.product}${s.version ? ' ' + s.version : ''}` : <span className="text-ink-3">not identified</span> },
        { key: 'detail', label: 'Detail', render: (s) => <span className="text-[12.5px] text-ink-2">{s.tls ? `${s.tls.version}${s.tls.self_signed ? ', self-signed' : ''}${s.tls.legacy?.length ? ', also ' + s.tls.legacy.join('/') : ''}` : s.http?.title || (s.banner ? <span className="font-mono">{s.banner.slice(0, 60)}</span> : '')}</span> },
      ]} />
    </Drawer>
  );
}
