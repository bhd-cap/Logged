import { useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { api, useApi, KILL_CHAIN, type Event } from '../lib/api';
import { tacticLabel } from '../lib/api';
import { useSession } from '../lib/session';
import { SEV_NAME } from '../lib/format';
import { PageHead, useTenant } from '../components/Shell';
import { Panel, Sev, Status, Loading, ErrorNote, Button, Input, Segmented, Drawer, Textarea, toast, Mono, Select } from '../components/ui';
import { EventRow } from './Search';
import { RuleBuilder, emptyDraft, draftFromParams, type Draft } from '../components/rulebuilder';
import { AllowlistPanel } from '../components/allowlist';

interface Rule {
  id: string; tenant_id: string; name: string; description?: string; type: string; severity: number; enabled: boolean; built_in: boolean;
  tactics?: string[]; techniques?: string[]; source: string; disabled_tenants?: string[]; updated_at: string;
}

const TEMPLATE = `id: custom-example-001
name: Admin tool from a temp folder
title: "Admin tool run from temp on {{host}}"
description: A remote-admin or credential tool executed from a user-writable path.
severity: high
tactics: [execution, credential-access]
techniques: [T1059, T1003]
logsource: {category: endpoint}
detection:
  tool:
    process|endswith: [psexec.exe, procdump.exe, rclone.exe, anydesk.exe]
  temp:
    process|contains: ['\\\\temp\\\\', '\\\\appdata\\\\local\\\\']
  condition: tool and temp
entities: [host, user]
dedup: 2h
`;

function RuleEditor({ rule, start, onClose, onSaved }: { rule: Rule | null; start?: Draft | null; onClose: () => void; onSaved: () => void }) {
  const tenant = useTenant();
  const { can, me } = useSession();
  const [mode, setMode] = useState<'builder' | 'yaml'>(rule ? 'yaml' : 'builder');
  const [src, setSrc] = useState(rule?.source ?? TEMPLATE);
  const [problems, setProblems] = useState<string[]>([]);
  const [scope, setScope] = useState(rule?.tenant_id ?? '');
  const [check, setCheck] = useState<any>(null);
  const [bt, setBt] = useState<{ matches: number; events: Event[]; query: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const write = can('rules:write');
  const initial = useMemo(() => start ?? emptyDraft(tenant !== 'all' ? tenant : ''), [start, tenant]);
  const tenants = (me?.tenants ?? []).map((t) => ({ id: t.ID, name: t.Name }));
  const validate = async () => setCheck(await api('/api/v1/rules/validate', { method: 'POST', body: { source: src } }));
  const backtest = async () => {
    setBusy(true);
    try {
      const t = scope || (tenant === 'all' ? 'all' : tenant);
      setBt(await api(`/api/v1/tenants/${t}/rules/${rule?.id ?? 'draft'}/backtest?range=7d&limit=25`, { method: 'POST', body: { source: src } }));
    } catch (e: any) { toast(e.message, 'err'); } finally { setBusy(false); }
  };
  const save = async () => {
    if (mode === 'builder' && problems.length) { toast(problems[0], 'err'); return; }
    try {
      if (rule) await api(`/api/v1/rules/${rule.id}`, { method: 'PUT', body: { source: src } });
      else await api('/api/v1/rules', { method: 'POST', body: { source: src, ...(scope ? { tenant_id: scope } : {}) } });
      toast(rule ? 'Rule saved' : 'Rule created');
      onSaved();
      onClose();
    } catch (e: any) { toast(e.message, 'err'); }
  };
  return (
    <Drawer open onClose={onClose} width={900} title={<div><h2 className="text-[18px] font-semibold">{rule ? rule.name : 'New detection rule'}</h2>
      <p className="text-[13px] text-ink-2">YAML with a Sigma-compatible detection block. Types: match, threshold, sequence, scheduled.{rule?.built_in ? ' Saving a built-in rule makes it a custom copy.' : ''}</p></div>}>
      <div className="flex flex-col gap-3">
        {!rule && (
          <div className="flex items-center gap-3">
            <Segmented label="Editor" value={mode} onChange={setMode} options={[{ value: 'builder', label: 'Builder' }, { value: 'yaml', label: 'YAML' }]} />
            <span className="text-[12.5px] text-ink-3">{mode === 'builder' ? 'The builder writes the YAML; switch to YAML to see or fine-tune it.' : 'Changes here aren\'t copied back into the builder.'}</span>
          </div>
        )}
        {mode === 'builder' && !rule ? (
          <>
            <RuleBuilder initial={initial} tenants={tenants} onYAML={(y, p, d) => { setSrc(y); setProblems(p); setScope(d.tenant); setCheck(null); }} />
            <details className="rounded border border-line">
              <summary className="cursor-pointer px-3 py-2 text-[13px] text-ink-2">Generated YAML</summary>
              <pre className="px-3 pb-3 font-mono text-[12px] leading-[1.55] whitespace-pre-wrap text-ink-2">{src}</pre>
            </details>
            {!!problems.length && <ul className="text-[13px] text-sev-medium list-disc pl-5">{problems.map((p) => <li key={p}>{p}</li>)}</ul>}
          </>
        ) : (
          <Textarea value={src} onChange={(e) => { setSrc(e.target.value); setCheck(null); }} rows={22} spellCheck={false} readOnly={!write} className="font-mono text-[12.5px] leading-[1.55]" aria-label="Rule YAML" />
        )}
        <div className="flex flex-wrap gap-2">
          <Button onClick={validate}>Validate</Button>
          <Button onClick={backtest} disabled={busy || !can('events:read')}>{busy ? 'Running' : `Test against last 7 days${scope ? '' : tenant === 'all' ? ', all clients' : ''}`}</Button>
          {write && <Button kind="primary" className="ml-auto" onClick={save}>{rule ? 'Save rule' : 'Create rule'}</Button>}
        </div>
        {check && (check.valid
          ? <p className="text-[13px] text-good">Valid {check.type} rule, severity {SEV_NAME[check.severity]?.toLowerCase()}{check.tactics?.length ? `, ${check.tactics.map(tacticLabel).join(', ')}` : ''}. {check.query && <span className="text-ink-2">Compiles to <Mono>{check.query}</Mono></span>}</p>
          : <p role="alert" className="text-[13px] text-sev-critical font-mono">{check.error}</p>)}
        {bt && (
          <div>
            <p className="text-[13px] text-ink-2 mb-1"><span className="text-ink font-semibold tnum">{bt.matches}</span> matching events in the last 7 days. Thresholds and sequences are evaluated on live data.</p>
            <div className="border border-line rounded">{bt.events.map((e) => <EventRow key={e.id} e={e} tenant={e.tenant_id} />)}</div>
          </div>
        )}
      </div>
    </Drawer>
  );
}

export default function Detections() {
  const { can, isProvider, tenantName } = useSession();
  const tenant = useTenant();
  const [params, setParams] = useSearchParams();
  const { data, error, loading, reload } = useApi<{ rules: Rule[] }>('/api/v1/rules');
  const [q, setQ] = useState('');
  const [view, setView] = useState<'rules' | 'coverage' | 'allowlist'>(params.get('view') === 'allowlist' ? 'allowlist' : 'rules');
  const [kind, setKind] = useState('all');
  const start = useMemo(() => draftFromParams(params), [params]);
  const [edit, setEdit] = useState<Rule | null | 'new'>(start ? 'new' : null);
  const rules = useMemo(() => (data?.rules ?? []).filter((r) =>
    (kind === 'all' || (kind === 'custom' ? !r.built_in : kind === 'off' ? !r.enabled : r.type === kind)) &&
    (r.name + ' ' + r.id + ' ' + (r.tactics ?? []).join(' ') + ' ' + (r.techniques ?? []).join(' ')).toLowerCase().includes(q.toLowerCase())), [data, q, kind]);
  const toggle = async (r: Rule, body: any, msg: string) => {
    try { await api(`/api/v1/rules/${r.id}`, { method: 'PATCH', body }); toast(msg); reload(); } catch (e: any) { toast(e.message, 'err'); }
  };
  const coverage = useMemo(() => KILL_CHAIN.map((t) => {
    const rs = (data?.rules ?? []).filter((r) => r.enabled && r.tactics?.includes(t));
    return { tactic: t, rules: rs, techniques: [...new Set(rs.flatMap((r) => r.techniques ?? []))].sort() };
  }), [data]);
  const write = can('rules:write');

  return (
    <div>
      <PageHead title="Detections" sub="Correlation rules, network analytics and vendor alert handling that run on every event."
        actions={<>
          <Segmented label="View" value={view} onChange={setView} options={[{ value: 'rules', label: 'Rules' }, { value: 'coverage', label: 'ATT&CK coverage' }, { value: 'allowlist', label: 'Allowlist' }]} />
          {write && view !== 'allowlist' && <Button kind="primary" onClick={() => setEdit('new')}>New rule</Button>}
        </>} />
      <ErrorNote error={error} />
      <Loading loading={loading && !!data}>
        {view === 'allowlist' ? <AllowlistPanel tenant={tenant} /> : view === 'coverage' ? (
          <div className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-7 gap-2">
            {coverage.map((c, i) => (
              <Panel key={c.tactic} title={<span><span className="text-ink-3 tnum mr-1.5">{i + 1}</span>{tacticLabel(c.tactic)}</span>}>
                <div className="text-[22px] font-semibold">{c.rules.length}<span className="text-[13px] text-ink-2 font-normal ml-1">rules</span></div>
                <div className="flex flex-wrap gap-1 mt-2">{c.techniques.map((t) => <a key={t} href={`https://attack.mitre.org/techniques/${t.replace('.', '/')}/`} target="_blank" rel="noreferrer" className="text-[11.5px] rounded bg-console px-1.5 py-[1px] text-ink-2 hover:text-sky">{t}</a>)}</div>
                {!c.rules.length && <p className="text-[12.5px] text-sev-medium mt-1">No coverage yet</p>}
              </Panel>
            ))}
          </div>
        ) : (
          <Panel pad={false}>
            <div className="flex flex-wrap gap-2 items-center px-4 py-3 border-b border-line">
              <Input placeholder="Find a rule, tactic or technique" value={q} onChange={(e) => setQ(e.target.value)} className="w-72" aria-label="Find rules" />
              <Select label="Type" value={kind} onChange={setKind} options={[{ value: 'all', label: 'All types' }, { value: 'match', label: 'Match' }, { value: 'threshold', label: 'Threshold' },
                { value: 'sequence', label: 'Sequence' }, { value: 'scheduled', label: 'Scheduled' }, { value: 'custom', label: 'Custom only' }, { value: 'off', label: 'Disabled' }]} />
              <span className="text-[13px] text-ink-2 ml-auto">{rules.length} of {data?.rules.length ?? 0} rules, plus built-in beaconing, exfiltration, impossible-travel, threat-intel and vendor-alert analytics</span>
            </div>
            <table className="w-full text-[13px]">
              <thead><tr className="text-left text-ink-2 border-b border-line">
                <th className="font-medium px-4 py-2">Rule</th><th className="font-medium px-3 py-2">Severity</th><th className="font-medium px-3 py-2">Type</th>
                <th className="font-medium px-3 py-2">ATT&amp;CK</th><th className="font-medium px-3 py-2">State</th><th className="px-3 py-2" />
              </tr></thead>
              <tbody>
                {rules.map((r) => {
                  const offHere = tenant !== 'all' && r.disabled_tenants?.includes(tenant);
                  return (
                    <tr key={r.id} className="border-b border-line/60 last:border-0 hover:bg-console/40">
                      <td className="px-4 py-2">
                        <button className="text-left hover:text-sky" onClick={() => isProvider && setEdit(r)} disabled={!isProvider}>{r.name}</button>
                        <div className="text-[12px] text-ink-3"><Mono className="text-ink-3">{r.id}</Mono>{!r.built_in && ', custom'}{r.tenant_id && `, ${tenantName(r.tenant_id)} only`}</div>
                      </td>
                      <td className="px-3 py-2"><Sev s={r.severity} /></td>
                      <td className="px-3 py-2 text-ink-2 capitalize">{r.type}</td>
                      <td className="px-3 py-2 text-ink-2 max-w-[280px]">{(r.tactics ?? []).map(tacticLabel).join(', ')}<div className="text-[12px] text-ink-3">{(r.techniques ?? []).join(' ')}</div></td>
                      <td className="px-3 py-2">{r.enabled ? (offHere ? <Status s="disabled" label={`Off for ${tenantName(tenant)}`} /> : <Status s="enabled" label="On" />) : <Status s="disabled" label="Off" />}</td>
                      <td className="px-3 py-2 text-right whitespace-nowrap">
                        {write && (
                          <>
                            {tenant !== 'all' && r.enabled && (offHere
                              ? <Button kind="quiet" onClick={() => toggle(r, { enable_for: tenant }, `Enabled for ${tenantName(tenant)}`)}>Turn on for client</Button>
                              : <Button kind="quiet" onClick={() => toggle(r, { disable_for: tenant }, `Disabled for ${tenantName(tenant)}`)}>Turn off for client</Button>)}
                            <Button kind="quiet" onClick={() => toggle(r, { enabled: !r.enabled }, r.enabled ? 'Rule turned off' : 'Rule turned on')}>{r.enabled ? 'Turn off' : 'Turn on'}</Button>
                          </>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </Panel>
        )}
      </Loading>
      {edit && <RuleEditor rule={edit === 'new' ? null : edit} start={edit === 'new' ? start : null}
        onClose={() => { setEdit(null); if (start) setParams({}, { replace: true }); }} onSaved={reload} />}
    </div>
  );
}
