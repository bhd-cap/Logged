import { useEffect, useMemo, useState } from 'react';
import { Plus, X } from 'lucide-react';
import { KILL_CHAIN, tacticLabel } from '../lib/api';
import { Button, Field, Input, Select, Textarea, cx } from './ui';

/*
 * The rule builder: analysts describe what they're looking for (fields,
 * comparisons, exceptions, how many and how often) and it writes the YAML
 * rule. The YAML stays the source of truth: it's what's validated, tested
 * and saved, and it can be edited by hand afterwards.
 */

type FieldType = 'text' | 'ip' | 'num' | 'enum';
interface FieldDef { key: string; label: string; type: FieldType; group: string; hint?: string; options?: string[]; op?: Op }

export const RULE_FIELDS: FieldDef[] = [
  // threat
  { key: 'attrs.intel_threat', label: 'Threat-intel threat', type: 'text', group: 'Threat', op: 'contains', hint: 'The threat an indicator belongs to (Cobalt Strike, Emotet, phishing). Set when an address, domain, URL or hash is on a threat-intel list.' },
  { key: 'attrs.intel_source', label: 'Threat-intel source', type: 'text', group: 'Threat', hint: 'The list or feed that matched.' },
  { key: 'attrs.intel_type', label: 'Threat-intel match type', type: 'enum', group: 'Threat', options: ['ip', 'cidr', 'domain', 'url', 'hash'] },
  { key: 'attrs.intel_severity', label: 'Threat-intel severity (1–5)', type: 'num', group: 'Threat' },
  { key: 'attrs.cve', label: 'CVE', type: 'text', group: 'Threat', op: 'contains', hint: 'CVE ids named by an IPS signature or EDR detection, e.g. CVE-2021-44228.' },
  { key: 'signature', label: 'Signature or detection name', type: 'text', group: 'Threat', op: 'contains' },
  { key: 'signature_id', label: 'Signature ID', type: 'text', group: 'Threat' },
  { key: 'severity', label: 'Vendor severity (1–5)', type: 'num', group: 'Threat' },
  // network
  { key: 'src_ip', label: 'Source IP', type: 'ip', group: 'Network' },
  { key: 'dst_ip', label: 'Destination IP', type: 'ip', group: 'Network' },
  { key: 'dst_port', label: 'Destination port', type: 'num', group: 'Network' },
  { key: 'src_port', label: 'Source port', type: 'num', group: 'Network' },
  { key: 'protocol', label: 'Protocol', type: 'enum', group: 'Network', options: ['tcp', 'udp', 'icmp'] },
  { key: 'app', label: 'Application', type: 'text', group: 'Network' },
  { key: 'direction', label: 'Direction', type: 'enum', group: 'Network', options: ['outbound', 'inbound', 'internal', 'external'] },
  { key: 'action', label: 'Firewall action', type: 'enum', group: 'Network', options: ['allow', 'deny', 'block', 'drop', 'alert'] },
  { key: 'bytes_out', label: 'Bytes sent', type: 'num', group: 'Network' },
  { key: 'bytes_in', label: 'Bytes received', type: 'num', group: 'Network' },
  { key: 'src_country', label: 'Source country (ISO code)', type: 'text', group: 'Network' },
  { key: 'dst_country', label: 'Destination country (ISO code)', type: 'text', group: 'Network' },
  { key: 'domain', label: 'Domain', type: 'text', group: 'Network', op: 'endswith' },
  { key: 'url', label: 'URL', type: 'text', group: 'Network', op: 'contains' },
  // identity
  { key: 'user', label: 'User', type: 'text', group: 'Identity' },
  { key: 'target_user', label: 'Target user', type: 'text', group: 'Identity' },
  { key: 'outcome', label: 'Outcome', type: 'enum', group: 'Identity', options: ['success', 'failure'] },
  { key: 'user_domain', label: 'User domain', type: 'text', group: 'Identity' },
  // endpoint
  { key: 'host', label: 'Host', type: 'text', group: 'Endpoint' },
  { key: 'process', label: 'Process', type: 'text', group: 'Endpoint', op: 'endswith' },
  { key: 'command_line', label: 'Command line', type: 'text', group: 'Endpoint', op: 'contains' },
  { key: 'file_path', label: 'File path', type: 'text', group: 'Endpoint', op: 'contains' },
  { key: 'file_hash', label: 'File hash', type: 'text', group: 'Endpoint' },
  // source
  { key: 'source_type', label: 'Log source', type: 'text', group: 'Log source', hint: 'checkpoint, fortinet, windows, entra, sentinelone…' },
  { key: 'vendor', label: 'Vendor', type: 'text', group: 'Log source' },
  { key: 'rule_name', label: 'Vendor rule or policy', type: 'text', group: 'Log source', op: 'contains' },
  { key: 'message', label: 'Message', type: 'text', group: 'Log source', op: 'contains' },
];
const FIELD = new Map(RULE_FIELDS.map((f) => [f.key, f]));
export const fieldDef = (k: string): FieldDef => FIELD.get(k) ?? { key: k, label: k, type: 'text', group: 'Other' };

type Op = 'eq' | 'contains' | 'containsall' | 'startswith' | 'endswith' | 're' | 'cidr' | 'gt' | 'gte' | 'lt' | 'lte' | 'exists' | 'missing';
const OPS: Record<Op, { label: string; types: FieldType[]; noValue?: boolean; single?: boolean }> = {
  eq: { label: 'is', types: ['text', 'ip', 'num', 'enum'] },
  contains: { label: 'contains', types: ['text'] },
  containsall: { label: 'contains all of', types: ['text'] },
  startswith: { label: 'starts with', types: ['text'] },
  endswith: { label: 'ends with', types: ['text'] },
  re: { label: 'matches regex', types: ['text'], single: true },
  cidr: { label: 'is in network', types: ['ip'] },
  gt: { label: 'is greater than', types: ['num'], single: true },
  gte: { label: 'is at least', types: ['num'], single: true },
  lt: { label: 'is less than', types: ['num'], single: true },
  lte: { label: 'is at most', types: ['num'], single: true },
  exists: { label: 'has any value', types: ['text', 'ip', 'num', 'enum'], noValue: true },
  missing: { label: 'is empty', types: ['text', 'ip', 'num', 'enum'], noValue: true },
};

export interface Cond { field: string; op: Op; values: string; not?: boolean }
export interface Draft {
  name: string; description: string; severity: string; category: string; tenant: string;
  tactics: string[]; techniques: string;
  match: 'all' | 'any'; conds: Cond[]; except: Cond[];
  mode: 'each' | 'count'; count: number; window: string; groupBy: string[]; distinct: string;
  entities: string[]; dedup: string; title: string;
  seed: string; // keeps the rule id stable while the draft changes
}

export const emptyDraft = (tenant = ''): Draft => ({
  name: '', description: '', severity: 'high', category: '', tenant, tactics: [], techniques: '',
  match: 'all', conds: [{ field: 'src_ip', op: 'eq', values: '' }], except: [],
  mode: 'each', count: 10, window: '10m', groupBy: [], distinct: '', entities: [], dedup: '2h', title: '',
  seed: Math.random().toString(36).slice(2, 6),
});

const CATEGORIES = ['', 'network', 'ids', 'authentication', 'iam', 'endpoint', 'dns', 'web', 'email', 'alert', 'vpn', 'cloud', 'audit', 'system'];
const CATEGORY_LABEL: Record<string, string> = { '': 'Any kind of event', network: 'Network and firewall', ids: 'IPS / IDS', authentication: 'Sign-ins', iam: 'Account and group changes',
  endpoint: 'Endpoint (process, file)', dns: 'DNS', web: 'Web proxy', email: 'Email', alert: 'Security tool alerts (EDR/XDR)', vpn: 'VPN', cloud: 'Cloud', audit: 'Admin actions', system: 'System' };
const ENTITY_FIELDS = ['src_ip', 'dst_ip', 'user', 'target_user', 'host', 'domain', 'file_hash', 'url'];

/** Templates for common asks; each fills the builder. */
export const TEMPLATES: { name: string; note: string; draft: Partial<Draft> }[] = [
  { name: 'Allowed connection to a known threat', note: 'Any traffic the firewall allowed to an address or domain on a threat-intel list.',
    draft: { name: 'Allowed connection to threat infrastructure', severity: 'high', category: 'network', tactics: ['command-and-control'], techniques: 'T1071',
      conds: [{ field: 'attrs.intel_threat', op: 'exists', values: '' }, { field: 'action', op: 'eq', values: 'allow' }], entities: ['src_ip', 'dst_ip', 'host'] } },
  { name: 'Exploit attempt for a CVE', note: 'IPS or EDR signatures that name a specific CVE.',
    draft: { name: 'Exploit attempt: CVE-2021-44228', severity: 'critical', category: 'ids', tactics: ['initial-access'], techniques: 'T1190',
      conds: [{ field: 'attrs.cve', op: 'contains', values: 'CVE-2021-44228' }], except: [{ field: 'action', op: 'eq', values: 'block, drop' }], entities: ['src_ip', 'dst_ip'] } },
  { name: 'Brute force from one source', note: 'Many failed sign-ins from one address in a short time.',
    draft: { name: 'Brute force from one source', severity: 'medium', category: 'authentication', tactics: ['credential-access'], techniques: 'T1110',
      conds: [{ field: 'outcome', op: 'eq', values: 'failure' }], mode: 'count', count: 20, window: '10m', groupBy: ['src_ip'], entities: ['src_ip'] } },
  { name: 'Password spray', note: 'One source failing against many different accounts.',
    draft: { name: 'Password spray', severity: 'high', category: 'authentication', tactics: ['credential-access'], techniques: 'T1110.003',
      conds: [{ field: 'outcome', op: 'eq', values: 'failure' }], mode: 'count', count: 10, window: '15m', groupBy: ['src_ip'], distinct: 'user', entities: ['src_ip'] } },
  { name: 'Sign-in from a country', note: 'Successful sign-ins from countries the client doesn\'t work in.',
    draft: { name: 'Sign-in from an unexpected country', severity: 'medium', category: 'authentication', tactics: ['initial-access'], techniques: 'T1078',
      conds: [{ field: 'outcome', op: 'eq', values: 'success' }, { field: 'src_country', op: 'eq', values: 'RU, CN, KP, IR' }], entities: ['user', 'src_ip'] } },
  { name: 'Traffic to or from an address or network', note: 'Watch a specific address or range.',
    draft: { name: 'Traffic with a watched network', severity: 'medium', category: 'network', match: 'any', tactics: ['command-and-control'],
      conds: [{ field: 'dst_ip', op: 'cidr', values: '203.0.113.0/24' }, { field: 'src_ip', op: 'cidr', values: '203.0.113.0/24' }], entities: ['src_ip', 'dst_ip', 'host'] } },
  { name: 'Large upload', note: 'A single outbound connection sending a lot of data.',
    draft: { name: 'Large upload to the internet', severity: 'medium', category: 'network', tactics: ['exfiltration'], techniques: 'T1048',
      conds: [{ field: 'direction', op: 'eq', values: 'outbound' }, { field: 'bytes_out', op: 'gte', values: '500000000' }], entities: ['src_ip', 'dst_ip', 'host'] } },
  { name: 'Suspicious command line', note: 'Process command lines that contain attacker tooling.',
    draft: { name: 'Shadow copy deletion', severity: 'critical', category: 'endpoint', tactics: ['impact'], techniques: 'T1490',
      conds: [{ field: 'command_line', op: 'containsall', values: 'vssadmin, delete, shadows' }], entities: ['host', 'user'] } },
];

const split = (s: string) => s.split(/[\n,]/).map((v) => v.trim()).filter(Boolean);
const q = (s: string) => JSON.stringify(s); // a JSON string is a valid YAML scalar
const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 40) || 'rule';

function condYAML(c: Cond): [string, string] | null {
  const f = fieldDef(c.field);
  const vals = split(c.values);
  const num = f.type === 'num';
  const scalar = (v: string) => (num && /^-?\d+(\.\d+)?$/.test(v) ? v : q(v));
  const list = (vs: string[]) => (vs.length === 1 ? scalar(vs[0]) : `[${vs.map(scalar).join(', ')}]`);
  switch (c.op) {
    case 'exists': return [`${c.field}|exists`, 'true'];
    case 'missing': return [`${c.field}|exists`, 'false'];
  }
  if (!vals.length) return null;
  switch (c.op) {
    case 'eq': return [c.field, list(vals)];
    case 'containsall': return [`${c.field}|contains|all`, `[${vals.map(q).join(', ')}]`];
    case 're': return [`${c.field}|re`, q(c.values.trim())];
    case 'gt': case 'gte': case 'lt': case 'lte': return [`${c.field}|${c.op}`, vals[0]];
    default: return [`${c.field}|${c.op}`, list(vals)];
  }
}

/** Problems that would make the rule useless, in plain words. */
export function draftProblems(d: Draft): string[] {
  const p: string[] = [];
  if (!d.name.trim()) p.push('Give the rule a name.');
  const usable = d.conds.filter((c) => condYAML(c));
  if (!usable.length) p.push('Add at least one condition with a value.');
  for (const c of [...d.conds, ...d.except]) {
    const f = fieldDef(c.field);
    if (OPS[c.op].noValue) continue;
    const vals = split(c.values);
    if (!vals.length) continue;
    if (f.type === 'num' && vals.some((v) => !/^-?\d+(\.\d+)?$/.test(v))) p.push(`${f.label} needs a number.`);
    if (c.op === 'cidr' && vals.some((v) => !/^[0-9a-f.:]+\/\d{1,3}$/i.test(v))) p.push(`${f.label}: write networks as 10.0.0.0/8.`);
    if (c.op === 're') { try { new RegExp(c.values.trim()); } catch { p.push(`${f.label}: the regular expression doesn't parse.`); } }
  }
  if (d.mode === 'count' && (!(d.count >= 2) || !/^\d+[smhd]$/.test(d.window))) p.push('For counting, give a number of 2 or more and a window like 10m or 1h.');
  if (d.techniques && split(d.techniques).some((t) => !/^T\d{4}(\.\d{3})?$/i.test(t))) p.push('ATT&CK techniques look like T1110 or T1110.003.');
  return p;
}

/** Writes the YAML rule for a draft. */
export function draftYAML(d: Draft): string {
  const sels: string[] = [];
  const terms: string[] = [];
  d.conds.forEach((c) => {
    const kv = condYAML(c);
    if (!kv) return;
    const n = `match_${sels.length + 1}`;
    sels.push(`  ${n}:\n    ${kv[0]}: ${kv[1]}`);
    terms.push(c.not ? `not ${n}` : n);
  });
  const filters: string[] = [];
  d.except.forEach((c) => {
    const kv = condYAML(c);
    if (!kv) return;
    const n = `filter_${filters.length + 1}`;
    filters.push(`  ${n}:\n    ${kv[0]}: ${kv[1]}`);
  });
  let cond = terms.join(d.match === 'all' ? ' and ' : ' or ');
  if (filters.length) cond = `${terms.length > 1 && d.match === 'any' ? `(${cond})` : cond} and not ${filters.length > 1 ? '1 of filter_*' : 'filter_1'}`;
  const used = [...new Set(d.conds.map((c) => c.field))];
  const entities = d.entities.length ? d.entities : [...new Set([...d.groupBy, ...used.filter((f) => ENTITY_FIELDS.includes(f))])].slice(0, 4);
  const title = d.title.trim() || autoTitle(d, entities);
  const lines = [
    `id: custom-${slug(d.name)}-${d.seed}`,
    `name: ${q(d.name.trim())}`,
    `title: ${q(title)}`,
  ];
  if (d.description.trim()) lines.push(`description: ${q(d.description.trim())}`);
  lines.push(`severity: ${d.severity}`);
  if (d.mode === 'count') lines.push('type: threshold');
  if (d.tactics.length) lines.push(`tactics: [${d.tactics.join(', ')}]`);
  const tech = split(d.techniques).map((t) => t.toUpperCase());
  if (tech.length) lines.push(`techniques: [${tech.join(', ')}]`);
  if (d.category) lines.push(`logsource: {category: ${d.category}}`);
  lines.push('detection:', ...sels, ...filters, `  condition: ${cond || 'match_1'}`);
  if (d.mode === 'count') {
    const parts = [`group_by: [${d.groupBy.join(', ')}]`, `count: ${d.count}`, `window: ${d.window}`];
    if (d.distinct) parts.splice(1, 0, `distinct: ${d.distinct}`);
    lines.push(`threshold: {${parts.join(', ')}}`);
  }
  if (entities.length) lines.push(`entities: [${entities.join(', ')}]`);
  if (d.dedup) lines.push(`dedup: ${d.dedup}`);
  lines.push('author: rule builder');
  return lines.join('\n') + '\n';
}

function autoTitle(d: Draft, entities: string[]) {
  const shown = entities.slice(0, 2).map((e) => `{{${e}}}`);
  const base = d.name.trim() || 'Detection';
  if (d.mode === 'count') return `${base}: {{count}} events${shown.length ? ` from ${shown.join(' / ')}` : ''}`;
  return shown.length ? `${base}: ${shown.join(' → ')}` : base;
}

function CondRow({ c, onChange, onRemove, allowNot }: { c: Cond; onChange: (c: Cond) => void; onRemove: () => void; allowNot?: boolean }) {
  const f = fieldDef(c.field);
  const ops = (Object.keys(OPS) as Op[]).filter((o) => OPS[o].types.includes(f.type));
  const groups = [...new Set(RULE_FIELDS.map((x) => x.group))];
  const custom = !FIELD.has(c.field);
  return (
    <div className="flex flex-wrap items-start gap-2 py-1.5">
      {allowNot && (
        <select aria-label="Include or exclude" value={c.not ? 'not' : ''} onChange={(e) => onChange({ ...c, not: e.target.value === 'not' })}
          className="h-8 rounded border border-line bg-console px-2 text-[13px] outline-none focus:border-sky">
          <option value="">Where</option><option value="not">Where not</option>
        </select>
      )}
      <select aria-label="Field" value={custom ? '__custom' : c.field}
        onChange={(e) => {
          const k = e.target.value === '__custom' ? 'attrs.' : e.target.value;
          const nf = fieldDef(k);
          onChange({ ...c, field: k, op: nf.op ?? (OPS[c.op].types.includes(nf.type) ? c.op : 'eq') });
        }}
        className="h-8 w-[220px] rounded border border-line bg-console px-2 text-[13px] outline-none focus:border-sky">
        {groups.map((g) => (
          <optgroup key={g} label={g}>{RULE_FIELDS.filter((x) => x.group === g).map((x) => <option key={x.key} value={x.key}>{x.label}</option>)}</optgroup>
        ))}
        <option value="__custom">Other field…</option>
      </select>
      {custom && <Input aria-label="Field name" className="w-[180px] font-mono text-[12.5px]" value={c.field} onChange={(e) => onChange({ ...c, field: e.target.value.trim() })} placeholder="attrs.result_code" />}
      <select aria-label="Comparison" value={c.op} onChange={(e) => onChange({ ...c, op: e.target.value as Op })}
        className="h-8 rounded border border-line bg-console px-2 text-[13px] outline-none focus:border-sky">
        {ops.map((o) => <option key={o} value={o}>{OPS[o].label}</option>)}
      </select>
      {!OPS[c.op].noValue && (f.type === 'enum' && c.op === 'eq' ? (
        <div className="flex flex-wrap gap-1 items-center min-h-8">
          {f.options!.map((o) => {
            const on = split(c.values).includes(o);
            return (
              <button type="button" key={o} aria-pressed={on} onClick={() => onChange({ ...c, values: (on ? split(c.values).filter((v) => v !== o) : [...split(c.values), o]).join(', ') })}
                className={cx('h-7 rounded border px-2 text-[12.5px]', on ? 'border-sky text-ink bg-console-2' : 'border-line text-ink-2 hover:text-ink')}>{o}</button>
            );
          })}
        </div>
      ) : (
        <Input aria-label="Values" className="flex-1 min-w-[200px] font-mono text-[12.5px]" value={c.values} onChange={(e) => onChange({ ...c, values: e.target.value })}
          placeholder={OPS[c.op].single ? (f.type === 'num' ? '1024' : '^svc[-_]') : c.op === 'cidr' ? '10.0.0.0/8, 192.168.0.0/16' : 'One or more values, comma-separated'} />
      ))}
      <Button kind="quiet" onClick={onRemove} aria-label="Remove condition"><X size={14} /></Button>
      {f.hint && <p className="basis-full text-[12px] text-ink-3 -mt-1">{f.hint}</p>}
    </div>
  );
}

function CondList({ title, conds, onChange, allowNot, add }: { title: React.ReactNode; conds: Cond[]; onChange: (c: Cond[]) => void; allowNot?: boolean; add: string }) {
  return (
    <div>
      <div className="text-[13px] text-ink-2 mb-0.5">{title}</div>
      {conds.map((c, i) => (
        <CondRow key={i} c={c} allowNot={allowNot}
          onChange={(nc) => onChange(conds.map((x, j) => (j === i ? nc : x)))}
          onRemove={() => onChange(conds.filter((_, j) => j !== i))} />
      ))}
      <Button kind="quiet" onClick={() => onChange([...conds, { field: 'src_ip', op: 'eq', values: '' }])}><Plus size={14} className="mr-1" />{add}</Button>
    </div>
  );
}

function Chips({ options, value, onChange, label }: { options: string[]; value: string[]; onChange: (v: string[]) => void; label: (v: string) => string }) {
  return (
    <div className="flex flex-wrap gap-1">
      {options.map((o) => {
        const on = value.includes(o);
        return (
          <button type="button" key={o} aria-pressed={on} onClick={() => onChange(on ? value.filter((v) => v !== o) : [...value, o])}
            className={cx('h-7 rounded border px-2 text-[12.5px]', on ? 'border-sky text-ink bg-console-2' : 'border-line text-ink-2 hover:text-ink')}>{label(o)}</button>
        );
      })}
    </div>
  );
}

/** The builder form; reports YAML for every change. */
export function RuleBuilder({ initial, tenants, onYAML }: { initial: Draft; tenants: { id: string; name: string }[]; onYAML: (y: string, problems: string[], d: Draft) => void }) {
  const [d, setD] = useState<Draft>(initial);
  const set = (p: Partial<Draft>) => setD((x) => ({ ...x, ...p }));
  const yaml = useMemo(() => draftYAML(d), [d]);
  const problems = useMemo(() => draftProblems(d), [d]);
  useEffect(() => onYAML(yaml, problems, d), [yaml, problems]); // eslint-disable-line react-hooks/exhaustive-deps
  const fieldOpts = [...new Set([...ENTITY_FIELDS, ...d.conds.map((c) => c.field)])];
  return (
    <div className="flex flex-col gap-4">
      <div>
        <div className="text-[13px] text-ink-2 mb-1.5">Start from a common case</div>
        <div className="flex flex-wrap gap-1.5">
          {TEMPLATES.map((t) => (
            <button key={t.name} type="button" title={t.note} onClick={() => setD({ ...emptyDraft(d.tenant), ...t.draft, tenant: d.tenant, seed: d.seed })}
              className="rounded border border-line px-2.5 py-1 text-[12.5px] text-ink-2 hover:text-ink hover:border-sky">{t.name}</button>
          ))}
        </div>
      </div>
      <div className="grid grid-cols-1 md:grid-cols-[1fr_160px] gap-3">
        <Field label="Rule name"><Input value={d.name} onChange={(e) => set({ name: e.target.value })} placeholder="Allowed connection to threat infrastructure" /></Field>
        <Field label="Severity"><Select value={d.severity} onChange={(v) => set({ severity: v })} options={['info', 'low', 'medium', 'high', 'critical'].map((s) => ({ value: s, label: s[0].toUpperCase() + s.slice(1) }))} /></Field>
      </div>
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
        <Field label="Events to check"><Select value={d.category} onChange={(v) => set({ category: v })} options={CATEGORIES.map((c) => ({ value: c, label: CATEGORY_LABEL[c] }))} /></Field>
        <Field label="Clients"><Select value={d.tenant} onChange={(v) => set({ tenant: v })} options={[{ value: '', label: 'Every client' }, ...tenants.map((t) => ({ value: t.id, label: `${t.name} only` }))]} /></Field>
      </div>

      <section className="rounded border border-line p-3 flex flex-col gap-3">
        <CondList allowNot conds={d.conds} onChange={(conds) => set({ conds })} add="Add a condition"
          title={<span>Alert on events that match <select aria-label="All or any" value={d.match} onChange={(e) => set({ match: e.target.value as 'all' | 'any' })}
            className="mx-1 h-7 rounded border border-line bg-console px-1.5 text-[13px] text-ink">
            <option value="all">all</option><option value="any">any</option></select> of these</span>} />
        <CondList conds={d.except} onChange={(except) => set({ except })} add="Add an exception" title="Except when any of these is true (known-good sources, scanners, service accounts)" />
      </section>

      <section className="rounded border border-line p-3 flex flex-col gap-3">
        <div className="flex flex-wrap items-center gap-3 text-[13px]">
          <label className="flex items-center gap-1.5"><input type="radio" checked={d.mode === 'each'} onChange={() => set({ mode: 'each' })} /> Alert on every matching event</label>
          <label className="flex items-center gap-1.5"><input type="radio" checked={d.mode === 'count'} onChange={() => set({ mode: 'count', groupBy: d.groupBy.length ? d.groupBy : ['src_ip'] })} /> Alert when matches add up</label>
        </div>
        {d.mode === 'count' && (
          <div className="flex flex-col gap-2 text-[13px]">
            <div className="flex flex-wrap items-center gap-2">
              <Input aria-label="Count" type="number" min={2} className="w-20" value={d.count} onChange={(e) => set({ count: Number(e.target.value) })} />
              <span>or more</span>
              <select aria-label="Count what" value={d.distinct} onChange={(e) => set({ distinct: e.target.value })} className="h-8 rounded border border-line bg-console px-2 text-[13px]">
                <option value="">matching events</option>
                {fieldOpts.map((f) => <option key={f} value={f}>different {fieldDef(f).label.toLowerCase()} values</option>)}
              </select>
              <span>within</span>
              <Input aria-label="Window" className="w-20 font-mono" value={d.window} onChange={(e) => set({ window: e.target.value.trim() })} placeholder="10m" />
            </div>
            <div className="flex flex-wrap items-center gap-2"><span className="text-ink-2">counted separately for each</span>
              <Chips options={fieldOpts} value={d.groupBy} onChange={(groupBy) => set({ groupBy })} label={(f) => fieldDef(f).label} /></div>
          </div>
        )}
      </section>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
        <Field label="MITRE ATT&CK tactics">
          <Chips options={KILL_CHAIN} value={d.tactics} onChange={(tactics) => set({ tactics })} label={tacticLabel} />
        </Field>
        <div className="flex flex-col gap-3">
          <Field label="Techniques" hint="Comma-separated, e.g. T1071, T1110.003"><Input className="font-mono" value={d.techniques} onChange={(e) => set({ techniques: e.target.value })} /></Field>
          <Field label="Alert is about" hint="Links the alert to incidents on the same user, host or address. Defaults to the fields above.">
            <Chips options={ENTITY_FIELDS} value={d.entities} onChange={(entities) => set({ entities })} label={(f) => fieldDef(f).label} />
          </Field>
        </div>
      </div>
      <div className="grid grid-cols-1 md:grid-cols-[1fr_160px] gap-3">
        <Field label="Alert title" hint="Optional. {{field}} is replaced with the event's value, {{count}} with the count.">
          <Input value={d.title} onChange={(e) => set({ title: e.target.value })} placeholder={autoTitle(d, d.entities.length ? d.entities : d.groupBy)} />
        </Field>
        <Field label="Don't repeat within" hint="Same rule and entities update one alert."><Select value={d.dedup} onChange={(v) => set({ dedup: v })}
          options={['15m', '1h', '2h', '4h', '12h', '24h'].map((v) => ({ value: v, label: v }))} /></Field>
      </div>
      <Field label="Description" hint="What it means and what the analyst should check first."><Textarea rows={2} value={d.description} onChange={(e) => set({ description: e.target.value })} /></Field>
    </div>
  );
}

/** A draft from query parameters: /detections?new=1&c=dst_ip:eq:203.0.113.9&name=… */
export function draftFromParams(p: URLSearchParams): Draft | null {
  if (!p.get('new')) return null;
  const d = emptyDraft(p.get('tenant') ?? '');
  const conds = p.getAll('c').map((s) => {
    const [field, op, ...rest] = s.split(':');
    return { field, op: (op in OPS ? op : 'eq') as Op, values: rest.join(':') };
  }).filter((c) => c.field);
  if (conds.length) d.conds = conds;
  d.name = p.get('name') ?? '';
  if (p.get('match') === 'any') d.match = 'any';
  if (p.get('category')) d.category = p.get('category')!;
  if (p.get('severity')) d.severity = p.get('severity')!;
  return d;
}
