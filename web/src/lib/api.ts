import { useCallback, useEffect, useRef, useState } from 'react';

export class ApiError extends Error {
  constructor(public status: number, message: string, public data: any = null) {
    super(message);
  }
}

/** Pages people reach before they have a session. */
export const PUBLIC_PATHS = ['/login', '/invite'];

export async function api<T = any>(path: string, opts: { method?: string; body?: unknown; signal?: AbortSignal } = {}): Promise<T> {
  const res = await fetch(path, {
    method: opts.method ?? 'GET',
    credentials: 'same-origin',
    signal: opts.signal,
    headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'logged' },
    body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
  });
  const text = await res.text();
  let data: any = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { error: text };
  }
  if (!res.ok) {
    if (res.status === 401 && !path.startsWith('/auth/') && !PUBLIC_PATHS.includes(location.pathname)) {
      location.assign('/login?return=' + encodeURIComponent(location.pathname + location.search));
    }
    throw new ApiError(res.status, data?.error ?? res.statusText, data);
  }
  return data as T;
}

/** Fetch with keep-previous-data semantics: while refetching, `data` holds the last result. */
export function useApi<T = any>(path: string | null, deps: unknown[] = [], refreshMs = 0) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [tick, setTick] = useState(0);
  const ctrl = useRef<AbortController | null>(null);
  const reload = useCallback(() => setTick((t) => t + 1), []);

  useEffect(() => {
    if (!path) return;
    ctrl.current?.abort();
    const c = new AbortController();
    ctrl.current = c;
    setLoading(true);
    api<T>(path, { signal: c.signal })
      .then((d) => {
        setData(d);
        setError(null);
      })
      .catch((e) => {
        if (e.name !== 'AbortError') setError(e.message);
      })
      .finally(() => {
        if (ctrl.current === c) setLoading(false);
      });
    return () => c.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [path, tick, ...deps]);

  useEffect(() => {
    if (!refreshMs || !path) return;
    const id = setInterval(() => {
      if (document.visibilityState === 'visible') setTick((t) => t + 1);
    }, refreshMs);
    return () => clearInterval(id);
  }, [refreshMs, path]);

  return { data, error, loading, reload, setData };
}

// ---------------------------------------------------------------------------
// types (subset of the server schema)

export type Severity = 1 | 2 | 3 | 4 | 5;

export interface Principal {
  kind: string;
  id: string;
  email?: string;
  name?: string;
  role?: string;
  tenant_id: string;
  tenant_access?: string[];
}

export interface TenantLite {
  ID: string;
  Name: string;
  Status: string;
  Tier: string;
}

export interface Me {
  principal: Principal;
  permissions: string[];
  tenants: TenantLite[];
}

export interface Event {
  id: string;
  tenant_id: string;
  ts: string;
  source_type: string;
  source_ip?: string;
  vendor?: string;
  product?: string;
  category: string;
  action?: string;
  outcome?: string;
  severity: number;
  message?: string;
  src_ip?: string;
  src_port?: number;
  dst_ip?: string;
  dst_port?: number;
  protocol?: string;
  app?: string;
  direction?: string;
  bytes_in?: number;
  bytes_out?: number;
  host?: string;
  src_host?: string;
  dst_host?: string;
  user?: string;
  target_user?: string;
  process?: string;
  command_line?: string;
  file_hash?: string;
  file_path?: string;
  url?: string;
  domain?: string;
  src_country?: string;
  dst_country?: string;
  rule_name?: string;
  signature?: string;
  tags?: string[];
  attrs?: Record<string, string>;
  raw?: string;
  collector_id?: string;
  [k: string]: any;
}

export interface Alert {
  id: string;
  tenant_id: string;
  rule_id: string;
  rule_name: string;
  title: string;
  description?: string;
  severity: number;
  status: string;
  source: string;
  source_types?: string[];
  tactics?: string[];
  techniques?: string[];
  entities?: Record<string, string[]>;
  event_ids?: string[];
  count: number;
  first_seen: string;
  last_seen: string;
  incident_id?: string;
  assignee?: string;
}

export interface TimelineEntry {
  at: string;
  kind: string;
  text: string;
  actor?: string;
}

export interface Incident {
  id: string;
  tenant_id: string;
  number: number;
  title: string;
  summary?: string;
  severity: number;
  score: number;
  status: string;
  assignee?: string;
  alert_ids: string[];
  entities?: Record<string, string[]>;
  tactics?: string[];
  techniques?: string[];
  sources?: string[];
  first_seen: string;
  last_seen: string;
  created_at: string;
  updated_at: string;
  acked_at?: string;
  resolved_at?: string;
  resolution?: string;
  comments?: { id: string; author: string; text: string; at: string }[];
  timeline?: TimelineEntry[];
  base_severity?: number;
  severity_override?: number;
  host_risk?: HostRisk[];
  privileged?: { user: string; via?: string[]; source: string; stale?: boolean; disabled?: boolean }[];
  cves?: string[];
}

/** Known vulnerabilities on a host involved in an incident (adds to the score). */
export interface HostRisk {
  ip?: string;
  host?: string;
  kev?: string[];
  targeted?: string[];
  critical: number;
  high: number;
  exposed?: string[];
  accepted?: number;
  points: number;
}

export const hostRiskPoints = (hr?: HostRisk[]) => Math.min(20, (hr ?? []).reduce((n, h) => n + h.points, 0));

export interface Series {
  name: string;
  values: number[];
  total: number;
}

export interface Hist {
  buckets: string[];
  span_seconds: number;
  series: Series[] | null;
}

export type Row = Record<string, any>;

export const KILL_CHAIN = [
  'reconnaissance', 'resource-development', 'initial-access', 'execution', 'persistence', 'privilege-escalation',
  'defense-evasion', 'credential-access', 'discovery', 'lateral-movement', 'collection', 'command-and-control',
  'exfiltration', 'impact',
];

export const tenantPath = (t: string, sub = '') => `/t/${encodeURIComponent(t)}${sub}`;

export const TACTIC_LABEL: Record<string, string> = {
  reconnaissance: 'Reconnaissance', 'resource-development': 'Resource development', 'initial-access': 'Initial access', execution: 'Execution',
  persistence: 'Persistence', 'privilege-escalation': 'Privilege escalation', 'defense-evasion': 'Defense evasion', 'credential-access': 'Credential access',
  discovery: 'Discovery', 'lateral-movement': 'Lateral movement', collection: 'Collection', 'command-and-control': 'Command and control',
  exfiltration: 'Exfiltration', impact: 'Impact',
};
export const TACTIC_SHORT: Record<string, string> = {
  reconnaissance: 'Recon', 'resource-development': 'Resource dev', 'initial-access': 'Initial access', execution: 'Execution',
  persistence: 'Persistence', 'privilege-escalation': 'Privilege esc.', 'defense-evasion': 'Defense evasion', 'credential-access': 'Credential access',
  discovery: 'Discovery', 'lateral-movement': 'Lateral move', collection: 'Collection', 'command-and-control': 'Command and control',
  exfiltration: 'Exfiltration', impact: 'Impact',
};
export const tacticLabel = (t: string) => TACTIC_LABEL[t] ?? t.replace(/-/g, ' ').replace(/^\w/, (c) => c.toUpperCase());
