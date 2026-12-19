export function compact(n: number | undefined | null): string {
  if (n === undefined || n === null || Number.isNaN(n)) return '–';
  const a = Math.abs(n);
  if (a >= 1e9) return (n / 1e9).toFixed(a >= 1e10 ? 0 : 1).replace(/\.0$/, '') + 'B';
  if (a >= 1e6) return (n / 1e6).toFixed(a >= 1e7 ? 0 : 1).replace(/\.0$/, '') + 'M';
  if (a >= 1e4) return (n / 1e3).toFixed(0) + 'K';
  if (a >= 1e3) return Math.round(n).toLocaleString('en-US');
  if (a > 0 && a < 10 && !Number.isInteger(n)) return n.toFixed(1);
  return Math.round(n).toLocaleString('en-US');
}

export function full(n: number | undefined | null): string {
  if (n === undefined || n === null) return '–';
  return Math.round(n).toLocaleString('en-US');
}

export function bytes(n: number | undefined | null): string {
  if (!n) return '0 B';
  const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < u.length - 1) {
    v /= 1024;
    i++;
  }
  return (v >= 100 || i === 0 ? v.toFixed(0) : v.toFixed(1)) + ' ' + u[i];
}

const rtf = new Intl.RelativeTimeFormat('en', { numeric: 'auto' });

/** Milliseconds for a real timestamp; 0 for missing, unparseable or Go zero-value times (year 1). */
export function validTime(ts?: string | number | Date | null): number {
  if (!ts) return 0;
  const t = new Date(ts).getTime();
  if (!Number.isFinite(t) || t < Date.UTC(2000, 0, 1)) return 0;
  return t;
}

export function ago(ts?: string | number | Date | null): string {
  const t = validTime(ts);
  if (!t) return 'never';
  const s = Math.round((t - Date.now()) / 1000);
  const a = Math.abs(s);
  if (a < 45) return 'just now';
  if (a < 3600) return rtf.format(Math.round(s / 60), 'minute');
  if (a < 86400) return rtf.format(Math.round(s / 3600), 'hour');
  if (a < 86400 * 45) return rtf.format(Math.round(s / 86400), 'day');
  return new Date(t).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
}

export function stamp(ts?: string | null, withSeconds = false): string {
  if (!validTime(ts)) return '–';
  const d = new Date(ts as string);
  return d.toLocaleString('en-US', {
    month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: withSeconds ? '2-digit' : undefined, hour12: false,
  });
}

export function duration(mins: number): string {
  if (!mins || mins < 0 || !Number.isFinite(mins)) return '–';
  if (mins < 1) return '<1m';
  if (mins < 60) return `${Math.round(mins)}m`;
  if (mins < 60 * 48) return `${(mins / 60).toFixed(1).replace(/\.0$/, '')}h`;
  return `${Math.round(mins / 1440)}d`;
}

export const SEV_NAME: Record<number, string> = { 1: 'Info', 2: 'Low', 3: 'Medium', 4: 'High', 5: 'Critical' };
export const SEV_KEY: Record<number, string> = { 1: 'info', 2: 'low', 3: 'medium', 4: 'high', 5: 'critical' };
export const SEV_COLOR: Record<number, string> = { 1: '#66738a', 2: '#6e8bb5', 3: '#fbb315', 4: '#f18a59', 5: '#dc3c3d' };
export const sevFromName = (n: string) => ({ info: 1, low: 2, medium: 3, high: 4, critical: 5 } as Record<string, number>)[n] ?? 1;

export function titleCase(s: string): string {
  return s.replace(/[-_]/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
}

export function sourceLabel(s: string): string {
  const map: Record<string, string> = {
    checkpoint: 'Check Point', fortinet: 'FortiGate', paloalto: 'Palo Alto', cisco_asa: 'Cisco ASA', sonicwall: 'SonicWall', meraki: 'Meraki',
    pfsense: 'pfSense', linux: 'Linux', windows: 'Windows', zeek: 'Zeek', suricata: 'Suricata', netflow: 'NetFlow', dns: 'DNS server',
    sentinelone: 'SentinelOne', huntress: 'Huntress', ninjaone: 'NinjaOne', harmony_email: 'Harmony Email', entra_id: 'Entra ID',
    m365_defender: 'Defender XDR', zabbix: 'Zabbix', rule: 'Detection rule', ndr: 'NDR analytics', ueba: 'Identity analytics',
    intel: 'Threat intel', syslog: 'Syslog', json: 'JSON', generic: 'Generic', cef: 'CEF', leef: 'LEEF',
  };
  if (s.startsWith('vendor:')) return map[s.slice(7)] ?? titleCase(s.slice(7));
  return map[s] ?? titleCase(s);
}

export function rangeLabel(r: string): string {
  return ({ '15m': 'Last 15 minutes', '1h': 'Last hour', '24h': 'Last 24 hours', '7d': 'Last 7 days', '30d': 'Last 30 days' } as Record<string, string>)[r] ?? r;
}
