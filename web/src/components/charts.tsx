import React, { useMemo, useState } from 'react';
import {
  Bar, BarChart, CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis, Area, AreaChart, ReferenceLine,
} from 'recharts';
import { Table2, BarChart3 } from 'lucide-react';
import { TACTIC_LABEL, TACTIC_SHORT, type Hist } from '../lib/api';
import { compact, full, SEV_COLOR, SEV_NAME, titleCase } from '../lib/format';
import { cx, Table } from './ui';

// ---------------------------------------------------------------------------
// Color: categorical slots in fixed order; entities keep their hue.

export const SLOTS = ['#338ced', '#e76624', '#00a888', '#d28e05', '#e24d8b', '#0aac23', '#9887ef'];
export const OTHER = '#55627a';
const SURFACE = '#111925';

/** Event categories have fixed hues; anything else folds into "Other". */
const CATEGORY_HUE: Record<string, string> = {
  network: SLOTS[0], authentication: SLOTS[1], dns: SLOTS[2], web: SLOTS[3], ids: SLOTS[4], endpoint: SLOTS[5], email: SLOTS[6],
};

export function categoryColor(name: string) {
  return CATEGORY_HUE[name] ?? OTHER;
}

/** Stable per-entity colors: entities sorted by name take slots in order. */
export function entityPalette(names: string[]): Record<string, string> {
  const sorted = [...new Set(names)].filter((n) => n !== 'other').sort();
  const m: Record<string, string> = { other: OTHER };
  sorted.forEach((n, i) => (m[n] = i < SLOTS.length ? SLOTS[i] : OTHER));
  return m;
}

/** Fold histogram series into fixed category hues + Other. */
export function foldCategories(h: Hist | null | undefined): Hist | null {
  if (!h || !h.series) return h ?? null;
  const out: Record<string, number[]> = {};
  for (const s of h.series) {
    const key = CATEGORY_HUE[s.name] ? s.name : 'other';
    out[key] = out[key] ? out[key].map((v, i) => v + s.values[i]) : [...s.values];
  }
  const series = Object.entries(out).map(([name, values]) => ({ name, values, total: values.reduce((a, b) => a + b, 0) }));
  const order = Object.keys(CATEGORY_HUE).concat('other');
  series.sort((a, b) => order.indexOf(a.name) - order.indexOf(b.name));
  return { ...h, series };
}

/** Keep the N largest series, fold the rest into "other" (no 9th hue, ever). */
export function foldTop(h: Hist | null | undefined, n: number): Hist | null {
  if (!h || !h.series) return h ?? null;
  const sorted = [...h.series].filter((s) => s.name !== 'other').sort((a, b) => b.total - a.total);
  const keep = sorted.slice(0, n);
  const rest = [...sorted.slice(n), ...h.series.filter((s) => s.name === 'other')];
  const series = [...keep];
  if (rest.length) {
    const values = h.buckets.map((_, i) => rest.reduce((a, s) => a + s.values[i], 0));
    series.push({ name: 'other', values, total: values.reduce((a, b) => a + b, 0) });
  }
  return { ...h, series };
}

// ---------------------------------------------------------------------------
// Time helpers

function tickFmt(spanSec: number) {
  return (ts: string) => {
    const d = new Date(ts);
    if (spanSec >= 86400) return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
    return d.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', hour12: false });
  };
}

function rowsFromHist(h: Hist) {
  return h.buckets.map((b, i) => {
    const r: Record<string, any> = { t: b };
    for (const s of h.series ?? []) r[s.name] = s.values[i];
    return r;
  });
}

// ---------------------------------------------------------------------------
// Tooltip: values lead, line keys identify the series.

export function ChartTooltip({ active, payload, label, fmt = compact, labelFmt, nameOf }: any) {
  if (!active || !payload?.length) return null;
  const rows = [...payload].filter((p: any) => p.value !== undefined).reverse();
  return (
    <div className="rounded border border-line-strong bg-console px-3 py-2 shadow-xl shadow-black/40 text-[12.5px] min-w-[160px]">
      <div className="text-ink-2 mb-1">{labelFmt ? labelFmt(label) : new Date(label).toLocaleString('en-US', { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false })}</div>
      {rows.map((p: any) => (
        <div key={p.dataKey} className="flex items-center gap-2 py-[1px]">
          <span aria-hidden className="inline-block w-3 h-[2px] rounded" style={{ background: p.color ?? p.stroke ?? p.fill }} />
          <span className="font-semibold tnum text-ink">{fmt(p.value)}</span>
          <span className="text-ink-2">{nameOf ? String(p.name ?? p.dataKey) : titleCase(String(p.name ?? p.dataKey))}</span>
        </div>
      ))}
    </div>
  );
}

const axisProps = {
  stroke: '#34425f',
  tick: { fill: '#93a0b4', fontSize: 11 },
  tickLine: false,
} as const;

// ---------------------------------------------------------------------------
// Chart frame with a table-view twin (accessibility: every chart has one).

export function ChartFrame({ chart, table, height = 220, legend }: {
  chart: React.ReactNode; table: React.ReactNode; height?: number; legend?: React.ReactNode;
}) {
  const [view, setView] = useState<'chart' | 'table'>('chart');
  return (
    <div>
      <div className="flex items-start gap-3">
        <div className="flex-1 min-w-0">{view === 'chart' && legend}</div>
        <div className="flex gap-0.5 shrink-0 -mt-0.5 mb-1">
          <button aria-label="Show chart" aria-pressed={view === 'chart'} onClick={() => setView('chart')}
            className={cx('p-1 rounded text-ink-3 hover:text-ink', view === 'chart' && 'text-ink bg-console')}><BarChart3 size={14} /></button>
          <button aria-label="Show table" aria-pressed={view === 'table'} onClick={() => setView('table')}
            className={cx('p-1 rounded text-ink-3 hover:text-ink', view === 'table' && 'text-ink bg-console')}><Table2 size={14} /></button>
        </div>
      </div>
      {view === 'chart' ? <div style={{ height }}>{chart}</div> : (
        <div style={{ maxHeight: height + 40 }} className="overflow-y-auto scroll-thin">{table}</div>
      )}
    </div>
  );
}

export function Legend({ items, raw, fmt = compact }: { items: { name: string; color: string; value?: number; shape?: 'rect' | 'line' }[]; raw?: boolean; fmt?: (n: number) => string }) {
  return (
    <ul className="flex flex-wrap gap-x-4 gap-y-1 mb-2 text-[12.5px] text-ink-2">
      {items.map((i) => (
        <li key={i.name} className="inline-flex items-center gap-1.5">
          <span aria-hidden className={cx('inline-block', i.shape === 'line' ? 'w-3 h-[2px] rounded' : 'w-2.5 h-2.5 rounded-[2px]')} style={{ background: i.color }} />
          <span>{raw ? i.name : titleCase(i.name)}</span>
          {i.value !== undefined && <span className="text-ink tnum">{fmt(i.value)}</span>}
        </li>
      ))}
    </ul>
  );
}

// ---------------------------------------------------------------------------
// Stacked columns over time (event volume by category, tenant, ...)

export function StackedColumns({ hist, colors, height = 220, fmt = compact, nameOf = titleCase }: {
  hist: Hist | null; colors: (name: string) => string; height?: number; fmt?: (n: number) => string; nameOf?: (n: string) => string;
}) {
  const data = useMemo(() => (hist ? rowsFromHist(hist) : []), [hist]);
  const series = hist?.series ?? [];
  if (!hist || !series.length) return <p className="text-[13px] text-ink-2 py-10">No events in this range.</p>;
  const tf = tickFmt(hist.span_seconds);
  return (
    <ChartFrame height={height}
      legend={series.length > 1 ? <Legend fmt={fmt} items={series.map((s) => ({ name: nameOf(s.name), color: colors(s.name), value: s.total }))} /> : null}
      chart={
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={data} margin={{ top: 4, right: 4, left: -12, bottom: 0 }} barCategoryGap={1}>
            <CartesianGrid vertical={false} stroke="#24304a" />
            <XAxis dataKey="t" {...axisProps} tickFormatter={tf} minTickGap={40} />
            <YAxis {...axisProps} axisLine={false} tickFormatter={(v) => compact(v)} width={48} />
            <Tooltip content={<ChartTooltip fmt={fmt} nameOf={nameOf} />} cursor={{ fill: 'rgba(147,160,180,0.08)' }} />
            {series.map((s, i) => (
              <Bar key={s.name} dataKey={s.name} name={nameOf(s.name)} stackId="a" fill={colors(s.name)} stroke={SURFACE} strokeWidth={0.75} maxBarSize={24}
                radius={i === series.length - 1 ? [2, 2, 0, 0] : 0} isAnimationActive={false} />
            ))}
          </BarChart>
        </ResponsiveContainer>
      }
      table={<Table dense cols={[{ key: 't', label: 'Time', render: (r) => tf(r.t) }, ...series.map((s) => ({ key: s.name, label: nameOf(s.name), align: 'right' as const, render: (r: any) => fmt(r[s.name] ?? 0) }))]} rows={data} />}
    />
  );
}

/** Lines over time (e.g. bytes by direction, outcomes). */
export function Lines({ hist, colors, height = 200, fmt = compact }: {
  hist: Hist | null; colors: (name: string) => string; height?: number; fmt?: (n: number) => string;
}) {
  const data = useMemo(() => (hist ? rowsFromHist(hist) : []), [hist]);
  const series = hist?.series ?? [];
  if (!hist || !series.length) return <p className="text-[13px] text-ink-2 py-10">No data in this range.</p>;
  const tf = tickFmt(hist.span_seconds);
  return (
    <ChartFrame height={height}
      legend={series.length > 1 ? <Legend fmt={fmt} items={series.map((s) => ({ name: s.name, color: colors(s.name), shape: 'line' as const, value: s.total }))} /> : null}
      chart={
        <ResponsiveContainer width="100%" height="100%">
          <LineChart data={data} margin={{ top: 6, right: 8, left: -12, bottom: 0 }}>
            <CartesianGrid vertical={false} stroke="#24304a" />
            <XAxis dataKey="t" {...axisProps} tickFormatter={tf} minTickGap={40} />
            <YAxis {...axisProps} axisLine={false} tickFormatter={(v) => fmt(v)} width={56} />
            <Tooltip content={<ChartTooltip fmt={fmt} />} cursor={{ stroke: '#93a0b4', strokeWidth: 1 }} />
            {series.map((s) => (
              <Line key={s.name} dataKey={s.name} stroke={colors(s.name)} strokeWidth={2} dot={false} activeDot={{ r: 4, stroke: SURFACE, strokeWidth: 2 }}
                strokeLinecap="round" strokeLinejoin="round" isAnimationActive={false} />
            ))}
          </LineChart>
        </ResponsiveContainer>
      }
      table={<Table dense cols={[{ key: 't', label: 'Time', render: (r) => tf(r.t) }, ...series.map((s) => ({ key: s.name, label: titleCase(s.name), align: 'right' as const, render: (r: any) => fmt(r[s.name] ?? 0) }))]} rows={data} />}
    />
  );
}

/** Single-series area with a 10% wash (e.g. alerts over time). */
export function AreaTrend({ hist, color = SLOTS[0], height = 140, refLine }: {
  hist: Hist | null; color?: string; height?: number; refLine?: { y: number; label: string };
}) {
  const data = useMemo(() => {
    if (!hist) return [];
    return hist.buckets.map((b, i) => ({ t: b, v: (hist.series ?? []).reduce((a, s) => a + s.values[i], 0) }));
  }, [hist]);
  if (!hist || !data.length) return <p className="text-[13px] text-ink-2 py-6">No data in this range.</p>;
  const tf = tickFmt(hist.span_seconds);
  return (
    <ChartFrame height={height}
      chart={
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={data} margin={{ top: 6, right: 8, left: -12, bottom: 0 }}>
            <CartesianGrid vertical={false} stroke="#24304a" />
            <XAxis dataKey="t" {...axisProps} tickFormatter={tf} minTickGap={40} />
            <YAxis {...axisProps} axisLine={false} tickFormatter={(v) => compact(v)} width={44} allowDecimals={false} />
            <Tooltip content={<ChartTooltip />} cursor={{ stroke: '#93a0b4', strokeWidth: 1 }} />
            {refLine && <ReferenceLine y={refLine.y} stroke="#93a0b4" strokeDasharray="6 4" strokeWidth={1.5} label={{ value: refLine.label, fill: '#93a0b4', fontSize: 11, position: 'insideTopRight' }} />}
            <Area dataKey="v" name="events" stroke={color} strokeWidth={2} fill={color} fillOpacity={0.1} isAnimationActive={false}
              activeDot={{ r: 4, stroke: SURFACE, strokeWidth: 2 }} />
          </AreaChart>
        </ResponsiveContainer>
      }
      table={<Table dense cols={[{ key: 't', label: 'Time', render: (r) => tf(r.t) }, { key: 'v', label: 'Count', align: 'right', render: (r) => full(r.v) }]} rows={data} />}
    />
  );
}

// ---------------------------------------------------------------------------
// Ranked horizontal bars (top-N) — one series, one color.

export function RankBars({ rows, label, value, fmt = compact, onPick, color = SLOTS[0], sub, max = 10 }: {
  rows: any[]; label: (r: any) => React.ReactNode; value: (r: any) => number; fmt?: (n: number) => string;
  onPick?: (r: any) => void; color?: string; sub?: (r: any) => React.ReactNode; max?: number;
}) {
  const shown = rows.slice(0, max);
  const top = Math.max(1, ...shown.map(value));
  if (!shown.length) return <p className="text-[13px] text-ink-2 py-4">Nothing in this range.</p>;
  return (
    <ol className="flex flex-col gap-1.5">
      {shown.map((r, i) => {
        const v = value(r);
        const body = (
          <>
            <div className="flex items-baseline justify-between gap-3 text-[13px]">
              <span className="truncate text-ink">{label(r)}{sub && <span className="text-ink-3 ml-2">{sub(r)}</span>}</span>
              <span className="tnum text-ink shrink-0">{fmt(v)}</span>
            </div>
            <div className="h-[6px] mt-1 rounded-r bg-console overflow-hidden">
              <div className="h-full rounded-r-[3px]" style={{ width: `${Math.max(1.5, (v / top) * 100)}%`, background: color }} />
            </div>
          </>
        );
        return (
          <li key={i}>
            {onPick ? (
              <button onClick={() => onPick(r)} className="w-full text-left rounded px-1 -mx-1 py-0.5 hover:bg-console focus-visible:bg-console" title="Investigate">{body}</button>
            ) : <div className="px-0 py-0.5">{body}</div>}
          </li>
        );
      })}
    </ol>
  );
}

// ---------------------------------------------------------------------------
// Severity distribution as a thin segmented bar + legend (status colors with names).

export function SeverityBar({ counts }: { counts: Record<number, number> }) {
  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  const order = [5, 4, 3, 2, 1].filter((s) => counts[s]);
  return (
    <div>
      <div className="flex h-2 rounded-full overflow-hidden bg-console gap-[2px]" role="img"
        aria-label={order.map((s) => `${SEV_NAME[s]} ${counts[s]}`).join(', ') || 'No alerts'}>
        {order.map((s) => <div key={s} style={{ width: `${(counts[s] / total) * 100}%`, background: SEV_COLOR[s] }} title={`${SEV_NAME[s]}: ${counts[s]}`} />)}
      </div>
      <ul className="flex flex-wrap gap-x-4 gap-y-1 mt-2 text-[12.5px] text-ink-2">
        {[5, 4, 3, 2, 1].map((s) => (
          <li key={s} className="inline-flex items-center gap-1.5">
            <span aria-hidden className="w-2.5 h-2.5 rounded-[2px]" style={{ background: SEV_COLOR[s] }} />
            {SEV_NAME[s]} <span className="text-ink tnum">{counts[s] ?? 0}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Sparkline with incident ticks (the fleet watch-board lane).

export function Lane({ values, ticks = [], width = 260, height = 30, start, end }: {
  values: number[]; ticks?: { t: number; sev: number; title: string }[]; width?: number; height?: number; start: number; end: number;
}) {
  const maxV = Math.max(1, ...values);
  const n = Math.max(1, values.length - 1);
  const pts = values.map((v, i) => `${(i / n) * width},${height - 3 - (v / maxV) * (height - 8)}`).join(' ');
  return (
    <svg width="100%" viewBox={`0 0 ${width} ${height}`} preserveAspectRatio="none" className="block" role="img"
      aria-label={`Event volume trace, peak ${compact(maxV)} per bucket; ${ticks.length} incident(s)`}>
      <line x1="0" x2={width} y1={height - 2} y2={height - 2} stroke="#24304a" strokeWidth="1" />
      {values.length > 1 && <polyline points={pts} fill="none" stroke="#7d8ba3" strokeWidth="1.5" strokeLinejoin="round" strokeLinecap="round" vectorEffect="non-scaling-stroke" />}
      {ticks.map((k, i) => {
        const x = ((k.t - start) / Math.max(1, end - start)) * width;
        if (x < 0 || x > width) return null;
        return (
          <g key={i}>
            <title>{k.title}</title>
            <line x1={x} x2={x} y1={1} y2={height - 2} stroke={SEV_COLOR[k.sev]} strokeWidth="2" vectorEffect="non-scaling-stroke" />
          </g>
        );
      })}
    </svg>
  );
}

// ---------------------------------------------------------------------------
// Kill chain — ATT&CK tactics in order (a true sequence), sequential intensity.

const SEQ = ['#0e3d7e', '#1757ac', '#2370cd', '#338ced', '#6aabf1', '#9dc8f7'];

export function KillChain({ rows, onPick }: { rows: { tactic: string; count: number }[]; onPick?: (t: string) => void }) {
  const max = Math.max(1, ...rows.map((r) => r.count));
  return (
    <ol className="grid gap-[2px]" style={{ gridTemplateColumns: `repeat(${rows.length}, minmax(0, 1fr))` }} aria-label="Alerts by ATT&CK tactic in kill-chain order">
      {rows.map((r) => {
        const level = r.count ? Math.min(SEQ.length - 1, Math.ceil((r.count / max) * (SEQ.length - 1))) : -1;
        const bg = level < 0 ? '#182233' : SEQ[level];
        const ink = level >= 4 ? '#0b1019' : '#e5eaf1';
        return (
          <li key={r.tactic}>
            <button disabled={!onPick || !r.count} onClick={() => onPick?.(r.tactic)} title={`${TACTIC_LABEL[r.tactic] ?? r.tactic}: ${r.count} alert(s)`}
              aria-label={`${TACTIC_LABEL[r.tactic] ?? r.tactic}: ${r.count} alerts`}
              className="w-full h-[72px] rounded-[3px] px-1.5 py-1.5 flex flex-col justify-between text-left disabled:cursor-default"
              style={{ background: bg, color: ink }}>
              <span className="text-[16px] font-semibold tnum leading-none">{r.count || ''}</span>
              <span className={cx('text-[11px] leading-tight', level < 0 && 'text-ink-3')}>{TACTIC_SHORT[r.tactic] ?? r.tactic}</span>
            </button>
          </li>
        );
      })}
    </ol>
  );
}

export { SEQ as SEQUENTIAL };
