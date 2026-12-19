import React, { useEffect, useRef, useState } from 'react';
import { X, AlertOctagon, AlertTriangle, ChevronUp, Info, CircleDot, Minus, type LucideIcon } from 'lucide-react';
import { SEV_COLOR, SEV_NAME } from '../lib/format';

export function cx(...c: (string | false | null | undefined)[]) {
  return c.filter(Boolean).join(' ');
}

/** A panel is a region of the console; `title` is plain sentence case. */
export function Panel({ title, aside, children, className, pad = true, id }: {
  title?: React.ReactNode; aside?: React.ReactNode; children: React.ReactNode; className?: string; pad?: boolean; id?: string;
}) {
  return (
    <section id={id} className={cx('bg-deck border border-line rounded-md min-w-0 flex flex-col', className)}>
      {(title || aside) && (
        <header className="flex items-center justify-between gap-3 px-4 pt-3 pb-2">
          <h2 className="text-[14px] font-semibold text-ink tracking-[0.01em]">{title}</h2>
          {aside && <div className="flex items-center gap-2 text-ink-2 text-[13px]">{aside}</div>}
        </header>
      )}
      <div className={cx('min-w-0 flex-1', pad && 'px-4 pb-4')}>{children}</div>
    </section>
  );
}

const SEV_ICON: Record<number, LucideIcon> = {
  5: AlertOctagon, 4: AlertTriangle, 3: ChevronUp, 2: Minus, 1: Info,
};

/** Severity always ships as icon + word, never color alone. */
export function Sev({ s, compact = false }: { s: number; compact?: boolean }) {
  const Icon = SEV_ICON[s] ?? CircleDot;
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-[13px] text-ink" title={SEV_NAME[s]}>
      <Icon size={14} strokeWidth={2.4} className="shrink-0" aria-hidden style={{ color: SEV_COLOR[s] } as any} />
      {!compact && <span>{SEV_NAME[s]}</span>}
    </span>
  );
}

/** A colored vertical stripe for row-level severity (with Sev text elsewhere in the row). */
export function SevStripe({ s }: { s: number }) {
  return <span aria-hidden className="block w-[3px] self-stretch rounded-full" style={{ background: SEV_COLOR[s] }} />;
}

const STATUS_STYLE: Record<string, string> = {
  new: 'text-sky border-sky/40', open: 'text-sky border-sky/40', acknowledged: 'text-ink-2 border-line-strong',
  investigating: 'text-sev-medium border-sev-medium/40', in_progress: 'text-sev-medium border-sev-medium/40',
  contained: 'text-s7 border-s7/40', resolved: 'text-good border-good/40', false_positive: 'text-ink-3 border-line-strong',
  online: 'text-good border-good/40', stale: 'text-sev-medium border-sev-medium/40', offline: 'text-sev-critical border-sev-critical/50',
  pending: 'text-ink-3 border-line-strong', active: 'text-good border-good/40', quiet: 'text-sev-medium border-sev-medium/40',
  silent: 'text-sev-critical border-sev-critical/50', healthy: 'text-good border-good/40', error: 'text-sev-critical border-sev-critical/50',
  suspended: 'text-sev-critical border-sev-critical/50', disabled: 'text-ink-3 border-line-strong', enabled: 'text-good border-good/40',
  accepted: 'text-ink-2 border-line-strong', fixed: 'text-good border-good/40', complete: 'text-good border-good/40',
  processing: 'text-sky border-sky/40', partial: 'text-sev-medium border-sev-medium/40', running: 'text-sky border-sky/40',
};

export function Status({ s, label }: { s: string; label?: string }) {
  return (
    <span className={cx('inline-flex items-center rounded-full border px-2 py-[1px] text-[12px] whitespace-nowrap', STATUS_STYLE[s] ?? 'text-ink-2 border-line-strong')}>
      {label ?? s.replace(/_/g, ' ')}
    </span>
  );
}

export function Dot({ color, live }: { color: string; live?: boolean }) {
  return <span aria-hidden className={cx('inline-block w-2 h-2 rounded-full shrink-0', live && 'live-dot')} style={{ background: color }} />;
}

export function Tag({ children, title }: { children: React.ReactNode; title?: string }) {
  return <span title={title} className="inline-flex items-center rounded bg-console px-1.5 py-[1px] text-[12px] text-ink-2 whitespace-nowrap">{children}</span>;
}

export function Mono({ children, className }: { children: React.ReactNode; className?: string }) {
  return <span className={cx('font-mono text-[12.5px] text-ink', className)}>{children}</span>;
}

type BtnKind = 'primary' | 'ghost' | 'quiet' | 'danger';
export function Button({ kind = 'ghost', className, ...p }: React.ButtonHTMLAttributes<HTMLButtonElement> & { kind?: BtnKind }) {
  const k: Record<BtnKind, string> = {
    primary: 'bg-sky text-night hover:bg-[#62c4f5] font-semibold border-transparent',
    ghost: 'bg-console text-ink border-line hover:border-line-strong hover:bg-console-2',
    quiet: 'bg-transparent text-ink-2 border-transparent hover:text-ink hover:bg-console',
    danger: 'bg-transparent text-sev-critical border-sev-critical/50 hover:bg-sev-critical/10',
  };
  return (
    <button {...p} className={cx('inline-flex items-center gap-1.5 rounded border px-3 h-8 text-[13px] transition-colors disabled:opacity-50 disabled:pointer-events-none', k[kind], className)} />
  );
}

export function Input(p: React.InputHTMLAttributes<HTMLInputElement>) {
  return <input {...p} className={cx('h-8 rounded border border-line bg-console px-2.5 text-[13px] text-ink placeholder:text-ink-3 focus:border-sky outline-none', p.className)} />;
}

export function Textarea(p: React.TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return <textarea {...p} className={cx('rounded border border-line bg-console px-2.5 py-2 text-[13px] text-ink placeholder:text-ink-3 focus:border-sky outline-none', p.className)} />;
}

export function Select({ value, onChange, options, className, label }: {
  value: string; onChange: (v: string) => void; options: { value: string; label: string }[]; className?: string; label?: string;
}) {
  return (
    <select aria-label={label} value={value} onChange={(e) => onChange(e.target.value)}
      className={cx('h-8 rounded border border-line bg-console px-2 text-[13px] text-ink focus:border-sky outline-none', className)}>
      {options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
    </select>
  );
}

export function Field({ label, hint, children }: { label: string; hint?: React.ReactNode; children: React.ReactNode }) {
  return (
    <label className="flex flex-col gap-1">
      <span className="text-[13px] text-ink-2">{label}</span>
      {children}
      {hint && <span className="text-[12px] text-ink-3">{hint}</span>}
    </label>
  );
}

/** Segmented control (filters, toggles). */
export function Segmented<T extends string>({ value, onChange, options, label }: {
  value: T; onChange: (v: T) => void; options: { value: T; label: React.ReactNode }[]; label: string;
}) {
  return (
    <div role="radiogroup" aria-label={label} className="inline-flex rounded border border-line bg-console p-0.5">
      {options.map((o) => (
        <button key={o.value} role="radio" aria-checked={value === o.value} onClick={() => onChange(o.value)}
          className={cx('px-2.5 h-7 rounded-[3px] text-[13px] transition-colors', value === o.value ? 'bg-console-2 text-ink shadow-[inset_0_0_0_1px_var(--color-line-strong)]' : 'text-ink-2 hover:text-ink')}>
          {o.label}
        </button>
      ))}
    </div>
  );
}

export function Empty({ title, children, action }: { title: string; children?: React.ReactNode; action?: React.ReactNode }) {
  return (
    <div className="flex flex-col items-start gap-2 py-8 px-1 text-ink-2">
      <p className="text-ink text-[14px] font-medium">{title}</p>
      {children && <div className="text-[13px] max-w-prose">{children}</div>}
      {action}
    </div>
  );
}

export function ErrorNote({ error }: { error: string | null }) {
  if (!error) return null;
  return <p role="alert" className="text-[13px] text-sev-critical py-2">Couldn't load this: {error}</p>;
}

/** Holds the previous render dimmed while refetching (no skeleton flash). */
export function Loading({ loading, children }: { loading: boolean; children: React.ReactNode }) {
  return <div className={cx('transition-opacity duration-200', loading && 'opacity-60')} aria-busy={loading}>{children}</div>;
}

export function Drawer({ open, onClose, title, children, width = 640 }: {
  open: boolean; onClose: () => void; title: React.ReactNode; children: React.ReactNode; width?: number;
}) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const prev = document.activeElement as HTMLElement | null;
    ref.current?.focus();
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && onClose();
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('keydown', onKey);
      prev?.focus?.();
    };
  }, [open, onClose]);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex justify-end">
      <div className="absolute inset-0 bg-night/70" onClick={onClose} />
      <div ref={ref} tabIndex={-1} role="dialog" aria-modal="true" style={{ width: `min(${width}px, 100vw)` }}
        className="relative h-full bg-deck border-l border-line flex flex-col outline-none">
        <div className="flex items-start justify-between gap-4 px-5 py-4 border-b border-line">
          <div className="min-w-0">{title}</div>
          <Button kind="quiet" onClick={onClose} aria-label="Close"><X size={16} /></Button>
        </div>
        <div className="flex-1 overflow-y-auto scroll-thin px-5 py-4">{children}</div>
      </div>
    </div>
  );
}

export function Modal({ open, onClose, title, children, footer }: {
  open: boolean; onClose: () => void; title: string; children: React.ReactNode; footer?: React.ReactNode;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && onClose();
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 grid place-items-center p-4">
      <div className="absolute inset-0 bg-night/75" onClick={onClose} />
      <div role="dialog" aria-modal="true" aria-label={title} className="relative w-full max-w-xl bg-deck border border-line rounded-md shadow-2xl shadow-black/40">
        <div className="flex items-center justify-between px-5 py-3 border-b border-line">
          <h2 className="font-semibold">{title}</h2>
          <Button kind="quiet" onClick={onClose} aria-label="Close"><X size={16} /></Button>
        </div>
        <div className="px-5 py-4 flex flex-col gap-3 max-h-[70vh] overflow-y-auto scroll-thin">{children}</div>
        {footer && <div className="flex justify-end gap-2 px-5 py-3 border-t border-line">{footer}</div>}
      </div>
    </div>
  );
}

/** Copy-to-clipboard for tokens and commands. */
export function Copyable({ value, mono = true, copy, words }: { value: string; mono?: boolean; copy?: string; words?: boolean }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="flex items-start gap-2 rounded border border-line bg-night px-3 py-2">
      <code className={cx('flex-1 text-[12.5px] text-ink', words ? 'break-normal' : 'break-all', mono && 'font-mono')}>{value}</code>
      <Button type="button" kind="quiet" className="h-7 px-2" onClick={() => { navigator.clipboard?.writeText(copy ?? value); setCopied(true); setTimeout(() => setCopied(false), 1500); }}>
        {copied ? 'Copied' : 'Copy'}
      </Button>
    </div>
  );
}

/** Simple sortable-free table with tabular figures. */
export function Table({ cols, rows, onRow, empty, dense }: {
  cols: { key: string; label: string; align?: 'left' | 'right'; render?: (r: any) => React.ReactNode; className?: string }[];
  rows: any[]; onRow?: (r: any) => void; empty?: React.ReactNode; dense?: boolean;
}) {
  if (!rows.length) return <>{empty ?? <Empty title="Nothing to show for this range" />}</>;
  return (
    <div className="overflow-x-auto scroll-thin">
      <table className="w-full text-[13px] border-collapse">
        <thead>
          <tr className="text-ink-2 text-left">
            {cols.map((c) => (
              <th key={c.key} scope="col" className={cx('font-medium px-2 py-1.5 border-b border-line whitespace-nowrap', c.align === 'right' && 'text-right')}>{c.label}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={r.id ?? i} onClick={onRow ? () => onRow(r) : undefined} tabIndex={onRow ? 0 : undefined}
              onKeyDown={onRow ? (e) => e.key === 'Enter' && onRow(r) : undefined}
              className={cx('border-b border-line/60 last:border-0', onRow && 'cursor-pointer hover:bg-console focus-visible:bg-console')}>
              {cols.map((c) => (
                <td key={c.key} className={cx('px-2 align-top', dense ? 'py-1' : 'py-2', c.align === 'right' && 'text-right tnum', c.className)}>
                  {c.render ? c.render(r) : r[c.key]}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function KV({ k, children }: { k: string; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-[140px_1fr] gap-3 py-1 border-b border-line/50 last:border-0 text-[13px]">
      <dt className="text-ink-2">{k}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </div>
  );
}

/** Minimal toast store. */
let toastFn: ((m: string, kind?: 'ok' | 'err') => void) | null = null;
export const toast = (m: string, kind: 'ok' | 'err' = 'ok') => toastFn?.(m, kind);
export function Toaster() {
  const [items, setItems] = useState<{ id: number; m: string; kind: string }[]>([]);
  useEffect(() => {
    toastFn = (m, kind = 'ok') => {
      const id = Date.now() + Math.random();
      setItems((x) => [...x, { id, m, kind }]);
      setTimeout(() => setItems((x) => x.filter((i) => i.id !== id)), 4200);
    };
    return () => { toastFn = null; };
  }, []);
  return (
    <div aria-live="polite" className="fixed bottom-4 right-4 z-[60] flex flex-col gap-2">
      {items.map((t) => (
        <div key={t.id} className={cx('rounded border px-3 py-2 text-[13px] bg-console shadow-xl shadow-black/40', t.kind === 'err' ? 'border-sev-critical/60' : 'border-line-strong')}>
          {t.m}
        </div>
      ))}
    </div>
  );
}
