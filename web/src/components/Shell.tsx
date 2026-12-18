import React, { useEffect, useRef, useState } from 'react';
import { NavLink, Outlet, useLocation, useNavigate, useParams } from 'react-router-dom';
import {
  Radar, LayoutDashboard, Flame, Bell, Search, Network, Fingerprint, ShieldCheck, Cable, Settings, Bug, ChevronDown, LogOut, Check,
} from 'lucide-react';
import { api, tenantPath } from '../lib/api';
import { useRange, useSession } from '../lib/session';
import { rangeLabel } from '../lib/format';
import { cx } from './ui';

function Mark() {
  return (
    <svg width="26" height="26" viewBox="0 0 32 32" aria-hidden>
      <rect width="32" height="32" rx="7" fill="#182233" />
      <path d="M6 20 L13 12 L17 16 L26 8" fill="none" stroke="#3AB4F2" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
      <circle cx="26" cy="8" r="2.5" fill="#E5EAF1" />
    </svg>
  );
}

/** The tenant the user is looking at: from the route, else last used, else their own. */
export function useTenant(): string {
  const { tenant } = useParams();
  const { me, isProvider } = useSession();
  if (tenant) return tenant;
  const last = localStorage.getItem('logged.tenant');
  if (last && (isProvider || last === me?.principal.tenant_id)) return last;
  return isProvider ? 'all' : me?.principal.tenant_id ?? 'all';
}

function ScopePicker() {
  const { me, isProvider, tenantName } = useSession();
  const current = useTenant();
  const nav = useNavigate();
  const loc = useLocation();
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState('');
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const close = (e: MouseEvent) => ref.current && !ref.current.contains(e.target as Node) && setOpen(false);
    document.addEventListener('mousedown', close);
    return () => document.removeEventListener('mousedown', close);
  }, []);
  const tenants = me?.tenants ?? [];
  if (!isProvider) {
    return <div className="px-3 h-9 flex items-center rounded border border-line bg-console text-[14px] font-medium">{tenantName(current)}</div>;
  }
  const pick = (id: string) => {
    setOpen(false);
    localStorage.setItem('logged.tenant', id);
    const m = loc.pathname.match(/^\/t\/[^/]+(\/[^/]+)?/);
    const sub = m?.[1] && !['/incidents', '/alerts'].includes(m[1]) ? m[1] : m?.[1] ?? '';
    nav(tenantPath(id, sub) + loc.search);
  };
  const filtered = tenants.filter((t) => t.Name.toLowerCase().includes(q.toLowerCase()) || t.ID.includes(q.toLowerCase()));
  return (
    <div ref={ref} className="relative">
      <button onClick={() => setOpen((o) => !o)} aria-haspopup="listbox" aria-expanded={open}
        className="px-3 h-9 min-w-[220px] flex items-center justify-between gap-3 rounded border border-line bg-console hover:border-line-strong text-[14px] font-medium">
        <span className="truncate">{tenantName(current)}</span>
        <ChevronDown size={15} className="text-ink-2" />
      </button>
      {open && (
        <div className="absolute z-40 mt-1 w-[300px] rounded border border-line-strong bg-console shadow-2xl shadow-black/50 p-1" role="listbox">
          <input autoFocus value={q} onChange={(e) => setQ(e.target.value)} placeholder="Find a client"
            className="w-full h-8 rounded bg-deck border border-line px-2 text-[13px] mb-1 outline-none focus:border-sky" />
          {[{ ID: 'all', Name: 'All clients', Tier: `${tenants.length} clients` }, ...filtered].map((t) => (
            <button key={t.ID} role="option" aria-selected={t.ID === current} onClick={() => pick(t.ID)}
              className="w-full flex items-center gap-2 px-2 py-1.5 rounded text-left hover:bg-console-2">
              <span className="w-4">{t.ID === current && <Check size={15} strokeWidth={3} />}</span>
              <span className="flex-1 min-w-0">
                <span className="block text-[13.5px] truncate">{t.Name}</span>
                <span className="block text-[12px] text-ink-3 truncate">{t.Tier}</span>
              </span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

const RANGES = ['15m', '1h', '24h', '7d', '30d'];

function RangePicker() {
  const [range, setRange] = useRange();
  return (
    <div role="radiogroup" aria-label="Time range" className="hidden md:inline-flex rounded border border-line bg-console p-0.5">
      {RANGES.map((r) => (
        <button key={r} role="radio" aria-checked={range === r} title={rangeLabel(r)} onClick={() => setRange(r)}
          className={cx('px-2.5 h-8 rounded-[3px] text-[13px] tnum', range === r ? 'bg-console-2 text-ink shadow-[inset_0_0_0_1px_var(--color-line-strong)]' : 'text-ink-2 hover:text-ink')}>
          {r}
        </button>
      ))}
    </div>
  );
}

function QuickSearch() {
  const nav = useNavigate();
  const tenant = useTenant();
  const [q, setQ] = useState('');
  const ref = useRef<HTMLInputElement>(null);
  useEffect(() => {
    const k = (e: KeyboardEvent) => {
      if (e.key === '/' && !(e.target as HTMLElement).closest('input,textarea,select')) {
        e.preventDefault();
        ref.current?.focus();
      }
    };
    window.addEventListener('keydown', k);
    return () => window.removeEventListener('keydown', k);
  }, []);
  return (
    <form className="flex-1 max-w-[560px]" onSubmit={(e) => { e.preventDefault(); nav(tenantPath(tenant, '/search') + '?q=' + encodeURIComponent(q)); }}>
      <label className="relative block">
        <span className="sr-only">Search logs</span>
        <Search size={15} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-ink-3" />
        <input ref={ref} value={q} onChange={(e) => setQ(e.target.value)} placeholder='Search logs, for example src_ip:10.0.0.0/8 action:deny   (press /)'
          className="w-full h-9 rounded border border-line bg-console pl-8 pr-3 font-mono text-[12.5px] placeholder:font-sans placeholder:text-[13px] placeholder:text-ink-3 outline-none focus:border-sky" />
      </label>
    </form>
  );
}

function UserMenu() {
  const { me } = useSession();
  const [open, setOpen] = useState(false);
  const p = me?.principal;
  const initials = (p?.name || p?.email || '?').split(/[\s.@]/).filter(Boolean).slice(0, 2).map((s) => s[0].toUpperCase()).join('');
  return (
    <div className="relative">
      <button onClick={() => setOpen((o) => !o)} aria-label="Account" className="w-9 h-9 rounded-full bg-console-2 border border-line text-[13px] font-semibold">{initials}</button>
      {open && (
        <div className="absolute right-0 z-40 mt-1 w-64 rounded border border-line-strong bg-console shadow-2xl shadow-black/50 p-3 text-[13px]">
          <div className="font-medium">{p?.name}</div>
          <div className="text-ink-2 truncate">{p?.email}</div>
          <div className="text-ink-3 mt-1">{p?.role?.replace(/_/g, ' ')}</div>
          <button className="mt-3 flex items-center gap-2 text-ink-2 hover:text-ink" onClick={async () => { await api('/auth/logout', { method: 'POST' }); location.assign('/login'); }}>
            <LogOut size={14} /> Sign out
          </button>
        </div>
      )}
    </div>
  );
}

function NavItem({ to, icon: Icon, label, end }: { to: string; icon: any; label: string; end?: boolean }) {
  const loc = useLocation();
  return (
    <NavLink to={to + loc.search.replace(/[?&]q=[^&]*/, '')} end={end}
      className={({ isActive }) => cx('flex items-center gap-3 rounded px-2.5 h-9 text-[14px] transition-colors',
        isActive ? 'bg-console-2 text-ink shadow-[inset_2px_0_0_var(--color-sky)]' : 'text-ink-2 hover:text-ink hover:bg-console')}>
      <Icon size={17} strokeWidth={1.9} className="shrink-0" />
      <span className="truncate">{label}</span>
    </NavLink>
  );
}

export function Shell() {
  const { me, loading, isProvider, can } = useSession();
  const tenant = useTenant();
  const nav = useNavigate();
  useEffect(() => {
    if (!loading && !me) nav('/login?return=' + encodeURIComponent(location.pathname + location.search), { replace: true });
  }, [loading, me, nav]);
  useEffect(() => {
    if (tenant) localStorage.setItem('logged.tenant', tenant);
  }, [tenant]);
  if (!me) return <div className="h-full grid place-items-center text-ink-2">Loading…</div>;
  const t = (sub = '') => tenantPath(tenant, sub);
  return (
    <div className="h-full flex">
      <aside className="w-[216px] shrink-0 border-r border-line bg-deck flex flex-col">
        <div className="h-14 flex items-center gap-2.5 px-4 border-b border-line">
          <Mark />
          <div className="leading-tight">
            <div className="font-semibold text-[16px] tracking-[0.01em]">Logged</div>
            <div className="text-[11.5px] text-ink-3">BlackHawk Data</div>
          </div>
        </div>
        <nav className="flex-1 overflow-y-auto scroll-thin p-2 flex flex-col gap-0.5" aria-label="Main">
          {isProvider && <NavItem to="/fleet" icon={Radar} label="Clients" />}
          <NavItem to={t()} icon={LayoutDashboard} label="Overview" end />
          <NavItem to={t('/incidents')} icon={Flame} label="Incidents" />
          <NavItem to={t('/alerts')} icon={Bell} label="Alerts" />
          {can('events:read') && <NavItem to={t('/search')} icon={Search} label="Search logs" />}
          <NavItem to={t('/network')} icon={Network} label="Network" />
          <NavItem to={t('/identity')} icon={Fingerprint} label="Identity" />
          <NavItem to={t('/vulnerabilities')} icon={Bug} label="Vulnerabilities" />
          <div className="h-px bg-line my-2 mx-1" />
          {can('rules:read') && <NavItem to="/detections" icon={ShieldCheck} label="Detections" />}
          {can('sources:read') && <NavItem to="/sources" icon={Cable} label="Data sources" />}
          {(can('users:read') || can('tenants:write')) && <NavItem to="/settings" icon={Settings} label="Settings" />}
        </nav>
        <div className="p-3 border-t border-line text-[12px] text-ink-3 flex items-center gap-2">
          <span className="inline-block w-2 h-2 rounded-full bg-good live-dot" aria-hidden /> Live
        </div>
      </aside>
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-14 shrink-0 border-b border-line bg-night/95 flex items-center gap-3 px-4">
          <ScopePicker />
          <QuickSearch />
          <div className="ml-auto flex items-center gap-3">
            <RangePicker />
            <UserMenu />
          </div>
        </header>
        <main className="flex-1 min-h-0 overflow-y-auto scroll-thin">
          <div className="max-w-[1680px] mx-auto px-5 py-5">
            <Outlet />
          </div>
        </main>
      </div>
    </div>
  );
}

export function PageHead({ title, sub, actions }: { title: React.ReactNode; sub?: React.ReactNode; actions?: React.ReactNode }) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-3 mb-4">
      <div className="min-w-0">
        <h1 className="text-[22px] font-semibold leading-tight tracking-[0.005em]">{title}</h1>
        {sub && <p className="text-ink-2 text-[13.5px] mt-0.5">{sub}</p>}
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </div>
  );
}
