import React, { createContext, useContext, useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { api, PUBLIC_PATHS, type Me } from './api';

interface Session {
  me: Me | null;
  loading: boolean;
  isProvider: boolean;
  can: (perm: string) => boolean;
  refresh: () => void;
  tenantName: (id: string) => string;
}

const Ctx = createContext<Session>({ me: null, loading: true, isProvider: false, can: () => false, refresh: () => {}, tenantName: (id) => id });

export function SessionProvider({ children }: { children: React.ReactNode }) {
  const [me, setMe] = useState<Me | null>(null);
  const [loading, setLoading] = useState(true);
  const [tick, setTick] = useState(0);
  useEffect(() => {
    if (PUBLIC_PATHS.includes(location.pathname)) {
      setLoading(false);
      return;
    }
    api<Me>('/api/v1/me')
      .then(setMe)
      .catch(() => setMe(null))
      .finally(() => setLoading(false));
  }, [tick]);
  const perms = new Set(me?.permissions ?? []);
  const names = new Map((me?.tenants ?? []).map((t) => [t.ID, t.Name]));
  return (
    <Ctx.Provider value={{
      me, loading, isProvider: !!me && me.principal.tenant_id === '',
      can: (p) => perms.has(p), refresh: () => setTick((t) => t + 1),
      tenantName: (id) => (id === 'all' ? 'All clients' : names.get(id) ?? id),
    }}>
      {children}
    </Ctx.Provider>
  );
}

export const useSession = () => useContext(Ctx);

/** Global time range lives in the URL (?range=24h) so links are shareable. */
export function useRange(def = '24h'): [string, (r: string) => void] {
  const [sp, setSp] = useSearchParams();
  const r = sp.get('range') ?? def;
  return [r, (v) => { const n = new URLSearchParams(sp); n.set('range', v); setSp(n, { replace: true }); }];
}
