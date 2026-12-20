import React from 'react';
import ReactDOM from 'react-dom/client';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import './styles.css';
import { SessionProvider, useSession } from './lib/session';
import { Shell } from './components/Shell';
import { Toaster } from './components/ui';
import Login from './pages/Login';
import Invite from './pages/Invite';
import Fleet from './pages/Fleet';
import Overview from './pages/Overview';
import { IncidentList, IncidentDetail } from './pages/Incidents';
import Alerts from './pages/Alerts';
import Search from './pages/Search';
import Network from './pages/Network';
import { Identity, Entity } from './pages/Identity';
import { Vulnerabilities } from './pages/Vulnerabilities';
import Detections from './pages/Detections';
import Sources from './pages/Sources';
import Settings from './pages/Settings';

function Home() {
  const { me, isProvider, loading } = useSession();
  if (loading) return null;
  if (!me) return <Navigate to="/login" replace />;
  return <Navigate to={isProvider ? '/fleet' : `/t/${me.principal.tenant_id}`} replace />;
}

function NotFound() {
  return (
    <div className="py-16">
      <h1 className="text-[22px] font-semibold">This page doesn't exist</h1>
      <p className="text-ink-2 mt-1">The link may be old, or you may not have access to it. <a href="/" className="text-sky">Go to your overview</a>.</p>
    </div>
  );
}

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <BrowserRouter>
      <SessionProvider>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route path="/invite" element={<Invite />} />
          <Route element={<Shell />}>
            <Route index element={<Home />} />
            <Route path="/fleet" element={<Fleet />} />
            <Route path="/t/:tenant" element={<Overview />} />
            <Route path="/t/:tenant/incidents" element={<IncidentList />} />
            <Route path="/t/:tenant/incidents/:id" element={<IncidentDetail />} />
            <Route path="/t/:tenant/alerts" element={<Alerts />} />
            <Route path="/t/:tenant/alerts/:id" element={<Alerts />} />
            <Route path="/t/:tenant/search" element={<Search />} />
            <Route path="/t/:tenant/network" element={<Network />} />
            <Route path="/t/:tenant/identity" element={<Identity />} />
            <Route path="/t/:tenant/entities/:kind/:value" element={<Entity />} />
            <Route path="/t/:tenant/vulnerabilities" element={<Vulnerabilities />} />
            <Route path="/detections" element={<Detections />} />
            <Route path="/sources" element={<Sources />} />
            <Route path="/settings/*" element={<Settings />} />
            <Route path="*" element={<NotFound />} />
          </Route>
        </Routes>
        <Toaster />
      </SessionProvider>
    </BrowserRouter>
  </React.StrictMode>,
);
