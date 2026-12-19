import { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { api } from '../lib/api';
import { Button, Input, Field } from '../components/ui';

interface AuthCfg { entra: boolean; local: boolean; demo: boolean; version: string }

const DEMO = [
  { email: 'soc.admin@blackhawk.demo', who: 'Avery Stone', role: 'BlackHawk SOC lead. Every client, full admin.' },
  { email: 'analyst@blackhawk.demo', who: 'Jordan Reyes', role: 'BlackHawk SOC analyst. Triage and hunting.' },
  { email: 'it.director@riverbend.demo', who: 'Morgan Lee', role: 'Riverbend Health IT director. Sees only Riverbend.' },
  { email: 'partner@summitlegal.demo', who: 'Casey Whitfield', role: 'Summit Legal partner. Read-only summary.' },
];

function MicrosoftLogo() {
  return (
    <svg width="16" height="16" viewBox="0 0 21 21" aria-hidden>
      <rect x="1" y="1" width="9" height="9" fill="#f25022" /><rect x="11" y="1" width="9" height="9" fill="#7fba00" />
      <rect x="1" y="11" width="9" height="9" fill="#00a4ef" /><rect x="11" y="11" width="9" height="9" fill="#ffb900" />
    </svg>
  );
}

export default function Login() {
  const [sp] = useSearchParams();
  const [cfg, setCfg] = useState<AuthCfg | null>(null);
  const [email, setEmail] = useState('');
  const [pw, setPw] = useState('');
  const [code, setCode] = useState('');
  const [mfa, setMfa] = useState(false);
  const [err, setErr] = useState(sp.get('error') ?? '');
  const [busy, setBusy] = useState(false);
  const ret = sp.get('return') ?? '/';
  useEffect(() => { api<AuthCfg>('/api/v1/auth/config').then(setCfg).catch(() => setCfg({ entra: false, local: true, demo: false, version: '' })); }, []);
  const done = () => location.assign(ret.startsWith('/') && !ret.startsWith('//') ? ret : '/');

  return (
    <div className="min-h-full grid lg:grid-cols-[1fr_520px]">
      <div className="hidden lg:flex flex-col justify-between p-12 border-r border-line bg-deck relative overflow-hidden">
        <svg className="absolute inset-0 w-full h-full opacity-[0.35]" aria-hidden>
          {Array.from({ length: 14 }).map((_, i) => (
            <polyline key={i} fill="none" stroke={i === 9 ? '#3ab4f2' : '#24304a'} strokeWidth={i === 9 ? 2 : 1}
              points={Array.from({ length: 40 }).map((__, x) => `${x * 40},${60 + i * 54 + Math.sin((x + i * 3) / 2.3) * (i === 9 ? 18 : 8)}`).join(' ')} />
          ))}
        </svg>
        <div className="relative flex items-center gap-3">
          <svg width="34" height="34" viewBox="0 0 32 32" aria-hidden><rect width="32" height="32" rx="7" fill="#182233" /><path d="M6 20 L13 12 L17 16 L26 8" fill="none" stroke="#3AB4F2" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" /><circle cx="26" cy="8" r="2.5" fill="#E5EAF1" /></svg>
          <span className="text-[20px] font-semibold">Logged</span>
        </div>
        <div className="relative max-w-[520px]">
          <p className="text-[34px] leading-[1.15] font-semibold">Every client's firewalls, endpoints and identities, watched as one story.</p>
          <p className="text-ink-2 mt-4 text-[15px] max-w-[46ch]">Log management, network detection and incident correlation for the BlackHawk Data SOC and the organizations it protects.</p>
        </div>
        <p className="relative text-ink-3 text-[12.5px]">BlackHawk Data managed security{cfg?.version ? `, version ${cfg.version}` : ''}</p>
      </div>

      <div className="flex flex-col justify-center px-6 sm:px-12 py-12">
        <h1 className="text-[24px] font-semibold">Sign in</h1>
        <p className="text-ink-2 mt-1 text-[14px]">{cfg?.entra || !cfg ? 'BlackHawk staff and client users sign in with their work Microsoft account.' : 'Sign in with the email and password you set when you accepted your invitation.'}</p>
        {err && <p role="alert" className="mt-4 rounded border border-sev-critical/50 bg-sev-critical/10 px-3 py-2 text-[13.5px]">{err}</p>}

        {cfg?.entra && (
          <a href={`/auth/login?return=${encodeURIComponent(ret)}${email ? '&hint=' + encodeURIComponent(email) : ''}`}
            className="mt-6 inline-flex items-center justify-center gap-2.5 h-11 rounded bg-ink text-night font-semibold text-[14.5px] hover:bg-white">
            <MicrosoftLogo /> Sign in with Microsoft
          </a>
        )}

        {cfg?.local && (
          <form className="mt-6 flex flex-col gap-3" onSubmit={async (e) => {
            e.preventDefault(); setBusy(true); setErr('');
            try { await api('/auth/local', { method: 'POST', body: { email, password: pw, code } }); done(); } catch (x: any) {
              if (x.data?.mfa_required) {
                // first step passed: ask for the authenticator code without calling it an error
                if (!mfa) { setMfa(true); setErr(''); } else { setErr(x.message); }
                setCode('');
              } else setErr(x.message);
            } finally { setBusy(false); }
          }}>
            {cfg.entra && <p className="text-[12.5px] text-ink-3">Or sign in with a Logged password</p>}
            <Field label="Email"><Input type="email" autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} required /></Field>
            <Field label="Password"><Input type="password" autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} required /></Field>
            {mfa && (
              <Field label="Authenticator code" hint="The 6-digit code from the authenticator app you set up when you accepted your invitation.">
                <Input autoFocus inputMode="numeric" autoComplete="one-time-code" pattern="[0-9 ]{6,7}" maxLength={7} className="font-mono tracking-[0.2em]" value={code} onChange={(e) => setCode(e.target.value)} required />
              </Field>
            )}
            <Button kind="primary" disabled={busy} className="h-10 justify-center">{busy ? 'Signing in…' : 'Sign in'}</Button>
          </form>
        )}

        {cfg?.demo && (
          <div className="mt-8">
            <h2 className="text-[14px] font-semibold">Explore the demo</h2>
            <p className="text-ink-2 text-[13px] mt-0.5">Three fictional clients with a week of live-generated telemetry. Pick who to sign in as.</p>
            <ul className="mt-3 flex flex-col gap-1.5">
              {DEMO.map((d) => (
                <li key={d.email}>
                  <button onClick={async () => { setErr(''); try { await api('/auth/demo', { method: 'POST', body: { email: d.email } }); done(); } catch (x: any) { setErr(x.message); } }}
                    className="w-full text-left rounded border border-line bg-deck hover:border-line-strong hover:bg-console px-3 py-2.5">
                    <span className="block text-[14px] font-medium">{d.who}</span>
                    <span className="block text-[12.5px] text-ink-2">{d.role}</span>
                  </button>
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </div>
  );
}
