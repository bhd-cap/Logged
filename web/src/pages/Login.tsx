import { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { api } from '../lib/api';
import { Button, Input, Field } from '../components/ui';

interface AuthCfg { entra: boolean; google?: boolean; sso?: boolean; local: boolean; demo: boolean; version: string }

const DEMO = [
  { email: 'soc.admin@blackhawk.demo', who: 'Avery Stone', role: 'BlackHawk SOC lead. Every client, full admin.' },
  { email: 'analyst@blackhawk.demo', who: 'Jordan Reyes', role: 'BlackHawk SOC analyst. Triage and hunting.' },
  { email: 'it.director@riverbend.demo', who: 'Morgan Lee', role: 'Riverbend Health IT director. Sees only Riverbend.' },
  { email: 'partner@summitlegal.demo', who: 'Casey Whitfield', role: 'Summit Legal partner. Read-only summary.' },
];

function GoogleLogo() {
  return (
    <svg width="16" height="16" viewBox="0 0 48 48" aria-hidden>
      <path fill="#FFC107" d="M43.6 20.5H42V20H24v8h11.3C33.7 32.7 29.2 36 24 36c-6.6 0-12-5.4-12-12s5.4-12 12-12c3.1 0 5.8 1.2 7.9 3.1l5.7-5.7C34 6.1 29.3 4 24 4 12.9 4 4 12.9 4 24s8.9 20 20 20 20-8.9 20-20c0-1.3-.1-2.4-.4-3.5z" />
      <path fill="#FF3D00" d="M6.3 14.7l6.6 4.8C14.7 15.1 19 12 24 12c3.1 0 5.8 1.2 7.9 3.1l5.7-5.7C34 6.1 29.3 4 24 4 16.3 4 9.7 8.3 6.3 14.7z" />
      <path fill="#4CAF50" d="M24 44c5.2 0 9.9-2 13.4-5.2l-6.2-5.2C29.2 35.1 26.7 36 24 36c-5.2 0-9.6-3.3-11.3-8l-6.5 5C9.5 39.6 16.2 44 24 44z" />
      <path fill="#1976D2" d="M43.6 20.5H42V20H24v8h11.3c-.8 2.2-2.2 4.2-4.1 5.6l6.2 5.2C37 39.2 44 34 44 24c0-1.3-.1-2.4-.4-3.5z" />
    </svg>
  );
}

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
  const [step, setStep] = useState<'email' | 'password'>('email');
  const [going, setGoing] = useState('');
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
        <p className="text-ink-2 mt-1 text-[14px]">Use your work account. BlackHawk staff and client users sign in the same way.</p>
        {err && <p role="alert" className="mt-4 rounded border border-sev-critical/50 bg-sev-critical/10 px-3 py-2 text-[13.5px]">{err}</p>}

        {(cfg?.entra || cfg?.google) && <div className="mt-6 flex flex-col gap-2.5">
          {cfg?.entra && (
            <a href={`/auth/login?return=${encodeURIComponent(ret)}`}
              className="inline-flex items-center justify-center gap-2.5 h-11 rounded bg-ink text-night font-semibold text-[14.5px] hover:bg-white">
              <MicrosoftLogo /> Sign in with Microsoft
            </a>
          )}
          {cfg?.google && (
            <a href={`/auth/sso/login?conn=google&return=${encodeURIComponent(ret)}`}
              className="inline-flex items-center justify-center gap-2.5 h-11 rounded bg-ink text-night font-semibold text-[14.5px] hover:bg-white">
              <GoogleLogo /> Sign in with Google
            </a>
          )}
        </div>}

        {(cfg?.sso || cfg?.local) && (
          <form className="mt-6 flex flex-col gap-3" onSubmit={async (e) => {
            e.preventDefault(); setBusy(true); setErr('');
            try {
              if (step === 'email') {
                // which sign-in this address uses: Okta, Google, Microsoft or a Logged password
                const r = cfg.sso || cfg.entra ? await api<any>('/auth/discover', { method: 'POST', body: { email, return: ret } }) : { method: 'local' };
                if (r.method === 'sso' || r.method === 'entra') { setGoing(r.name ?? 'Microsoft'); location.assign(r.url); return; }
                if (r.method === 'local') { setStep('password'); return; }
                setErr("No sign-in is set up for that address. Contact BlackHawk Data.");
                return;
              }
              await api('/auth/local', { method: 'POST', body: { email, password: pw, code } }); done();
            } catch (x: any) {
              if (x.data?.mfa_required) {
                // first step passed: ask for the authenticator code without calling it an error
                if (!mfa) { setMfa(true); setErr(''); } else { setErr(x.message); }
                setCode('');
              } else setErr(x.message);
            } finally { setBusy(false); }
          }}>
            {(cfg.entra || cfg.google) && <p className="text-[12.5px] text-ink-3">Or continue with your work email</p>}
            <Field label="Work email"><Input type="email" autoComplete="username" value={email} readOnly={step === 'password'} onChange={(e) => setEmail(e.target.value)} required autoFocus={!cfg.entra && !cfg.google} /></Field>
            {step === 'password' && <Field label="Password"><Input type="password" autoComplete="current-password" autoFocus value={pw} onChange={(e) => setPw(e.target.value)} required /></Field>}
            {mfa && (
              <Field label="Authenticator code" hint="The 6-digit code from the authenticator app you set up when you accepted your invitation.">
                <Input autoFocus inputMode="numeric" autoComplete="one-time-code" pattern="[0-9 ]{6,7}" maxLength={7} className="font-mono tracking-[0.2em]" value={code} onChange={(e) => setCode(e.target.value)} required />
              </Field>
            )}
            <Button kind="primary" disabled={busy || !!going} className="h-10 justify-center">
              {going ? `Taking you to ${going}…` : busy ? 'Checking…' : step === 'email' ? 'Continue' : 'Sign in'}
            </Button>
            {step === 'password' && <button type="button" className="text-[13px] text-sky self-start" onClick={() => { setStep('email'); setPw(''); setMfa(false); setCode(''); }}>Use a different email</button>}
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
