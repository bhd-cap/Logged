import { useEffect, useState } from 'react';
import QRCode from 'qrcode';
import { api } from '../lib/api';
import { Button, Input, Field, Copyable } from '../components/ui';

interface InviteInfo {
  email: string; name: string; organization: string; sign_in: string; expires: string; invited_by: string; sso_name?: string; sso_url?: string;
  totp_secret?: string; totp_uri?: string;
}

function Mark() {
  return (
    <div className="flex items-center gap-2.5">
      <svg width="30" height="30" viewBox="0 0 32 32" aria-hidden><rect width="32" height="32" rx="7" fill="#182233" /><path d="M6 20 L13 12 L17 16 L26 8" fill="none" stroke="#3AB4F2" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" /><circle cx="26" cy="8" r="2.5" fill="#E5EAF1" /></svg>
      <span className="text-[18px] font-semibold">Logged</span>
    </div>
  );
}

/** The step headings are a real sequence, so they carry numbers. */
function Step({ n, title, children }: { n: number; title: string; children: React.ReactNode }) {
  return (
    <section className="grid grid-cols-[28px_1fr] gap-x-3 pt-5 mt-5 border-t border-line first:border-t-0 first:mt-0 first:pt-0">
      <span aria-hidden className="w-7 h-7 rounded-full border border-line-strong text-[13px] text-ink-2 grid place-items-center">{n}</span>
      <div className="flex flex-col gap-3 min-w-0">
        <h2 className="text-[15px] font-semibold leading-7">{title}</h2>
        {children}
      </div>
    </section>
  );
}

export default function Invite() {
  // The token travels in the fragment, so it never reaches server logs or Referer headers.
  const [token] = useState(() => location.hash.replace(/^#/, ''));
  const [info, setInfo] = useState<InviteInfo | null>(null);
  const [bad, setBad] = useState('');
  const [qr, setQr] = useState('');
  const [pw, setPw] = useState('');
  const [pw2, setPw2] = useState('');
  const [code, setCode] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!token) { setBad('This page needs the link from your invitation email. Open the link from the email again.'); return; }
    api<InviteInfo>('/api/v1/invites/lookup', { method: 'POST', body: { token } }).then(setInfo).catch((e) => setBad(e.message));
  }, [token]);
  useEffect(() => {
    if (info?.totp_uri) QRCode.toDataURL(info.totp_uri, { margin: 1, width: 176, color: { dark: '#0b1019', light: '#ffffff' } }).then(setQr).catch(() => setQr(''));
  }, [info?.totp_uri]);

  const mismatch = pw2 !== '' && pw !== pw2;
  const accept = async (e: React.FormEvent) => {
    e.preventDefault();
    if (pw !== pw2) { setErr("The passwords don't match."); return; }
    setBusy(true); setErr('');
    try {
      await api('/api/v1/invites/accept', { method: 'POST', body: { token, password: pw, code } });
      history.replaceState(null, '', '/invite');
      location.assign('/');
    } catch (x: any) { setErr(x.message); } finally { setBusy(false); }
  };

  return (
    <div className="min-h-full flex justify-center px-5 py-12 sm:py-16">
      <div className="w-full max-w-[500px]">
        <Mark />
        {!info && !bad && <p className="mt-10 text-ink-2 text-[14px]">Checking your invitation…</p>}
        {bad && (
          <div className="mt-10">
            <h1 className="text-[22px] font-semibold">This invitation can't be used</h1>
            <p className="mt-2 text-ink-2 text-[14.5px]">{bad}</p>
            <p className="mt-6 text-[14px]">Already set up? <a className="text-sky" href="/login">Sign in</a>.</p>
          </div>
        )}
        {info && (
          <>
            <h1 className="mt-10 text-[24px] font-semibold leading-tight">Join {info.organization} on Logged</h1>
            <p className="mt-2 text-ink-2 text-[14.5px]">
              {info.invited_by ? `${info.invited_by} invited you` : 'You were invited'} as <span className="text-ink">{info.email}</span>.
              {' '}This link expires {new Date(info.expires).toLocaleDateString(undefined, { month: 'long', day: 'numeric' })}.
            </p>

            {info.sign_in !== 'local' ? (
              <div className="mt-8">
                <p className="text-[14.5px]">You'll use your {info.sso_name ?? 'Microsoft'} work account. There's no separate password to set.</p>
                <a href={info.sso_url ?? `/auth/login?return=%2F&hint=${encodeURIComponent(info.email)}`}
                  className="mt-5 inline-flex w-full items-center justify-center gap-2.5 h-11 rounded bg-ink text-night font-semibold text-[14.5px] hover:bg-white">
                  Continue with {info.sso_name ?? 'Microsoft'}
                </a>
                <p className="mt-3 text-[12.5px] text-ink-3">Your organization's sign-in rules, including multi-factor prompts, apply as usual.</p>
              </div>
            ) : (
              <form className="mt-8" onSubmit={accept}>
                <Step n={1} title="Choose a password">
                  <Field label="Password" hint="At least 12 characters. A short sentence is easier to remember than symbols."><Input type="password" autoComplete="new-password" minLength={12} maxLength={200} value={pw} onChange={(e) => setPw(e.target.value)} required /></Field>
                  <Field label="Type it again" hint={mismatch ? <span className="text-sev-high">Doesn't match yet</span> : undefined}><Input type="password" autoComplete="new-password" value={pw2} onChange={(e) => setPw2(e.target.value)} required /></Field>
                </Step>
                <Step n={2} title="Add Logged to your authenticator app">
                  <p className="text-[13.5px] text-ink-2">Scan the code with Microsoft Authenticator, Google Authenticator, 1Password or any app that shows 6-digit codes. You'll enter a code each time you sign in.</p>
                  <div className="flex flex-col sm:flex-row gap-4 items-start">
                    {qr ? <img src={qr} width={176} height={176} alt="QR code for your authenticator app" className="rounded bg-white p-1.5" /> : <div className="w-[176px] h-[176px] rounded bg-console" aria-hidden />}
                    <div className="min-w-0 flex-1">
                      <p className="text-[13px] text-ink-2 mb-1.5">Can't scan? Enter this key instead:</p>
                      <Copyable words value={(info.totp_secret ?? '').replace(/(.{4})/g, '$1 ').trim()} copy={info.totp_secret} />
                    </div>
                  </div>
                </Step>
                <Step n={3} title="Enter the code it shows">
                  <Field label="6-digit code"><Input inputMode="numeric" autoComplete="one-time-code" pattern="[0-9 ]{6,7}" maxLength={7} className="font-mono tracking-[0.2em] w-40" value={code} onChange={(e) => setCode(e.target.value)} required /></Field>
                </Step>
                {err && <p role="alert" className="mt-5 rounded border border-sev-critical/50 bg-sev-critical/10 px-3 py-2 text-[13.5px]">{err}</p>}
                <Button kind="primary" disabled={busy} className="mt-6 h-10 w-full justify-center">{busy ? 'Setting up…' : 'Finish and sign in'}</Button>
              </form>
            )}
          </>
        )}
      </div>
    </div>
  );
}
