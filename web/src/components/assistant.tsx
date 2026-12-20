import { useEffect, useState } from 'react';
import { Sparkles } from 'lucide-react';
import { api } from '../lib/api';
import { Panel, Button, toast } from './ui';

interface AIStatus { enabled: boolean; provider?: string; excluded_tenants?: string[] | null }

let statusPromise: Promise<AIStatus> | null = null;

/** Whether the assistant is available to this person for this client. */
export function useAssistant(tenant?: string) {
  const [st, setSt] = useState<AIStatus | null>(null);
  useEffect(() => {
    statusPromise ??= api<AIStatus>('/api/v1/ai/status').catch(() => ({ enabled: false }));
    statusPromise.then(setSt);
  }, []);
  return !!st?.enabled && !(tenant && st.excluded_tenants?.includes(tenant));
}

/** Forget the cached status (after settings change). */
export function resetAssistant() { statusPromise = null; }

export function IncidentAssistant({ tenant, id, canNote, onNoted }: { tenant: string; id: string; canNote: boolean; onNoted: () => void }) {
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState<any>(null);
  const [err, setErr] = useState('');
  const run = async () => {
    setBusy(true); setErr('');
    try { setRes(await api(`/api/v1/tenants/${tenant}/incidents/${id}/ai-summary`, { method: 'POST' })); } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };
  return (
    <Panel title="Assistant">
      {!res && !busy && (
        <div className="flex flex-col gap-2">
          <p className="text-[13px] text-ink-2">Get a written summary of this incident: what happened, who's affected, how likely it is to be malicious, and next steps.</p>
          <Button className="self-start" onClick={run}><Sparkles size={14} /> Summarize incident</Button>
        </div>
      )}
      {busy && <p className="text-[13px] text-ink-2" aria-live="polite">Reading the incident and its evidence. This can take up to a minute.</p>}
      {err && <p role="alert" className="text-[13px] text-sev-critical mt-2">{err}</p>}
      {res && (
        <div className="flex flex-col gap-3">
          <div className="text-[13.5px] leading-relaxed whitespace-pre-wrap break-words">{res.summary}</div>
          <p className="text-[12px] text-ink-3">Written by {res.provider}{res.events_sent ? ` from the incident and ${res.events_sent} evidence events` : ' from the incident and its alerts'}. Check it against the evidence before acting on it.</p>
          <div className="flex gap-2">
            {canNote && <Button onClick={async () => {
              try {
                await api(`/api/v1/tenants/${tenant}/incidents/${id}/comments`, { method: 'POST', body: { text: `Assistant summary (${res.provider}):\n\n${res.summary}` } });
                toast('Summary added to notes'); onNoted();
              } catch (e: any) { toast(e.message, 'err'); }
            }}>Add to notes</Button>}
            <Button kind="quiet" onClick={run}>Summarize again</Button>
          </div>
        </div>
      )}
    </Panel>
  );
}

/** Plain-English question in, a query for the search bar out. */
export function AskBox({ tenant, onQuery }: { tenant: string; onQuery: (q: string) => void }) {
  const [q, setQ] = useState('');
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState('');
  const ask = async () => {
    if (!q.trim()) return;
    setBusy(true); setNote('');
    try {
      const r = await api<any>(`/api/v1/tenants/${tenant}/ai/query`, { method: 'POST', body: { question: q } });
      setNote(r.explanation);
      onQuery(r.query);
    } catch (e: any) { setNote(''); toast(e.message, 'err'); } finally { setBusy(false); }
  };
  return (
    <div className="mt-3 pt-3 border-t border-line">
      <div className="flex gap-2">
        <label className="flex-1">
          <span className="sr-only">Ask in plain English</span>
          <input value={q} onChange={(e) => setQ(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); ask(); } }}
            placeholder="Or ask in plain English, for example: which users failed to sign in most this week?"
            className="w-full h-[34px] rounded border border-line bg-night px-3 text-[13px] text-ink placeholder:text-ink-3 outline-none focus:border-sky" />
        </label>
        <Button type="button" disabled={busy || !q.trim()} className="h-[34px]" onClick={ask}><Sparkles size={14} /> {busy ? 'Writing query' : 'Write query'}</Button>
      </div>
      {note && <p className="mt-1.5 text-[12.5px] text-ink-2">{note} Review the query above, then run it.</p>}
    </div>
  );
}
