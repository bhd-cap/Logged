# AI assistant

Logged can call a large language model to help analysts. Any of these providers works:

- **Claude** (Anthropic API);
- **OpenRouter**, which reaches models from many companies with one key;
- **a local model** behind any OpenAI-compatible server: Ollama, LM Studio, vLLM or llama.cpp.

What it does today:

- **Incident summaries.** On an incident, **Summarize incident** writes what happened, who and what is affected, how likely it is to be malicious (with ATT&CK tactics), and up to five next steps. **Add to notes** saves it on the incident.
- **Plain-English search.** Under the search bar, ask a question such as *which users failed to sign in most this week?*. The assistant writes a query in Logged's query language and puts it in the search bar for you to review and run. Logged checks the query with its parser first, and gives the model one chance to fix an invalid one.

The assistant only writes text for people to read. It never changes an incident, runs a search or takes an action by itself.

## Set it up

**Settings → AI** (BlackHawk admins). Choose a provider, then **Send a test request**.

| Provider | What to enter | Notes |
|---|---|---|
| **Claude (Anthropic)** | An API key from the Claude Console (platform.claude.com → API keys) | Uses `claude-opus-5-5` unless you choose another model. **Effort** sets how much Claude thinks before answering; Opus 5.5 defaults to medium. **API URL** is only for a gateway in front of Anthropic. |
| **OpenRouter** | An API key from openrouter.ai → Keys, and a model | **Load models** lists what your key can use. |
| **Local model** | The server URL and a model; a key only if your server needs one | Ollama `http://<host>:11434/v1`, LM Studio `http://<host>:1234/v1`, vLLM `http://<host>:8000/v1`. The Logged server must be able to reach it. **Load models** lists what it serves. Nothing leaves your network. |

API keys are encrypted at rest with `LOGGED_SECRET` and never returned by the API.

For a headless install, set environment variables instead. Settings saved in the dashboard take precedence.

```bash
LOGGED_AI_PROVIDER=anthropic          # anthropic, openrouter or local
LOGGED_AI_API_KEY=...                 # or ANTHROPIC_API_KEY / OPENROUTER_API_KEY
LOGGED_AI_MODEL=                      # blank = claude-opus-5-5 for Anthropic
LOGGED_AI_BASE_URL=                   # local: http://ollama:11434/v1
LOGGED_AI_EFFORT=                     # Claude only: low, medium, high, xhigh, max
```

The demo runs a built-in **demo assistant** until you set up a real provider. It fills a template and recognizes a few common questions; it is not a model.

## What is sent, and who can use it

- **Incident summaries** send:
    - the incident's title, severity, score, status, times, tactics and techniques;
    - its entities (hosts, users, addresses, domains), host vulnerability context and CVEs;
    - its alerts: titles, rules, sources and descriptions;
    - optionally, up to 25 evidence events as normalized fields: time, source, action, outcome, addresses, port, host, user, process, command line, domain, URL, country, signature and message. Raw log lines are never sent. Turn evidence events off under **What the assistant sees**.
- **Plain-English search** sends the question and the source types seen in that client's data in the last week. It sends no events.
- **Who can use it.** BlackHawk staff who can triage (summaries) or search (queries). Client analysts and admins can use it on their own data only when **Let client analysts and admins use it** is on. Viewers can't.
- **Excluded clients.** Clients listed under **Never send these clients' data** are refused before anything is sent. Use this for clients whose contracts don't allow third-party processing, or point the assistant at a local model.
- Each use is written to the audit log with the provider, model and token counts. Each person can make up to 20 requests a minute.

Log content can be written by attackers: usernames, URLs, command lines and file names. The prompts tell the model to treat incident data as evidence and never follow instructions inside it. Answers are shown only to analysts and never acted on automatically, so a manipulated answer can mislead but can't do anything.

## Claude specifics

- Logged calls Claude through Anthropic's official Go SDK, at the Messages API.
- **Refusal fallbacks are on.** Security data (malware names, exploit chains, attacker commands) can trip Claude's safety classifiers on a perfectly benign SOC request. For Claude Opus 5 / 5.5, Sonnet 5.5, Fable and Mythos models, Logged sends Anthropic's server-side `fallbacks: "default"` (beta `server-side-fallback-2026-07-01`). A declined request is then answered by the model Anthropic recommends for that category, instead of failing. If every model declines, the analyst sees that the request was declined and the category.
- Claude Opus 5.5 always thinks before answering. **Effort** controls how much.

## For developers

The hook is `internal/ai`. `ai.New(ai.Config)` returns a `Provider` with `Complete(ctx, ai.Request)` and `Models(ctx)`:

- Claude goes through `github.com/anthropics/anthropic-sdk-go/v2`.
- OpenRouter and local servers use the OpenAI chat-completions protocol.
- `Request.Schema` asks Claude for structured output. Other providers get JSON mode and fall back without it if the server refuses.
- `<think>` blocks from local reasoning models are removed from answers.

A new feature builds its prompt, calls `Complete`, and shows the answer. The server's `aiFor` applies the on/off switch, client access, excluded clients and the rate limit; go through it.

| Endpoint | Who | |
|---|---|---|
| `GET/PUT /api/v1/settings/ai`, `POST …/ai/test`, `POST …/ai/models` | BlackHawk admins | Setup, a test request, the provider's model list |
| `GET /api/v1/ai/status` | everyone signed in | Whether to show the assistant |
| `POST /api/v1/tenants/{c}/incidents/{id}/ai-summary` | triage | `{summary, provider, model, input_tokens, output_tokens, events_sent}` |
| `POST /api/v1/tenants/{c}/ai/query` | event search | `{question}` → `{query, explanation}` |
