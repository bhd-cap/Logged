# Users, invitations and sign-in

This page covers how people get into Logged: inviting users, the email gateway that sends invitations, local accounts with authenticator-app MFA, and how identity providers such as Entra ID, Duo, Google and Okta fit in.

There are two separate jobs an identity system can do in Logged. Keep them apart when you plan a client:

| Job | What it means | Where it's set up |
|---|---|---|
| **Sign-in** | Who can open the Logged dashboard, and with which role | Entra ID (OIDC), or a local Logged account with an authenticator app |
| **Log source** | Whose sign-in and admin activity Logged *watches* for attacks | Connectors: Entra ID, Okta, Duo, Google Workspace, Cloudflare Access ([INTEGRATIONS.md](INTEGRATIONS.md#cloud-connectors)) |

A client can use Google Workspace for its own staff while its people sign in to Logged with a local account. Or BlackHawk staff can sign in with Entra while Logged watches a client's Okta.

## Roles

| Role | Who | Can |
|---|---|---|
| BlackHawk admin | SOC leads | Everything: clients, users, sources, email, threat-intel feeds, retention |
| BlackHawk analyst | SOC analysts | Triage, hunt, write rules, apply threat intel. Can be limited to some clients. |
| BlackHawk viewer | Account managers | Read every client's dashboards |
| Client admin | The client's IT lead | Manage their own organisation's users; triage their own alerts |
| Client analyst | The client's security staff | Triage and search their own data |
| Client viewer | Executives | Read their own dashboards and incidents |

A client role is always pinned to that client. A client admin can't create BlackHawk users or users for another client.

## Inviting a user

**Settings → Users → Invite user.** Enter the work email, name and role (and the client, for client roles), then choose how they sign in:

- **Best available** (default) uses Microsoft when Entra ID is set up for that organisation: for BlackHawk staff, the platform's Entra app; for a client, its directory ID on the client record. Otherwise it uses a password and an authenticator app.
- **Microsoft work account.** The email links to Logged's Microsoft sign-in. Their organisation's own policies apply, including Conditional Access and MFA.
- **Password and authenticator app.** The person chooses a password (at least 12 characters, not containing their email name) and enrols Microsoft Authenticator, Google Authenticator, 1Password or any TOTP app by scanning a QR code. Every later sign-in asks for the 6-digit code.

The invitation link works once and expires after 7 days. Only a hash of it is stored. **Resend invitation** issues a new link and the old one stops working. For an active password user the same button reads **Reset sign-in**: they choose a new password and enrol a new authenticator, and their current sessions end when they do.

If email isn't set up, or sending fails, the dashboard shows the link so you can pass it on yourself. Anyone with the link can claim the account, so send it only to that person.

Only BlackHawk admins can set a password directly when creating a user (`"password"` in `POST /api/v1/users`). That is meant for break-glass accounts. Everyone else is invited.

## Email gateway

**Settings → Email** (BlackHawk admins). Logged uses it for invitations and sign-in resets; alert notifications go through the channels under Notifications.

### Option 1: Microsoft 365 through the Graph API (recommended for BlackHawk)

No SMTP AUTH is needed, and it works with Security Defaults on.

1. In the BlackHawk Entra tenant, register an app (for example *Logged mail*). Add the **Microsoft Graph → Application → Mail.Send** permission and grant admin consent.
2. Create a client secret.
3. Limit the app to the sending mailbox, so it can't send as anyone else. In Exchange Online PowerShell:
   ```powershell
   New-ApplicationAccessPolicy -AppId <client id> -PolicyScopeGroupId soc@example.com -AccessRight RestrictAccess -Description "Logged sends as soc@ only"
   ```
4. In Logged choose **Microsoft 365 (Graph API)** and enter the directory ID, client ID, client secret and the mailbox to send as.

### Option 2: SMTP

Any relay works: Microsoft 365 (`smtp.office365.com:587`, STARTTLS, a licensed mailbox with SMTP AUTH enabled), Google Workspace (`smtp-relay.gmail.com`), SendGrid, Mailgun, Amazon SES or an internal relay. Encryption can be STARTTLS (587), TLS from the start (465), or none for a relay on a private network.

For a headless install, set the same values as environment variables. Settings saved in the dashboard take precedence.

| Variable | Example |
|---|---|
| `LOGGED_SMTP_HOST` | `smtp.office365.com` |
| `LOGGED_SMTP_PORT` | `587` |
| `LOGGED_SMTP_SECURITY` | `starttls`, `tls` or `none` |
| `LOGGED_SMTP_USERNAME` / `LOGGED_SMTP_PASSWORD` | |
| `LOGGED_SMTP_FROM` / `LOGGED_SMTP_FROM_NAME` | `soc@example.com`, `BlackHawk SOC` |

Passwords and client secrets are encrypted at rest with `LOGGED_SECRET` and never returned by the API. **Send test email** checks the setup.

## Local accounts

Local sign-in is on when `LOGGED_LOCAL_LOGIN=true`; it defaults to on only when Entra isn't configured. With it on, the sign-in page shows an email and password form under the Microsoft button.

- Passwords are stored with bcrypt. Sign-in attempts are rate-limited per address, and failures are written to the audit log.
- Accounts that enrolled an authenticator must enter a code. A code works once (replay protection), and the clock may be off by 30 seconds either way.
- A break-glass admin created with `LOGGED_BOOTSTRAP_ADMIN_EMAIL` / `_PASSWORD` has no authenticator. Use **Reset sign-in** on it once email works, so it enrols one, or keep it vaulted and watch the audit log.

If clients don't use Microsoft 365, local accounts with an authenticator are the way to give their staff access today.

## Identity providers

### Entra ID

Entra ID is the main sign-in for BlackHawk staff and for clients on Microsoft 365. Setup is in [ENTRA_SETUP.md](ENTRA_SETUP.md). It covers app roles that map to Logged roles, per-client directory IDs, and optional automatic account creation on first sign-in.

### Duo

Duo is usually not a separate sign-in to Logged. It protects the identity provider in front of it:

- **Entra ID with Duo.** Use Duo as an Entra *external authentication method* (or federate through Duo SSO). Entra then sends people through Duo when they sign in to Logged, and Conditional Access can require it for the Logged app.
- **Duo SSO as the identity provider.** Duo SSO can act as a SAML or OIDC provider. Generic OIDC sign-in is on the roadmap; until then, put Duo in front of Entra.

To *watch* Duo, add the **Cisco Duo** connector. It collects authentication logs, including fraud reports ("this wasn't me" on a push, a strong sign of MFA fatigue), and administrator actions such as bypass codes and policy changes. An MSP parent account's Accounts API credentials can read every child account.

### Google Workspace and Okta

As log sources, both are built in: the **Google Workspace** connector (Reports API: sign-ins, suspicious logins, 2-Step Verification changes, admin changes, OAuth grants) and the **Okta** connector (System Log). Setup is in [INTEGRATIONS.md](INTEGRATIONS.md#cloud-connectors).

As a *sign-in* to Logged, Google and Okta users get a local account with an authenticator for now. Generic OpenID Connect sign-in (Google, Okta, Duo SSO, JumpCloud, Ping) is next on the roadmap. It will use the same per-client mapping as Entra: a client record lists which identity provider and domain its people come from.

## API

| Endpoint | Who | |
|---|---|---|
| `POST /api/v1/users` | user admins | `{email, name, role, tenant_id, sign_in?: "entra"\|"local", invite?: true}` → `{user, invite: {sent, link?, sign_in, expires, error?}}` |
| `POST /api/v1/users/{id}/invite` | user admins | Resend, or reset a local user's sign-in |
| `GET/PUT /api/v1/settings/email`, `POST …/email/test` | BlackHawk admins | Email gateway. `PUT {clear: true}` removes it. |
| `POST /api/v1/invites/lookup`, `POST /api/v1/invites/accept` | public, rate-limited | Used by the `/invite` page. The token travels in the request body, never the URL. |
