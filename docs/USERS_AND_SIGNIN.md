# Users, invitations and sign-in

This page covers how people get into Logged: inviting users, the email gateway that sends invitations, local accounts with authenticator-app MFA, and how identity providers such as Entra ID, Duo, Google and Okta fit in.

There are two separate jobs an identity system can do in Logged. Keep them apart when you plan a client:

| Job | What it means | Where it's set up |
|---|---|---|
| **Sign-in** | Who can open the Logged dashboard, and with which role | Entra ID, on-premises Active Directory, Google Workspace, Okta or another OpenID Connect provider, or a local Logged account with an authenticator app |
| **Log source** | Whose sign-in and admin activity Logged *watches* for attacks | Entra ID, Okta, Duo, Google Workspace and Cloudflare Access connectors ([INTEGRATIONS.md](INTEGRATIONS.md#cloud-connectors)); domain controller Security logs through the collector |
| **Directory (identity source)** | Who exists, who is an admin, who is disabled or stale | Entra ID directory sync; Active Directory sync through the collector |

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

- **Best available** (default) picks, in order: the single sign-on connection that owns the email's domain (Google, Okta or other); Microsoft when Entra ID is set up for that organisation (for BlackHawk staff, the platform's Entra app; for a client, its directory ID on the client record); otherwise a password and an authenticator app.
- **Microsoft work account.** The email links to Logged's Microsoft sign-in. Their organisation's own policies apply, including Conditional Access and MFA.
- **A single sign-on connection** (listed by name, for example *Acme Okta*). The email links to that provider, and the organisation's own MFA and policies apply.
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

Entra ID is the main sign-in for BlackHawk staff and for clients on Microsoft 365. Set it up under **Settings → Sign-in → Microsoft Entra ID**: the application (client) ID, BlackHawk's directory (tenant) ID and a client secret of one multi-tenant app registration. `LOGGED_ENTRA_*` environment variables still work, and the dashboard settings take precedence.

- **Clients sign in through the same app.** Add each client's Entra directory ID on its record (**Clients**). Optionally create accounts automatically on first sign-in with a default role.
- **Roles.** App roles (`Logged.MSSP.*`, `Logged.Tenant.*`) set people's roles. Details are in [ENTRA_SETUP.md](ENTRA_SETUP.md).
- **Client logs.** The same app reads a client's sign-ins, audit logs, Defender alerts and directory once a client admin consents. The consent link is shown in the panel.

### Active Directory (on premises)

Logged runs in the cloud and never connects to a client's domain controllers. Instead, the client's **on-site collector** checks the password:

1. The person types their work email on the sign-in page. Logged sees that the domain belongs to an Active Directory connection and asks for their usual network password.
2. Logged hands the password, over the collector's existing HTTPS connection, to one of the connection's collectors. The collector keeps a long-poll open for this. The password stays in memory for the seconds the check takes, and neither side writes it down.
3. The collector does an LDAP bind as that person to a domain controller, over LDAPS or StartTLS. Plain LDAP is refused. It then reads their groups, nested ones included.
4. AD's answer comes back. Locked-out, disabled, expired-password and must-change-password accounts get a message saying so.
5. Logged links the account, applies the group-to-role mapping, and asks for an **authenticator code**. On a first sign-in, the person sets up an authenticator app right there. That step can be turned off per connection, but leave it on: a password alone is a weak lock on a portal on the internet.

**Set it up** under **Settings → Sign-in → Add connection → Active Directory**:

| Field | Example |
|---|---|
| Organization, email domains | Acme; `acme.com` (the domains people type) |
| Domain controllers | `ldaps://dc01.corp.acme.com`, `ldaps://dc02.corp.acme.com` (tried in order) |
| Base DN | `DC=corp,DC=acme,DC=com` |
| Sign in as | `name@domain` (UPN, the default), `DOMAIN\name` (NetBIOS), or a DN template for other LDAP directories |
| Internal CA certificate | The PEM of the CA behind the domain controllers' certificates, if it isn't publicly trusted. Typical with AD Certificate Services. |
| Collectors | One or more of the client's collectors that can reach the domain controllers on TCP 636 (or 389 with StartTLS) |
| Group to role mapping | AD group names such as `Logged-Admins` → Client admin. The highest mapped role applies at every sign-in, and matching people get an account without an invitation. |

**Rules and limits:**

- **Domain controller certificates.** They need a certificate the collector trusts: one from AD CS with the CA pasted in, or a public one. "Don't verify the certificate" exists for testing only.
- **Break-glass accounts.** An account with a Logged password on an AD domain is checked against that password, not AD.
- **Collectors must be online.** If no listed collector is online, sign-in says the directory can't be reached. List two collectors for resilience.
- **One server.** The collector's long-poll and the sign-in must reach the same Logged server. That's true for the standard single-server deployment. With several replicas, send collector traffic to one of them.
- **First-use enrollment.** Whoever first signs in with a correct password sets up the authenticator. Invite people, or sign them in once while you watch, if that matters. **Reset sign-in** on the user (Settings → Users) clears their authenticator, so they set up a new one at their next sign-in, and emails them.

### Identity sources (directory sync)

Directory sync tells Logged who exists in each client's directory, who is an admin, and who is disabled or unused. The Identity page shows these accounts, and incidents that involve an admin score higher ([DETECTIONS.md](DETECTIONS.md#privileged-accounts)).

- **Entra ID.** The Entra ID connector syncs users and admin roles every 6 hours ("directory" in its *Collect* list, on by default for new connectors). It needs `Directory.Read.All`. Last sign-in times need Entra ID P1 and `AuditLog.Read.All`; without them the sync still runs, without that field.
- **Active Directory.** On the AD connection, turn on **Directory sync** and enter a read-only service account (a DN or `name@domain`) and its password. The password is encrypted at rest and sent only to the collector. The first collector listed reads every user and the built-in admin groups (Domain Admins, Enterprise Admins and others, nested membership included) every 6 hours. The connection shows when it last synced and how many accounts it found. A plain domain user can read all of this by default.

Both work alongside the logs: domain controller Security events (logons 4624/4625, lockouts 4740, group changes 4728/4732/4756) still reach Logged through the collector as before.

### Duo

Duo is usually not a separate sign-in to Logged. It protects the identity provider in front of it:

- **Entra ID with Duo.** Use Duo as an Entra *external authentication method* (or federate through Duo SSO). Entra then sends people through Duo when they sign in to Logged, and Conditional Access can require it for the Logged app.
- **Duo SSO as the identity provider.** Add it under **Settings → Sign-in** as *Other OpenID Connect* (Duo SSO → Applications → Generic OIDC Relying Party), as described below.

To *watch* Duo, add the **Cisco Duo** connector. It collects authentication logs, including fraud reports ("this wasn't me" on a push, a strong sign of MFA fatigue), and administrator actions such as bypass codes and policy changes. An MSP parent account's Accounts API credentials can read every child account.

### Google, Okta and other OpenID Connect providers

**Settings → Sign-in** (BlackHawk admins). Each *connection* lets one organisation's people sign in with their own identity provider. A connection belongs to BlackHawk Data or to one client and owns one or more email domains.

How people reach it:

- **From the sign-in page.** They type their work email and choose **Continue**. Logged looks up the domain and sends them to that organisation's provider. The answer depends only on the domain, so the page doesn't reveal who has an account. Domains without a connection get the password step (when local sign-in is on).
- **With the "Sign in with Google" button.** It appears once BlackHawk's Google app and at least one Google connection exist. Logged works out the organisation from the Google Workspace domain on the account.
- **From an invitation.** Invitations for a connection's domains link straight to it.

Rules that always apply:

- The email must be verified by the provider, and its domain must be one of the connection's domains.
- An existing Logged account is linked on first sign-in only if it belongs to the connection's organisation. An account already linked to another identity can't be taken over.
- Personal Google accounts (Gmail) are refused; only Google Workspace accounts are accepted.
- Without an invitation, a new person is let in only when the connection creates accounts on first sign-in (with a role you choose), or when one of their groups maps to a role.
- When groups map to roles, the highest mapped role is applied at every sign-in, so changes in the identity provider carry over.

#### Google Workspace

1. **Once, for BlackHawk.** In Google Cloud console → APIs & Services → Credentials, create an **OAuth client ID** of type *Web application*. Set the OAuth consent screen's user type to **External**, so other Workspace organisations can use it (it only asks for `openid email profile`). Add the redirect URI shown under **Settings → Sign-in → Google app** (`https://<your server>/auth/sso/callback`). Paste the client ID and secret there.
2. **Per client.** Add a connection: provider *Google Workspace*, the client, and its Workspace domains. Optionally let first sign-ins create accounts with a role.

Google doesn't send group membership in sign-in tokens, so use invitations, or automatic account creation with a role, and adjust roles in Logged.

#### Okta

1. In the client's Okta admin console: **Applications → Create App Integration → OIDC - OpenID Connect → Web Application**.
    - Sign-in redirect URI: the one shown in the connection form (`https://<your server>/auth/sso/callback`).
    - Grant type: Authorization Code.
    - Assign the people or groups who should have access.
2. Optional, to map groups to roles: on the app's **Sign On** tab, edit **OpenID Connect ID Token** and set a *Groups claim filter*, for example `groups` *Starts with* `Logged-`. Logged requests the `groups` scope automatically when a mapping exists.
3. In Logged, add a connection with:
    - provider *Okta*, the client, and its email domains;
    - the issuer (`https://acme.okta.com`, or a custom authorization server such as `https://acme.okta.com/oauth2/default`);
    - the client ID and secret;
    - any group mappings (for example `Logged-Admins` → Client admin).

#### Other providers (Duo SSO, JumpCloud, Ping, Auth0, Keycloak, OneLogin)

Choose **Other OpenID Connect**. Then enter:

- the issuer, where Logged reads `/.well-known/openid-configuration`;
- the client ID and secret;
- optional extra scopes.

Use the same redirect URI. Group mapping works when the provider puts a `groups` claim in the ID token.

Logged checks the issuer when you save. It uses the authorization-code flow with PKCE, a nonce and a signed state cookie, and verifies the ID token's signature, issuer, audience and expiry. Client secrets are encrypted at rest and never returned.

#### As log sources

Separately from sign-in, the **Google Workspace** connector (Reports API: sign-ins, suspicious logins, 2-Step Verification changes, admin changes, OAuth grants) and the **Okta** connector (System Log) collect each client's identity activity for detection. Setup is in [INTEGRATIONS.md](INTEGRATIONS.md#cloud-connectors).

## API

| Endpoint | Who | |
|---|---|---|
| `POST /api/v1/users` | user admins | `{email, name, role, tenant_id, sign_in?: "entra"\|"local", invite?: true}` → `{user, invite: {sent, link?, sign_in, expires, error?}}` |
| `POST /api/v1/users/{id}/invite` | user admins | Resend, or reset a local user's sign-in |
| `GET/PUT /api/v1/settings/email`, `POST …/email/test` | BlackHawk admins | Email gateway. `PUT {clear: true}` removes it. |
| `POST /api/v1/invites/lookup`, `POST /api/v1/invites/accept` | public, rate-limited | Used by the `/invite` page. The token travels in the request body, never the URL. |
| `GET /api/v1/settings/sso`, `PUT …/sso/google`, `POST/PUT/DELETE …/sso/connections/{id}` | BlackHawk admins | Google app and single sign-on connections |
| `GET /api/v1/sso/connections` | user admins | Connections they can invite people to (their own organisation's) |
| `POST /auth/discover` | public, rate-limited | `{email}` → `{method: "sso"\|"entra"\|"password"\|"local"\|"none", url?, name?}`, per domain (`password` = Active Directory) |
| `POST /auth/local` | public, rate-limited | `{email, password, code?}`: Logged passwords, and Active Directory passwords for AD domains; answers `mfa_required` or `mfa_enroll` (with the authenticator secret) when a code is needed |
| `GET/PUT /api/v1/settings/entra` | BlackHawk admins | BlackHawk's Entra app |
| `GET /api/v1/tenants/{c}/identities?privileged=1&q=` | event search | Directory accounts with counts |
| `GET /api/v1/collectors/auth-wait`, `POST …/auth-result`, `POST …/dns-result`, `POST …/directory` | collector token | The collector's side of AD sign-in, client DNS lookups ([INVESTIGATION.md](INVESTIGATION.md#client-dns-servers-internal-names)) and directory sync |
| `GET /auth/sso/login?conn=<id>\|google&hint=&return=`, `GET /auth/sso/callback` | public | The sign-in redirect and its return |
