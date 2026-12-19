# Entra ID setup

One multi-tenant app registration handles three things:

1. **Staff sign-in.** BlackHawk staff sign in from BlackHawk's own directory.
2. **Client sign-in.** Each client's users sign in from *their* directory and see only their organisation.
3. **Log collection.** With admin consent, the same app reads each client's Entra sign-in logs, directory audits and Defender alerts (the `entra_id` connector).

## 1. Register the app (in BlackHawk's directory)

1. Go to Entra admin center → **App registrations → New registration**.
2. Name it **Logged**.
3. Under **Supported account types**, choose *Accounts in any organizational directory (multitenant)*.
4. Set the **Redirect URI** to *Web*, `https://logged.example.com/auth/callback`.
5. Under **Certificates & secrets**, add a client secret. Note the expiry and set a reminder to rotate it.
6. Under **Token configuration**, add the optional claims `email` and `preferred_username` to the ID token.
7. Under **API permissions**, leave *Microsoft Graph → User.Read (delegated)* for sign-in. For log collection, add these **application** permissions and grant admin consent in BlackHawk's directory:
   - `AuditLog.Read.All`: sign-in logs and directory audits. Sign-in logs require Entra ID P1 or P2 in the client directory.
   - `SecurityAlert.Read.All`: Defender XDR alerts, through Graph `security/alerts_v2`.

Set these in the server's `.env`:

```
LOGGED_ENTRA_CLIENT_ID=<Application (client) ID>
LOGGED_ENTRA_CLIENT_SECRET=<secret value>
LOGGED_ENTRA_PROVIDER_TENANT_ID=<BlackHawk's Directory (tenant) ID>
```

To keep log collection on a separate app with its own secret and permissions, set `LOGGED_GRAPH_CLIENT_ID` and `LOGGED_GRAPH_CLIENT_SECRET`. Otherwise the sign-in app is used for both.

## 2. App roles

Under **App roles**, create the six roles below. Set *Allowed member types* to Users/Groups for each.

| Value | Who it is for | Can do |
|---|---|---|
| `Logged.MSSP.Admin` | BlackHawk SOC leads and engineers | Everything: clients, retention, rules, connectors, users, keys |
| `Logged.MSSP.Analyst` | BlackHawk analysts | Investigate and triage every client, edit intel and vulnerabilities |
| `Logged.MSSP.Viewer` | Account managers, NOC | Read-only, every client |
| `Logged.Tenant.Admin` | Client IT lead | Their own organisation: triage, manage their users and API keys |
| `Logged.Tenant.Analyst` | Client security staff | Their own organisation: investigate and triage |
| `Logged.Tenant.Viewer` | Client stakeholders | Their own organisation: read-only dashboards |

Roles are read from the ID token at every sign-in and override the role stored in Logged. If a user holds several roles, the highest applies.

- `MSSP` roles only take effect for users in BlackHawk's directory.
- `Tenant` roles only take effect for users in a client directory.
- A client admin can never grant staff access.

To limit a staff member to specific clients, open **Settings → Users** in Logged. Set *Client access* on that user; leave it empty for all clients.

## 3. Staff

1. In BlackHawk's directory, open **Enterprise applications → Logged → Users and groups**.
2. Assign security groups (for example *SOC-Admins*, *SOC-Analysts*) to the `Logged.MSSP.*` roles.
3. Turn on *Assignment required* so nobody else from BlackHawk's directory can sign in.

## 4. Clients

For each client:

1. In Logged, open **Settings → Clients → (client)**. Add the client's **Entra directory (tenant) ID**. Optionally restrict **email domains** (for example `riverbend.org`).
2. Send the client's Global Administrator the admin-consent link:
   ```
   https://login.microsoftonline.com/<client directory id>/adminconsent?client_id=<Logged client id>&redirect_uri=https://logged.example.com/auth/callback
   ```
   Consent creates the *Logged* enterprise application in their directory.
   - Sign-in only needs `User.Read`.
   - Log collection needs the application permissions above, which the admin is consenting to.
3. In their directory, the client assigns their staff or groups to the `Logged.Tenant.*` roles under **Enterprise applications → Logged**.
4. **Just-in-time access.** Users are created in Logged on first sign-in if they hold a `Logged.Tenant.*` role. Users without a role are created only if *Allow just-in-time sign-in* is enabled on the client in Logged, in which case they get the client's default role. Otherwise, invite users from **Settings → Users**.

How sign-in decides who someone is:

- The Entra `tid` claim is checked against BlackHawk's directory ID. A match means the user is staff.
- Otherwise the `tid` is checked against the directory IDs listed on clients. A match makes them a user of *that* client only.
- Any other directory is refused.
- An invited user (matched by email on first sign-in) can only be claimed by an identity from the directory of the client they were invited to. After that, they are tied to their Entra object ID.
- Only provider admins can change a client's directory IDs.

## 5. Collect the client's Entra and Defender logs

Open **Data sources → Cloud connectors → Add connector → Microsoft Entra ID & Defender** for that client. Set *Client directory ID* to the client's directory ID. Leave the app credentials blank to use the platform app, which the client consented to in step 4.2. The connector pulls:

- sign-ins (`auditLogs/signIns`);
- directory audits (`auditLogs/directoryAudits`);
- Defender XDR alerts (`security/alerts_v2`).

It runs every 5 minutes with a checkpoint, so nothing is missed across restarts.

## Break-glass

Keep one local admin with `LOGGED_LOCAL_LOGIN=true` until Entra sign-in has been tested. Then either set it to `false`, or keep a single vaulted break-glass account and review the audit log for its use. Local sign-in is rate-limited and uses bcrypt, and accounts that accepted an invitation also need an authenticator code. Leave local sign-in on if some clients' users sign in with a Logged password (see [USERS_AND_SIGNIN.md](USERS_AND_SIGNIN.md)).
