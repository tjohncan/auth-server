# API Documentation

HTTP endpoints for the OAuth2 authentication server.

A path the server serves, asked with a method it doesn't take, answers
`405 {"error": "Method not allowed"}` with an `Allow` header naming the methods it does
(`HEAD` comes with `GET`). A path it doesn't serve answers `404`. `OPTIONS` is the
exception: it's answered only on the paths a browser may call from another origin
(`/token`, `/revoke`, `/userinfo`, `/.well-known/jwks.json` and
`/.well-known/oauth-authorization-server`), as a CORS preflight, and is `404` on any other.

A `5xx` means the server failed, as during a database fault, and says nothing about what was
sent: keep any tokens and credentials, and try again. A refused credential is never a `5xx`.

Any request body that is not form-encoded is checked for JSON string escapes before the
endpoint runs. A body containing an escape that cannot be decoded (an escaped NUL, a lone
UTF-16 surrogate, a malformed or unknown escape) is refused with
`400 {"error": "Invalid JSON string escape"}`, whichever field carries it. A body that isn't
well-formed UTF-8, as JSON has to be, is refused the same way, with
`400 {"error": "Request body is not valid UTF-8"}`.

A query string or form-encoded body is checked the same way, as it decodes. One holding anything
but well-formed UTF-8, or an encoded NUL (`%00`), is refused with
`400 {"error": "Request parameters are not valid UTF-8 text"}`, whichever parameter carries it.
An endpoint given a `Content-Type` it doesn't take answers `415`.

A new username, email address or code name must match the server's pattern for it, set in
auth.conf (`username_pattern`, `email_pattern`, `code_name_pattern`). By default:
- Usernames and code names are letters, digits and `. _ + -`, with no dot first, last or doubled.
- Addresses take one conservative real-world shape, like `name@example.com`.

A password, or a secret supplied for a key, must match `password_pattern` or
`machine_secret_pattern`. Those have no default pattern, though `auth.conf.example` asks 32
characters of a supplied secret. A value that doesn't match answers `400`, naming the rule.

Patterns apply only when a value is created or set. A username or address stored before a
pattern was set or changed still signs in, is still found by provisioning, and still gets reset
and passwordless links. Every value is also checked for length, control characters and
well-formed UTF-8.

A paged list's `total` counts all its rows, whatever the page. The count comes with the rows, so
a page past the last one says 0.

A timestamp in a response (`added_at`, `verified_at`, `confirmed_at`, `generated_at`) is UTC,
written `YYYY-MM-DD HH:MM:SS`, to the second, on SQLite and PostgreSQL alike; one that hasn't
happened is `null`. `connected_at`, and the `exp` and `iat` of tokens, are Unix seconds.

## Table of Contents

1. [Admin API (Localhost-Only)](#admin-api-localhost-only)
2. [Organization Management API (Session Auth)](#organization-management-api-session-auth)
3. [Organization Management API (Org-Key Auth)](#organization-management-api-org-key-auth)
4. [OAuth2 Endpoints (Public)](#oauth2-endpoints-public)
5. [Protecting an MCP Server](#protecting-an-mcp-server)
6. [User Account Endpoints (Session Auth)](#user-account-endpoints-session-auth)
7. [Email Verification Endpoints](#email-verification-endpoints)
8. [Password Reset Endpoints](#password-reset-endpoints)
9. [Passwordless Login Endpoints](#passwordless-login-endpoints)
10. [MFA Endpoints (Session Auth)](#mfa-endpoints-session-auth)
11. [RS User Provisioning API (RS Key Auth)](#rs-user-provisioning-api-rs-key-auth)
12. [Invitation Endpoints (Public)](#invitation-endpoints-public)

---

## Health Check

### GET /health

Returns server status. No authentication required.

**Response** (200 OK):
```json
{"status":"ok"}
```

---

## Admin API (Localhost-Only)

Administrative endpoints for initial setup and tenant management.
**Served only on the admin listener**: a Unix socket (`admin_socket`, default
`./data/admin.sock`, mode 0600), and loopback TCP as well where `admin_port` is set
(127.0.0.1, and ::1 where the host has it). The public port (`server_port`) refuses them with
`403 Forbidden`, however local the request.

The examples call them with the server's own client, run from the server's directory as its
user. It reads `auth.conf` for the socket (else the port), sends the JSON body from standard
input with `-` (which keeps a password out of the process list), and prints the answer:

```bash
./auth-server --admin METHOD PATH [JSON | -]
```

It exits 0 for a 2xx answer, 1 for any other (its status on standard error), and 2 if the call
couldn't be made. curl works as well:
`curl --unix-socket ./data/admin.sock -H 'Content-Type: application/json' -d @body.json http://localhost/api/admin/...`

Request bodies here follow the same rule as in the Organization Management API below. A field
of another kind, such as `12345` for a name or secret, is refused with `400`, naming the field.
A field sent as `null` counts as left out, so it takes its default, where it has one.

### Security Model

- **Access Control**: a listener of their own. On the socket, its file's mode decides who may
  connect: 0600 (the default) lets in the server's own user and root, 0660 its group too
  (`admin_socket_mode`), and each connection's uid is logged. A TCP port lets in any process
  on the host, whichever user runs it: set `admin_port` only where that's acceptable. Nothing a
  proxy forwards to the public port reaches these endpoints.
- **No proxies**: a request carrying `X-Real-IP` or `X-Forwarded-For` is refused, in case a
  proxy is ever pointed at the admin listener by mistake. Don't publish or forward an admin
  port.
- **Not from a browser**: a request whose `Host` isn't `localhost`, `127.0.0.1` or `[::1]`
  (any port), or that carries `Origin` or any `Sec-Fetch-*` header, is refused. A web page in
  a browser that can reach the port over loopback (one on the server, or behind an `ssh -L`
  tunnel) could otherwise use these endpoints, by DNS rebinding even reading the answers.
  That matters on a TCP port: no browser can open a Unix socket. `./auth-server --admin`,
  curl and wget send none of those headers.
- **Use Case**: Shell access to the server host, as the server's user (or root, or the
  socket's group) = trusted admin
- **Transport**: HTTP acceptable (a Unix socket, or localhost loopback)
- **Audience**: Server administrators via `./auth-server --admin`, curl or scripts

---

### POST /api/admin/bootstrap

Bootstrap the authentication system with initial organization and management UI.

**Purpose**: One-time setup to create system organization, 
   management API resource server, management UI client, and first admin user.

**Note**: NOT idempotent - fails if requested organization code_name or username already exists.
A deactivated account's username counts as existing: the account keeps it, and can be
reactivated. A bootstrap that fails part-way (a `500`) makes nothing, so the same request can
be sent again once the cause is fixed.

Reactivate it by its username (`POST /api/admin/users/activate`).

**Request Body**:
```json
{
  "org_code_name": "system",
  "org_display_name": "System Organization",
  "username": "admin",
  "password": "SecurePassword123!"
}
```

| Field            | Type   | Required  | Description                                                |
|------------------|--------|-----------|------------------------------------------------------------|
| org_code_name    | string | No        | Organization code name (default: "system")                 |
| org_display_name | string | No        | Organization display name (default: "System Organization") |
| username         | string | Yes       | Admin username                                             |
| password         | string | Yes       | Admin password (plaintext, will be hashed)                 |

**Success Response** (200 OK):
```json
{
  "message": "Bootstrap successful",
  "organization_code_name": "system"
}
```

**Error Responses**:

- **403 Forbidden** (not on the admin listener, or not from this host):
```json
{"error": "Admin endpoints are served only on the admin listener, from this host"}
```

- **409 Conflict** (organization exists):
```json
{"error": "Organization 'system' already exists. Use a different org_code_name."}
```

- **409 Conflict** (the username exists, a deactivated account's included):
```json
{"error": "Username 'admin' already exists. Use a different username."}
```

- **400 Bad Request** (validation error):
```json
{"error": "username and password are required"}
```

- **500 Internal Server Error** (a step failed part-way; nothing is left made):
```json
{"error": "Bootstrap failed"}
```

**Creates**:
1. Organization (with provided/default code_name)
2. Resource Server (code_name: "management_api", address: "<public base URL>/api")
3. Client (code_name: "management_ui", type: "public", grant: "authorization_code", universal: true)
4. Redirect URI ("<public base URL>/callback")
5. Client-Resource-Server link (management_ui can access management_api)
6. User account with hashed password
7. Organization admin privilege for user

The public base URL comes from `server_host` and `server_port`: `http://localhost:PORT` while
`server_host` is `localhost`, `https://HOST` otherwise. Set `server_host` before bootstrapping,
since bootstrap can't be re-run to change these. To change it later, see
[Changing `server_host`](../deployment/README.md#changing-server_host).

The management UI client is created with `require_mfa` off, and should stay that way: the
console is where users enroll their first MFA method, and `/authorize` turns away a user
with no enrolled method when the client requires MFA. For admin work, MFA follows each
admin's own `require` setting: with it on, `/login` asks for the factor before the console
loads; having a factor does not by itself demand it. A `require_mfa` set on the management
client anyway applies when the console signs in through `/authorize`, not to admin API
calls, which authenticate by session cookie.

**Example**:
```bash
./auth-server --admin POST /api/admin/bootstrap - <<'EOF'
{
  "username": "admin",
  "password": "MySecurePassword123!"
}
EOF
```

---

### POST /api/admin/organizations

Create a new organization (tenant).

**Purpose**: Add new tenant organization. 
    Org admin will configure resources/clients via management UI.

**Idempotency**: NOT idempotent - fails if code_name already exists.

**Request Body**:
```json
{
  "code_name": "aaacorp",
  "display_name": "Triple A Corporation",
  "note": "Production tenant for AAA"
}
```

| Field        | Type   | Required  | Description                      |
|--------------|--------|-----------|----------------------------------|
| code_name    | string | Yes       | Unique organization identifier   |
| display_name | string | Yes       | Human-readable organization name |
| note         | string | No        | Optional description             |

**Success Response** (200 OK):
```json
{
  "organization_id": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
  "code_name": "aaacorp",
  "display_name": "Triple A Corporation"
}
```

**Error Responses**:

- **403 Forbidden** (not on the admin listener, or not from this host)
- **409 Conflict** (code_name exists):
```json
{"error": "Organization already exists"}
```
- **500 Internal Server Error** (the server failed, which says nothing about the code_name)

**Example**:
```bash
./auth-server --admin POST /api/admin/organizations - <<'EOF'
{
  "code_name": "aaacorp",
  "display_name": "Triple A Corporation"
}
EOF
```

---

### POST /api/admin/users

Create a user account (not attached to any organization or client).

**Purpose**: Create user who can later be granted org admin privileges or added to clients.

**Idempotency**: NOT idempotent - fails if username or email already exists, a deactivated
account's included.

**Request Body**:
```json
{
  "username": "tiger",
  "email": "tiger@example.com",
  "password": "T1g3rzP4$$w0rd"
}
```

| Field    | Type   | Required  | Description                          |
|----------|--------|-----------|--------------------------------------|
| username | string | Yes       | Unique username                      |
| email    | string | No        | Email address                        |
| password | string | Yes       | Password (plaintext, will be hashed) |

The user signs in with the username. An address given here goes on the account unverified, and
nothing is sent to it, so it can't be signed in with, or take reset links, until the user verifies
it from their account (in a build with email support).

**Success Response** (200 OK):
```json
{
  "user_id": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
  "username": "tiger",
  "email": "tiger@example.com"
}
```

**Error Responses**:

- **400 Bad Request** (no username or no password):
```json
{"error": "username and password are required"}
```
- **403 Forbidden** (not on the admin listener, or not from this host)
- **409 Conflict** (username or email exists):
```json
{"error": "User already exists"}
```
- **500 Internal Server Error** (the server failed, which says nothing about the username or email)

**Example**:
```bash
./auth-server --admin POST /api/admin/users - <<'EOF'
{
  "username": "tiger",
  "email": "tiger@example.com",
  "password": "T1g3rzP4$$w0rd"
}
EOF
```

---

### POST /api/admin/org-admins

Grant organization admin privileges to a user.

**Purpose**: Make user an admin of an organization (can manage org resources via UI).

**Idempotency**: Idempotent - succeeds if user is already an admin.

**Request Body**:
```json
{
  "username": "tiger",
  "org_code_name": "aaacorp"
}
```

| Field         | Type   | Required  | Description                          |
|---------------|--------|-----------|--------------------------------------|
| username      | string | Yes       | Username of user to grant privileges |
| org_code_name | string | Yes       | Organization code name               |

**Success Response** (200 OK):
```json
{
  "user_id": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
  "message": "User 'tiger' is now an admin of organization 'aaacorp'"
}
```

**Error Responses**:

- **403 Forbidden** (not on the admin listener, or not from this host)
- **404 Not Found** (user or organization doesn't exist):
```json
{"error": "User not found"}
```
```json
{"error": "Organization not found"}
```
- **500 Internal Server Error** (the server failed, which says nothing about either)

**Example**:
```bash
./auth-server --admin POST /api/admin/org-admins - <<'EOF'
{
  "username": "tiger",
  "org_code_name": "aaacorp"
}
EOF
```

---

### GET /api/admin/org-admins

An organization's admins: up to 100, oldest grant first, and `total` counts them all. Who
administers it, and whom to take away (below).

**Query**: `org_code_name` (required)

**Success Response** (200 OK):
```json
{
  "admins": [
    {"user_id": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4", "username": "tiger", "is_active": true}
  ],
  "total": 1
}
```

`username` is `null` for an account without one.

**Error Responses**:
- **400** — missing or invalid org_code_name
- **403** — not on the admin listener, or not from this host
- **404** — organization not found

**Example**:
```bash
./auth-server --admin GET "/api/admin/org-admins?org_code_name=aaacorp"
```

---

### DELETE /api/admin/org-admins

Take a user's admin of an organization away: someone who left the tenant's company, or a step
in evicting a tenant (see `POST /api/admin/organizations/deactivate`). It ends with the user's
next request, session or not, since every org-admin check reads the grant; the account itself is
untouched. Idempotent, as granting is: a user who wasn't its admin is left as they were.

It works whatever the account's state. A deactivated account keeps its grants, and has them again
if it's reactivated, so take them away while it's off, as the compromise steps do: the account is
deactivated first.

**Request Body**: `org_code_name`, and the user as `user_id` (as the listing above gives it) or
`username`, one of the two.

```json
{
  "user_id": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
  "org_code_name": "aaacorp"
}
```

**Success Response** (200 OK):
```json
{
  "user_id": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
  "message": "The user is not an admin of organization 'aaacorp'"
}
```

**Error Responses**:
- **400** — missing org_code_name; neither username nor user_id, or both; any of them malformed
- **403** — not on the admin listener, or not from this host
- **404** — user or organization not found

**Example**:
```bash
./auth-server --admin DELETE /api/admin/org-admins - <<'EOF'
{"username": "tiger", "org_code_name": "aaacorp"}
EOF
```

---

### POST /api/admin/organizations/deactivate

Switch an organization off: its resource servers and clients stop working, and their tokens stop
passing introspection and `/userinfo`, as when its own admins switch it off. It's the same
`is_active`, so whoever still administers the organization, or holds one of its keys, can switch
it back on (`PUT /api/admin/organizations`).

Switching it off suspends what the tenant's own servers hold rather than revoking it: its
resource-server and client keys, and its clients' refresh and access tokens, are refused while the
organization is off and work again once it's on. That suits handing it back to the same tenant. To
hand it to someone else, or for good, end them first. Mint yourself a key
(`POST /api/admin/organization-keys`), and with it, on the organization's own endpoints, revoke
each resource-server and client key, and deactivate each client and resource server, which stay
off until someone switches each back on. The steps below then revoke that key with the rest.

Tenants manage their own organizations; to evict one, leave it nothing to manage with first:

1. List its admins (`GET /api/admin/org-admins`) and take each away
   (`DELETE /api/admin/org-admins`), those with a deactivated account included: reactivated,
   it would have its grant again.
2. List its keys (`GET /api/admin/organization-keys`) and revoke each
   (`DELETE /api/admin/organization-keys`).
3. Deactivate it.

Idempotent: an organization already off is left as it is.

**Request Body**:
```json
{
  "organization_code_name": "aaacorp"
}
```

**Success Response** (200 OK):
```json
{
  "message": "Organization deactivated"
}
```

**Error Responses**:
- **400** — missing or invalid organization_code_name
- **403** — not on the admin listener, or not from this host
- **404** — organization not found

**Example**:
```bash
./auth-server --admin POST /api/admin/organizations/deactivate - <<'EOF'
{"organization_code_name": "aaacorp"}
EOF
```

---

### POST /api/admin/organizations/activate

Switch an organization back on, as its own admins can. The same body and answers as
`POST /api/admin/organizations/deactivate`, with `"message": "Organization activated"`.
Idempotent. An organization switched off can't be given a key
(`POST /api/admin/organization-keys` answers 404), so to hand one back to a tenant, activate it
first. Activating brings back every key and token that wasn't revoked: see
`POST /api/admin/organizations/deactivate` for ending the old tenant's before the switch.

---

### POST /api/admin/client-documents

**Purpose**: Register an MCP agent's client document for a resource server. An agent such as
Claude Code identifies itself by the HTTPS URL of a small JSON document its publisher hosts
(a Client ID Metadata Document): its name and the redirect URIs it accepts codes at.
auth-server never fetches one. The operator fetches it and registers it here, vouching that the
URL's publisher wrote it, which is why it's the admin listener's alone: a tenant who could would
put another app's name over redirect URIs of their own. Each registration is an ordinary public
client in the resource server's organization, linked to that one resource server; the same URL
for another resource server is another client, with its own consent. Agents are registered
only while `client_id_documents` is on, so a server that starts with it off and none registered
reads nothing for them.

auth-server never sees the fetch, so fetching the document from its own URL, and not from a
mirror or a copy, is the operator's part. `url` names where it came from, and a document whose
`client_id` is anything else is refused, which makes a slip visible.

**Idempotency**: Idempotent. The same document again changes nothing; a changed one updates the
client's name and its redirect URIs, writing only what changed. A setting the request names
changes; one it leaves out keeps the client's value, and takes its default only when the client
is made, so a scheduled registration that leaves settings out undoes nothing. A client that was
deactivated stays deactivated.

**Query Parameters**:

| Parameter | Required | Description |
|---|---|---|
| `url` | Yes | The URL the document was fetched from, which must be its `client_id`. Percent-encode it if it holds `&`, `+` or `%` |
| `resource_server_id` | Yes | The resource server the agent may sign in to |
| `any_user` | Yes | `true`: any user may sign in through the agent. `false`: only users linked to its client |
| `require_mfa` | No | `true` or `false` (default) |
| `access_token_ttl_seconds` | No | Default 3600, at most `max_access_token_ttl_seconds` |
| `refresh_token_ttl_seconds` | No | 0 or more, or -1 (default): no limit |
| `maximum_session_seconds` | No | 1 or more, or -1 (default): no limit |

**Request Body**: the document, as fetched from its URL. It must be:
- one well-formed JSON object of at most 5 KB, each name in it once;
- `client_id`: an `https` URL with a host and a path other than `/`, no userinfo, query, fragment
  or `.` and `..` segments, at most 255 bytes, and no resource server's address;
- `client_name`;
- `redirect_uris`: 1 to 16, each `https`, `http` on `127.0.0.1`, `[::1]` or `localhost` (any
  port matches, as for any client), or a private-use scheme in RFC 8252's reverse-domain form,
  such as `com.example.app:/callback`; at most 500 bytes, no fragment, none twice;
- in `client_id` and every redirect URI: printable ASCII without spaces, no `\`, and no `@` or
  `%` in an `https` host. A browser ends a host at `\` where other parsers read on to an `@`, so
  these keep the host a page shows the same as the host the browser goes to. An
  internationalized host is given as its punycode (`xn--…`). An `http` redirect URI has no `@`
  anywhere;
- no `client_secret`, and an auth method of `none`: from `token_endpoint_auth_methods_supported`
  if it's there, else `token_endpoint_auth_method`, else `none`;
- not both `jwks` and `jwks_uri`, and no private key in `jwks`: no `d`, `p`, `q`, `dp`, `dq`,
  `qi`, `oth` or `k` member. auth-server reads neither, but a document holding a private key
  has leaked it;
- `authorization_code` among its `grant_types` and `code` among its `response_types`, where
  they're there. `refresh_token` among its grant types gives the client refresh tokens.

**Response** (200 OK):
```json
{
  "client_id": "8c2f0e1d4b5a49c7a1e2f3d4c5b6a798",
  "url": "https://claude.ai/oauth/claude-code-client-metadata",
  "created": true,
  "changed": true
}
```

`client_id` is the client's own ID, which tokens carry; the agent signs in with the URL.

**Error Responses**:

- **400 Bad Request** (a document or parameter refused, saying why)
- **403 Forbidden** (not on the admin listener, or not from this host)
- **404 Not Found** (the resource server isn't there, or isn't active)
- **409 Conflict** (`client_id_documents` is off; or the URL is a resource server's address, or is registered for another
  resource server at the same address, where a URL and a resource would name two clients; or
  an active client in the resource server's organization already has the code name the new
  client would take, `doc-` and 32 hex digits). An organization sets its resource servers'
  addresses itself, so for a URL that is one the answer names the server and its organization,
  and the operator can change it: `POST /api/admin/organization-keys` for that organization, then
  `PUT /api/admin/resource-servers` with the key. A deactivated organization can't be given a key,
  or use one, so activate it first (`POST /api/admin/organizations/activate`)
- **500 Internal Server Error** (the server failed; nothing is left made)

**Example**:
```bash
url=https://claude.ai/oauth/claude-code-client-metadata
curl -s "$url" |
  ./auth-server --admin POST "/api/admin/client-documents?url=$url&resource_server_id=<id>&any_user=true" -
```

A document that changes is registered again the same way, and a scheduled job can do it.

---

### DELETE /api/admin/client-documents

Withdraw an agent's registration for a resource server, on the admin listener only. This is the
operator's "no" to a registration's "yes", for when the operator stops vouching for the
publisher or the registration was made in error. A tenant can't undo it, as a tenant could undo
deactivating the client. In one transaction:
- the document's redirect URIs are removed, so nothing signs in through the client, whatever its
  active flag says;
- its codes not yet exchanged are spent, so a code issued just before is refused at `/token`
  afterwards, as a replayed one is;
- every grant any user holds for it is revoked: refresh tokens and the access tokens issued from
  them, and the access token of a sign-in that issued no refresh token.

After it, `/token` refuses the registration's codes and refresh tokens, whenever they were made.
So a sign-in caught in flight by the withdrawal, whose code lands after the transaction spent the
others, gets at most an access token. Revoked access tokens read as inactive at
[`POST /introspect`](#post-introspect) and `/userinfo`. A resource server that verifies tokens
itself accepts one until it expires, which is an hour unless the registration set
`access_token_ttl_seconds`.

The registration itself stays, so the organization API still guards the client, and registering
the document again restores its redirect URIs.

**Query Parameters**: `url` and `resource_server_id`, both required.

**Response** (200 OK): how many grants were revoked, and how many codes spent.
```json
{
  "client_id": "8c2f0e1d4b5a49c7a1e2f3d4c5b6a798",
  "url": "https://claude.ai/oauth/claude-code-client-metadata",
  "grants_revoked": 3,
  "codes_voided": 0
}
```

**Error Responses**:

- **400 Bad Request** (a parameter missing)
- **403 Forbidden** (not on the admin listener, or not from this host)
- **404 Not Found** (the URL isn't registered for that resource server, or no agent is
  registered on this server)
- **500 Internal Server Error** (the server failed; nothing is changed)

**Example**:
```bash
./auth-server --admin DELETE "/api/admin/client-documents?url=https://claude.ai/oauth/claude-code-client-metadata&resource_server_id=<id>"
```

---

### POST /api/admin/users/activate

Activate a user account. Idempotent — activating an already-active user succeeds silently without touching the row.

Reactivation restores the account, not what deactivation closed: the user signs in again, and
no earlier session, token or emailed link comes back. That includes one created in the instant a
deactivation ran, which escaped it: reactivating closes whatever the account holds.

**Request Body**:
```json
{
  "user_id": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"
}
```

| Field    | Type   | Required       | Description                                         |
|----------|--------|----------------|-----------------------------------------------------|
| user_id  | string | One of the two | 32-character hex UUID                               |
| username | string | One of the two | The account's username, whatever the account's state |

**Success Response** (200 OK):
```json
{
  "message": "User activated"
}
```

**Error Responses**:
- **400** — neither user_id nor username, or both, or one malformed
- **403** — not on the admin listener, or not from this host
- **404** — user not found

**Example**:
```bash
./auth-server --admin POST /api/admin/users/activate - <<'EOF'
{"username": "alice"}
EOF
```

---

### POST /api/admin/users/deactivate

Deactivate a user account. Idempotent — deactivating an already-inactive user succeeds, and closes anything the account still has open.

Deactivated users cannot log in or create new sessions. Deactivation also closes the user's sessions, revokes their refresh and access tokens, spends any authorization code not yet exchanged, and voids any password-reset, passwordless-login, invitation or email-verification link still outstanding, so reactivating the account later brings none of them back: whoever held them has to sign in again. A resource server that validates access tokens locally against `/.well-known/jwks.json` cannot see deactivation or revocation, because a self-contained token carries no liveness state, and will keep accepting one until its `exp`. Resource servers that need deactivation to take effect immediately should use `POST /introspect`.

Deactivation doesn't change the password, and the user can't change it while deactivated: no
reset link can be requested or used, and nobody can sign in. The operator can, with
`POST /api/admin/users/set-password`. After a compromise, the order is:

1. Deactivate.
2. Set a new password and give it to the user out of band.
3. Reset MFA (`POST /api/admin/users/reset-mfa`), since whoever held the account may have
   enrolled a factor or regenerated recovery codes of their own, and that isn't one stolen.
4. Check the user's addresses (`GET /api/admin/users/emails`). An address someone added and
   verified while they held the account still takes password-reset links, and passwordless
   sign-in links if they turned that on. If one looks suspicious (the user doesn't recognize
   it, or it was added or verified during the compromise), remove it
   (`DELETE /api/admin/users/emails`). Nothing needs removing if everything checks out.
5. If the user administers an organization, check what their session could have left there,
   which none of the steps above touches. The most dangerous is a redirect URI on a host
   nobody recognizes. There's no consent screen, so any signed-in user of that client who
   follows a crafted `/authorize` link sends their code there. Also look for:
   - resource-server and client keys (their listings show when each was generated);
   - clients and resource servers nobody asked for, and links between them;
   - a client's `require_mfa` turned off;
   - a resource server's `allow_user_provisioning` turned on.

   Remove or revert what was added or changed during the compromise, with another admin's
   session or an organization key (`POST /api/admin/organization-keys`). If the user shouldn't
   administer it any more, take the grant away (`DELETE /api/admin/org-admins`). The listings
   don't show dates. In the database, each of those tables records when a row was created and
   last changed (`created_at`, `updated_at`). With history tables on, earlier versions of
   changed rows are kept there.

   A client key removed this way mints nothing more, but the access tokens it already minted
   stay valid until they expire: up to the client's `access_token_ttl_seconds`, which the
   session could have raised first, and reverting it doesn't shorten them. To end them, unlink
   that client from each of its resource servers and link it again, which revokes its access
   tokens for each (`DELETE /api/admin/client-keys` says more). Deactivating the client only
   suspends them.
6. Reactivate.

The old password works at no point in between.

**Request Body**:
```json
{
  "user_id": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"
}
```

| Field    | Type   | Required       | Description                                         |
|----------|--------|----------------|-----------------------------------------------------|
| user_id  | string | One of the two | 32-character hex UUID                               |
| username | string | One of the two | The account's username, whatever the account's state |

**Success Response** (200 OK):
```json
{
  "message": "User deactivated"
}
```

**Error Responses**:
- **400** — neither user_id nor username, or both, or one malformed
- **403** — not on the admin listener, or not from this host
- **404** — user not found

**Example**:
```bash
./auth-server --admin POST /api/admin/users/deactivate - <<'EOF'
{"username": "alice"}
EOF
```

---

### POST /api/admin/users/reset-mfa

Reset a user's MFA, for someone who has lost every factor and every recovery code. All of the
user's MFA methods are removed, confirmed or not; their recovery codes are revoked; and `require`
is turned off. They then sign in with their password and enroll a new factor, as the first time.
Resetting a user who has no MFA succeeds; a setup they started and never confirmed is removed too.

This is the one way past a user's second factor, and the next factor is enrolled with the
password alone, so confirm who is asking before running it. The password and existing sessions
are left alone. A factor stolen rather than lost usually means the password went with it: deactivate
the user too, and follow the recovery order under `POST /api/admin/users/deactivate`.

**Request Body**:
```json
{
  "user_id": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"
}
```

| Field    | Type   | Required       | Description                                         |
|----------|--------|----------------|-----------------------------------------------------|
| user_id  | string | One of the two | 32-character hex UUID                               |
| username | string | One of the two | The account's username, whatever the account's state |

**Success Response** (200 OK):
```json
{
  "message": "MFA reset"
}
```

**Error Responses**:
- **400** — neither user_id nor username, or both, or one malformed
- **403** — not on the admin listener, or not from this host
- **404** — user not found

**Example**:
```bash
./auth-server --admin POST /api/admin/users/reset-mfa - <<'EOF'
{"username": "alice"}
EOF
```

---

### POST /api/admin/users/set-password

Set a user's password, for an operator handing one over out of band: after a compromise, or
in a build without email, where there is no reset link to send. No current password is needed,
and it works whether or not the account is active; it doesn't reactivate one. Any
password-reset link or invitation still outstanding is voided, since either could set another
password over this one.

Sessions and tokens are left alone, apart from sessions still waiting on MFA for a user who
requires it, which close; deactivation is what evicts the rest, so after a compromise
follow the order under `POST /api/admin/users/deactivate`. The password has the same minimum
length as any other. Nothing makes the user change it at their next sign-in: give it to them by
a channel you trust, and they can change it themselves once signed in.

**Request Body**:
```json
{
  "user_id": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
  "password": "a temporary password"
}
```

| Field    | Type   | Required       | Description                                         |
|----------|--------|----------------|-----------------------------------------------------|
| user_id  | string | One of the two | 32-character hex UUID                               |
| username | string | One of the two | The account's username, whatever the account's state |
| password | string | Yes            | The new password                                    |

**Success Response** (200 OK):
```json
{
  "message": "Password set"
}
```

**Error Responses**:
- **400** — neither user_id nor username, or both, or one malformed; missing password, or a password below the minimum length
- **403** — not on the admin listener, or not from this host
- **404** — user not found

**Example**:
```bash
./auth-server --admin POST /api/admin/users/set-password - <<'EOF'
{"username": "alice", "password": "a temporary password"}
EOF
```

---

### GET /api/admin/users/emails

List a user's email addresses, with when each was added and verified, active or not: for
checking an account during recovery (see the order under `POST /api/admin/users/deactivate`).
Up to 100; `total` counts them all.

**Request Body**:
```json
{
  "user_id": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"
}
```

`username` in place of `user_id` names the user too, whatever the account's state.

**Success Response** (200 OK):
```json
{
  "emails": [
    {"address": "alice@example.com", "is_verified": true, "is_primary": true,
     "added_at": "2026-03-02 09:14:00", "verified_at": "2026-03-02 09:20:11"},
    {"address": "someone@elsewhere.example", "is_verified": true, "is_primary": false,
     "added_at": "2026-10-04 23:51:07", "verified_at": "2026-10-04 23:52:40"}
  ],
  "total": 2
}
```

`verified_at` is `null` for an address not verified.

**Error Responses**:
- **400** — neither user_id nor username, or both, or one malformed
- **403** — not on the admin listener, or not from this host
- **404** — user not found

**Example**:
```bash
./auth-server --admin GET /api/admin/users/emails - <<'EOF'
{"username": "alice"}
EOF
```

---

### DELETE /api/admin/users/emails

Remove an address from a user's account, with any verification or invitation link outstanding
for it, and every password-reset and passwordless sign-in link outstanding on the account:
those aren't kept by address, and one sent to the address removed mustn't still work. Works
while the account is deactivated, so a suspicious address can go before the account is handed
back. Matching is case-insensitive.

**Request Body**:
```json
{
  "user_id": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
  "email": "someone@elsewhere.example"
}
```

`username` in place of `user_id` names the user too, whatever the account's state.

**Success Response** (200 OK):
```json
{
  "message": "Email deleted"
}
```

**Error Responses**:
- **400** — neither user_id nor username, or both, or one malformed; or missing email
- **403** — not on the admin listener, or not from this host
- **404** — user not found, or the user has no such address (so a typo isn't taken for a removal)

**Example**:
```bash
./auth-server --admin DELETE /api/admin/users/emails - <<'EOF'
{"username": "alice", "email": "someone@elsewhere.example"}
EOF
```

---

### Complete Bootstrap Workflow

```bash
# 1. Bootstrap system organization + management UI
./auth-server --admin POST /api/admin/bootstrap - <<'EOF'
{
  "username": "admin",
  "password": "MySecurePassword123!"
}
EOF

# System is now ready - admin can log into management UI at http://localhost:8080/

# 2. Create tenant organization
./auth-server --admin POST /api/admin/organizations - <<'EOF'
{
  "code_name": "aaacorp",
  "display_name": "Triple A Corporation"
}
EOF

# 3. Create user for tenant
./auth-server --admin POST /api/admin/users - <<'EOF'
{
  "username": "tiger",
  "email": "tiger@example.com",
  "password": "T1g3rzP4$$w0rd"
}
EOF

# 4. Make user admin of organization
./auth-server --admin POST /api/admin/org-admins - <<'EOF'
{
  "username": "tiger",
  "org_code_name": "aaacorp"
}
EOF

# "tiger" can now log into management UI and configure "aaacorp" resources/clients
```

---

## Organization Management API (Session Auth)

Authenticated endpoints for organization administrators 
    to manage resources, clients, and configurations. 
    Requires valid session cookie from `/login`.

**Authentication**: Session cookie (user must be org admin; MFA must be completed if the user requires it)
**Use Case**: Management UI operations
**Access Control**: User must have org-admin role for the organization being managed

A session that still owes MFA gets `403 {"error": "MFA verification required"}`, as on
`/api/user`, even when the request also carries org-key headers; any other authentication
failure gets `401`. A session or org key the server couldn't check gets `500`, unless the
other one authenticates the request.

In this section's request bodies, a text field takes a string, a number field a whole number,
and a true/false field `true` or `false`. A value of another kind, such as `12345` for a name,
`"3600"` in quotes, `1.5` or `1` for true, is refused with `400`, naming the field, rather than
taken as left out. A field sent as `null` counts as left out, as if it weren't in the body.

### Organizations

**GET /api/admin/organizations**
List organizations where user is admin, or get single organization.

Query params:
- `id` (optional) - Organization UUID for single get
- `limit` (default 20, max 100) - List mode
- `offset` (default 0) - List mode
- `is_active` (optional boolean) - Filter by status

**PUT /api/admin/organizations**
Update organization properties.

Query: `id` (required) - Organization UUID
Body: `display_name`, `note`, `is_active` (all optional)

Deactivating an organization stops its clients getting tokens, and from then on their
outstanding access tokens fail introspection and `/userinfo`. A resource server that only
checks tokens against JWKS keeps accepting them until `exp`.

### Resource Servers

**GET /api/admin/resource-servers**
List resource servers in org, or get single server.

Query params:
- `id` (optional) - Server UUID for single get
- `organization_id` (required for list) - Org UUID
- `limit`, `offset`, `is_active` - List mode filters

**POST /api/admin/resource-servers**
Create new resource server.

Body: `organization_id`, `code_name`, `display_name`, `address`, `note` (required except note)

Returns `404` if the organization doesn't exist or the caller doesn't administer it, and `409`,
naming which, if another active resource server in it has the address or the code name (the
rule below), or if the address is the URL of an MCP agent the operator registered
([`POST /api/admin/client-documents`](#post-apiadminclient-documents)). None makes anything.

**PUT /api/admin/resource-servers**
Update resource server.

Query: `id` (required)
Body: `display_name`, `address`, `note`, `is_active`, `allow_user_provisioning` (all optional)

In an organization, only one active resource server may have a given address, and only one a
given code name. An update that would leave this server active with an address or code name
another active server has answers `409`, naming which, and changes nothing. Only reactivating a
server, or giving an active one another address, can do that: a deactivated server can keep an
address an active one has taken, and its other changes still save.

An MCP agent registered for a resource server names it by its URL and the server's address, so
an address change also answers `409`, active server or not, when the new address is a registered
agent's URL, or when an agent registered for this server is registered for another server at the
new address: the agent's URL and that address would then name two clients.

Deactivating a resource server stops tokens being issued for it, and from then on its
outstanding access tokens fail introspection and `/userinfo`. If the server itself only
checks tokens against JWKS, it keeps accepting them until `exp`.

### Clients

**GET /api/admin/clients**
List clients in org, or get single client.

Query params:
- `id` (optional) - Client UUID for single get
- `organization_id` (required for list)
- `limit`, `offset`, `is_active` - List mode filters

**POST /api/admin/clients**
Create new client.

Body: `organization_id`, `code_name`, `display_name`, `client_type`, `grant_type`,
    `access_token_ttl_seconds`, plus optional `note`, `require_mfa`,
    `issue_refresh_tokens`, `refresh_token_ttl_seconds`,
    `maximum_session_seconds` (enforced at `/authorize` — sessions older than this are rejected),
    `secret_rotation_seconds` (enforced at authentication — client keys older than this are rejected)

`client_type` is `public` or `confidential`, and `grant_type` is `authorization_code` or
`client_credentials`; a public client takes only `authorization_code`.

The durations are in seconds, 0 included:
- `access_token_ttl_seconds`: 0 up to the server's `max_access_token_ttl_seconds` (default
  59 days).
- `refresh_token_ttl_seconds` and `secret_rotation_seconds`: 0 or more, or -1 for no limit.
- `maximum_session_seconds`: 1 or more, or -1 for no limit.

Left out on create, the last three are no limit. A value outside these, or one that isn't a
whole number, is refused with `400`, naming the field. The access-token limit is a server
setting, so a client can hold a larger value from before it was lowered: its tokens are issued
at the limit, and `expires_in` reports it.

Returns `404` if the organization doesn't exist or the caller doesn't administer it, and `409`
if another active client in it has the code name (the rule below). Neither makes anything.

**PUT /api/admin/clients**
Update client configuration.

Query: `id` (required)
Body: `display_name`, `note`, TTL/MFA settings, `is_active` (all optional)

The durations follow the same rules as on create.

A client registered from its document ([`POST /api/admin/client-documents`](#post-apiadminclient-documents)) is the operator's to change, by registering the document again: an update to one answers `409`, unless it only sets `is_active`. Deactivating it
is how an organization keeps an agent out of its resource server. The operator withdraws one
with [`DELETE /api/admin/client-documents`](#delete-apiadminclient-documents), which the
organization can't undo.

In an organization, only one active client may have a given code name. Reactivating a client
while another active client has its code name answers `409`, and changes nothing.

### Client Redirect URIs

**GET /api/admin/client-redirect-uris**
List redirect URIs for client.

Query: `client_id` (required), `limit`, `offset`

**POST /api/admin/client-redirect-uris**
Add redirect URI to client.

Body: `client_id`, `redirect_uri`, `note` (required except note)

The URI must use http or https, in either case (RFC 3986 §3.1), and must not contain a fragment
(`#`), where the code would land and never reach the client's server (RFC 6749 §3.1.2); either
answers `400`. `/authorize` compares a URI exactly, so a client sends it as registered, with
one exception: a loopback URI, `http://` and `127.0.0.1`, `[::1]` or `localhost` spelled just so,
matches on any port, since a native app picks its port when it runs (RFC 8252 §7.3). Register
it with no port, or any one, and everything but the port must still match. Any program on
the computer could be listening on a port the client didn't register, so for a public client
a sign-in there asks the user first: a page names the client, warns that nothing can prove
which program finishes the sign-in, and offers Allow and Deny (RFC 8252 §8.6). A URI
registered without a port registers none, so every sign-in through it is asked, port 80
included. That holds for an http URI to this computer in any spelling a browser reads so
(`LOCALHOST`, `app.localhost`, `127.1`), though only the three plain spellings match on any
port. A name only DNS sends to this computer, such as `lvh.me`, can't be told apart. A URI
registered with the very port the app uses is asked nothing there. URIs registered
before the fragment rule aren't rechecked. Plain http is allowed to any host: it
exposes the code and state on the wire to that client's own users only, PKCE keeps a code seen
there from being redeemed, and it's the client deployer's call. (OAuth 2.1 and RFC 9700 §2.6
would allow it only to localhost.)

Returns `404` if the client doesn't exist or isn't in an organization the caller administers.
A client registered from its document ([`POST /api/admin/client-documents`](#post-apiadminclient-documents)) is the operator's to change, by registering the document again: adding a redirect URI to one answers `409`, since its redirect URIs are its
document's. A URI the client already has answers `200` `{"message": "Redirect URI already registered;
nothing changed"}`, so a setup script can run twice; a `note` sent with it isn't saved. To
change a URI's note, remove the URI and add it again.

**DELETE /api/admin/client-redirect-uris**
Remove redirect URI from client.

Query: `client_id`, `redirect_uri` (both required)

Returns `404` if the client has no such redirect URI, or isn't the caller's.

### Client-Resource-Server Links

**GET /api/admin/client-resource-servers**
List resource servers linked to a client.

Query: `client_id` (required), `limit`, `offset`

Response: Returns `links` array with resource server attributes: 
    (resource_server_id, resource_server_code_name, resource_server_display_name, resource_server_address)

**GET /api/admin/resource-server-clients**
List clients linked to a resource server.

Query: `resource_server_id` (required), `limit`, `offset`

Response: Returns `links` array with client attributes: (client_id, client_code_name, client_display_name)

**POST /api/admin/client-resource-servers**
Link client to resource server (grant access).

Body: `client_id`, `resource_server_id` (both required)

Linking a pair that is already linked succeeds. Returns `404` if either side doesn't exist,
they are in different organizations, or the caller doesn't administer them. A client registered from its document ([`POST /api/admin/client-documents`](#post-apiadminclient-documents)) is the operator's to change, by registering the document again: linking or
unlinking one answers `409`, since its one resource server is its registration.

A client that sends no `resource` falls back on its one link, so a second link makes its code
exchanges and refreshes answer `invalid_target`. The bundled library and the console's own client
send none: for them, signing in stops working until the second link is removed.

**DELETE /api/admin/client-resource-servers**
Unlink client from resource server.

Query: `client_id`, `resource_server_id` (both required)

Returns `404` if there is no such link, or the client isn't the caller's.

Unlinking also revokes the client's access tokens for that resource server, so linking the pair
again brings none of them back. The client's refresh tokens stay valid, but can't get a token for a
server the client is no longer linked to. A resource server that validates access tokens locally
against `/.well-known/jwks.json` can't see the unlink, and keeps accepting a token until its `exp`;
`POST /introspect` reports it inactive at once.

### Resource Server Keys

API key management for resource server introspection authentication.

**POST /api/admin/resource-server-keys**
Create new resource server API key.

Body:
- `resource_server_id` (required) - Resource server UUID
- `secret` (optional) - User-provided secret (if omitted, generates secure 32-byte token)
- `note` (optional) - Description

Response (generated secret):
```json
{
  "id": "uuid",
  "key_id": "uuid",
  "secret": "generated-token",
  "message": "Save the secret now - it cannot be retrieved later!"
}
```

Response (user-provided secret):
```json
{
  "id": "uuid",
  "key_id": "uuid",
  "message": "Key created successfully"
}
```

Returns `404` if the resource server doesn't exist or isn't in an organization the caller
administers; no key is created and no secret is returned.

**GET /api/admin/resource-server-keys**
List resource server API keys.

Query: `resource_server_id` (required), `limit` (default 20, max 100), `offset` (default 0), 
    `is_active` (optional boolean filter)

Returns: `keys` array with `id`, `key_id`, `is_active`, `generated_at`, `note` (never returns secret/salt/hash)

**DELETE /api/admin/resource-server-keys**
Revoke (soft delete) resource server API key.

Query: `id` (required) - Key UUID

Returns `404` if the key doesn't exist, isn't in an organization the caller administers,
or is already revoked. Success means an active key was revoked by this call.

### Client Keys

API key management for confidential client authentication.

<a id="client-keys"></a>
**POST /api/admin/client-keys**
Create new client API key (confidential clients only).

Body:
- `client_id` (required) - Client UUID (must be confidential type)
- `secret` (optional) - User-provided secret. If omitted, one is generated: `<key id>.<random>`,
  32 random bytes after the key's ID, so the secret alone names its key ([Client authentication](#client-authentication))
- `note` (optional) - Description

Response: Same format as resource server keys (with generated secret shown once, 
    or confirmation message for user-provided)

Returns `409` if the client doesn't exist, isn't the caller's, or isn't confidential; no key
is created and no secret is returned. A client registered from its document
([`POST /api/admin/client-documents`](#post-apiadminclient-documents)) answers `409` saying so:
it's public, and the operator's to change.

**GET /api/admin/client-keys**
List client API keys.

Query: `client_id` (required), `limit` (default 20, max 100), `offset` (default 0), `is_active`

Returns: Same format as resource server keys list

**DELETE /api/admin/client-keys**
Revoke (soft delete) client API key.

Query: `id` (required) - Key UUID

Same `404` semantics as resource server key revocation.

The key authenticates nothing more: no `client_credentials` token, code exchange or refresh.
Access tokens already issued stay valid until they expire, as access tokens do: up to the
client's `access_token_ttl_seconds`. To end them sooner, after a leak say, unlink the client from
each of its resource servers and link it again (`DELETE`, then `POST`,
`/api/admin/client-resource-servers`): unlinking revokes the client's access tokens for that
server, its users' included, and they ask for new ones. Deactivating the client only suspends its
tokens, and reactivating it brings them back.

---

### Organization Keys

High-privilege API keys granting full administrative access to an organization. 
Used for programmatic access to org-admin endpoints (alternative to session cookies).

**SECURITY**: Organization keys grant FULL admin access, same as being an admin-user of an org.
Not managed through the web UI — use the API directly.

**POST /api/admin/organization-keys** (Localhost-only: the admin listener)
Create new organization API key.

Body:
- `organization_code_name` (required) - Organization code name (e.g., "system")
- `secret` (optional) - User-provided secret (if omitted, generates secure 32-byte token)
- `note` (optional) - Description

Response (generated secret):
```json
{
  "key_id": "555e5478e10b41c4a554098765432100",
  "secret": "xK9mN2pQ7rS4tV6wY8zA1bC3dE5fG7hJ9kL0mN2pQ4rS",
  "warning": "Save the secret now - it cannot be retrieved later!"
}
```

Response (user-provided secret):
```json
{
  "key_id": "555e5478e10b41c4a554098765432100"
}
```

Returns `404` if the organization doesn't exist or is deactivated, and `400` if a secret given
doesn't meet the secret rules (`machine_secret_pattern` and the length limits).

**GET /api/admin/organization-keys** (Dual-auth: the admin listener, or an org key)
List organization API keys.

Query: `organization_code_name`, `limit`, `offset`, `is_active`

On the admin listener, `organization_code_name` is required. With an org key it's optional:
the key names its own organization, and another organization's code name is refused.

Response:
```json
{
  "keys": [
    {
      "key_id": "555e5478e10b41c4a554098765432100",
      "is_active": true,
      "generated_at": "2026-02-04 10:30:00",
      "note": "CI/CD pipeline key"
    }
  ],
  "pagination": {"limit": 20, "offset": 0, "count": 1, "total": 1}
}
```

**DELETE /api/admin/organization-keys** (Dual-auth: the admin listener, or an org key)
Revoke (soft delete) organization API key.

Query: `id` (required) - Key UUID

Note: Self-revocation allowed (key can revoke itself). Revoking an already-revoked key succeeds.
An unknown `id` returns `404` to a localhost caller; an org-key caller gets `403`, as for
another organization's key, so the endpoint doesn't reveal which keys exist.

---

**GET /api/admin/list-all-organizations** (Localhost-only: the admin listener)
List all organizations (unscoped - no user authorization filter).

Auth: Localhost-only, on the admin listener

Query: `limit`, `offset`, `is_active`

Response: Same format as GET /api/admin/organizations

---

## Organization Management API (Org-Key Auth)

The same organization management endpoints accept organization key authentication as an alternative to session cookies. 
Intended for programmatic access, CI/CD pipelines, and scripts.

**Authentication**: `X-Org-Key-Id` + `X-Org-Key-Secret` request headers
**Scope**: Full admin access to the organization that owns the key

**Headers**:
```
X-Org-Key-Id: <key_uuid_hex>
X-Org-Key-Secret: <plaintext_secret>
```

**Example**:
```bash
# List resource servers using org key auth
curl "http://localhost:8080/api/admin/resource-servers?organization_id=555e5478e10b41c4a554098765432100" \
  -H "X-Org-Key-Id: 555e5478e10b41c4a554098765432101" \
  -H "X-Org-Key-Secret: xK9mN2pQ7rS4tV6wY8zA1bC3dE5fG7hJ9kL0mN2pQ4rS"
```

Organization keys are managed through the API alone: created on the admin listener
(`./auth-server --admin POST /api/admin/organization-keys`), and listed or revoked there or
with an org key. The management console has no key section.

---

## OAuth2 Endpoints (Public)

Standard OAuth2 endpoints for authentication and token management.

### POST /login

User authentication endpoint. Creates browser session on successful login.

The `username` field accepts either a username or a verified email address. If the
value contains `@` (which no username can), it is treated as an email lookup against
verified addresses. Only a link that reached the mailbox verifies an address, so a server
that can't email has none of its own, and its accounts sign in by username (a build without
email support asks for one on its login page). An address verified while the server could
email still signs in.

**Request Body**:
```json
{
  "username": "alice",
  "password": "secret123"
}
```

Or with email:
```json
{
  "username": "alice@example.com",
  "password": "secret123"
}
```

**Success Response — no MFA** (200 OK):
```http
HTTP/1.0 200 OK
Set-Cookie: __Host-session=<token>; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800
Content-Type: application/json

{"message": "Login successful"}
```

The cookie's `Max-Age` is `session_ttl_seconds`, 604800 (seven days) by default. It replaces the
session cookie the browser had, if any, and the session that one was for is closed, whoever's it
was, as at `POST /passwordless-login`. The browser's tabs all go on with the new one. Sessions in
other browsers stay, and so do the tokens apps hold.

**Success Response — user requires MFA** (200 OK):
```http
HTTP/1.0 200 OK
Set-Cookie: __Host-session=<token>; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800
Content-Type: application/json

{
  "message": "Login successful",
  "mfa_required": true,
  "mfa_methods": [
    {"id": "a1b2c3...", "type": "TOTP", "display_name": "My Phone"}
  ]
}
```

When `mfa_required` is true, the session cookie is set but the session's `mfa_completed` flag is false. The client must call `POST /api/user/mfa/verify` (or `POST /api/user/mfa/recover`) to complete authentication before `/authorize` will succeed.

**Error Response** (401 Unauthorized):
```json
{
  "error": "Invalid credentials"
}
```

**Session Cookie**:
- Name: `__Host-session`
- Attributes: `HttpOnly; Secure; SameSite=Lax; Path=/`
- Lifetime: 7 days (604800 seconds)
- Used for subsequent OAuth2 authorization flow

`SameSite=Lax` is deliberate, not a weakened `Strict`. `/authorize` is reached by a cross-site
*top-level navigation* from the relying party's app. `Strict` withholds the session cookie on
exactly that navigation, so a user holding a perfectly valid session would arrive at `/authorize`
looking logged-out and get bounced to `/login` — silent SSO could never work. `Lax` sends the
cookie on top-level GET navigations (which `/authorize` is) while still withholding it on
cross-site POST, so the state-changing endpoints (`/login`, `/logout`, `/api/user/*`) keep their
CSRF protection against other sites. A sibling subdomain is the same site, though, and its forms'
POSTs carry the cookie, so those endpoints don't rest on `Lax` alone: `/api/user/*` takes only
JSON, which a form can't send and another origin can't send without a preflight that's refused,
and `/logout` refuses a request from another origin.

**Example**:
```bash
curl -X POST http://localhost:8080/login \
  -H "Content-Type: application/json" \
  -d '{
    "username": "alice",
    "password": "secret123"
  }'
```

---

### POST /token

OAuth2 token endpoint (RFC 6749 Section 3.2). Exchanges authorization codes or refresh tokens for access tokens.

A `client_id` that is a URL ([A client ID that is a URL](#a-client-id-that-is-a-url)) is found
through the credential: the code's or the refresh token's client must be the one that URL is
registered as, or the grant is `invalid_grant`. Such a client authenticates with nothing: a
`client_secret`, a `client_key_id` or an `Authorization` header is `invalid_client` (401), as
the Client ID Metadata Document draft requires. It has `authorization_code` and `refresh_token`
only, and `resource` works as for any client. An agent uses its URL: its own client ID is
`invalid_client` here, with the setting on or off, since only the URL's path checks that the
registration still stands. A withdrawn registration's code or refresh token is
`invalid_grant`. With `client_id_documents` off, a URL is `invalid_client` too: no agent signs
in or refreshes while it's off, and its grants hold for when it's on again. Access tokens
already issued stay valid until they expire.

**Supported Grant Types**:
- `authorization_code` - Exchange authorization code for tokens
- `refresh_token` - Refresh access token
- `client_credentials` - Machine-to-machine authentication

A parameter sent without a value, `scope=` say, is as if it were left out (RFC 6749 Section 3.2).

#### Client authentication

A confidential client authenticates by any of these, at `/token` and `/revoke`, one per
request (RFC 6749 Section 2.3):
- **`client_secret_basic`**: `Authorization: Basic base64(client_id ":" client_secret)`, each
  part URL-encoded first (RFC 6749 Section 2.3.1), which the server decodes. `client_id` can
  then be left out of the form; if it's there, it must be the same.
- **`client_secret_post`**: `client_id` and `client_secret` in the form.
- **`client_key_id` and `client_secret` in the form**: this server's own form, which any key
  works with.

A generated secret ([`POST /api/admin/client-keys`](#client-keys)) begins with its key's ID,
`<key id>.<random>`, so the two standard methods find the key from the secret alone. A secret
the caller chose has no such prefix, and needs `client_key_id`. Basic credentials alongside a
`client_secret` in the form are `invalid_request`; ones that don't decode, or don't match, are
`invalid_client` (401). Here and at `/revoke`, a `401` for Basic credentials carries
`WWW-Authenticate: Basic realm="auth"`. One for a secret in the form doesn't: on a page of this
server's own origin, a browser would ask its user to sign in. A client the server doesn't know is
`invalid_client` too: `401` when it's named by Basic credentials, `400` when by the form, except
with `client_credentials`, which checks the client and its secret together and answers `401`
either way.

**Token Format**:
- **Access tokens**: ES256-signed JWTs (JSON Web Tokens) with cryptographic signatures
- **Refresh tokens**: Opaque random strings (32-byte base64url-encoded)
- Clients should treat both token types as opaque strings

**A `500`** (`{"error": "Internal server error"}`, on any grant) means the server failed. The code, refresh token or secret still holds: keep it and retry.

**Refusals that leave the credential holding**, each with `400` on any grant that can reach it. Only `invalid_grant` says the code or refresh token is dead, and only that should make a client discard it. `invalid_client` says the client or its key was refused; the code or token still holds once that's put right.
- `invalid_target` (RFC 8707): the `resource` names no resource server linked to this client, or it's left out and the client hasn't exactly one to fall back on. Name one and retry.
- `invalid_scope`: on a refresh, the `scope` goes beyond the grant. Ask for the grant's scope, or leave it out.
- `unauthorized_client`: this client's type doesn't use this grant.

#### Authorization Code Grant

**Request**:
```http
POST /token HTTP/1.1
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code&
code=<authorization_code>&
redirect_uri=<redirect_uri>&
client_id=<client_id>&
code_verifier=<pkce_verifier>
```

**Parameters**:

| Parameter     | Required    | Description                                                 |
|---------------|-------------|-------------------------------------------------------------|
| grant_type    | Yes         | Must be `authorization_code`                                |
| code          | Yes         | Authorization code from /authorize                          |
| redirect_uri  | Yes         | Must match redirect_uri used in /authorize                  |
| client_id     | Yes         | Client UUID (hex-encoded)                                   |
| code_verifier | Yes         | PKCE verifier (required for all authorization_code clients): 43 to 128 of `A-Z a-z 0-9 - . _ ~` (RFC 7636); any other is refused with `invalid_grant` |
| resource      | No          | Resource server address (RFC 8707)                          |
| client_key_id | Conditional | Client key UUID: only with a secret the caller chose (see [Client authentication](#client-authentication)) |
| client_secret | Conditional | Client secret (required for confidential clients)           |

**Success Response** (200 OK):
```json
{
  "access_token": "eyJhbGc...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "refresh_token": "tGzv3JOkF0...",
  "scope": "read write"
}
```

**Error Responses**:
- **400 Bad Request** - Invalid, expired, or replayed code:
```json
{"error": "invalid_grant", "error_description": "Invalid authorization code"}
```
Note: Replayed codes and genuinely invalid codes return the same error to prevent information disclosure. Replay triggers automatic revocation of the entire token chain: the access token the first exchange issued (also for a client that issues no refresh tokens), and every refresh and access token issued from it since.

#### Refresh Token Grant

**Request**:
```http
POST /token HTTP/1.1
Content-Type: application/x-www-form-urlencoded

grant_type=refresh_token&
refresh_token=<refresh_token>&
client_id=<client_id>&
client_secret=<client_secret>&        # confidential clients only
scope=<optional_scope>
```

**Parameters**:

| Parameter     | Required           | Description                                  |
|---------------|--------------------|----------------------------------------------|
| grant_type    | Yes                | Must be `refresh_token`                      |
| refresh_token | Yes                | Valid refresh token                          |
| client_id     | Yes                | Client UUID (hex-encoded)                    |
| client_key_id | Conditional        | Client key UUID: only with a secret the caller chose |
| client_secret | Confidential only  | Client secret                                |
| scope         | No                 | Requested scope (must be subset of original) |
| resource      | No                 | Resource server address (RFC 8707)           |

**Client authentication** (RFC 6749 Section 6): confidential clients **must** authenticate on
refresh, exactly as they do on the authorization code exchange. A refresh token alone is not
sufficient — at a confidential client the token store and the client secret live in separate
places, so requiring the secret keeps a token-store breach from yielding usable tokens.
Public clients hold no secret and refresh with the refresh token alone (PKCE + rotation are
their protection).

**Success Response** (200 OK):
```json
{
  "access_token": "eyJhbGc...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "refresh_token": "8xLOxBtZp8...",
  "scope": "read write"
}
```

**Notes**:
- **Refresh Token Rotation**: Each refresh returns a new refresh token. Old token is invalidated.
- **Replay Detection**: Reusing an old refresh token indicates compromise and should trigger revocation of entire token chain.
- **Scope Downscoping**: Requested scope must be subset of original authorization.

**Example**:
```bash
# Exchange authorization code
curl -X POST http://localhost:8080/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=authorization_code&code=abc123&redirect_uri=http://localhost:3000/callback&client_id=555e5478e10b41c4a554098765432100&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

# Refresh access token
curl -X POST http://localhost:8080/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=refresh_token&refresh_token=8xLOxBtZp8&client_id=555e5478e10b41c4a554098765432100"
```

---

#### Client Credentials Grant

Machine-to-machine authentication (RFC 6749 Section 4.4). No user context.

**Request**:
```http
POST /token HTTP/1.1
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&
client_id=<client_id>&
client_key_id=<client_key_id>&
client_secret=<client_secret>&
scope=<scope>&
resource=<resource_address>
```

**Parameters**:

| Parameter     | Required   | Description                                            |
|---------------|------------|--------------------------------------------------------|
| grant_type    | Yes        | Must be `client_credentials`                           |
| client_id     | Yes        | Client UUID (hex-encoded)                              |
| client_key_id | Conditional | Client key UUID: only with a secret the caller chose |
| client_secret | Yes        | Client secret (plaintext)                              |
| scope         | No         | Requested scopes (space-separated); not checked against any list, see below |
| resource      | No         | Resource server address (RFC 8707)                     |

**Success Response** (200 OK):
```json
{
  "access_token": "eyJhbGc...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "scope": "read write"
}
```

**Notes**:
- The scope is whatever the client asks for: only its syntax is checked, and no list says
  which scopes a client may have. Resource servers authorize by `client_id` and `sub`, not
  by scope (README, Deliberate Tradeoffs).
- No refresh token issued (machine clients re-authenticate when token expires)
- Only available for confidential clients with `grant_type=client_credentials`
- Requires client authentication, by any of the methods under [Client authentication](#client-authentication)
- Successful authentications logged to `client_key_usage` table

**Example**:
```bash
# Client credentials grant
curl -X POST http://localhost:8080/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=client_credentials&client_id=555e5478e10b41c4a554098765432100&client_key_id=555e5478e10b41c4a554098765432101&client_secret=MySecretKey123"
```

---

### GET /authorize

OAuth2 authorization endpoint (RFC 6749 Section 3.1). Initiates authorization code flow.

**Query Parameters**:

| Parameter             | Type          | Required    | Description                                                  |
|-----------------------|---------------|-------------|--------------------------------------------------------------|
| response_type         | string        | Yes         | Must be "code"                                               |
| client_id             | string (UUID) | Yes         | Client identifier                                            |
| redirect_uri          | string        | Yes         | Registered callback URL                                      |
| scope                 | string        | No          | Space-separated scope list, at most 250 characters; any scope is accepted (see the README's Deliberate Tradeoffs) |
| state                 | string        | No          | CSRF protection token, given back as it came: at most 1023 bytes, before URL-encoding |
| code_challenge        | string        | Yes         | PKCE challenge (required for all authorization_code clients) |
| code_challenge_method | string        | Yes         | Must be "S256"                                               |

A parameter sent without a value, `scope=` say, is as if it were left out (RFC 6749 Section 3.1).

A user who has to sign in first, or finish MFA, is sent to a page that comes back to this
request, so for them all of it has to fit too: its path and query, as sent, at most 2047
characters, and 4095 once encoded again. A longer one answers `400` here, not at the redirect_uri,
which someone testing while signed in won't see. A `state` in base64url fits at its full length;
one of JSON may not.

**Prerequisites**:
- User must be authenticated (valid session cookie)
- Client must be registered and active
- redirect_uri must be registered for the client: exactly, except that a loopback redirect URI
  matches one registered with any port, or none (see [Client Redirect URIs](#client-redirect-uris))
- MFA completed if required by client OR if user opts to always require MFA (and has a confirmed MFA method)

**Success Response** (302 Found):
```http
HTTP/1.1 302 Found
Location: https://app.example.com/callback?code=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...&state=abc123&iss=https%3A%2F%2Fauth.example.com
```

Every response that goes to the redirect_uri, an error's included, ends with `iss`: the
server's issuer (RFC 9207), as `/.well-known/oauth-authorization-server` names it, so a client
that talks to several authorization servers can tell whose response it is. The redirects to
`/login` don't carry it.

**Error Responses**:

- **302 Found** (not authenticated — redirects to login):
```http
Location: /login?return=%2Fauthorize%3Fresponse_type%3Dcode%26client_id%3D...
```

- **302 Found** (MFA required — redirects to MFA challenge):
```http
Location: /login?mfa_step=1&return=%2Fauthorize%3Fresponse_type%3Dcode%26client_id%3D...
```

- **302 Found** (MFA required but no methods enrolled — redirects with OAuth2 error):
```http
Location: https://app.example.com/callback?error=access_denied&error_description=MFA%20required%20but%20no%20methods%20enrolled&iss=https%3A%2F%2Fauth.example.com
```

- **400 Bad Request** (missing client_id or redirect_uri — pre-trust, no redirect):
```json
{"error": "client_id and redirect_uri required"}
```

- **400 Bad Request** (invalid client_id, or a redirect_uri the client hasn't registered — pre-trust, no redirect):
```json
{"error": "Invalid client_id or redirect_uri"}
```

- **400 Bad Request** (the user has to sign in or finish MFA, and the request is too long to come
  back to — no redirect, since nobody has signed in):
```json
{"error": "The request is too long to sign in with"}
```

- **302 Found** (post-trust validation error — redirects with OAuth2 error, once the user has
  signed in): `unauthorized_client` for a client whose grant type isn't `authorization_code`,
  `unsupported_response_type`, `invalid_scope`, or `invalid_request` for anything else, a missing
  PKCE challenge included. A state over its limit is refused, and left out.
```http
Location: https://app.example.com/callback?error=invalid_scope&error_description=Scope%20cannot%20exceed%20250%20characters&state=abc123&iss=https%3A%2F%2Fauth.example.com
```

- **302 Found** (the server failed, after the redirect_uri was trusted — redirects with OAuth2 error, and a retry may work):
```http
Location: https://app.example.com/callback?error=server_error&error_description=The%20server%20failed%3B%20try%20again&state=abc123&iss=https%3A%2F%2Fauth.example.com
```

- **500 Internal Server Error** (the server failed before the redirect_uri could be trusted — no redirect):
```json
{"error": "Internal server error"}
```

#### A client ID that is a URL

With `client_id_documents` on, `client_id` may be the `https` URL of an MCP agent's client
document that the operator registered for a resource server
([`POST /api/admin/client-documents`](#post-apiadminclient-documents)). The request must then
name `resource`, the resource server's `address`: the URL and the resource name the
registration. `redirect_uri` must be one of the document's, exactly, or a loopback one on any
port. The agent's client UUID can't sign in on its own, since it has no redirect URIs of the
ordinary kind.

Every such sign-in asks the user. Once the user is signed in, `/authorize` answers **200** with
a consent page. It leads with the client ID's host, which is what the operator registered, and
the resource server: its `display_name`, which its organization can change to anything, and beside
it the host of its `address`, which the request had to match. It names the account that's signed
in. It shows the document's `client_name` labeled as the app's own name for itself, and where the
sign-in finishes: the redirect URI's host, or, for a loopback or custom-scheme redirect URI, a
program on this computer, with a warning that nothing can prove which. Last come the scopes asked
for, one to a line: they're whatever the link says, so they're shown as its words, not the page's.

Allow and Deny are links back to the same request with `consent=<token>` appended. The token
holds for this browser's session, this exact request and ten minutes. It must be the request's
last parameter, and its only `consent`, and the request must come from the page's own link:
`Sec-Fetch-Site: same-origin`, `Sec-Fetch-Mode: navigate` and `Sec-Fetch-Dest: document`, with no
`Sec-Purpose`, as current browsers send them (Safari from 16.4), and not for a prefetch or a link on
another site. `Sec-Fetch-User`, which marks a user's click, must be `?1` where it's sent. Safari and
the browsers on an iPhone or iPad don't send it. Allow answers with a code as usual; Deny with
`error=access_denied`. A second click on Allow within the ten minutes gets a second code, for
the same client, redirect URI and PKCE challenge, so only the verifier the first one needs can
redeem it.

In the browser, Allow and Deny stay inert until the page has been in front of the user: its
window visible and focused for a third of a second, then a pointer movement, a touch or a key
press. Leaving the page or its window losing focus starts that over. A double-click begun on
another page, whose second click would land here as this page appears, then finds them inert
(`static/js/consent-arm.js`). Without script, they work as plain links.

- **400 Bad Request**, a page, and no redirect: the URL and the resource name no active
  registration. Nothing vouches for its redirect URI, so the page says the app isn't registered
  here.
- **400 Bad Request** (JSON): `resource` missing, a `consent` parameter that isn't last or comes
  twice, one without a click, or a token that's out of date, tampered with, or another
  session's or request's.
- **500 Internal Server Error**: the lookup failed, or two registrations answered for the pair,
  which registration and the organization API keep from happening.

With the setting off, a URL `client_id` is an unknown client.

**Authorization Code**:
- Format: Stateless JWT signed with HMAC-SHA256
- Lifetime: 60 seconds
- Single-use enforced via database replay detection
- JWT payload contains: client_id, user_id, redirect_uri, scope, PKCE challenge, nonce
- Database stores: id, client_pin, user_account_pin, code (JWT), code_challenge, code_challenge_method, timestamps
- Note: redirect_uri and scope are in the JWT and validated at endpoints, not duplicated in DB

**Example**:
```bash
# Redirect user to authorization endpoint (after login)
http://localhost:8080/authorize?response_type=code&client_id=555e5478e10b41c4a554098765432100&redirect_uri=https://app.example.com/callback&scope=read+write&state=xyz789&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256
```

---

### GET /.well-known/oauth-authorization-server

Authorization server metadata (RFC 8414): where this server's endpoints are and what it
supports, for clients that find it from its issuer, as MCP clients do. It follows from
`server_host` alone (the issuer is `public_base_url`: `https://` and the host, or
`http://localhost:<port>` for a server named `localhost`), so it's built once and served from
memory.

**Response** (200 OK, `Cache-Control: max-age=3600, public`):
```json
{
  "issuer": "https://auth.example.com",
  "authorization_endpoint": "https://auth.example.com/authorize",
  "token_endpoint": "https://auth.example.com/token",
  "jwks_uri": "https://auth.example.com/.well-known/jwks.json",
  "revocation_endpoint": "https://auth.example.com/revoke",
  "introspection_endpoint": "https://auth.example.com/introspect",
  "response_types_supported": ["code"],
  "response_modes_supported": ["query"],
  "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
  "code_challenge_methods_supported": ["S256"],
  "token_endpoint_auth_methods_supported": ["none", "client_secret_basic", "client_secret_post"],
  "revocation_endpoint_auth_methods_supported": ["none", "client_secret_basic", "client_secret_post"],
  "authorization_response_iss_parameter_supported": true
}
```

With `client_id_documents` on, it also says `"client_id_metadata_document_supported": true`, which
MCP clients read to decide whether to send their document's URL as `client_id`. Only a URL the
operator registered signs in ([A client ID that is a URL](#a-client-id-that-is-a-url)): auth-server
never fetches one.

It lists only what a client following the standards can use. A public client sends no secret
(`none`); a confidential one sends its secret by HTTP Basic or in the form
([Client authentication](#client-authentication)), and `client_key_id` is this server's own
addition, which needs no name here. Introspection's credentials are a resource server's, as
[`POST /introspect`](#post-introspect) describes; leaving its methods out of the document says
exactly that, "determined by other means" (RFC 8414 Section 2).

**Example**:
```bash
curl http://localhost:8080/.well-known/oauth-authorization-server
```

---

### GET /.well-known/jwks.json

JSON Web Key Set endpoint (RFC 7517). Returns public keys for verifying OAuth2 access tokens.

**Response** (200 OK):
```json
{
  "keys": [
    {
      "kty": "EC",
      "use": "sig",
      "crv": "P-256",
      "kid": "1706745600",
      "x": "WKn-ZIGevcwGIyyrzFoZNBdaq9_TsqzGl96oc0CWuis",
      "y": "y77t-RvAHRKTsSGdIYUfweuOvwrvDD-Q3Hv5J0fSKbE",
      "alg": "ES256"
    }
  ]
}
```

**Fields**:
- `kty`: Key type (always "EC" for ES256)
- `use`: Public key use (always "sig" for signature)
- `crv`: Curve name (always "P-256" for ES256)
- `kid`: Key ID (timestamp of key generation)
- `x`, `y`: EC public key coordinates (base64url-encoded)
- `alg`: Algorithm (always "ES256")

**Key Rotation**:
- Current and prior keys both present during rotation period
- Keys rotated every 60 days
- Prior key retained for grace period
- Use `kid` claim in JWT header to select verification key

**Caching**:
```http
Cache-Control: max-age=1800, public
```

**Example**:
```bash
curl http://localhost:8080/.well-known/jwks.json
```

---

### POST /revoke

OAuth2 token revocation endpoint (RFC 7009). Allows clients to revoke access or refresh tokens.

A `client_id` that is a URL ([A client ID that is a URL](#a-client-id-that-is-a-url)) is found
through the token, as at [`POST /token`](#post-token). A token that isn't that URL's client's is
answered as any token that isn't the client's: 200, with nothing revoked. Revoking only takes
access away, so an agent may revoke its tokens by its URL or its client ID, with
`client_id_documents` on or off, and after its registration is withdrawn.

**Security**: Confidential clients must authenticate, as at [`/token`](#client-authentication). Public
clients identify themselves with `client_id` alone — they hold no secret, and requiring one would
leave them permanently unable to revoke their own tokens, so a "logged out" user's refresh token
would stay alive until it expired. Clients can only revoke their own tokens.

Because a public `client_id` is not a secret, this endpoint is effectively open — which grants an
attacker nothing. Revocation requires the exact token string, which can't be guessed (a refresh
token is 256 random bits, and an access token is signed), and anyone able to supply a valid token
could simply *use* it rather than destroy it. The endpoint is rate-limited at the edge (see
`deployment/nginx/`) so it cannot be hammered.

**Request**:
```http
POST /revoke HTTP/1.1
Content-Type: application/x-www-form-urlencoded

token=<token>&
token_type_hint=<hint>&
client_id=<client_id>&
client_key_id=<client_key_id>&        # confidential clients only
client_secret=<client_secret>         # confidential clients only
```

**Parameters**:

| Parameter       | Required           | Description                                                             |
|-----------------|--------------------|-------------------------------------------------------------------------|
| token           | Yes                | The token to revoke (access or refresh token)                           |
| token_type_hint | No                 | Hint about token type: `access_token` or `refresh_token` (optimization) |
| client_id       | Yes                | Client UUID (hex-encoded)                                               |
| client_key_id   | Conditional        | Client key UUID: only with a secret the caller chose                    |
| client_secret   | Confidential only  | Client secret for authentication                                        |

**Success Response** (200 OK):
```json
{}
```

**Notes**:
- **An unknown or already-revoked token is answered with 200 OK**, not an error. Per RFC 7009
  §2.2 a client can do nothing useful with such an error, and the goal — that the token is not
  usable — already holds. Answering otherwise would let anyone probe which tokens are real.
- **A client authentication failure IS reported** (`invalid_client`), per RFC 7009 §2.2.1. A
  confidential client that omits or fumbles its secret is told so, rather than being handed a
  `200 OK` while its token quietly stays alive.
- **A revocation the server couldn't complete answers `503`**: the token may still be live, so
  retry (RFC 7009 §2.2.1).
- **Revoking a refresh token revokes its whole grant** (RFC 7009 §2.1): every access token
  issued under it, the code exchange's and each refresh's, and the grant's refresh tokens,
  including a newer one when an earlier one is revoked. Tokens that a refresh still in flight
  makes are refused from their first use. This is what makes a logout an actual
  logout: without it the refresh token dies while an access token lifted from storage keeps
  working until it expires. Revoking an *access* token revokes only that token.
- Only the token's own client can revoke it — the lookup is scoped to the `client_id` supplied.
- Revocation is idempotent.

**Example** (public client — no secret):
```bash
curl -X POST http://localhost:8080/revoke \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "token=8xLOxBtZp8...&token_type_hint=refresh_token&client_id=abc123"
```

**Example** (confidential client):
```bash
curl -X POST http://localhost:8080/revoke \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "token=eyJhbGc...&client_id=abc123&client_key_id=def456&client_secret=mysecret"
```

---

### POST /introspect

OAuth2 token introspection endpoint (RFC 7662). Allows resource servers to validate and obtain metadata about access tokens.

**Security**: Requires resource server authentication (resource_server_id + resource_server_key_id + resource_server_secret). 
Resource servers can only introspect tokens issued for their own resource.

**Request**:
```http
POST /introspect HTTP/1.1
Content-Type: application/x-www-form-urlencoded

token=<token>&
token_type_hint=<hint>&
resource_server_id=<resource_server_id>&
resource_server_key_id=<resource_server_key_id>&
resource_server_secret=<resource_server_secret>
```

**Parameters**:

| Parameter              | Required  | Description                                          |
|------------------------|-----------|------------------------------------------------------|
| token                  | Yes       | The token to introspect (typically an access token)  |
| token_type_hint        | No        | Hint about token type: `access_token` (optimization) |
| resource_server_id     | Yes       | Resource server UUID (hex-encoded)                   |
| resource_server_key_id | Yes       | Resource server key UUID (hex-encoded)               |
| resource_server_secret | Yes       | Resource server secret for authentication            |

**Success Response - Active Token** (200 OK):
```json
{
  "active": true,
  "token_type": "Bearer",
  "scope": "read write",
  "client_id": "ab12cd3487654321123456789abcdef2",
  "sub": "ab12cd3487654321123456789abcdef1",
  "aud": "ab12cd3487654321123456789abcdef0",
  "exp": 1735689600,
  "iat": 1735686000
}
```

**Response Fields** (when active=true):

| Field      | Type    | Description                                                    |
|------------|---------|----------------------------------------------------------------|
| active     | boolean | Always `true` for valid tokens                                 |
| token_type | string  | Always `"Bearer"`                                              |
| scope      | string  | Space-separated scopes (optional), as the client asked for them: not validated |
| client_id  | string  | Client UUID (hex) that owns the token                          |
| sub        | string  | User account UUID (hex), omitted for client_credentials tokens |
| aud        | string  | Resource server UUID (hex, audience)                           |
| exp        | number  | Expiration time (Unix timestamp)                               |
| iat        | number  | Issued-at time (Unix timestamp)                                |

**Success Response - Inactive Token** (200 OK):
```json
{
  "active": false
}
```

**Notes**:
- Returns `active: false` for:
  - Invalid tokens
  - Expired tokens
  - Revoked tokens
  - Tokens whose user, client or client's organization has been deactivated
  - Tokens whose client has been unlinked from the resource server, or whose user has been unlinked from the client (a universal client's users need no link)
  - Tokens not belonging to the authenticated resource server
- A `401` (`{"error": "invalid_client", ...}`) means the resource server's own credentials didn't authenticate: a wrong secret, a revoked or deleted key, or a resource server or organization that has been deactivated. It says nothing about the token. RFC 7662 (section 2.3) asks for it, so a resource server can tell its broken configuration from its users' tokens
- A `500` (`{"error": "Internal server error"}`) means the check itself failed, and says nothing about the token: don't take it as inactive, or as active. Nor does a `503`, which is the proxy's: the shipped nginx takes 200 of these a second from an address, with a burst of 400
- Primarily used by resource servers to validate access tokens before granting access to protected resources
- The `sub` field is omitted for machine-to-machine (client_credentials) tokens

**Example**:
```bash
curl -X POST http://localhost:8080/introspect \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "token=eyJhbGc...&resource_server_id=xyz123&resource_server_key_id=abc456&resource_server_secret=mysecret"
```

---

### GET /userinfo

OpenID Connect UserInfo endpoint (OIDC Core Section 5.3). Returns claims about the authenticated user.

**Security**: Bearer token authentication. The access token must be provided in the Authorization header.

The token is looked up as `POST /introspect` looks one up, by the hash of all of it, so only a token this server issued, unchanged, is found, and the same conditions apply. One that has expired, been revoked via `POST /revoke` or by replay-chain revocation, whose user, client, resource server or client's organization has since been deactivated, or whose client or user has since been unlinked, is rejected here immediately rather than remaining usable until `exp`.

**Who can call it**: any holder of a live access token for the user, whatever the token's resource server or scopes. That's the client it was issued to, and any resource server the client sends it to. This is a first-party identity provider (README.md, "Deliberate Tradeoffs"): every resource server is registered by an org admin of this deployment, so one that receives a user's token is trusted with that user's identity. Looking users up through `/api/rs/users` still needs `allow_user_provisioning`; reading the identity of a user whose token it holds doesn't.

**Request**:
```http
GET /userinfo HTTP/1.1
Authorization: Bearer eyJhbGciOiJFUzI1NiIs...
```

**Success Response** (200 OK):
```json
{
  "sub": "a1b2c3d4e5f6000044aa944ba1b2c3d4",
  "preferred_username": "alice",
  "email": "alice@example.com",
  "email_verified": true,
  "server_time": 1739800000
}
```

| Field              | Type    | Description                                                            |
|--------------------|---------|------------------------------------------------------------------------|
| sub                | string  | User UUID (32-character hex, always present)                           |
| preferred_username | string  | Username (omitted if not set)                                          |
| email              | string  | Primary email address, once verified (omitted otherwise)               |
| email_verified     | boolean | Always `true`, beside `email` (present only when email is present)     |
| server_time        | integer | Server Unix timestamp (custom extension)                               |

`email` is released only once the address is verified. An unverified one is whatever the
account holder typed, someone else's address included, so an app can take `email` as the
user's own. A build without email support sends neither field.

**Error Responses**:
- `401 Unauthorized` — Missing, invalid, expired, or **revoked** Bearer token, or one with no user (a `client_credentials` token)

**Example**:
```bash
curl http://localhost:8080/userinfo \
  -H "Authorization: Bearer eyJhbGciOiJFUzI1NiIs..."
```

---

## Protecting an MCP Server

An MCP server is a resource server here. An MCP client (an AI app acting for its user) finds
auth-server through the MCP server, reads [the metadata](#get-well-knownoauth-authorization-server),
and signs its user in with the authorization code flow and PKCE. The MCP server's part:

1. **Register it** as a resource server whose `address` is the MCP server's canonical URL, as
   clients send it in `resource` (RFC 8707), such as `https://mcp.example.com/mcp`. `/token`
   compares it character for character, so leave off a trailing slash the URL doesn't have.
2. **Publish Protected Resource Metadata** (RFC 9728) on the MCP server, at
   `/.well-known/oauth-protected-resource`, with the server's path appended when it isn't at the
   root (`https://mcp.example.com/.well-known/oauth-protected-resource/mcp`):
   ```json
   {
     "resource": "https://mcp.example.com/mcp",
     "authorization_servers": ["https://auth.example.com"]
   }
   ```
   `resource` is the resource server's `address`, exactly, and `authorization_servers` holds
   auth-server's issuer.
3. **Challenge a request without a good token** with `401` and
   `WWW-Authenticate: Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"`,
   adding `scope="..."` when the operation needs particular scopes. A token without a scope the
   operation needs gets `403` and
   `WWW-Authenticate: Bearer error="insufficient_scope", scope="...", resource_metadata="..."`.
4. **Check every token**: its ES256 signature against
   [`/.well-known/jwks.json`](#get-well-knownjwksjson), `iss` equal to the issuer, `aud` equal to
   the resource server's ID, and `exp`; or ask [`POST /introspect`](#post-introspect), which also
   sees revocation. Refuse a token issued for another resource server, and never pass one on to
   another API: a call there needs a token of its own.

**An MCP client that takes a client ID** signs in with one the operator creates: a public
client with the `authorization_code` grant, linked to the MCP server's resource server. A
desktop client listens on a port it picks when it runs, so register its redirect URI without
a port and it matches any (see [Client Redirect URIs](#client-redirect-uris)). Each such sign-in
then asks the user first, on a page that names the client, since nothing can prove which
program is listening on that port. Claude Code, given `--client-id`, calls back to
`http://localhost/callback` on its own port. Several apps can share one such client, with every
redirect URI they use, but then auth-server can't tell them apart: the page names the one
client whichever app is signing in, and revoking or deactivating the client cuts off all of
them. A client of their own each keeps them apart.

---

## User Account Endpoints (Session Auth)

User profile and settings endpoints. Require valid browser session cookie from POST /login.

### Security Model

- **Access Control**: Session cookie authentication
- **Use Case**: Logged-in users managing their own account
- **Transport**: HTTPS required in production
- **Audience**: End users via browser
- **Privacy**: Never exposes internal database PINs (user_account_pin, etc.) - only UUIDs
- **MFA**: A session that still owes it, for a user who requires it, gets
  `403 {"error": "MFA verification required"}` here

---

### GET /api/user/profile

Get current user's profile information.

**Authentication**: Session cookie required (MFA must be completed if the user requires it)

**Success Response** (200 OK):
```json
{
  "user_id": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
  "username": "alice",
  "has_mfa": true,
  "require_mfa": false,
  "allow_passwordless_login": false
}
```

**Response Fields**:

| Field                    | Type    | Description                                        |
|--------------------------|---------|----------------------------------------------------|
| user_id                  | string  | User UUID (never exposes internal PIN)             |
| username                 | string  | Username (empty string for email-only accounts)    |
| has_mfa                  | boolean | True if user has at least one confirmed MFA method |
| require_mfa              | boolean | True if user opted in to enforce MFA on themselves |
| allow_passwordless_login | boolean | True if user allows login via emailed link         |
| client_id_documents      | boolean | Present, true, only while the server's `client_id_documents` is on |

`client_id_documents` tells the account page to offer Connected Apps. A server without agents
sends the response without it, and the page then makes no request for them; with it, the page
asks for the list only when the user opens that section.

**Error Response** (401 Unauthorized):
```json
{
  "error": "Authentication required"
}
```

**Example**:
```bash
curl http://localhost:8080/api/user/profile \
  -H "Cookie: __Host-session=<session_token>"
```

---

### GET /api/user/emails

Get current user's email addresses with pagination support.

**Authentication**: Session cookie required (MFA must be completed if the user requires it)

**Query Parameters**:

| Parameter  | Type    | Required  | Default  | Description                      |
|------------|---------|-----------|----------|----------------------------------|
| limit      | integer | No        | 20       | Maximum emails to return; clamped to 1-100 |
| offset     | integer | No        | 0        | Number of emails to skip; clamped to 0-9999 |

**Success Response** (200 OK):
```json
{
  "emails": [
    {
      "email_address": "alice@example.com",
      "is_primary": true,
      "is_verified": true
    },
    {
      "email_address": "alice.work@company.com",
      "is_primary": false,
      "is_verified": false
    }
  ],
  "pagination": {
    "limit": 20,
    "offset": 0,
    "count": 2,
    "total": 2
  }
}
```

**Pagination Metadata**:
- `limit`: The page size used, after clamping (a value that isn't a number takes the default)
- `offset`: The starting position used, after clamping
- `count`: Number of emails in this response
- `total`: Total emails across all pages (0 when `offset` is past the last)

**Notes**:
- Returns empty array for username-only accounts (users who signed up without email)
- `is_primary`: Only one email can be primary
- `is_verified`: Email ownership verified via verification link
- Emails ordered by: primary first, then by creation time (oldest first)

**Error Responses**:

- **401 Unauthorized** (not authenticated):
```json
{
  "error": "Authentication required"
}
```

**Examples**:
```bash
# Get the first 20 emails (the default)
curl http://localhost:8080/api/user/emails \
  -H "Cookie: __Host-session=<session_token>"

# Get first 10 emails
curl "http://localhost:8080/api/user/emails?limit=10" \
  -H "Cookie: __Host-session=<session_token>"

# Get next page (emails 10-19)
curl "http://localhost:8080/api/user/emails?limit=10&offset=10" \
  -H "Cookie: __Host-session=<session_token>"
```

---

### POST /api/user/emails

Add an email address to the current user's account.

**Authentication**: Session cookie required (MFA must be completed if the user requires it)

**Request Body**:
```json
{
  "email": "alice.work@company.com"
}
```

| Field | Type   | Required | Description                    |
|-------|--------|----------|--------------------------------|
| email | string | Yes      | Email address to add           |

**Success Response** (200 OK):
```json
{
  "message": "Email added"
}
```

**Notes**:
- New emails are added as non-primary and unverified
- Rejects if the same user already has this email (verified or not)
- Rejects if a different user has this email verified, which tells whoever asks that the address has an account here (see the README's Deliberate Tradeoffs)
- Email format is validated server-side

**Error Responses**:

- **400 Bad Request** (missing or invalid email):
```json
{
  "error": "email required"
}
```
```json
{
  "error": "Email must look like name@example.com: letters, digits and . _ + - before the @, and a domain after it"
}
```
(The default `email_pattern`'s message; the rules are at the top of this document.)

- **401 Unauthorized** (not authenticated):
```json
{
  "error": "Authentication required"
}
```

- **409 Conflict** (email already taken, or the account holds 20 addresses):
```json
{
  "error": "Email already taken"
}
```
```json
{
  "error": "An account has 20 addresses at most: delete one first"
}
```

**Example**:
```bash
curl -X POST http://localhost:8080/api/user/emails \
  -H "Cookie: __Host-session=<session_token>" \
  -H "Content-Type: application/json" \
  -d '{"email": "alice.work@company.com"}'
```

---

### DELETE /api/user/emails

Remove an email address from the current user's account.

**Authentication**: Session cookie required (MFA must be completed if the user requires it)

**Request Body**:
```json
{
  "email": "alice.work@company.com"
}
```

| Field | Type   | Required | Description                    |
|-------|--------|----------|--------------------------------|
| email | string | Yes      | Email address to remove        |

**Success Response** (200 OK):
```json
{
  "message": "Email deleted"
}
```

**Notes**:
- Idempotent: returns success even if the email was already gone
- No restriction on deleting primary emails (caller's responsibility)
- Removing one voids the account's outstanding password-reset and passwordless sign-in links,
  so one sent to the address removed stops working; ask for a new one at an address kept
- An unverified address sent a verification email in the last hour stays until the hour is out
  (409): its links count toward the five an hour, the account's and the address's, and would go
  with it. The operator's `DELETE /api/admin/users/emails` removes it regardless. A verified
  address goes at once

**Error Responses**:

- **400 Bad Request** (missing email):
```json
{
  "error": "email required"
}
```

- **401 Unauthorized** (not authenticated):
```json
{
  "error": "Authentication required"
}
```

- **409 Conflict** (it's unverified, and a verification email went to it within the hour):
```json
{
  "error": "A verification email went to this address within the hour: it can be removed once the hour is out"
}
```

**Example**:
```bash
curl -X DELETE http://localhost:8080/api/user/emails \
  -H "Cookie: __Host-session=<session_token>" \
  -H "Content-Type: application/json" \
  -d '{"email": "alice.work@company.com"}'
```

---

### GET /api/user/connected-apps

The MCP agents the current user has connected: those signed in with their document's URL
([A client ID that is a URL](#a-client-id-that-is-a-url)) that the user holds a live grant of.
That's a refresh token that isn't revoked, isn't expired, and is the newest of its grant, or an
access token that isn't revoked or expired, which is all an agent whose document doesn't list
`refresh_token` holds. The account page lists them.

**Authentication**: Session cookie required (MFA must be completed if the user requires it)

**Success Response** (200 OK):
```json
{
  "connected_apps": [
    {
      "client_id": "8c2f0e1d4b5a49c7a1e2f3d4c5b6a798",
      "url": "https://claude.ai/oauth/claude-code-client-metadata",
      "client_name": "Claude Code",
      "resource_server": "Example MCP",
      "connected_at": 1763800000
    }
  ]
}
```

`url`'s host is who the operator registered; `client_name` is the app's own name for itself.
`connected_at` is when the user first connected the app: the Unix time its oldest live grant
began, which a refresh doesn't move. At most 100 are listed, the oldest first.

---

### DELETE /api/user/connected-apps

Disconnect an MCP agent: revoke every grant the current user holds for it, with its refresh
tokens and the access tokens issued from them, an access token no refresh token reached, and a
code not yet exchanged. The agent signs in again only through a new consent.

A resource server that checks access tokens itself, against `/.well-known/jwks.json`, can't see
the revocation: it accepts a token it already holds until the token's `exp`
(`access_token_ttl_seconds`). One that asks `POST /introspect` refuses it at once.

**Authentication**: Session cookie required (MFA must be completed if the user requires it)

**Request Body**:
```json
{
  "client_id": "8c2f0e1d4b5a49c7a1e2f3d4c5b6a798"
}
```

**Success Response** (200 OK):
```json
{
  "message": "App disconnected"
}
```

**Error Responses**:
- **400 Bad Request** (no `client_id`, or not hex)
- **404 Not Found** (not an agent signed in by its URL: other clients' tokens end at their own
  sign-out or revocation)
- **500 Internal Server Error** (the server failed; nothing is revoked)

Idempotent: an agent with no grant left answers 200 as well.

---

### POST /api/user/emails/set-primary

Set or clear the primary email for the current user.

**Authentication**: Session cookie required (MFA must be completed if the user requires it)

**Request Body**:
```json
{
  "email": "alice.work@company.com"
}
```

| Field | Type        | Required | Description                                     |
|-------|-------------|----------|-------------------------------------------------|
| email | string/null | No       | Email address to make primary, or null to clear |

**Success Response** (200 OK):
```json
{
  "message": "Primary email updated"
}
```

**Notes**:
- Atomically clears the previous primary and sets the new one in a transaction
- Pass `null` (or omit `email`) to clear the primary flag without setting a new one
- The email must belong to the current user

**Error Responses**:

- **400 Bad Request** (`email` is a number, say, or any other value that isn't text or null;
  the primary stays as it is):
```json
{
  "error": "email must be text"
}
```

- **401 Unauthorized** (not authenticated):
```json
{
  "error": "Authentication required"
}
```

- **404 Not Found** (email not on this account):
```json
{
  "error": "Email not found"
}
```

**Example**:
```bash
curl -X POST http://localhost:8080/api/user/emails/set-primary \
  -H "Cookie: __Host-session=<session_token>" \
  -H "Content-Type: application/json" \
  -d '{"email": "alice.work@company.com"}'
```

---

### POST /api/user/password

Change current user's password. Other sessions stay signed in (see the README's Deliberate
Tradeoffs), except, for a user who requires MFA, sessions that never completed it: opened with the
old password, they could only submit codes, and they close. Any password-reset link or invitation
still outstanding is voided, since either could set another password over this one.

**Authentication**: Session cookie required (MFA must be completed if the user requires it)

**Request Body**:
```json
{
  "current_password": "OldPassword123!",
  "new_password": "NewPassword456!"
}
```

**Success Response** (200 OK):
```json
{
  "message": "Password changed successfully"
}
```

**Error Responses**:

- **401 Unauthorized** (not authenticated):
```json
{
  "error": "Authentication required"
}
```

- **401 Unauthorized** (wrong current password):
```json
{
  "error": "Current password is incorrect"
}
```

- **400 Bad Request** (missing fields):
```json
{
  "error": "current_password and new_password required"
}
```

**Security**:
- Current password must be verified before change
- New password hashed with Argon2id (or PBKDF2-SHA256 if configured)
- Session remains valid after password change (no forced logout)

**Example**:
```bash
curl -X POST http://localhost:8080/api/user/password \
  -H "Cookie: __Host-session=<session_token>" \
  -H "Content-Type: application/json" \
  -d '{
    "current_password": "OldPassword123!",
    "new_password": "NewPassword456!"
  }'
```

---

### POST /api/user/username

Change current user's username.

**Authentication**: Session cookie required (MFA must be completed if the user requires it)

**Request Body**:
```json
{
  "new_username": "newname"
}
```

**Success Response** (200 OK):
```json
{
  "message": "Username changed successfully"
}
```

**Error Responses**:

- **401 Unauthorized** (not authenticated):
```json
{
  "error": "Authentication required"
}
```

- **409 Conflict** (another account holds the username, a deactivated one included):
```json
{
  "error": "Username already taken"
}
```

- **400 Bad Request** (the username breaks a rule below; the message names which):
```json
{
  "error": "Username may contain only letters, digits and . _ + -, with no dot first, last or doubled"
}
```

**Validation Rules**:
- Not empty, at most 100 characters, no spaces, no `@`, well-formed UTF-8
- Matches `username_pattern`: by default letters, digits and `. _ + -`, with no dot first, last
  or doubled (the rules at the top of this document)
- Must be unique (case-insensitive) across every account, deactivated ones included. Your own
  name in another case is yours to take.

**Example**:
```bash
curl -X POST http://localhost:8080/api/user/username \
  -H "Cookie: __Host-session=<session_token>" \
  -H "Content-Type: application/json" \
  -d '{"new_username": "alice_new"}'
```

---

### POST /api/user/passwordless-login

Toggle passwordless login (login via emailed link) for current user. Requires `EMAIL_SUPPORT`.

**Authentication**: Session cookie required (MFA must be completed if the user requires it)

**Request Body**:
```json
{
  "enabled": true
}
```

**Success Response** (200 OK):
```json
{
  "message": "Passwordless login enabled"
}
```

**Error Responses**:

- **400 Bad Request** (no verified email):
```json
{
  "error": "Cannot enable passwordless login without a verified email address"
}
```

- **401 Unauthorized** (not authenticated):
```json
{
  "error": "Authentication required"
}
```

**Notes**:
- Enabling requires at least one verified email address on the account
- Disabling always succeeds
- When enabled, user can request a temporary login link sent to their verified email
- The login page shows "Request Temporary Access Link" only when `EMAIL_SUPPORT` is compiled in

**Example**:
```bash
curl -X POST http://localhost:8080/api/user/passwordless-login \
  -H "Cookie: __Host-session=<session_token>" \
  -H "Content-Type: application/json" \
  -d '{"enabled": true}'
```

---

### POST /logout

Log out current user (close browser session).

**Authentication**: Session cookie required

**Request Body**: None

**Success Response** (200 OK):
```json
{
  "message": "Logged out successfully"
}
```

A session that's already closed, or unknown, gets the same answer: there's nothing left to
close.

**Response Headers** (with the 200, and with the 500 below):
```
Set-Cookie: __Host-session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0
```

**Error Responses**:

- **401 Unauthorized** (the request carries no session cookie):
```json
{
  "error": "No session to logout"
}
```

- **403 Forbidden** (the request comes from another origin, a page on a sibling subdomain
  included, whose form `SameSite=Lax` doesn't stop; the session stays open):
```json
{
  "error": "Cross-site request refused"
}
```

- **500 Internal Server Error** (the database couldn't close the session):
```json
{
  "error": "Failed to close session"
}
```
The cookie is cleared all the same, so the browser doesn't keep a session the user logged out
of. The session itself stays open until it expires.

**Security**:
- Marks session as closed in database (`is_closed = TRUE`, `closed_at = now()`)
- Clears the session cookie (`Set-Cookie` with `Max-Age=0`), also when the session couldn't be
  closed
- Even if cookie persists client-side, closed sessions are rejected server-side
- Client should also clear OAuth tokens from localStorage

**Example**:
```bash
curl -X POST http://localhost:8080/logout \
  -H "Cookie: __Host-session=<session_token>"
```

---

### GET /api/user/management-setups

Get management UI client setups available to current user.

**Authentication**: Session cookie required (MFA must be completed if the user requires it)

**Query Parameters**:

| Parameter    | Type                 | Required  | Description           |
|--------------|----------------------|-----------|-----------------------|
| callback_url | string (URL-encoded) | Yes       | Expected callback URL |
| api_url      | string (URL-encoded) | Yes       | Expected API URL      |

**Success Response** (200 OK):
```json
{
  "setups": [
    {
      "org_code_name": "system",
      "org_display_name": "System Organization",
      "client_id": "dcf3cb56d5c2158ec556b66affa1d6b7",
      "client_code_name": "management_ui",
      "client_display_name": "Management UI",
      "resource_server_address": "http://localhost:8080/api"
    }
  ]
}
```

**Notes**:
- Returns the universal clients, first, and those the user is linked to in an organization they
  administer. A link alone isn't enough: any organization can point a client at the console and
  link any user to it, and that mustn't change what the user finds at `/admin`. The link still
  signs them in to that client
- Filters by matching callback_url and api_url (exact match)
- Used by management UI to show organization picker
- Empty array if user has no accessible clients with matching URLs

**Example**:
```bash
curl "http://localhost:8080/api/user/management-setups?callback_url=http%3A%2F%2Flocalhost%3A8080%2Fcallback&api_url=http%3A%2F%2Flocalhost%3A8080%2Fapi" \
  -H "Cookie: __Host-session=<session_token>"
```

---

## Email Verification Endpoints

Email verification flow for proving ownership of an email address.
Available only when built with `EMAIL_SUPPORT=1`.

The flow has three steps:
1. User requests a verification email (authenticated)
2. User clicks the link and sees a confirmation page (public)
3. User confirms, consuming the token and marking the email verified (public)

When an email is verified, any unverified copies of that email on other accounts
are automatically cleaned up (squatter cleanup).

---

### POST /email-verification-token

Request a verification email for one of the current user's email addresses.

**Authentication**: Session cookie required (MFA must be completed if the user requires it)

**Request Body**:
```json
{
  "email": "alice@example.com"
}
```

| Field | Type   | Required | Description                                  |
|-------|--------|----------|----------------------------------------------|
| email | string | Yes      | Email address to verify (must be on account) |

**Success Response** (200 OK):
```json
{
  "message": "Verification email sent"
}
```

**Notes**:
- The email must belong to the current user's account
- Sends an email containing a verification link to the address
- Rate limited: at most 5 verification emails an hour per account, across all its addresses, and
  5 an hour per address, whichever accounts ask. An address counts as it's written: a `+tag`
  makes it another
- The limits count every link issued, used or not. An unverified address sent one in the last hour
  can't be removed by the user until the hour is out (`DELETE /api/user/emails`), so removing it and
  adding it again doesn't start either count over
- An address already verified gets no email: the answer is the `400` for one that can't be sent
- Token TTL is configured via `email_verification_token_ttl_seconds`

**Error Responses**:

- **400 Bad Request** (missing, invalid, or rate limited):
```json
{
  "error": "email required"
}
```
```json
{
  "error": "Unable to send verification email"
}
```

- **401 Unauthorized** (not authenticated):
```json
{
  "error": "Authentication required"
}
```

- **500 Internal Server Error** (the email couldn't be handed to `email_command`, among other
  faults; the link made for it counts against the limits above)

- **503 Service Unavailable** (no `email_command` is set, so the server sends no email):
```json
{
  "error": "This server isn't set up to send email"
}
```

**Example**:
```bash
curl -X POST http://localhost:8080/email-verification-token \
  -H "Cookie: __Host-session=<session_token>" \
  -H "Content-Type: application/json" \
  -d '{"email": "alice@example.com"}'
```

---

### GET /verify-email

Render the email verification confirmation page.

**Authentication**: None (public endpoint)

**Query Parameters**:

| Parameter | Type   | Required | Description        |
|-----------|--------|----------|--------------------|
| token     | string | Yes      | Verification token |

**Success Response** (200 OK):

Returns an HTML page displaying:
- The email address being verified
- The username associated with the account (or "not set" if none)
- The user ID (hex)
- A "Confirm Verification" button that submits a form POST

This information helps the recipient identify who requested the verification,
protecting against confused-inbox scenarios.

**Error Response** (400 Bad Request):

Returns an HTML page stating the link is invalid or expired.

**Example**:
```
GET /verify-email?token=abc123...
```

---

### POST /verify-email

Consume a verification token and mark the email as verified.

**Authentication**: None (public endpoint)

**Request Body**: Form-encoded (`application/x-www-form-urlencoded`)

| Field | Type   | Required | Description        |
|-------|--------|----------|--------------------|
| token | string | Yes      | Verification token |

**Success Response** (200 OK):

Returns an HTML page confirming the email has been verified,
with a link back to the management console.

**Behavior**:
- Marks the token as used (cannot be reused)
- Sets `is_verified = true` and `verified_at` on the email
- Squatter cleanup: removes unverified copies of this email from other accounts,
  along with their pending verification tokens

**Error Response** (400 Bad Request):

Returns an HTML page stating the link is invalid, expired, or already used.

**Notes**:
- This endpoint is submitted by the confirmation page's form — not called directly via API
- The token must be valid, unexpired, unused, and unrevoked
- The owning user account must be active

---

## Password Reset Endpoints

Password reset flow for users who have forgotten their password.
Available only when built with `EMAIL_SUPPORT=1`.

The flow has three steps:
1. User requests a password reset email (public, unauthenticated)
2. User clicks the link and sees a "Set New Password" page (public)
3. User submits a new password, consuming the token (public)

---

### GET /request-password-reset

Render the password reset request page.

**Authentication**: None (public endpoint)

Returns an HTML page with an email input form. On submit, the form
POSTs to `/request-password-reset` via JavaScript.

**Example**:
```
GET /request-password-reset
```

---

### POST /request-password-reset

Request a password reset email.

**Authentication**: None (public endpoint)

**Request Body**:
```json
{
  "email": "alice@example.com"
}
```

| Field | Type   | Required | Description                  |
|-------|--------|----------|------------------------------|
| email | string | Yes      | Email address of the account |

**Response** (200 OK, whether or not the address has an account, to prevent user enumeration):
```json
{
  "message": "If that email belongs to a verified account, a reset link has been sent. Check your inbox."
}
```

**Notes**:
- Returns 200 regardless of whether the email exists
- **500** when the server's own query fails, which says nothing about the address
- **503** when no `email_command` is set, so the server sends no email, whatever the address
- Only verified email addresses can trigger a reset
- Rate limited: maximum 5 reset tokens per user per hour
- Token TTL is configured via `password_reset_token_ttl_seconds`
- Sends an email containing a reset link to the address

**Example**:
```bash
curl -X POST http://localhost:8080/request-password-reset \
  -H "Content-Type: application/json" \
  -d '{"email": "alice@example.com"}'
```

---

### GET /reset-password

Render the "Set New Password" page.

**Authentication**: None (public endpoint)

**Query Parameters**:

| Parameter | Type   | Required | Description          |
|-----------|--------|----------|----------------------|
| token     | string | Yes      | Password reset token |

**Success Response** (200 OK):

Returns an HTML page with new password and confirm password fields,
plus a submit button. Client-side JavaScript validates that passwords match.

**Error Response** (400 Bad Request):

Returns an HTML page stating the link is invalid or expired,
with a link to request a new one.

**Example**:
```
GET /reset-password?token=abc123...
```

---

### POST /reset-password

Consume a password reset token and set a new password.

**Authentication**: None (public endpoint)

**Request Body**: Form-encoded (`application/x-www-form-urlencoded`)

| Field    | Type   | Required | Description          |
|----------|--------|----------|----------------------|
| token    | string | Yes      | Password reset token |
| password | string | Yes      | New password, up to 1024 bytes |

**Success Response** (200 OK):

Returns an HTML page confirming the password has been updated,
with a link to the login page.

**Behavior**:
- Validates the token (must be valid, unexpired, unused, unrevoked, user active)
- Marks the token as used
- Hashes the new password and updates the user account
- For a user who requires MFA, closes their sessions that never completed it (opened with the
  old password, they could only submit codes); other sessions stay
- Voids the account's other reset links and its invitations still outstanding, since any of them
  could set another password over this one
- All in a single transaction

**Error Response** (400 Bad Request):

Returns an HTML page stating the link is invalid, expired, or already used.

**Notes**:
- This endpoint is submitted by the reset page's form — not called directly via API
- The password is URL-decoded from the form body

---

## Passwordless Login Endpoints

Passwordless login flow for users with `allow_passwordless_login` enabled.
Available only when built with `EMAIL_SUPPORT=1`.

The flow has three steps:
1. User requests a login email (public, unauthenticated)
2. User clicks the link and sees a confirmation page (public)
3. User confirms, consuming the token and creating a session (public)

**OAuth redirect preservation**: When a user arrives at the login page via
`/authorize?...`, the authorize query string is stored in the token row as
`return_to`. After login, the user goes on to `/authorize?{return_to}`
to complete the OAuth flow. The `return_to` value never appears in the email link.

Anyone can ask for a link to someone's address, with a `return_to` of their own: an
authorization request for their client, under their PKCE challenge. So the link goes on to
`return_to` only in the browser that asked for it, which the request marks with a
`__Host-passwordless-return` cookie holding the `return_to`'s SHA-256. Opened anywhere else,
the link signs in and goes to `/`. An app's sign-in can't finish in another browser anyway:
the app's state and PKCE verifier are in the one that started it. The bundled library keeps them
in the tab that started it, so in the tab a link opens, an app that uses the library asks the user
to sign in again, which goes straight through.

---

### GET /request-passwordless-login

Render the passwordless login request page.

**Authentication**: None (public endpoint)

**Query Parameters**:

| Parameter | Type   | Required | Description                                    |
|-----------|--------|----------|------------------------------------------------|
| return_to | string | No       | Authorize query string to redirect after login |

Returns an HTML page with an email input form. On submit, the form
POSTs to `/request-passwordless-login` via JavaScript.

**Example**:
```
GET /request-passwordless-login
GET /request-passwordless-login?return_to=client_id%3Dabc%26redirect_uri%3Dhttps...
```

---

### POST /request-passwordless-login

Request a passwordless login email.

**Authentication**: None (public endpoint)

**Request Body**:
```json
{
  "email": "alice@example.com",
  "return_to": "client_id=abc&redirect_uri=https://app.example.com/callback"
}
```

| Field     | Type   | Required | Description                                    |
|-----------|--------|----------|------------------------------------------------|
| email     | string | Yes      | Email address of the account                   |
| return_to | string | No       | Authorize query string for post-login redirect |

**Response** (200 OK, whether or not the address has an account, to prevent user enumeration):
```json
{
  "message": "If that email belongs to a verified account with passwordless login enabled, a login link has been sent. Check your inbox."
}
```

**Notes**:
- Returns 200 regardless of whether the email exists or passwordless is enabled
- **500** when the server's own query fails, which says nothing about the address
- **503** when no `email_command` is set, so the server sends no email, whatever the address
- Only verified email addresses on accounts with `allow_passwordless_login` can trigger a token
- Rate limited: maximum 5 tokens per user per hour
- Token TTL is configured via `passwordless_login_token_ttl_seconds` (default 600s / 10 min)
- `return_to` is stored in the database, never included in the email link
- `return_to` is validated: max 2000 chars, no newlines
- With a `return_to`, the answer sets the `__Host-passwordless-return` cookie (HttpOnly,
  Secure, SameSite=Lax, for the link's lifetime), whether or not the address has an account

**Example**:
```bash
curl -X POST http://localhost:8080/request-passwordless-login \
  -H "Content-Type: application/json" \
  -d '{"email": "alice@example.com"}'
```

---

### GET /passwordless-login

Render the login confirmation page.

**Authentication**: None (public endpoint)

**Query Parameters**:

| Parameter | Type   | Required | Description              |
|-----------|--------|----------|--------------------------|
| token     | string | Yes      | Passwordless login token |

**Success Response** (200 OK):

Returns an HTML page showing the email address and username, with a
"Log In" button. The user confirms their identity before the token is consumed.

**Error Response** (400 Bad Request):

Returns an HTML page stating the link is invalid or expired,
with a link to request a new one.

**Example**:
```
GET /passwordless-login?token=abc123...
```

---

### POST /passwordless-login

Consume a passwordless login token and create a session.

**Authentication**: None (public endpoint)

**Request Body**: Form-encoded (`application/x-www-form-urlencoded`)

| Field | Type   | Required | Description              |
|-------|--------|----------|--------------------------|
| token | string | Yes      | Passwordless login token |

**Success Response** (200 OK):
- Sets `__Host-session` cookie (HttpOnly, Secure, SameSite=Lax)
- An HTML page that goes on by itself (a meta refresh, and a Continue link) to
  `/authorize?{return_to}` if return_to was stored and this browser's
  `__Host-passwordless-return` cookie matches it, otherwise to `/`, and clears that cookie
- Not a redirect: a browser checks every hop of the redirects that answer a form against the
  form's `form-action`. Chrome and Edge then refuse the hop from `/authorize` to a client on
  another origin, under the confirmation page's `form-action 'self'`. A refresh is a
  navigation of its own.

**Behavior**:
- Validates the token (must be valid, unexpired, unused, user active, passwordless still allowed)
- Marks the token as used (single transaction)
- Creates a browser session with `authentication_method = "passwordless"`
- MFA is asked for next where it would be after a password: if the user requires it, or the client
  they're signing in to does. Having a factor doesn't by itself

**Error Response** (400 Bad Request):

Returns an HTML page stating the link is invalid, expired, or already used.

**Error Response** (403 Forbidden):

The browser reported the form as posted from another site: a `Sec-Fetch-Site` other than
`same-origin`, or, from a browser too old to send that, an `Origin` that doesn't match `Host`.
Another site could otherwise post its own token and sign the visitor into its account. The
token is left unused.

**Notes**:
- This endpoint is submitted by the confirmation page's form — not called directly via API
- Session is created via `oauth_session_create` (not `session_authenticate_and_create`)

---

## JavaScript Client Library

A drop-in OAuth2 client library is available at `/library/oauth-client.js` for easy integration with web applications.

### Features

- Full PKCE (S256) support
- Automatic token storage and expiration checking
- Helper methods for authenticated requests
- Zero dependencies, vanilla JavaScript
- Comprehensive error handling

### Quick Start

A page of your app:

```html
<script src="https://auth.example.com/library/oauth-client.js"></script>
<script type="module">
  const client = new OAuthClient({
    authUrl: 'https://auth.example.com',
    clientId: 'your-client-id',
    redirectUri: 'https://app.example.com/callback',
    scope: 'openid'
  });

  if (client.tokensExpired()) {
    await client.authorize();  // Leave for the auth server, which sends the user to /callback
  } else {
    // A request to your own API, with the access token
    const response = await client.fetchWithToken('https://api.example.com/orders');
  }
</script>
```

And the page at `/callback`:

```html
<script src="https://auth.example.com/library/oauth-client.js"></script>
<script type="module">
  const client = new OAuthClient({ /* as above */ });
  await client.handleCallback();  // Exchange the code for tokens
  location.replace('/');
</script>
```

### Documentation

Full API documentation available at [static/library/README.md](../static/library/README.md)
or see the management console (`admin.html`) for a complete working example.

### Reference Implementation

The management console at `/admin` dogfoods this library and serves as the reference implementation. 
See `static/admin.html` and `static/callback.html` for integration examples.

---

## MFA Endpoints (Session Auth)

TOTP-based multi-factor authentication enrollment, verification, and recovery. 
All endpoints require a valid session cookie.

**Authentication**: Session cookie required
**Method IDs**: 32-character lowercase hex strings (16-byte UUID without hyphens)

**Managing factors requires the factor you already have.** Once a user has a confirmed
method, TOTP setup/confirm, method deletion, recovery-code regeneration and the
`require` toggle all return `403 {"error": "MFA verification required"}` until the
session has completed MFA (`/verify` or `/recover`), whether or not `require_mfa` is on.
Several of these end in a factor the session could then present, so without this a
password alone would satisfy a client's `require_mfa`. A user with no confirmed method
is not gated, since there is nothing to prove yet. Confirming a method marks the current
session MFA-completed. `/verify`, `/recover` and `GET /methods` are never gated; the MFA
step itself runs on them.

---

### POST /api/user/mfa/totp/setup

Begin TOTP enrollment (step 1 of 2). Generates a secret and returns a QR code URL for scanning with an authenticator app. 
The method is unconfirmed until `POST /api/user/mfa/totp/confirm` succeeds.

**Request Body**:
```json
{
  "display_name": "My Phone"
}
```

| Field        | Type   | Required  | Description                                           |
|--------------|--------|-----------|-------------------------------------------------------|
| display_name | string | Yes       | User-chosen label (e.g., "J-Phone 131", "Work Phone") |

**Success Response** (200 OK):
```json
{
  "method_id": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
  "secret": "JBSWY3DPEHPK3PXP",
  "qr_url": "otpauth://totp/auth:alice?secret=JBSWY3DPEHPK3PXP&issuer=auth"
}
```

| Field     | Description                                                      |
|-----------|------------------------------------------------------------------|
| method_id | UUID of the pending (unconfirmed) method                         |
| secret    | Base32-encoded TOTP secret for manual entry in authenticator app |
| qr_url    | `otpauth://` URL — encode as QR code for scanning                |

**Error Response — ten methods already** (409 Conflict), those never confirmed included; the
server clears those a week after they were started:
```json
{
  "error": "An account has 10 MFA methods at most: remove one first"
}
```

**Example**:
```bash
curl -X POST http://localhost:8080/api/user/mfa/totp/setup \
  -H "Cookie: __Host-session=<token>" \
  -H "Content-Type: application/json" \
  -d '{"display_name": "My Phone"}'
```

---

### POST /api/user/mfa/totp/confirm

Confirm TOTP enrollment (step 2 of 2). Verifies the first code from the authenticator app. 
On success the method becomes active. 
If this is the user's **first** confirmed method, 
recovery codes are generated and returned (shown once — user must save them).

**Request Body**:
```json
{
  "method_id": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
  "code": "123456"
}
```

**Success Response — first method** (200 OK):
```json
{
  "message": "MFA method confirmed",
  "recovery_codes": [
    "a1b2c3d4e5f6a7b8c9d0",
    "..."
  ]
}
```

**Success Response — additional method** (200 OK):
```json
{
  "message": "MFA method confirmed"
}
```

**Error Response — invalid code** (400 Bad Request):
```json
{
  "error": "Invalid TOTP code"
}
```

**Other errors**:
- **404** "MFA method not found": no such method, or another user's. Both answer alike, so
  method ids can't be told apart.
- **409** "MFA method is already confirmed".

**Notes**:
- Recovery codes (10 × 20-char hex) are only returned on first confirmed method. Subsequent enrollments reuse the existing set.
- Caller must free/discard recovery codes after displaying — they cannot be retrieved again (`GET /api/user/mfa/recovery-codes` lists their last four characters).

---

### POST /api/user/mfa/verify

Verify a TOTP code during authentication (e.g., after password login to complete MFA step).

**Request Body**:
```json
{
  "method_id": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
  "code": "123456"
}
```

**Success Response** (200 OK):
```json
{"valid": true}
```
or
```json
{"valid": false}
```

**Notes**:
- Every call (valid or invalid) is logged to the MFA usage audit table.
- Method must be confirmed (`is_confirmed = 1`) and owned by the authenticated user.
- On success (`valid: true`), sets `mfa_completed = true` on the session, unblocking `/authorize`.
- **429** after 5 failed codes in a minute on the method, or 10 in the last 24 hours across all
  of the user's methods, even for a right code. The daily limit is what keeps guessing out of
  reach (about a 1% chance a year, against 2% a day with the per-minute limit alone), at the
  cost that whoever has the password can use up the user's day. A successful code doesn't
  reset the count. A recovery code still works (`POST /api/user/mfa/recover`), and the
  operator's `POST /api/admin/users/reset-mfa` clears it.
- **503** `{"error": "MFA verification is unavailable, try again soon"}` when the attempt can't
  be recorded. The limits count recorded attempts, so one that can't be recorded gets no
  verdict, right code or wrong. Retry it; don't take it for a wrong code.
- **500** when the session can't be marked complete: the code was right, and the step isn't
  done. Retry it.

---

### POST /api/user/mfa/recover

Verify a one-time recovery code. Marks the code as used if valid.

**Request Body**:
```json
{
  "recovery_code": "a1b2c3d4e5f6a7b8c9d0"
}
```

**Success Response** (200 OK):
```json
{"valid": true}
```
or
```json
{"valid": false}
```

**Notes**:
- Each recovery code is single-use. Once used it cannot be reused.
- 10 codes per set. Regenerate with `POST /api/user/mfa/recovery-codes/regenerate` when running low.
- On success (`valid: true`), sets `mfa_completed = true` on the session, unblocking `/authorize`.
- **500** when the code can't be marked used or the session complete. Those are one transaction,
  so the code stays unused and can be tried again.

---

### GET /api/user/mfa/methods

List all MFA methods (confirmed and pending) for the authenticated user.

**Success Response** (200 OK):
```json
{
  "methods": [
    {
      "id": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
      "type": "TOTP",
      "display_name": "My Phone",
      "is_confirmed": true,
      "confirmed_at": "2026-02-07 10:30:00"
    }
  ]
}
```

**Notes**:
- `secret` and internal PINs are never returned.
- `confirmed_at` is `null` for a method not yet confirmed.

**Example**:
```bash
curl http://localhost:8080/api/user/mfa/methods \
  -H "Cookie: __Host-session=<token>"
```

---

### DELETE /api/user/mfa/methods?id=<method_id>

Delete an MFA method. The `id` query parameter is the 32-char hex method UUID.

**Success Response** (200 OK):
```json
{
  "message": "MFA method deleted"
}
```

**Error**: **404** "MFA method not found": no such method, or another user's.

**Example**:
```bash
curl -X DELETE "http://localhost:8080/api/user/mfa/methods?id=a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4" \
  -H "Cookie: __Host-session=<token>"
```

---

### GET /api/user/mfa/recovery-codes

The caller's own recovery codes, masked: the last four characters of each code in the active
set, and whether it's been used, in the order they were made. The whole codes are shown once,
when they're made, and only their hashes are kept. The session picks the account and the
request names none, so no one can list another account's codes. An account with MFA must have
completed the MFA step in this session, as for the other factor-management endpoints.

**Success Response** (200 OK):
```json
{
  "recovery_codes": [
    {"last4": "c9d0", "used": false},
    {"last4": "7e1f", "used": true}
  ]
}
```

An account without recovery codes gets an empty list.

**Example**:
```bash
curl http://localhost:8080/api/user/mfa/recovery-codes \
  -H "Cookie: __Host-session=<token>"
```

---

### POST /api/user/mfa/recovery-codes/regenerate

Regenerate recovery codes. Atomically revokes the existing set and creates a new one. 
Requires at least one confirmed MFA method.

**Request Body**: None required, but send `Content-Type: application/json`: any other type
gets `415`, which keeps a plain HTML form from triggering this.

**Success Response** (200 OK):
```json
{
  "recovery_codes": [
    "a1b2c3d4e5f6a7b8c9d0",
    "..."
  ]
}
```

**Error**: **409** "Recovery codes need a confirmed MFA method", for an account without one.

**Notes**:
- Returns all 10 plaintext codes. Save them immediately — they cannot be retrieved again.
- Old recovery codes are immediately invalidated.

**Example**:
```bash
curl -X POST http://localhost:8080/api/user/mfa/recovery-codes/regenerate \
  -H "Content-Type: application/json" \
  -H "Cookie: __Host-session=<token>"
```

---

### POST /api/user/mfa/require

Set user MFA enforcement preference. 
Allows users to toggle whether MFA is required for themselves (independent of `client.require_mfa`).

**Request Body**:
```json
{"enabled": true}
```
or
```json
{"enabled": false}
```

**Success Response** (200 OK):
```json
{"message": "MFA requirement updated"}
```

**Notes**:
- When `enabled: true`, MFA will be enforced at `/authorize` even if the client doesn't require it.
- When `enabled: false`, MFA is only enforced if the client requires it.
- Users can only enable this if they have at least one confirmed MFA method (`has_mfa = true`).
- The toggle is immediately effective for all subsequent `/authorize` requests.

**Example**:
```bash
# Enable MFA requirement
curl -X POST http://localhost:8080/api/user/mfa/require \
  -H "Cookie: __Host-session=<token>" \
  -H "Content-Type: application/json" \
  -d '{"enabled": true}'

# Disable MFA requirement
curl -X POST http://localhost:8080/api/user/mfa/require \
  -H "Cookie: __Host-session=<token>" \
  -H "Content-Type: application/json" \
  -d '{"enabled": false}'
```

---

## RS User Provisioning API (RS Key Auth)

Endpoints for resource servers to manage users programmatically.
All endpoints require RS key authentication and `allow_user_provisioning = true` on the resource server.

### Security Model

- **Authentication**: RS key credentials in JSON body (same key pair used for `/introspect`)
- **Authorization**: `allow_user_provisioning` must be enabled on the resource server
- **Fields**: a text field takes a string and a number field a whole number. A value of another
  kind, such as `123` for a username, is refused with `400`, naming the field, rather than taken
  as left out. A field sent as `null` counts as left out.
- **What it opens**: lookups and provisioning reach every user on the server, not only those
  linked to this resource server's clients. That's what lets a resource server tell whether
  someone already has an account before it invites them. It can find anyone by `user_id`,
  username or verified address, and the reply gives that user's username and all their
  addresses, verified or not. It can also link any of them to its own clients. A client
  registered by its ID asks the user nothing at sign-in, so a user it links who is signed in
  to this server, and lands on its `/authorize`, is signed in to its app without a page or a
  click: the app learns who the visitor is. Each organization's admins (or its org keys)
  switch provisioning on for their own resource servers, so on a shared server every
  organization is trusted with that much.
- **Scope**: Client-user operations scoped to clients linked to the authenticated RS
- **Content-Type**: `application/json` for all endpoints (including GET)
- **Audience**: Resource server backends
- **Browser aliases**: `POST /api/rs/users/lookup` and `POST /api/rs/client-users/list` are provided as POST alternatives to the GET endpoints, since browsers cannot send GET requests with a JSON body. Same handlers, identical behavior.
- **`is_active: false`**: the server's operator has deactivated the account. It can't sign in, and its sessions and tokens are closed. Users belong to the server, not to any resource server, so nothing a resource server does (provisioning, linking, inviting) reactivates one; send the user to the operator. Provisioning finds a deactivated user like any other and returns them as they are, without an invitation.

### Auth Fields (required on all endpoints)

```json
{
  "resource_server_id": "<hex uuid>",
  "resource_server_key_id": "<hex uuid>",
  "resource_server_secret": "<plaintext secret>"
}
```

---

### POST /api/rs/users

Find or create a user. A user is found by username, or by an email address they have verified,
and their info is returned. A user who doesn't exist is created (active, no password) with an
invitation to set a password.

An account still pending (provisioned, its invitation not yet accepted) holds its address
unverified. Provisioning it again finds it instead of creating a second account: on a server
that can email, by the address alone or with its username; on one that can't, by its username
(there, an address alone answers 400, as below). A server that can email (see **Invitations** below)
invites it again: a fresh invitation to the mailbox, which voids the earlier ones once it's
handed to the email command. One account gets at most five invitations in an hour; past that
it's returned without one. An address (as it's written: a `+tag` makes it another) gets at most
five mailed to it in an hour too, whichever accounts they were for, since a new username with an
address makes an account of its own: past
that, an account found is returned without one, and a request that would make one answers 429
and makes nothing. A server that can't email returns it without an invitation, since
the link would come back to whichever resource server asked, and the account may be another
tenant's. A deactivated account is found like any other and never invited (see `is_active`
above).

At least one of `username` or `email` required. If both are provided and they match two different existing users, returns 409 (ambiguous).

On a server that can't email, a username is required to create an account: an address alone
only finds an existing account that has verified it, and otherwise answers 400. An account with
only an address has nothing to sign in with until its invitation is accepted, and there nothing
issues another once it expires.

**Request Body**:
```json
{
  "resource_server_id": "...",
  "resource_server_key_id": "...",
  "resource_server_secret": "...",
  "username": "jdoe",
  "email": "jdoe@example.com"
}
```

**Success Response — existing user** (200 OK):
```json
{
  "user_id": "a1b2c3...",
  "username": "jdoe",
  "is_active": true,
  "emails": [
    {"address": "jdoe@example.com", "is_verified": true, "is_primary": true}
  ],
  "created": false
}
```

**Success Response — new user** (200 OK):
```json
{
  "user_id": "d4e5f6...",
  "username": "jdoe",
  "is_active": true,
  "emails": [
    {"address": "jdoe@example.com", "is_verified": false, "is_primary": true}
  ],
  "created": true,
  "invitation": {"emailed": true}
}
```

Or, when the server can't email it:
```json
  "invitation": {
    "emailed": false,
    "token": "abc123...",
    "url": "https://host/accept-invitation?token=abc123..."
  }
```

**Success Response — a pending user invited again** (200 OK, only on a server that can email):
the account as it is, with `"created": false`, and `"invitation": {"emailed": true}`.

**Error Responses**:
- `400` — missing username and email; or, on a server that can't email, an address alone that
  no account has verified
- `401` — authentication failed
- `403` — user provisioning not enabled
- `409` — ambiguous match (username and email resolve to different users)
- `429` — no account found, and the address has had five invitations mailed to it in the last
  hour; nothing is made

**Invitations**:
- The `invitation` object is present whenever this call issued one, for a new account or a
  pending one. Its presence, not `created`, says whether a link went out.
- Accepting an invitation sets the password and verifies the address it went to. So when the
  server can email it (built with `EMAIL_SUPPORT=1`, an `email_command` configured, and an
  address given), it's emailed and never returned: `"emailed": true` once the server has handed
  it to its email command, which also voids the account's earlier invitations. `"emailed": false`
  with no link means that hand-off failed, and any earlier link still works; provisioning again
  sends a fresh one.
- Otherwise (no email support, no `email_command`, or provisioning by username alone) the link
  comes back for the resource server to deliver, and only for an account this call created.
  Accepting it sets the password and verifies nothing: the link proved nothing about the
  mailbox, and a verified address is a fact every tenant relies on. So a server that can't email
  verifies no address, and its accounts sign in by username. A link lost or expired there (they
  expire after 72 hours by default) can't be issued again. The operator sets a password
  (`POST /api/admin/users/set-password`) and gives it to the user, who signs in with the
  username. To free the address instead, the operator removes it from that account
  (`DELETE /api/admin/users/emails`).
- An account created while the server could email, by an address alone, has no username. If the
  server later runs without email and its link expires, it can't sign in: the operator removes
  the address (`DELETE /api/admin/users/emails`), and the resource server provisions it again
  with a username.
- Invitation tokens expire after `invitation_token_ttl_seconds` (default 72 hours).

**Usernames**: a username is a first-come handle with no proof behind it, and provisioning by
username returns whichever account holds that name. A resource server that cares who someone is
should go by an address marked `is_verified`, which only a server that can email produces.

**Example**:
```bash
curl -X POST http://localhost:8080/api/rs/users \
  -H "Content-Type: application/json" \
  -d '{
    "resource_server_id": "aabbccdd...",
    "resource_server_key_id": "11223344...",
    "resource_server_secret": "mysecret",
    "username": "jdoe",
    "email": "jdoe@example.com"
  }'
```

---

### GET /api/rs/users

Look up a user without creating. Preferred lookup key is `user_id`; falls back to `username` and/or `email` identity matching.

At least one identifier required.

**Request Body**:
```json
{
  "resource_server_id": "...",
  "resource_server_key_id": "...",
  "resource_server_secret": "...",
  "user_id": "a1b2c3..."
}
```

Or by identity:
```json
{
  "resource_server_id": "...",
  "resource_server_key_id": "...",
  "resource_server_secret": "...",
  "username": "jdoe",
  "email": "jdoe@example.com"
}
```

**Success Response** (200 OK):
```json
{
  "user_id": "a1b2c3...",
  "username": "jdoe",
  "is_active": true,
  "emails": [
    {"address": "jdoe@example.com", "is_verified": true, "is_primary": true}
  ]
}
```

**Error Responses**:
- `400` — no identifiers provided
- `401` — authentication failed
- `403` — user provisioning not enabled
- `404` — user not found
- `409` — ambiguous match

**Example**:
```bash
curl -X GET http://localhost:8080/api/rs/users \
  -H "Content-Type: application/json" \
  -d '{
    "resource_server_id": "aabbccdd...",
    "resource_server_key_id": "11223344...",
    "resource_server_secret": "mysecret",
    "user_id": "a1b2c3d4e5f6..."
  }'
```

---

### POST /api/rs/client-users

Link a user to a client. Idempotent — succeeds if already linked.

The client must be linked to the authenticated resource server via `client_resource_server`.

Links can be set up while the client is deactivated, as a client is prepared before it goes
live: they take effect when the client is reactivated. Removing one works the same way.

**Request Body**:
```json
{
  "resource_server_id": "...",
  "resource_server_key_id": "...",
  "resource_server_secret": "...",
  "client_id": "aabb...",
  "user_id": "ccdd..."
}
```

**Success Response** (200 OK):
```json
{"message": "User linked to client"}
```

**Error Responses**:
- `400` — missing client_id or user_id
- `401` — authentication failed
- `403` — user provisioning not enabled
- `404` — client not linked to this resource server, or user not found

**Example**:
```bash
curl -X POST http://localhost:8080/api/rs/client-users \
  -H "Content-Type: application/json" \
  -d '{
    "resource_server_id": "aabbccdd...",
    "resource_server_key_id": "11223344...",
    "resource_server_secret": "mysecret",
    "client_id": "eeff0011...",
    "user_id": "a1b2c3d4..."
  }'
```

---

### DELETE /api/rs/client-users

Unlink a user from a client. Idempotent — succeeds even if not currently linked.

Unlinking also revokes the user's refresh and access tokens for that client, so linking them again
brings none of them back, and an authorization code issued before the unlink no longer exchanges;
the user's sign-in sessions stay. A universal client signs in any user
without a link, so unlinking a user from one revokes nothing. An access token validated locally
against `/.well-known/jwks.json` keeps working until its `exp`; `POST /introspect` reports it
inactive at once.

**Request Body**:
```json
{
  "resource_server_id": "...",
  "resource_server_key_id": "...",
  "resource_server_secret": "...",
  "client_id": "aabb...",
  "user_id": "ccdd..."
}
```

**Success Response** (200 OK):
```json
{"message": "User unlinked from client"}
```

**Error Responses**:
- `400` — missing client_id or user_id
- `401` — authentication failed
- `403` — user provisioning not enabled
- `404` — client not linked to this resource server

**Example**:
```bash
curl -X DELETE http://localhost:8080/api/rs/client-users \
  -H "Content-Type: application/json" \
  -d '{
    "resource_server_id": "aabbccdd...",
    "resource_server_key_id": "11223344...",
    "resource_server_secret": "mysecret",
    "client_id": "eeff0011...",
    "user_id": "a1b2c3d4..."
  }'
```

---

### GET /api/rs/client-users

List users linked to a client. Paginated.

**Request Body**:
```json
{
  "resource_server_id": "...",
  "resource_server_key_id": "...",
  "resource_server_secret": "...",
  "client_id": "aabb...",
  "limit": 20,
  "offset": 0
}
```

**Success Response** (200 OK):
```json
{
  "users": [
    {"user_id": "a1b2c3...", "username": "jdoe", "is_active": true},
    {"user_id": "d4e5f6...", "username": "jsmith", "is_active": true}
  ],
  "pagination": {"limit": 20, "offset": 0, "count": 2, "total": 2}
}
```

**Error Responses**:
- `400` — missing client_id
- `401` — authentication failed
- `403` — user provisioning not enabled
- `404` — client not linked to this resource server

**Notes**:
- `limit` defaults to 20, clamped to 1–100
- `offset` defaults to 0

**Example**:
```bash
curl -X GET http://localhost:8080/api/rs/client-users \
  -H "Content-Type: application/json" \
  -d '{
    "resource_server_id": "aabbccdd...",
    "resource_server_key_id": "11223344...",
    "resource_server_secret": "mysecret",
    "client_id": "eeff0011..."
  }'
```

---

## Invitation Endpoints (Public)

Public endpoints for accepting user invitations created by the RS provisioning API.
No authentication required — the invitation token serves as the credential.

---

### GET /accept-invitation

Renders a password-set form. Validates the invitation token and displays the username and/or email associated with the invitation.

**Query Parameters**:
- `token` (required) — invitation token from the invitation URL

**Success Response**: HTML page with password form

**Error Response**: HTML page indicating invalid or expired token

---

### POST /accept-invitation

Consumes the invitation token and sets the user's password. An invitation that was emailed also verifies the address it went to, and performs squatter cleanup. One handed back to the resource server, on a server that can't email, names no address and verifies nothing: it proved nothing about the mailbox.

**Request Body** (form-encoded):
```
token=<invitation_token>&password=<new_password>
```

**Success Response**: HTML page confirming account is ready with link to login

**Error Responses**:
- Invalid/expired token: HTML error page
- Email conflict (another user verified same email): HTML error page with guidance to log in

**Notes**:
- Each invitation token can only be used once
- The password can be up to 1024 bytes
- On success, the user can log in with username + password, and with email + password once the address is verified, which an emailed invitation does
- Email verification and password set happen atomically in the same transaction
- The account's other invitations and its reset links still outstanding are voided in that
  transaction too, since any of them could set another password over this one
