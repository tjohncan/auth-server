# Auth Server

High-performance, high-security OAuth2 authentication server written in C. 
Designed for deployment on Linux servers behind a reverse proxy or load balancer 
to cover TLS termination and rate limiting.

The database component is configurable as either SQLite or PostgreSQL. 
Static front-end html and js documents 
provide the "login" interface, session flow coordination, 
and multi-tenant setup/administration wizards.

## Documentation

- **[API Reference](api/README.md)** — All HTTP endpoints (admin, OAuth2, user, MFA)
- **[Database Schema](sql/README.md)** — Tables, relationships, design principles
- **[OAuth2 Client Library](static/library/README.md)** — Drop-in JavaScript client with PKCE
- **[Deployment Guide](deployment/README.md)** — Docker, nginx, cloud load balancer setup

## Deployment

The server speaks HTTP/1.0 on a configurable port. TLS termination and rate limiting 
are expected to be handled by the infrastructure layer in front of it 
(for example, nginx in single-server deployments, 
or a load balancer and WAF in a horizontally-scaled cloud setup). 
This server focuses on authentication logic.

## Core Design

**Multi-threaded event loop architecture**
- N worker threads (auto-detected from CPU cores or explicitly configured)
- Each worker runs independent epoll instance (non-blocking I/O; edge-triggered)
- Kernel-level load balancing via SO_REUSEPORT
- No shared state between workers: no locks required
- One database connection per worker (1:1 mapping)
- Thread-safe logging with per-thread timestamp buffers

**Network layer**
- Dual-stack IPv4/IPv6 support (single socket handles both)
- Connection timeouts with efficient linked-list tracking: a request must arrive whole within 30 s
    of its connection opening, and a connection idle that long closes
- Control characters in a request target answer 400, and a NUL, or a CR or LF outside a line
    ending, anywhere in the header block closes the connection unanswered
- Request smuggling protection (detects conflicting Content-Length headers, rejects Transfer-Encoding)
- Per-worker connection limit (1024, or fewer where the descriptor limit requires) prevents
    resource exhaustion, and is reached before descriptors run out, so a flood on the public
    port leaves the admin API reachable

**Security hardening**
- Stack buffer overflow protection (`-fstack-protector-strong`)
- Buffer overflow detection in libc (`-D_FORTIFY_SOURCE=2`)
- Position-independent executable for ASLR (`-fPIE -pie`)
- Format string vulnerability warnings
- JSON injection protection in error responses
- SHA-256 hashed token storage (sessions, auth codes, refresh/access tokens)
- AES-256-GCM encryption of sensitive information at rest (usernames, emails, MFA secrets,
    JWT signing secrets and private keys) with HMAC-SHA256 blind indexes for lookups, under keys
    stretched from a passphrase (Argon2id or PBKDF2) that `--rekey` can change

**System Dependencies**
- POSIX + pthreads
- libargon2 (Argon2id is the default algorithm for password hashing)
- OpenSSL (PBKDF2, HMAC, JWT)
- Database backend (choose at compile time):
  - SQLite (default)
  - PostgreSQL (libpq)

**Installation Examples:**

`sudo apt-get install libargon2-dev libssl-dev` (add `libpq-dev` for PostgreSQL)

... or: `sudo dnf install libargon2-devel openssl-devel` (add `libpq-devel`)

... or: `sudo pacman -S argon2 openssl` (add `postgresql-libs`)

## System Components

### Server Layer (`src/server/`)
Core HTTP server infrastructure.

- **Event Loop** (`event_loop.c`, `include/server/event_loop.h`) - Multi-threaded epoll network layer. 
    Each worker runs independent epoll instance with kernel-level load balancing via SO_REUSEPORT.
- **HTTP** (`http.c`, `include/server/http.h`) - Zero-copy parser and response builder. HTTP/1.0 implementation.
- **Router** (`router.c`, `include/server/router.h`) - Hash table-based routing (FNV-1a, O(1) lookup)
    on exact paths; identifiers travel in the query string or the body.

### Database Layer (`src/db/`)
Database abstraction supporting SQLite and PostgreSQL.

- **Core** (`db.c`, `include/db/db.h`) - Connection abstraction with prepared statement API. 
    Validates all parameters are bound before execution.
- **SQL Portability** (`db_sql.h`) - Compile-time macros for portable SQL across backends
- **Initialization** (`init/db_init.c`, `include/db/init/db_init.h`) - Schema setup: auto-create database on first run
- **History Tables** (`init/db_history.c`, `include/db/init/db_history.h`) - Auto-generate "history tables" 
    via system catalog queries and dynamic SQL construction
- **Connection Pool** (`db_pool.c`) - One connection per worker thread (1:1 mapping). 
    Thread-local storage for lock-free access.
- **Cleaner** (`cleaner.c`, `include/db/cleaner.h`) - Background thread for purging old sessions, tokens, 
    usage logs, and history records. Prevents unbounded database growth with configurable retention periods. 
    Uses dedicated connection (not from pool). Randomized table rotation prevents thundering herd in horizontal deployments.
    Keeps purging a table while its batches come back full, for up to two seconds a visit, and warns when one
    still has a backlog after that.
- **Instance Lock** (`instance_lock.c`, `include/db/instance_lock.h`) - Held shared by every running
    instance, and exclusively by a maintenance run, so a run happens with every instance stopped: a lock
    file beside an SQLite database, an advisory lock in PostgreSQL.
- **Encryption params** (`encryption_params.c`, `include/db/encryption_params.h`) - The database's record
    of how `encryption_key` is stretched (method, iterations, salt): one row, made at the first start with
    nothing sealed, and by `--rekey`.
- **Maintenance** (`maintenance.c`, `include/db/maintenance.h`) - One-shot runs of the same binary:
    `./auth-server --drophistory` removes every history table and its triggers, and
    `./auth-server --rekey` seals everything sealed under one `encryption_key` again under another
    (sql/README.md).

### Utilities (`src/util/`)
Common helper functions.

- **String** (`str.c`, `include/util/str.h`) - Safe string operations
- **Logging** (`log.c`, `include/util/log.h`) - Thread-safe timestamped logging
- **Config** (`config.c`, `include/util/config.h`) - Configuration file + environment variable parsing
- **Template** (`template.c`, `include/util/template.h`) - In-memory template engine with {{placeholder}} substitution
- **Data** (`data.c`, `include/util/data.h`) - Hex encoding/decoding utilities used by crypto modules
- **Validation** (`validation.c`, `include/util/validation.h`) - Input validation for usernames, emails, and code names
- **JSON** (`json.c`, `include/util/json.h`) - JSON parsing utilities (unescape, get_string, get_int, get_bool)
- **Threads** (`include/util/thread.h`) - Starts the server's threads on a stack of a set size, the same under every C library
- **Email** (`email.c`, `include/util/email.h`) - Non-blocking email delivery via fork+exec (requires `EMAIL_SUPPORT=1`)

### Crypto Layer (`src/crypto/`)
Cryptographic primitives for OAuth2 security.

- **Random** (`random.c`, `include/crypto/random.h`) - CSPRNG using getrandom() syscall. Base64url encoding/decoding. 
    Random integer generation for password hashing iterations.
- **Argon2** (`argon2.c`, `include/crypto/argon2.h`) - Argon2id password hashing (memory-hard, GPU-resistant)
- **PBKDF2** (`pbkdf2.c`, `include/crypto/pbkdf2.h`) - PBKDF2-SHA256 password hashing (alternative to Argon2)
- **Password** (`password.c`, `include/crypto/password.h`) - Config-driven wrapper with random iteration selection.
    Two kinds of secret, each with its configured method: passwords, and machine secrets (key secrets and
    recovery codes). A stored hash names its method (`argon2id$...`), and one made otherwise is hashed
    again when next verified.
- **SHA-256** (`sha256.c`, `include/crypto/sha256.h`) - SHA-256 hashing for token storage (sessions, auth codes, refresh/access tokens)
- **HMAC** (`hmac.c`, `include/crypto/hmac.h`) - HMAC-SHA256 for JWT signatures and token validation. Timing-safe comparison.
- **JWT** (`jwt.c`, `include/crypto/jwt.h`) - ES256 access tokens, signed here and verified by resource servers; HS256 authorization codes, signed and verified here
- **Signing Keys** (`signing_keys.c`, `include/crypto/signing_keys.h`) - Automatic key rotation management for JWTs. 
    HMAC secrets for auth requests, ES256 keypairs for access tokens.
- **Encrypt** (`encrypt.c`, `include/crypto/encrypt.h`) - AES-256-GCM field encryption and HMAC-SHA256 blind indexing 
    for PII and security info at rest. Keys from the config passphrase: stretched with Argon2id or PBKDF2
    as the database's `encryption_params` row says, then HKDF.
- **TOTP** (`totp.c`, `include/crypto/totp.h`) - RFC 6238 TOTP implementation for multi-factor authentication

### Handlers (`src/handlers/`)
HTTP endpoint implementations.

- `common.c` - JSON response helpers with injection protection
- `health.c` - GET /health endpoint
- `admin.c` - Business logic for administrative operations
- `admin_http.c` - HTTP endpoints for localhost-only admin API (bootstrap, user moderation)
- `admin_org_http.c` - HTTP endpoints for authenticated organization management API
- `session.c` - Business logic for user authentication and session management
- `session_http.c` - HTTP endpoints for login, logout, and user profile
- `oauth.c` - Business logic for OAuth2 token operations
- `oauth_http.c` - HTTP endpoints for OAuth2 flows (authorize, token, introspect, revoke)
- `mfa.c` - Business logic for MFA enrollment, verification, and recovery
- `mfa_http.c` - HTTP endpoints for MFA operations (TOTP setup/confirm, verify, recover)
- `rs.c` - Resource servers invite users and manage their access to clients
- `rs_http.c` - HTTP endpoints for the user provisioning API
- `client_document.c` - MCP agents' client documents: checking one, the operator's registration
    and withdrawal, and whether agents sign in on this run (`client_id_documents`)
- `static.c` - Static file serving for management console
- `routes.c` - The route table: every API endpoint, by method and exact path

## Handler Architecture

Each handler domain (admin, session, OAuth, MFA, user provisioning) follows the same three-layer pattern — query, business logic, HTTP:

### 1. Database Query Layer (`src/db/queries/`)
Entity-based query functions for direct database operations.

- **Files**: `org.c`, `user.c`, `client.c`, `resource_server.c`, `oauth.c`, `mfa.c`,
    `client_document.c` (agents' registered documents, which `/authorize` and `/token` read for a
    client ID that is a URL), and `secret.c` (a secret hashed again under the configured settings,
    when it's used)
- **Responsibility**: Prepared statements, parameter binding, result extraction
- **Used by**: Admin handlers, OAuth2 handlers
- **Design**: Natural keys (code_name, username) instead of internal PINs
- **Thread-safety**: Each caller must use their own db_handle_t from pool

Examples:
- `org_exists(db, code_name)` - Check if organization exists
- `user_create(db, username, email, password, out_id)` - Create user with hashed password
- `client_link_resource_server_bootstrap(db, org_code_name, client_id, address)` - Link client to API
- `oauth_session_create(db, user_pin, user_id, token, auth_method, ip, ua, ttl, out_id)` - Create browser session
- `oauth_auth_code_consume(db, code, out_data)` - Atomically consume auth code with replay detection
- `oauth_token_rotate_refresh(db, old_token, new_token, ttl, out_data, out_id)` - Refresh token rotation

### 2. Admin Handler Layer (`src/handlers/admin.c`)
Business logic for administrative operations.

- **Files**: `admin.c`, `admin.h`
- **Responsibility**: Input validation, existence checks, calling query functions
- **Used by**: HTTP endpoints, CLI tools, test fixtures
- **Design**: Wraps queries with pre-checks (e.g., check org exists before creating user)

Examples:
- `admin_bootstrap(db, config, ...)` - Complete system initialization
- `admin_create_user(db, username, email, password, out_id)` - Validate then create
- `admin_make_org_admin(db, user_id, org_code_name)` - Grant admin privileges

### 3. HTTP Handler Layer (`src/handlers/admin_http.c`, `admin_org_http.c`)
HTTP endpoint implementations for admin API.

- **Files**: `admin_http.c` (localhost-only bootstrap), `admin_org_http.c` (authenticated org management)
- **Responsibility**: JSON parsing, HTTP responses, authentication, input validation
- **Used by**: Router (called when endpoint matches)
- **Design**: Parses request, validates input, gets DB connection from pool, calls admin handler, builds JSON response
- **Thread-safety**: Each handler gets dedicated connection from pool via `db_pool_get_connection()`

**Dual-auth architecture** (`admin_org_http.c`):
- Organization management endpoints support session cookie OR organization key headers
- `get_auth_context(req, operation, &ctx)` extracts credentials, sets one PIN, sentinels other to -1
- Both PINs passed through all layers (handler → admin → query)
- Query layer uses sentinel discrimination and SQL JOINs for authorization
- TOCTOU protection: specific key re-verified active at query execution time

Examples:
- `admin_bootstrap_handler(req)` - POST /api/admin/bootstrap (localhost-only)
- `admin_get_organizations_handler(req)` - GET /api/admin/organizations (dual-auth)
- `admin_create_client_handler(req)` - POST /api/admin/clients (dual-auth)

**Benefits of layered approach:**
- Query functions reusable across handlers
- Admin handlers reusable across HTTP/CLI/tests
- Easy to test each layer independently
- Clear separation of concerns (DB/logic/HTTP)
- Thread-safe connection management at HTTP layer
- Dual-auth at SQL level provides defense-in-depth security

### 4. Session Handler Layer (`src/handlers/session.c`)
Business logic for user authentication and session management.

- **Files**: `session.c`, `session.h`
- **Responsibility**: Credential validation, session token generation, session lifecycle
- **Used by**: Login endpoint, session validation middleware
- **Design**: Coordinates password verification with session creation in single operation

Examples:
- `session_authenticate_and_create(db, username, password, ip, ua, ttl, out_token, out_pin, out_require_mfa)` - Verify credentials and create session

### 5. Session HTTP Handler Layer (`src/handlers/session_http.c`)
HTTP endpoints for user authentication and management.

- **Files**: `session_http.c`
- **Responsibility**: JSON parsing, secure cookie setting, session validation, HTTP responses
- **Used by**: Router (called for session-authenticated endpoints)
- **Design**: Sets HttpOnly, Secure, SameSite=Lax session cookie with 7-day default TTL
- **Security**: Never exposes internal database PINs to browser, only UUIDs

Examples:
- `login_handler(req)` - POST /login
- `logout_handler(req)` - POST /logout
- `management_setups_handler(req)` - GET /api/user/management-setups
- `profile_handler(req)` - GET /api/user/profile
- `emails_handler(req)` - GET /api/user/emails
- `change_password_handler(req)` - POST /api/user/password
- `change_username_handler(req)` - POST /api/user/username

### 6. OAuth2 Handler Layer (`src/handlers/oauth.c`)
Business logic for OAuth2 token operations.

- **Files**: `oauth.c`, `oauth.h`
- **Responsibility**: PKCE validation, token generation, transaction-wrapped token exchanges
- **Used by**: Token endpoint, introspection/revocation endpoints
- **Design**: All token operations wrapped in transactions for atomicity
- **Security**: Replay attack detection via return codes (0=success, 1=replay, -1=refused, -2=server failure, and for a resource, scope or grant type the credential doesn't cover -3, -4 and -5)

Examples:
- `oauth_exchange_authorization_code(db, client, code, redirect_uri, verifier, resource, out_response)` - Exchange auth code for tokens
- `oauth_refresh_access_token(db, client, refresh_token, scope, resource, out_response)` - Rotate refresh token and issue new access token

### 7. OAuth2 HTTP Handler Layer (`src/handlers/oauth_http.c`)
HTTP endpoint for OAuth2 token operations.

- **Files**: `oauth_http.c`
- **Responsibility**: Form-urlencoded parsing, RFC 6749 compliant JSON responses
- **Used by**: Router (called for POST /token)
- **Design**: Supports grant_type: authorization_code, refresh_token, client_credentials

Examples:
- `token_handler(req)` - POST /token

### 8. RS User Provisioning Layer (`src/handlers/rs.c`, `rs_http.c`)
User provisioning (invitations, admission to clients) is a power and responsibility of resource servers (via resource server keys).

- **Files**: `rs.c` (business logic), `rs_http.c` (HTTP layer), `rs.h` (header)
- **Responsibility**: User find-or-create, invitation tokens, client-user link/unlink/list
- **Authentication**: RS key credentials in JSON body (same keys used for `/introspect`)
- **Authorization**: `allow_user_provisioning` flag on resource server, client scope via `client_resource_server`
- **Design**: Shared `rs_authenticate()` helper, `rs_user_info_t` result struct with dynamic emails array

Examples:
- `rs_provision_user_handler(req)` - POST /api/rs/users
- `rs_lookup_user_handler(req)` - GET /api/rs/users
- `rs_link_client_user_handler(req)` - POST /api/rs/client-users

## Cryptographic Infrastructure

### Signing Keys (`crypto/signing_keys.c`)
Manages cryptographic signing keys for JWTs with automatic rotation.

**Key Types:**
- **Auth Request**: HMAC-SHA256 secrets for stateless authorization code JWTs
- **Access Token**: ES256 (ECDSA P-256) keypairs for OAuth2 access token JWTs

**Storage:**
- Database tables: `auth_request_signing`, `access_token_signing` (SQLite) or `keys.*` (PostgreSQL)
- Single-row tables enforced via `singleton` column (CHECK + UNIQUE constraint)
- Current + prior keys retained for graceful rotation
- HMAC secrets and ES256 private keys are stored encrypted with the field-encryption key
    (`encryption_key`), as `e1:`-prefixed values; public keys are stored in plaintext
- At startup the server opens a username or email address already in the database, then
    every stored signing key, and refuses to start if one won't open, so a wrong key fails
    there rather than at the first sign-in:
    - A username or address that won't open means `encryption_key` isn't the key that sealed
      the data. The fix is to start with that one. A key lost for good loses everything sealed
      under it (every username, address and TOTP secret), and no one can sign in, so keep a
      copy of `encryption_key` wherever the database is backed up. To change it, `--rekey`
      seals everything again under the new one (sql/README.md).
    - A signing key that won't open while the users do was sealed under another key: rows
      copied in from another deployment, say. The error names both tables. Deleting the rows
      in both regenerates the keys on next use, and refresh tokens and sessions survive that.
      Outstanding access tokens stop verifying against the published keys, but
      `/introspect` and `/userinfo`, which look a token up, take them until they expire, so
      deleting the rows is no way to retire leaked tokens: revoke them, or deactivate the user.
    - With no users yet, a signing key that won't open could be either, and the error says so.
- A signing key is never silently regenerated: one that won't decrypt while the server runs
    stops token issuance and the JWKS endpoint with the same error. `/introspect`, `/userinfo`
    and `/revoke` don't use the keys and keep working.

**Rotation:**
- **Passive mechanism**: Keys checked on every use, rotated if stale
- **Intervals**: 24 hours (HMAC), 60 days (ES256)
- **Auto-initialization**: Keys generated automatically on first use
- **Grace period**: Prior keys retained to validate tokens issued before rotation

### JWT Implementation (`crypto/jwt.c`)
Signs OAuth2 access tokens, and signs and verifies authorization codes. The server doesn't
verify an access token given back to it: `/introspect`, `/userinfo` and `/revoke` look it up by
the SHA-256 of the whole token, signature included, which only issuing it stores.

**Algorithms:**
- **HS256** (HMAC-SHA256): For internal auth request JWTs
- **ES256** (ECDSA P-256): For OAuth2 access tokens

**Configuration:**
- `jwt_clock_skew_seconds`: How far past its expiry, by this server's clock, an authorization
  code is still taken: for several servers whose clocks drift apart (default 0)

**Access Token (ES256 JWT):**
```
Header: {"alg": "ES256", "typ": "JWT", "kid": "1766770400"}  // kid: the signing key's ID, as /.well-known/jwks.json lists it
Payload:
{
  "iss": "https://auth.example.com",  // https:// + server_host (http://localhost:PORT in development)
  "sub": "7777777a333b44448cd8999999999001",  // user_account_id (UUID); the client_id for client_credentials
  "aud": "7777777a333b44448cd8999999999002",  // resource_server_id (UUID)
  "client_id": "7777777a333b44448cd8999999999000",  // client_id (UUID)
  "scope": "read write",
  "iat": 1766770496,
  "exp": 1766774096
}
```

`/.well-known/jwks.json` can list two keys around a rotation, so a resource server that
verifies tokens itself picks the one the header's `kid` names.

**Authorization Code (Stateless HS256 JWT):**
```
Header: {"alg": "HS256", "typ": "JWT"}
Payload:
{
  "client_id": "7777777a333b44448cd8999999999000",  // Client UUID
  "user_id": "7777777a333b44448cd8999999999001",  // User UUID
  "redirect_uri": "https://app.example.com/callback",
  "scope": "read write",
  "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
  "code_challenge_method": "S256",
  "iat": 1766770490,
  "exp": 1766770550,  // 60 second TTL
  "nonce": "a1b2c3d4e5f6..."
}
```

**Benefits:**
- **Self-contained**: Resource servers validate locally without database calls
- **Cryptographic integrity**: ES256 signature prevents tampering
- **Standard**: RFC 7519 (JWT), RFC 7518 (JWA)
- **Efficient**: ~0.05ms to generate, ~0.15ms to verify

**OpenSSL Integration:**
- EVP API for ECDSA operations
- PEM format for key storage

## File Structure

```
auth.conf.example  # copy to auth.conf with no .example suffix, and review/change default settings
Makefile  # compilation instructions

sql/  # schema definitions for security and session entities/concepts
api/  # endpoint documentation and usage examples

src/
├── server/             # HTTP server
│   ├── event_loop.c
│   ├── http.c
│   └── router.c
├── db/                 # Database layer
│   ├── db.c
│   ├── db_pool.c
│   ├── cleaner.c
│   ├── instance_lock.c
│   ├── maintenance.c
│   ├── encryption_params.c
│   ├── init/
│   │   ├── db_init.c
│   │   └── db_history.c
│   └── queries/
│       ├── org.c
│       ├── user.c
│       ├── client.c
│       ├── resource_server.c
│       ├── oauth.c
│       ├── mfa.c
│       ├── client_document.c
│       └── secret.c
├── crypto/             # Cryptographic primitives
│   ├── random.c
│   ├── argon2.c
│   ├── pbkdf2.c
│   ├── password.c
│   ├── hmac.c
│   ├── jwt.c
│   ├── signing_keys.c
│   ├── sha256.c
│   ├── encrypt.c
│   └── totp.c
├── util/               # Utilities
│   ├── str.c
│   ├── log.c
│   ├── config.c
│   ├── template.c
│   ├── data.c
│   ├── validation.c
│   ├── json.c
│   └── email.c
├── handlers/           # Endpoints
│   ├── common.c
│   ├── health.c
│   ├── admin.c
│   ├── admin_http.c
│   ├── admin_org_http.c
│   ├── session.c
│   ├── session_http.c
│   ├── oauth.c
│   ├── oauth_http.c
│   ├── mfa.c
│   ├── mfa_http.c
│   ├── rs.c
│   ├── rs_http.c
│   ├── client_document.c
│   ├── routes.c
│   └── static.c
└── main.c              # Server entry point

include/
├── server/
│   ├── event_loop.h
│   ├── http.h
│   └── router.h
├── db/
│   ├── db.h
│   ├── db_pool.h
│   ├── db_sql.h
│   ├── cleaner.h
│   ├── instance_lock.h
│   ├── maintenance.h
│   ├── encryption_params.h
│   ├── init/
│   │   ├── db_init.h
│   │   └── db_history.h
│   └── queries/
│       ├── org.h
│       ├── user.h
│       ├── client.h
│       ├── resource_server.h
│       ├── oauth.h
│       ├── mfa.h
│       ├── client_document.h
│       └── secret.h
├── crypto/
│   ├── random.h
│   ├── argon2.h
│   ├── pbkdf2.h
│   ├── password.h
│   ├── hmac.h
│   ├── jwt.h
│   ├── signing_keys.h
│   ├── sha256.h
│   ├── encrypt.h
│   └── totp.h
├── util/
│   ├── str.h
│   ├── log.h
│   ├── config.h
│   ├── template.h
│   ├── data.h
│   ├── validation.h
│   ├── json.h
│   ├── thread.h
│   └── email.h
├── handlers/
│   ├── admin.h
│   ├── session.h
│   ├── oauth.h
│   ├── mfa.h
│   ├── rs.h
│   └── client_document.h
└── handlers.h

test/
├── test_http.c         # HTTP parser unit tests
├── test_router.c       # Router unit tests
├── test_str.c          # String utilities unit tests
├── test_db.c           # Database integration test
├── test_crypto.c       # Crypto test (random, password hashing, hmac, jwt)
├── test_handlers.c     # Request flows through the real route table and handlers
├── test_email.c   # Infrastructure/deployment convenience check; not in standard "make test" battery 
├── scratch_db.c        # A database of each test's own, on either backend
├── pg-cluster.sh       # A throwaway PostgreSQL cluster, for make test-postgresql
├── sanitize.sh         # Build the whole server with ASan+UBSan, to drive by hand
└── fuzz/               # Coverage-guided fuzzing (see fuzz/README.md)
    ├── fuzz_http.c     # Harness: HTTP request parser
    ├── fuzz_jwt.c      # Harness: authorization-code JWT decoder
    ├── fuzz_json.c     # Harness: request-body checks and JSON field readers
    ├── http.dict       # Token dictionaries for the mutator
    ├── jwt.dict
    ├── json.dict
    ├── run.sh          # Build + run a target to a time budget + print a report card
    ├── corpus/<target>/    # Seed corpus, per target (committed)
    └── crashes/<target>/   # Regression seeds, per target — replayed by `make test`

data/  # Git-ignored default home for SQLite database

static/  # website files (HTML, JS, images) for login and admin pages
templates/  # email composition and transient pages

vendor/
├── setup_notes.txt     # Commands to fetch SQLite amalgamation
└── sqlite/
    ├── sqlite3.c       # SQLite amalgamation (not tracked in repo)
    └── sqlite3.h
```

## Performance Characteristics

**Concurrency:**
- Designed to handle high-concurrency load
- Linear scaling with CPU cores for parsing, routing and serialization
- No context switching within event loop
- Password verification and contended database writes stall the worker running them — see
  [Deliberate Tradeoffs](#deliberate-tradeoffs)

**Memory:**
- ~4KB per connection (initial buffer)
- Dynamic growth up to 1MB max request size
- Zero-copy parsing minimizes allocations

## Build System

**Database Backend Selection:**
- `make` or `make DB_BACKEND=sqlite` - Build with SQLite (default)
- `make DB_BACKEND=postgresql` - Build with PostgreSQL
- Conditional compilation ensures only selected backend is compiled
- Smaller binaries, reduced attack surface
- **SQLite setup:** The amalgamation (`sqlite3.c`) is not included in the repository — see `vendor/setup_notes.txt`

**Email Support (Optional):**
- `make EMAIL_SUPPORT=1` - Enable email delivery (password reset, verification, passwordless login, invitations)
- See [Deployment Guide](deployment/README.md) for email script configuration

**Test Targets:**
- `make test-str` - String utilities tests
- `make test-http` - HTTP parser tests
- `make test-router` - Router tests
- `make test-db` - Database integration test
- `make test-crypto` - Crypto tests (random generation, password hashing, hmac, jwt)
- `make test-handlers` - Request flows through the real route table and handlers: code
    exchange with PKCE, refresh rotation and replay, client credentials and introspection,
    the MFA gates
- `make test-handlers-email` - The same flows with email support compiled in, plus the ones
    only it has; the email command is a capture the tests read the links back from
- `make test` - All of the above, plus `fuzz-regress`
- `make DB_BACKEND=postgresql test-postgresql` - test-db and both handler suites against
    PostgreSQL, on a throwaway cluster that `test/pg-cluster.sh` starts and removes. It needs
    PostgreSQL's server programs (initdb, pg_ctl): from `PG_BIN`, `PATH`, or Debian's and
    Ubuntu's `/usr/lib/postgresql/<version>/bin`. On PostgreSQL, test-db runs the tests written
    for either backend and PostgreSQL's own; the rest are SQLite's. CI runs it against the
    oldest PostgreSQL still supported, the schema's floor, and the newest (15 and 19), side
    by side; its manual Run workflow button takes any list of versions.
- `make test-email` - Deliver a test email through the deployed "send script" (optional infrastructure)

The database suites use a database of their own for each test: on SQLite one in memory, on
PostgreSQL a new database on the server `AUTH_TEST_PG` names (a libpq connection string, in
key=value form, for a role that may create databases and roles), dropped when the suite ends.
A PostgreSQL build without `AUTH_TEST_PG` skips them, so its `make test` still passes; set it
to run the three binaries against a server of your own.

**Memory Safety:**

Three components take untrusted bytes and pick them apart with pointer arithmetic and
hand-rolled parsing: the HTTP request parser (socket-facing), the authorization-code
JWT decoder (base64url + JSON), and the JSON helpers every request body goes through
(UTF-8 and escape checks, field readers, the in-place `\u` decoder). All three are fuzzed
under ASan+UBSan. See [`test/fuzz/README.md`](test/fuzz/README.md).

- `make fuzz-regress` - Replay every saved crash + seed under ASan+UBSan. Needs only gcc,
  runs in seconds, and is part of `make test`.
- `make fuzz` - Coverage-guided search for new bugs (needs clang; `FUZZ_TARGET=http|jwt|json`,
  `FUZZ_TIME=3600` to soak).
- `make sanitize` - Build the whole server with ASan+UBSan and drive it by hand.

## Linux-Specific Features

**SO_REUSEPORT:** Allows multiple threads to bind to same port. Kernel distributes incoming connections. 
    Requires Linux 3.9+.

**epoll:** Scalable I/O event notification with O(1) performance. 
    Linux-only (BSD uses kqueue, Windows uses IOCP).

**Edge-triggered mode (EPOLLET):** Notification only on state change. 
    Requires non-blocking I/O and complete buffer draining.

## Data Model

See **[sql/README.md](sql/README.md)** for full schema documentation. Key design points:

**Multi-tenant Organizations**
- Organizations own resource servers (APIs) and clients (applications)
- Cross-tenant mix-ups prevented via composite foreign keys

**User Sovereignty**
- Users are independent entities — once created, no organization or resource server can modify, delete, or impersonate them
- Resource servers can invite users and control access to their own clients, but cannot alter user credentials or profile
- Account-level moderation (activate/deactivate, MFA reset, setting a password, removing an address) is reserved for the server administrator (localhost-only)

**Stateless Authorization Codes**
- Authorization codes are signed JWTs containing all required state
- Minimal database footprint: one row per code for replay detection only
- JWT provides cryptographic integrity, DB provides single-use enforcement
- Horizontally scalable (any server instance can verify JWT signature)

**Token Security**
- All tokens (session, auth code, refresh, access) stored as SHA-256 hashes — database compromise yields no usable credentials. 
    Session and refresh tokens are 256-bit CSPRNG output; reversing the hash is 2^256 work, identical to guessing the token blind. 
    Authorization codes and access tokens are JWTs, and it's their signature that can't be made up, which the hash doesn't give away. 
    Collision probability at 1 billion active tokens: p ~ 10^-59
- Partial unique indexes enforce single-use semantics
- Refresh token rotation with chain tracking for replay detection
- Registered redirect URI validation: exact match, no wildcards. The one exception is a
  loopback URI's port (RFC 8252 §7.3), and a public client's user is asked first on a port
  it didn't register

## Deliberate Tradeoffs

Where this server knowingly departs from a specification or a widely-expected default,
it is recorded here with the reasoning. None of the below is an oversight.

**Rate limiting is the edge's job, not the server's.**
There is no in-server throttling or account lockout on `/login`. Brute-force defense belongs
to the reverse proxy or WAF in front of us (see `deployment/nginx/`), which sees the whole
traffic picture and can shed load before it ever reaches a worker. Duplicating it here would
spend a database write per failed guess and still be the weaker of the two.
TOTP attempts and email-token issuance *are* throttled in-server,
because those are bounded per-account actions rather than an open front door.
Recovery codes aren't, on purpose. A code is 80 random bits, ten to a set, so no rate this
server could answer makes guessing one plausible. A per-user limit would let whoever holds the
password keep the user's own recovery at 429, and with the daily TOTP cap already theirs to
spend, the user would be locked out until the operator stepped in. Each attempt costs one hash
under the machine-secret method, and the shipped nginx config puts `/api/user/mfa/recover`
under the same strict per-IP limit as `/login`.
If you delegate a job to the edge, the edge has to actually do it: the shipped nginx config
enforces a strict per-IP limit on `/login` specifically (10r/m, burst 10), separate from the
generous limit on ordinary traffic, and holds `/api/user/password`, which checks the current
password, the forms that ask for a reset or sign-in link, adding an address to an account and
changing a username to the same budget. Per-IP limiting does not stop a distributed or
credential-stuffing attack — that is what a WAF in front of nginx is for — but it closes the
single-IP hole, which a generic site-wide limit does not. It does assume nginx can see the
client's address, which holds when nginx is the edge (as it is in the shipped compose file);
if you front it with a load balancer, configure `real_ip` first or every user lands in the same
bucket. See `deployment/nginx/nginx.conf`.

**TOTP codes are not single-use within their window.**
RFC 6238 §5.2 suggests rejecting any code at or below the last accepted time step. We don't:
a code stays valid for its full ~90s window, and if two parties can both prove possession of
the secret, both get in. Single-use doesn't stop an attacker who *has* the secret — they wait
30 seconds. It doesn't stop real-time relay phishing either: the bot beats the human it's
proxying, so the attacker gets in regardless and the *victim* is the one who gets rejected.
What it reliably produces is a race between legitimate co-holders of the same seed. Guessing,
as opposed to observing, is capped: 5 failures a minute per method, and 10 a day per user
across methods, which leaves someone holding the password about a 1% chance a year. Guesses sent
at the same instant are judged before any of them is counted, so a burst can pass either cap, by
one for each worker at most.

**The email caps can be spent by someone else.**
Each account gets at most five reset links and five sign-in links an hour, and each address at
most five verification emails and five invitations, whoever asks. The caps keep the server from
filling a stranger's mailbox, and the price is that anyone who knows an address can spend them.
Reset links live an hour by default, as long as they count, so whenever that cap refuses one,
five that work are in the mailbox, unless a new password has voided them since. Sign-in links live ten minutes, so five asked for at once
leave none that work for the rest of the hour, while the page says one was sent, as it says for
any address. A deployment that relies on them can set `passwordless_login_token_ttl_seconds` to
3600. An account that holds an address nobody has verified can spend its verification emails
too, until the operator takes the address off it (`DELETE /api/admin/users/emails`). The caps
count an address as it's written, `name+tag@` apart from `name@`, though many mail servers put
both in one mailbox. Without them, one person's mailbox would be as many mails an hour as someone
cares to ask for.

**A request for a reset or sign-in link takes longer when the address has an account.**
The answer is the same for any address, so it doesn't say whether one has an account. Its timing
can: an account's link is stored, its mail rendered and the email command started before the
answer goes, a millisecond or two that someone close to the server can measure. `/login` hashes
a dummy password for an unknown account to hide the same difference; doing the equivalent here
would store a link for every address asked about. The shipped nginx config holds both forms to
`/login`'s strict per-IP limit instead, so one source can't work through a list of addresses.

**Adding an address to an account, or changing a username, says whether someone else has it.**
`POST /api/user/emails` answers 409 for an address another account has verified, which the reset
and sign-in forms are careful not to say. An honest user learns why the address they typed can't
be theirs here; answered as added, it would wait for a verification that can never work. Only
someone signed in can ask, and accounts come from the operator or a resource server, never from
a sign-up form. `POST /api/user/username` answers 409 for a username another account holds, which
`/login` hides by hashing a dummy password for one nobody has: a unique username can't be offered
without some such answer. The same strict per-IP limit keeps one source from working through a
list of either.

**A user's first MFA method can be enrolled with the password alone.**
Once a user has a factor, managing factors (adding, deleting, regenerating recovery codes,
toggling `require`) demands that factor first. Before that there is nothing to demand, so
whoever holds the password can enroll the first method. The consequence is narrow and
worth stating: a client's `require_mfa` protects users who have enrolled, and gives no
protection to a user who never did. Their first "second factor" belongs to whoever
registers it first. Closing that needs an out-of-band enrollment channel, which this
server does not have.
The same holds after a reset. A user who loses every factor and every recovery code can't
manage factors any more, so an operator resets them (`POST /api/admin/users/reset-mfa`,
localhost-only), which returns them to this starting point: confirm who is asking first.

**Logging out of an app does not log out of this server.**
An app's logout ends what the app holds: its tokens, and the grant they came from. The user's
session here goes on, as single sign-on has it, so the next sign-in to that app, or to any other
on this server, goes straight through with no password, on a shared computer too. Log Out in the
console (`/admin`) ends the session. An app can't end it, or ask for a fresh sign-in:
`/authorize` takes neither `prompt` nor `max_age`. A client's `maximum_session_seconds` limits how
old a session it takes.

**Changing a password does not sign you out everywhere.**
A password change rotates the credential and nothing else; live sessions and refresh chains
survive it. Compromise recovery has stronger, explicit paths here — account deactivation
(localhost-only), which closes every session and revokes every token and emailed link, and
token revocation — and password change isn't asked to carry that weight.
Mass invalidation is a cost paid by every user on every routine rotation, in order to evict an
attacker who, in the case that actually matters, already knows the new password. One kind of
session does close, since that costs the user nothing: for a user who requires MFA, a session
opened with the old password that never completed the factor. It's only half signed in, and all it
could do is submit codes against the user's daily cap. Deactivation
evicts but leaves the password as it was. The operator sets a new one while the account is
still deactivated (`POST /api/admin/users/set-password`, localhost-only), and the API reference
gives the order for handing the account back.

**Defaults are permissive; policy is the deployer's.**
The shipped `encryption_key` is a public placeholder and `password_min_length` is 1. The server
warns and runs. `git clone && make && run` has to work, or nobody gets far enough to evaluate
the project; taxing every newcomer to protect a deployer who ignored both a startup warning
*and* a documented config line is the wrong trade. Field encryption's threat model is bounded
and stated: keep PII out of plain view of whoever is reading the database — not defeat an
attacker who holds the database *and* the configuration. A production deployment sets
`strict = true` (or `AUTH_STRICT=true`), and then the server refuses to start on the
placeholder key, a password minimum under 8, or passwords hashed with PBKDF2 at under
600,000 iterations (argon2id's 4 are passes over 64 MiB, and PBKDF2 needs far more). A value it can't read refuses the start too, so a
typo can't leave strict quietly off.
One default is strict on purpose. New usernames, code names and email addresses take a
conservative ASCII shape (letters, digits, `. _ + -`; an address like `name@example.com`). A name
with a Cyrillic а or an invisible space looks identical to the real one in every list an admin
reads, and nothing downstream can tell them apart. Patterns in auth.conf widen it, and they
apply only to new values, so nothing already stored stops working (`auth.conf.example`).

**PKCE (S256) is mandatory for every `authorization_code` client, including confidential ones.**
RFC 6749 makes PKCE optional, and RFC 7636 permits the weaker `plain` method. We require it,
S256-only, for public and confidential clients alike, per OAuth 2.1. This is a deliberate
incompatibility: a legacy client that omits `code_challenge` is refused, not downgraded.

**Clients registered by ID get no consent screen.**
For a client the operator or an organization registered by its ID, `/authorize` issues a code
immediately for an authenticated, authorized user: these are first-party apps. Authorization is
enforced structurally instead. A user must be linked to the client (`client_user`) before
`/authorize` will issue anything, unless the client is universal, and only a resource server,
by its key, can create that link. Two kinds of sign-in ask the user first, on a page with
Allow and Deny:
- an MCP agent signing in by its document's URL, every time: the operator vouches for the URL,
  and the user says whether this sign-in is theirs;
- a public client signing in at a loopback port it didn't register, port 80 included when its
  redirect URI names no port, since any program on the computer could be listening there
  (RFC 8252 §8.6).

An agent registered with `any_user=true` is a universal client, so it needs no `client_user`
link.

**Scope is whatever the client asked for.**
`/authorize` and the `client_credentials` grant check only a scope's syntax, and there is no
list anywhere of the scopes a client may request or a resource server will honor. The string
becomes the token's `scope` claim and introspection's `scope` as asked; a refresh can only
narrow it. So any client can ask for any scope, including a user running their own PKCE flow
through a public client. A resource server must not grant anything on scope alone: who may
act is the token's `sub` and `client_id`, which the server does check (`client_user` and
`client_resource_server` links). Use scope only to narrow what a token already allowed.

**A malformed header line fails the whole request; it is not skipped.**
A line in the header block with no colon, one that starts with a space or tab (an obsolete
`obs-fold` continuation, colon or not), and one whose name has a space, a tab or another control
character in it (a space before the colon among them) gets a 400, rather than being quietly
ignored the way a lenient parser would. RFC 7230 §3.2.4 and RFC 9112 §5.1 and §5.2 sanction this,
and nginx refuses such names too. Request *framing* — the
control that actually stops smuggling — is enforced earlier, at the socket layer
(`src/server/event_loop.c`): conflicting `Content-Length` headers, any `Transfer-Encoding`, and
a NUL or a CR or LF outside a line ending anywhere in the header block are rejected outright
(the parser refuses those bytes too, so the two layers read the same lines), a request without
`Content-Length` has no body, and the connection is closed after a
single request (HTTP/1.0, no keep-alive), so there is no reused connection to smuggle into.
This rejection is narrower and is header-interpretation hygiene: it removes the divergence
between a front-end proxy that might fold or tolerate a malformed line and an origin that would
otherwise ignore it. No legitimate client sends such a line, so failing closed costs nothing.

**Handlers run inside the event loop, so a password check stalls its whole worker.**
A request is handled start to finish on the worker that accepted it: no thread pool, no work
queue. Argon2id at the shipped 64 MiB and 4 passes takes roughly 200 ms of CPU on a current
laptop core, and for that long the worker's `epoll` loop is stopped: other logins, static
files and `/health` on that worker wait behind it. Login throughput is therefore a few per
second per core, growing with cores rather than connections, and transient memory peaks at
**64 MiB × worker count**. That cost is what makes a stolen database expensive to crack, so
the answer to login load is more cores, not cheaper hashing. Machine secrets are another
matter: a client's or resource server's key is checked on every `/token` and `/introspect`,
and its randomness, not the hash, is what protects it. So they have a method of their own
(`machine_secret_hashing_algorithm`), which `auth.conf.example` sets to PBKDF2 at 777
iterations, well under a millisecond. Left unset, it's the password method. Anything else that waits
behaves the same way, in smaller measure: a write that meets another's SQLite write lock
waits for it (up to the 2.2 s busy timeout, then fails), and on PostgreSQL every query is a
round trip the worker spends waiting, for about 20 seconds at most when the database's host
stops answering; that request then fails.

**On SQLite, a power cut can undo the last commits.**
The server sets `synchronous = NORMAL` on its write-ahead log, where SQLite's default is `FULL`:
a commit is written but not waited for on its way to the disk, which would cost each write
milliseconds. If the server stops or crashes, nothing is lost. If the machine loses power or its
system crashes, the database is whole and the last commits may not be in it, as far back as the
system hadn't written them out, by default about half a minute on Linux. Something the server has
answered for can come undone with them: a revoked token or a closed session live again, a
recovery code unspent, a changed password the old one. After such a crash, look at what was
revoked or changed in the minute before it. On PostgreSQL each commit waits for its disk, but for
the log of key use.

## Design Philosophy

- We love speed and hate waste
- Correctness over convenience: never settle for less than our achievable best!
- Accept dependencies only when DIY feels dumb or dangerous
- Vibe: ace-tight, military-grade, production-ready
