# Deployment

## Architecture

```
            Internet
               |
          HTTPS / 443
               |
    ┌──────────▼──────────┐
    │   TLS Termination   │
    │   ex: nginx / ALB   │
    └──────────┬──────────┘
               |
          HTTP / 8080
               |
    ┌──────────▼──────────┐
    │    auth-server      │
    │    (C, HTTP/1.0)    │
    └──────────┬──────────┘
               |
    ┌──────────▼──────────┐
    │     Database        │
    │ SQLite / PostgreSQL │
    └─────────────────────┘
```

The auth server speaks HTTP/1.0 on port 8080. It does not handle TLS or rate limiting —
those responsibilities belong to the infrastructure layer in front of it.

**TLS termination** is handled by nginx (self-hosted) or a load balancer like AWS ALB.
Internal traffic between the proxy and auth-server is unencrypted within the trusted network.

**Rate limiting** is handled by nginx or a cloud WAF. The shipped nginx config, whose
`nginx/nginx.conf` has the numbers and the reason for each, limits every client address, an IPv6
client by its /64:

- a general limit, 10 requests a second with room for a burst, and one on requests in progress;
- a strict one, 10 a minute in all, on `POST` to whatever checks a password or recovery code
  (`/login`, `/api/user/mfa/recover`, `/api/user/password`), mails a link
  (`/request-password-reset`, `/request-passwordless-login`) or says whether an account has an
  address or a username (`/api/user/emails`, `/api/user/username`), and another on `/revoke`;
- wider ones for the pages' own files, and for `/introspect`, which a resource server calls for
  all its users from one address.

A WAF in nginx's place needs the same. A backend that calls `/token` or the provisioning API for
all its users, more than 10 times a second or 50 at once from one address, needs wider limits
there too.

This is a deliberate architectural choice: rate limiting at the infrastructure edge is simpler,
more efficient, and easier to tune than application-level throttling. The server's job is
authentication logic, not traffic policing.

## Quick Start (Local Development)

Run this way, with no `auth.conf`, the server takes its defaults, the published placeholder
`encryption_key` included: for trying it out, not for keeping data. For anything that
stays, start from `auth.conf.example`, as the production setup below does.

```bash
# From project root
mkdir -p data && chown 1000:1000 data    # Container runs as uid 1000
docker build -f deployment/Dockerfile -t auth-server .
docker run -d --name auth-server -p 8080:8080 -v ./data:/app/data auth-server
curl http://localhost:8080/health

# Bootstrap admin account: the admin API listens on a Unix socket in the data
# directory (admin_socket), so it's reached with docker exec, as the container's user,
# and never published. The body goes on standard input, out of the process list.
docker exec -i auth-server /app/auth-server --admin POST /api/admin/bootstrap - <<'EOF'
{"username":"admin","password":"changeme"}
EOF
```

## Single-Server Production (Docker Compose)

This runs auth-server + nginx + certbot with automatic TLS via Let's Encrypt.
For multi-server deployments, use a load balancer with managed certificates instead.

### 1. Configure

```bash
cd deployment
cp .env.example .env && chmod 600 .env    # it holds the database's password
# Edit .env with your domain, database settings, etc. The compose file always passes
# DB_BACKEND and POSTGRES_* to the server as AUTH_DB_TYPE, _HOST, _PORT, _NAME, _USER and
# _PASSWORD, and AFFILIATE as AUTH_MOTHERSHIP_URL. It passes each whether .env sets it or not
# (unset, each is a default or empty), and a variable wins over auth.conf. So set those here,
# not in auth.conf's db_type, db_host, db_port, db_name, db_user, db_password and
# mothership_url. The image also sets AUTH_SERVER_PORT=8080, which compose and nginx expect.
# The rest go in auth.conf, including email's settings, db_path and db_owner_role.

# The server's own settings, at the project root. The compose file mounts ../auth.conf and
# ../data; a mount whose source is missing comes up as an empty directory, which the server
# refuses to start on. Before the first start, set in auth.conf:
#   server_host = auth.yourdomain.com   (bootstrap stores the console's URLs from it, tokens
#                                        carry it as their issuer, and emailed links use it;
#                                        to change it later, see Changing server_host)
#   encryption_key = <a long random secret>
#   password_min_length = 8             (or more, up to 43)
#   strict = true                       (then the server refuses to start on the placeholder
#                                        key, a password minimum under 8, or passwords hashed
#                                        with too few PBKDF2 iterations)
# auth.conf holds the encryption key, and the server refuses one it can't read: so it's
# uid 1000's (the container's user), and closed to everyone else, as data/ is.
cp ../auth.conf.example ../auth.conf
mkdir -p ../data
sudo chown 1000:1000 ../auth.conf ../data && sudo chmod 600 ../auth.conf && sudo chmod 700 ../data
# The compose file mounts an email script too: the no-op one unless the server sends mail
# (Email Delivery, below)
cp email/send-email.sh.example-noop email/send-email.sh && chmod +x email/send-email.sh
```

### 2. Generate nginx config

```bash
export DOMAIN=auth.yourdomain.com
envsubst '${DOMAIN}' < nginx/conf.d/default.conf.template > nginx/conf.d/default.conf
```

### 3. Obtain TLS certificate

Get the initial certificate before starting nginx 
(standalone mode runs a temporary server on port 80):

```bash
docker run --rm -p 80:80 -v /etc/letsencrypt:/etc/letsencrypt certbot/certbot certonly \
  --standalone -d auth.yourdomain.com \
  --email you@example.com \
  --agree-tos --non-interactive
```

### 4. Start

```bash
docker compose up -d
docker compose ps
curl https://auth.yourdomain.com/health
```

### Maintenance

```bash
# View logs (each container keeps its last 50 MB: logging, in docker-compose.yml. With
# `docker run`, --log-opt max-size sets a limit; without one the log grows until the disk is full)
docker compose logs -f auth-server --tail 10

# View logs (filtered — hide health checks, static assets, routine 200s)
docker logs auth-server 2>&1 | grep -v -E \
  ": 200 \(|GET /(css|js|favicon|images)/"

# Restart
docker compose restart

# Update (rebuild and restart)
docker compose up -d --build

# An update that changes nginx/: render the template again (step 2), check the result, and
# restart nginx. A reload isn't enough, the 12-hourly one included: nginx.conf is mounted
# as a single file, and git replaces a file it updates, so the running container goes on
# reading the one it started with until it restarts. For the same reason the check runs
# in a container of its own, which mounts the files the pull left: `exec` into the
# running one would check the nginx.conf it started with.
envsubst '${DOMAIN}' < nginx/conf.d/default.conf.template > nginx/conf.d/default.conf
docker compose run --rm --no-deps nginx nginx -t
docker compose restart nginx

# Certificate renewal is automatic (certbot checks every 12h, nginx reloads to pick up new certs).
# To check for one now, and serve it. The entrypoint is named because the service's own is a
# loop that never returns, and the webroot because the first certificate (step 3) was made
# with certbot's own server, which needs port 80:
docker compose run --rm --entrypoint certbot certbot renew --webroot -w /var/www/certbot
docker compose exec nginx nginx -s reload
# certbot renews a certificate near its end only. To replace one sooner, after a key leak
# say, add --force-renewal to the first command.

# A maintenance run (--drophistory, --rekey; sql/README.md) needs every instance stopped;
# it refuses to run otherwise, and an instance won't start while it runs
docker compose stop auth-server
docker compose run --rm auth-server --drophistory
docker compose start auth-server

# Changing the encryption key: export the key in use now as AUTH_ENCRYPTION_KEY_PREVIOUS
# and the new one as AUTH_ENCRYPTION_KEY in this shell; after the run, put the new one in
# auth.conf, then start
docker compose stop auth-server
docker compose run --rm -e AUTH_ENCRYPTION_KEY_PREVIOUS -e AUTH_ENCRYPTION_KEY auth-server --rekey
docker compose start auth-server
```

## Cloud Deployment (ALB / Load Balancer)

If deploying behind a cloud load balancer (e.g., AWS ALB), we don't need nginx or certbot.
The load balancer handles TLS termination (using ACM certificates on AWS) and can optionally
attach a WAF for rate limiting and bot protection.

In this setup, the auth-server runs directly — either as a Docker container or a bare binary
with a systemd unit. The load balancer forwards HTTP traffic to port 8080.

```
Internet → ALB (TLS + WAF) → EC2:8080 (auth-server)
```

Instances that share one database should run the same `auth.conf`. `client_id_documents` in
particular is read at start: turn it on in every instance, and restart them all, before
registering the first MCP agent (`auth.conf.example` says why).

The server itself sends `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`
and its full `Content-Security-Policy` on every response. What the shipped nginx config
adds besides (HSTS, Referrer-Policy, Permissions-Policy and `X-XSS-Protection: 0`) has to
come from whatever sits in front of the server. With an ALB, that means
configuring the load balancer's header settings or the WAF to add them.

Set `client_ip_header = x-forwarded-for` in auth.conf. The client address the server
records (`source_ip` on sessions, key-usage logs, MFA attempts and emailed links) comes from
the header that setting names, `X-Real-IP` by default, which the shipped nginx overwrites
with the real peer. An ALB doesn't touch `X-Real-IP`, so a client could put anything there.
It appends the real address to the end of `X-Forwarded-For`, and `x-forwarded-for` reads that
last entry. (Putting nginx between the ALB and the server, with `real_ip` configured as
`deployment/nginx/nginx.conf` describes, works with the default instead.)

### Bare Binary with systemd

1. Install dependencies and build the binary (see [main top-level README](../README.md) for packages)
2. Create a service user: `useradd -r -s /bin/false authserver`
3. Place the project in `/opt/auth-server` and configure `auth.conf`. Set `server_host` to the
   public hostname and `encryption_key` before the first start: bootstrap stores the console's
   URLs from `server_host` ([Changing `server_host`](#changing-server_host) says how to change
   them later). Set `password_min_length` (8 to
   43) and `strict = true`, so the server refuses to start on the placeholder key, a shorter
   password minimum, or passwords hashed with too few PBKDF2 iterations
4. Give `data/` and `auth.conf`, which hold the accounts and the encryption key, to the service
   user and close them to everyone else, in `/opt/auth-server`:
   `chown -R authserver:authserver data auth.conf && chmod 700 data && chmod 600 auth.conf`
5. Create the systemd unit file at `/etc/systemd/system/auth-server.service`:

```ini
[Unit]
Description=auth-server
After=network.target

[Service]
ExecStart=/opt/auth-server/auth-server
WorkingDirectory=/opt/auth-server
User=authserver
Restart=always
# A stop signals the server alone, which waits a few seconds for an email being sent: by
# default systemd would signal the email command with it
KillMode=mixed

[Install]
WantedBy=multi-user.target
```

   The server raises its own soft descriptor limit as far as its workers need, within the
   hard limit, and logs at start how many connections a worker may hold. Where the hard limit
   is low, `LimitNOFILE=` under `[Service]` raises it.

6. Enable and start:

```bash
systemctl daemon-reload
systemctl enable auth-server
systemctl start auth-server
systemctl status auth-server
```

## Changing `server_host`

Bootstrap stores the console's API address and redirect URI, made from `server_host`. Once the
server has another name, `/admin` tells everyone "No management setups found" until both are
changed as well. With the server running under its new name, make a key for the console's
organization, on the server's host (`system`, unless bootstrap was given another code name; with
Docker Compose, `docker exec auth-server ./auth-server ...`):

```bash
./auth-server --admin POST /api/admin/organization-keys '{"organization_code_name": "system"}'
```

Then, with the `key_id` and `secret` it answers, and the ids each call answers:

```bash
NEW=https://auth.new.example
call() { curl -s -H "X-Org-Key-Id: <key_id>" -H "X-Org-Key-Secret: <secret>" \
              -H "Content-Type: application/json" "$@"; echo; }
call "$NEW/api/admin/organizations"                                # the organization's id
call "$NEW/api/admin/resource-servers?organization_id=<its id>"    # management_api's id
call "$NEW/api/admin/clients?organization_id=<its id>"             # management_ui's id
call -X PUT "$NEW/api/admin/resource-servers?id=<management_api's id>" \
     -d "{\"address\": \"$NEW/api\"}"
call -X POST "$NEW/api/admin/client-redirect-uris" \
     -d "{\"client_id\": \"<management_ui's id>\", \"redirect_uri\": \"$NEW/callback\"}"
```

The console opens again. What's left is to take away its redirect URI under the name before, in
the console, and to revoke the key (`DELETE /api/admin/organization-keys`, on the admin listener).

The name is also the issuer (`iss`) in every token, which resource servers and apps check; the
`authUrl` given to apps on the bundled library; and the address in links already emailed, which
stop working when the name does.

## Backups

**SQLite**: don't copy `data/auth.db` while the server runs. The latest writes, which on a small
server can be weeks of them, are in `data/auth.db-wal` until SQLite folds them in, and a copy
without them opens with no complaint. SQLite makes a whole one, server running or not. As the
server's user or root, and with `docker compose` on the host, since the image has no `sqlite3`:

```bash
(umask 077 && sqlite3 data/auth.db ".backup 'data/auth-backup.db'")
```

It holds every account, so the umask closes it to other users from its first byte, and `data/` is
closed to them and ignored by git. Then move it to another host, where it's a backup. Or stop
the server and copy `data/auth.db`, with `data/auth.db-wal` if it's still there, as it is after a
stop that wasn't clean.

**PostgreSQL**: `pg_dump`, or the provider's snapshots.

A backup is of no use without `encryption_key`, and with it holds every account: keep the key
as safely, and not beside it.

## Configuration

The server loads `auth.conf` from its working directory. These settings can also be set by
environment variable, which wins over the file (useful for Docker and secrets management); the
rest go in `auth.conf`. A variable is read as its `auth.conf` key is: a value the server can't
read is logged as a warning and the setting keeps its value (for `strict`, the server refuses to
start instead). Set but empty, a variable counts as unset, which is how docker-compose's
`${VAR:-}` passes one the host didn't set; a text setting is the exception, taking empty as its
value (an empty `AUTH_ADMIN_SOCKET` means no socket). A text variable is taken as it is, spaces
included, since a secret's spaces are its own; `AUTH_SERVER_HOST` is the exception, trimmed as
the file trims every value. A `server_host` that isn't what a browser shows after `https://`
(empty, `https://auth.example.com`, `Auth.Example.com`, `auth.example.com:443`), from the file or
`AUTH_SERVER_HOST`, refuses the start: the server's public address is built from it. So does an
empty `db_path` with SQLite, which would otherwise open a temporary database.

| Environment Variable  | auth.conf key    | Description              | Default        |
|-----------------------|------------------|--------------------------|----------------|
| `AUTH_SERVER_HOST`    | `server_host`    | Public hostname          | `localhost`    |
| `AUTH_SERVER_PORT`    | `server_port`    | Public port              | `8080`         |
| `AUTH_DB_TYPE`        | `db_type`        | `sqlite` or `postgresql` | `sqlite`       |
| `AUTH_DB_HOST`        | `db_host`        | PostgreSQL host          | —              |
| `AUTH_DB_PORT`        | `db_port`        | PostgreSQL port          | `5432`         |
| `AUTH_DB_NAME`        | `db_name`        | PostgreSQL database      | —              |
| `AUTH_DB_USER`        | `db_user`        | PostgreSQL user          | —              |
| `AUTH_DB_PASSWORD`    | `db_password`    | PostgreSQL password      | —              |
| `AUTH_DB_OWNER_ROLE`  | `db_owner_role`  | Schema owner role        | (db_user)      |
| `AUTH_ENCRYPTION_KEY` | `encryption_key` | Field encryption key     | `customize_me` |
| `AUTH_ENCRYPTION_KEY_PREVIOUS` | `encryption_key_previous` | The key data is sealed under now, for `--rekey` only | — |
| `AUTH_STRICT`         | `strict`         | Refuse to start on the placeholder key, a password minimum under 8, or PBKDF2 passwords under 600000 iterations | `false` |
| `AUTH_ADMIN_SOCKET`   | `admin_socket`   | The admin API's Unix socket (empty: none) | `./data/admin.sock` |
| `AUTH_ADMIN_PORT`     | `admin_port`     | The admin API on loopback TCP too (0: not) | `0` |
| `AUTH_LOG_LEVEL`      | `log_level`      | `debug/info/warn/error`  | `info`         |
| `AUTH_MOTHERSHIP_URL` | `mothership_url` | Parent/brand URL on the index page | —     |
| `AUTH_ENABLE_HISTORY_TABLES` | `enable_history_tables` | History of changed and deleted rows | `false` |
| `AUTH_CLIENT_ID_DOCUMENTS` | `client_id_documents` | MCP agents sign in by their registered document's URL | `false` |
| `AUTH_CLEANER_ENABLED` | `cleaner_enabled` | Purge expired rows in the background | `true` |
| `AUTH_CLEANER_INTERVAL_SECONDS` | `cleaner_interval_seconds` | Pause between table checks | `10` |
| `AUTH_CLEANER_BATCH_SIZE` | `cleaner_batch_size` | Rows deleted per batch | `1000` |
| `AUTH_CLEANER_SQLITE_VACUUM_PAGES` | `cleaner_sqlite_vacuum_pages` | SQLite pages freed per pass | `100` |
| `AUTH_CLEANER_POSTGRES_VACUUM_ENABLED` | `cleaner_postgres_vacuum_enabled` | VACUUM after purging (PostgreSQL) | `true` |
| `AUTH_RETENTION_USAGE_LOGS_DAYS` | `retention_usage_logs_days` | Usage logs kept | `60` |
| `AUTH_RETENTION_HISTORY_DAYS` | `retention_history_days` | History kept | `90` |
| `AUTH_RETENTION_SESSIONS_GRACE_DAYS` | `retention_sessions_grace_days` | Ended sessions kept | `8` |
| `AUTH_RETENTION_TOKENS_GRACE_DAYS` | `retention_tokens_grace_days` | Expired tokens kept | `8` |
| `AUTH_EMAIL_COMMAND`  | `email_command`  | Email delivery script    | —              |
| `AUTH_EMAIL_FROM`     | `email_from`     | Sender address           | —              |
| `AUTH_EMAIL_FROM_NAME`| `email_from_name`| Sender display name      | —              |

Each of these except `AUTH_CLIENT_ID_DOCUMENTS` and the history, cleaner and retention ones can
have its variable renamed by a `<key>_env` setting in `auth.conf` (e.g., `db_password_env = MY_SECRET`),
to match your infrastructure's naming conventions; the rest keep the names above. See
`auth.conf.example` for the full list of configuration options including password policy, session
TTL, token limits, and cleaner settings.

**A PostgreSQL database on another host should prove it's yours.** By default libpq takes any
certificate, or none, so whatever answers at `db_host` receives the password. libpq reads the
fix from the environment: `PGSSLMODE=verify-full`, and `PGSSLROOTCERT` naming a file with the CA
that signed the database's certificate (a cloud provider publishes its own). `db_host` must be the
name the certificate is for. Under compose, set both in `deployment/.env` and put the file in
`data/`, which the container sees as `/app/data`.

## Email Delivery (Optional)

Email support is a compile-time feature. Build with `EMAIL_SUPPORT=1` to enable it:

```bash
make EMAIL_SUPPORT=1
# or with Docker:
docker build -f deployment/Dockerfile --build-arg EMAIL_SUPPORT=1 -t auth-server .
```

The server sends email by forking a process that pipes a JSON payload to a configured command.
Delivery is non-blocking (worker threads return immediately) with a 30-second timeout to prevent
runaway children. This keeps email delivery a deployment concern — the deployer chooses the transport
(CLI tool, SMTP relay, HTTP API, etc.).

### Setup

1. **Copy an example script** from `deployment/email/` and make it executable:

   ```bash
   cp deployment/email/send-email.sh.example-noop deployment/email/send-email.sh
   chmod +x deployment/email/send-email.sh
   ```

   Available examples:
   - `example-noop` — logs to `/tmp/auth-server-email.log` (testing)
   - `example-cli` — AWS SES via `aws ses send-email`
   - `example-curl` — generic HTTP API
   - `example-msmtp` — local SMTP via msmtp

2. **Configure `auth.conf`:**

   ```ini
   email_command = ./deployment/email/send-email.sh
   email_from = noreply@yourdomain.com
   email_from_name = Auth System
   ```

3. **Test** with the standalone test binary:

   ```bash
   make EMAIL_SUPPORT=1 test-email
   ./test-email you@example.com
   ```

### Docker

Set `EMAIL_SUPPORT=1` in `deployment/.env`. If your email script needs additional packages
(e.g., `aws-cli`), set `EXTRA_PACKAGES` in `.env` as well. The compose file volume-mounts
`deployment/email/send-email.sh` into the container automatically.

Whenever that script changes, send yourself a message through it as the server would, from
inside the container. A user is told a link was sent once the command has started, so one that
fails shows only as a warning in the server's log:

```bash
docker exec -i auth-server ./deployment/email/send-email.sh <<'EOF'
{"to":"you@example.com","from":"noreply@yourdomain.com","from_name":"Auth System","subject":"Test","body_text":"It works","body_html":"<p>It works</p>"}
EOF
```

## Production Hardening

### Secrets

The default setup loads database credentials from `.env` into container environment variables.
This is standard for single-server deployments. For higher-security environments, be aware that
environment variables are visible via `docker inspect`, and inside the container to anything
running as the server's user, the email command included: the server wipes the database password
and the encryption keys from its own environment once it has read them, but every process Docker
starts there, the health check's twice a minute among them, is given them again.
Alternatives include Docker Swarm secrets or mounting a credentials file as a read-only volume.

### Resource Limits

To set memory, CPU, or other resource constraints without modifying the committed
`docker-compose.yml`, create a `docker-compose.override.yml` (gitignored) in the same directory.
Docker Compose automatically merges it with the base file.

Example `docker-compose.override.yml`:

```yaml
services:
  auth-server:
    deploy:
      resources:
        limits:
          memory: 1G
          cpus: '2.0'
  nginx:
    deploy:
      resources:
        limits:
          memory: 128M
          cpus: '0.5'
```

With a `cpus` limit, set `server_workers` in `auth.conf` to match, 2 here. Left at 0, it's one
for each core of the host, whatever the container may use, and each can be hashing a password at
once, in 64 MiB: on a host with 16 cores or more, a burst of sign-ins could take the whole of
that 1G, and the kernel would kill the server.

## Building the Image

```bash
# Default (SQLite)
docker build -f deployment/Dockerfile -t auth-server .

# PostgreSQL
docker build -f deployment/Dockerfile --build-arg DB_BACKEND=postgresql -t auth-server .
```

## Files

```
deployment/
├── Dockerfile                         # Multi-stage build
├── docker-compose.yml                 # auth-server + nginx + certbot
├── .env.example                       # Environment variable template
├── email/
│   ├── send-email.sh.example-noop     # No-op logger (testing)
│   ├── send-email.sh.example-cli      # AWS SES via CLI
│   ├── send-email.sh.example-curl     # Generic HTTP API
│   └── send-email.sh.example-msmtp    # Local SMTP via msmtp
├── nginx/
│   ├── nginx.conf                     # Main nginx config (rate limiting, security headers)
│   └── conf.d/
│       └── default.conf.template      # Server block template (envsubst with $DOMAIN)
└── README.md
```
