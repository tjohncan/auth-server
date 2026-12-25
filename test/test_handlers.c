/* strndup */
#define _POSIX_C_SOURCE 200809L

/*
 * Handler-level tests: raw requests through the server's own route table,
 * router and handlers, against a database of the suite's own (scratch_db.h), one
 * flow per test. Its raw SQL is written for both backends, with db_sql.h's
 * macros and scratch_db.h's.
 *
 * test-db pins the query functions underneath; this pins what the handlers add
 * on top -- authentication, the MFA gates, status codes -- along the flows the
 * README promises. Keep it to flows: what a single query returns belongs in
 * test-db.
 */
#include "handlers.h"
#include "handlers/client_document.h"
#include "server/router.h"
#include "server/http.h"
#include "util/config.h"
#include "util/log.h"
#include "util/str.h"
#include "util/json.h"
#include "db/db.h"
#include "db/db_pool.h"
#include "db/db_sql.h"
#include "db/init/db_init.h"
#include "db/init/db_history.h"
#include "db/queries/user.h"
#include "crypto/encrypt.h"
#include "crypto/hmac.h"
#include "crypto/password.h"
#include "crypto/random.h"
#include "crypto/signing_keys.h"
#include "crypto/sha256.h"
#include "crypto/totp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include "util/template.h"
#include "util/validation.h"
#include "scratch_db.h"
#ifdef EMAIL_SUPPORT
#include <dirent.h>
#include <signal.h>
#include <unistd.h>
#endif
#ifdef DB_BACKEND_POSTGRESQL
#include <unistd.h>
#endif

/* main.c's, read by the handlers */
const config_t *g_config = NULL;

static Router *g_router;

/* Set while a request goes to the admin listener (the admin socket or
   admin_port), where the localhost-only endpoints are served; otherwise it's the
   public one */
static int g_on_admin_port;

/* The address a request arrives from: loopback, or the admin socket's "local" */
static const char *g_remote_ip = "127.0.0.1";

/* ============================================================================
 * Requests
 * ============================================================================ */

/* What a client sees of a response */
typedef struct {
    int status;
    char *location;
    char *cookie;      /* "__Host-session=..." from Set-Cookie, if any */
    char *challenge;   /* WWW-Authenticate, if any */
    char *caching;     /* Cache-Control, if any */
    int guards;        /* How many of the three security headers it has, as they should be */
    char *body;
} Reply;

static void reply_free(Reply *r) {
    free(r->location);
    free(r->cookie);
    free(r->challenge);
    free(r->caching);
    free(r->body);
    memset(r, 0, sizeof(*r));
}

/* One request, handled the way main.c's router_request_handler does it: a
 * private NUL-terminated copy, parsed, arriving from 127.0.0.1, dispatched. */
static Reply send_raw(const char *raw) {
    Reply r = {0};
    size_t len = strlen(raw);
    char *copy = malloc(len + 1);
    memcpy(copy, raw, len + 1);

    HttpRequest req = http_request_parse(copy, len);
    str_copy(req.remote_ip, sizeof(req.remote_ip), g_remote_ip);
    req.admin_listener = g_on_admin_port;
    HttpResponse *resp = req.method == HTTP_UNKNOWN
        ? response_json_error(400, "Bad Request")
        : router_dispatch(g_router, &req);
    http_request_cleanup(&req);
    free(copy);

    r.status = resp->status_code;
    for (int i = 0; i < resp->header_count; i++) {
        const char *name = resp->headers[i].name, *value = resp->headers[i].value;
        if (!r.location && strcasecmp(name, "Location") == 0) {
            r.location = str_dup(value);
        }
        /* Not a cookie without all four, so every sign-in here checks that it has them */
        if (!r.cookie && strcasecmp(name, "Set-Cookie") == 0 &&
            strstr(value, "; HttpOnly; Secure; SameSite=Lax; Path=/;")) {
            const char *semi = strchr(value, ';');
            r.cookie = semi ? strndup(value, (size_t)(semi - value)) : str_dup(value);
        }
        if (!r.challenge && strcasecmp(name, "WWW-Authenticate") == 0) {
            r.challenge = str_dup(value);
        }
        if (!r.caching && strcasecmp(name, "Cache-Control") == 0) {
            r.caching = str_dup(value);
        }
        r.guards += (strcasecmp(name, "Content-Security-Policy") == 0 &&
                     strcmp(value, HTTP_RESPONSE_CSP) == 0) +
                    (strcasecmp(name, "X-Frame-Options") == 0 && strcmp(value, "SAMEORIGIN") == 0) +
                    (strcasecmp(name, "X-Content-Type-Options") == 0 && strcmp(value, "nosniff") == 0);
    }
    r.body = resp->body ? strndup(resp->body, resp->body_length) : str_dup("");
    http_response_free(resp);
    return r;
}

/* extra_headers: zero or more complete "Name: value\r\n" lines */
static Reply request(const char *method, const char *target, const char *cookie,
                     const char *extra_headers, const char *content_type,
                     const char *body) {
    static char raw[16384];
    int n = snprintf(raw, sizeof(raw), "%s %s HTTP/1.0\r\n", method, target);
    if (cookie) n += snprintf(raw + n, sizeof(raw) - n, "Cookie: %s\r\n", cookie);
    if (extra_headers) n += snprintf(raw + n, sizeof(raw) - n, "%s", extra_headers);
    if (content_type) n += snprintf(raw + n, sizeof(raw) - n, "Content-Type: %s\r\n", content_type);
    if (body) {
        snprintf(raw + n, sizeof(raw) - n, "Content-Length: %zu\r\n\r\n%s", strlen(body), body);
    } else {
        snprintf(raw + n, sizeof(raw) - n, "\r\n");
    }
    return send_raw(raw);
}

static Reply post_json(const char *path, const char *cookie, const char *json) {
    return request("POST", path, cookie, NULL, "application/json", json);
}

static Reply post_form(const char *path, const char *form) {
    return request("POST", path, NULL, NULL, "application/x-www-form-urlencoded", form);
}

/* A request on the admin listener, as the operator's curl sends one: no cookie,
   a JSON body if any */
static Reply admin_port(const char *method, const char *target, const char *extra_headers,
                        const char *json) {
    g_on_admin_port = 1;
    Reply r = request(method, target, NULL, extra_headers, json ? "application/json" : NULL, json);
    g_on_admin_port = 0;
    return r;
}

/* A string field of a JSON reply, copied into out */
static int field(const Reply *r, const char *key, char *out, size_t out_size) {
    char *v = json_get_string(r->body, key);
    if (!v) return -1;
    snprintf(out, out_size, "%s", v);
    free(v);
    return 0;
}

/* The strings of a JSON array of plain strings, as the server writes one (no spaces,
   no escapes), at most max of them: the count, or -1 if there's no such array */
static int string_array(const char *body, const char *key, char out[][32], int max) {
    char start[64];
    snprintf(start, sizeof(start), "\"%s\":[", key);
    const char *p = strstr(body, start);
    if (!p) return -1;
    p += strlen(start);
    int n = 0;
    while (*p == '"') {
        const char *end = strchr(p + 1, '"');
        if (!end || n == max || end - p - 1 >= 32) return -1;
        snprintf(out[n++], 32, "%.*s", (int)(end - p - 1), p + 1);
        p = end + 1;
        if (*p == ',') p++;
    }
    return *p == ']' ? n : -1;
}

/* Whether s starts with a timestamp as the API sends one, YYYY-MM-DD HH:MM:SS, then
   the string's closing quote */
static int api_timestamp(const char *s) {
    static const char shape[] = "0000-00-00 00:00:00\"";
    for (size_t i = 0; shape[i]; i++) {
        int digit = s[i] >= '0' && s[i] <= '9';
        if (shape[i] == '0' ? !digit : s[i] != shape[i]) return 0;
    }
    return 1;
}

/* First column of a one-row query, as text */
static int query_text(const char *sql, char *out, size_t out_size) {
    db_stmt_t *stmt = NULL;
    out[0] = '\0';
    if (db_prepare(db_pool_get_connection(), &stmt, sql) != 0) return -1;
    int rc = db_step(stmt);
    const char *v = rc == DB_ROW ? db_column_text(stmt, 0) : NULL;
    if (v) snprintf(out, out_size, "%s", v);
    db_finalize(stmt);
    return v ? 0 : -1;
}

/* A JWT's payload, decoded, for reading its claims; the caller frees it */
static char *token_payload(const char *jwt) {
    const char *payload = strchr(jwt, '.');
    const char *end = payload ? strchr(payload + 1, '.') : NULL;
    if (!end) return NULL;
    size_t len = (size_t)(end - payload - 1);
    unsigned char *json = malloc(len + 1);
    int n = json ? crypto_base64url_decode(payload + 1, len, json, len) : -1;
    if (n <= 0) {
        free(json);
        return NULL;
    }
    json[n] = '\0';
    return (char *)json;
}

#define FAIL(...) do { printf("✗ "); printf(__VA_ARGS__); printf("\n"); return 1; } while (0)

/* ============================================================================
 * Mail, in a build with email support
 * ============================================================================ */

#ifdef EMAIL_SUPPORT
/* The email command saves what it's given here, one JSON file per message */
static char g_outbox[64];

/* A message waiting in the outbox, read and removed; -1 if none came within
   wait_ms (the email command runs in a child process, so it can lag) */
static int mail_take(int wait_ms, char *json, size_t size) {
    for (int waited = 0; waited <= wait_ms; waited += 20) {
        DIR *dir = opendir(g_outbox);
        struct dirent *e;
        char path[128] = "";
        while (dir && !path[0] && (e = readdir(dir))) {
            size_t n = strlen(e->d_name);
            if (n > 5 && strcmp(e->d_name + n - 5, ".json") == 0) {
                snprintf(path, sizeof(path), "%s/%s", g_outbox, e->d_name);
            }
        }
        if (dir) closedir(dir);
        if (path[0]) {
            FILE *f = fopen(path, "r");
            size_t len = f ? fread(json, 1, size - 1, f) : 0;
            if (f) fclose(f);
            unlink(path);
            json[len] = '\0';
            return 0;
        }
        struct timespec pause = {0, 20 * 1000 * 1000};
        nanosleep(&pause, NULL);
    }
    return -1;
}

/* The token in the link of the one message just sent, which must be to `to` */
static int mail_token(const char *to, char *token, size_t size) {
    char json[8192];
    if (mail_take(5000, json, sizeof(json)) != 0) return -1;
    char *rcpt = json_get_string(json, "to");
    char *text = json_get_string(json, "body_text");
    const char *t = text ? strstr(text, "token=") : NULL;
    int ok = rcpt && strcmp(rcpt, to) == 0 && t;
    if (ok) snprintf(token, size, "%.*s", (int)strcspn(t + 6, " \r\n"), t + 6);
    free(rcpt);
    free(text);
    return ok ? 0 : -1;
}

/* Nothing was sent: no message turns up in a while */
static int mail_none(void) {
    char json[8192];
    return mail_take(300, json, sizeof(json)) != 0;
}
#endif

/* ============================================================================
 * Shared state: the bootstrap admin and their organization
 * ============================================================================ */

static char g_admin_cookie[256];
static char g_org_id[33];

static int login(const char *username, const char *password, char *cookie, size_t size) {
    char body[1200];
    snprintf(body, sizeof(body), "{\"username\":\"%s\",\"password\":\"%s\"}", username, password);
    Reply r = post_json("/login", NULL, body);
    int ok = r.status == 200 && r.cookie;
    if (ok) snprintf(cookie, size, "%s", r.cookie);
    reply_free(&r);
    return ok ? 0 : -1;
}

static int setup(void) {
    Reply r = admin_port("POST", "/api/admin/bootstrap", NULL,
                        "{\"username\":\"admin\",\"password\":\"correct horse battery\"}");
    int status = r.status;
    reply_free(&r);
    if (status != 200) FAIL("bootstrap answered %d", status);
    if (login("admin", "correct horse battery", g_admin_cookie, sizeof(g_admin_cookie)) != 0) {
        FAIL("the bootstrap admin can't sign in");
    }
    if (query_text("SELECT " ID_HEX("id") " FROM " TBL_ORGANIZATION " WHERE code_name = 'system'",
                   g_org_id, sizeof(g_org_id)) != 0) {
        FAIL("no bootstrap organization");
    }
    return 0;
}

/* ============================================================================
 * Page files
 * ============================================================================ */

/* The script and stylesheet links of a page, and how many of them name a version; the
   first script's, version and all, into script */
static int versioned_links(const char *page, int *versioned, char *script, size_t size) {
    static const char *const dirs[] = { "=\"/js/", "=\"/css/", "=\"/library/" };
    int links = 0;
    *versioned = 0;
    script[0] = '\0';
    for (int d = 0; d < 3; d++) {
        for (const char *p = page; (p = strstr(p, dirs[d])) != NULL; p++) {
            size_t path = strcspn(p + 2, "?\""), whole = strcspn(p + 2, "\"");
            links++;
            if (whole == path + strlen("?v=") + 12) (*versioned)++;
            if (d == 0 && !script[0]) snprintf(script, size, "%.*s", (int)whole, p + 2);
        }
    }
    return links;
}

/*
 * A page asks for each of its files by a version made from the file's content, and only a
 * file asked for by the version it has is kept for good. So after an upgrade no browser
 * runs one release's script beside another's, as when a sign-in page from its cache lacked
 * a function the server's scripts call.
 */
static int test_page_files(void) {
    printf("\n=== Page files ===\n");

    Router *api = g_router;
    g_router = router_create();
    char script[128], other[160], bare[128];
    int versioned = 0;
    if (register_static_files(g_router, g_config) != 0) FAIL("the static files weren't registered");
    Reply r = request("GET", "/login", NULL, NULL, NULL, NULL);
    int links = versioned_links(r.body, &versioned, script, sizeof(script));
    int page = r.status == 200 && r.caching && strcmp(r.caching, "no-cache") == 0;
    int guards = r.guards;
    reply_free(&r);
    if (guards != 3) FAIL("the sign-in page has %d of the 3 security headers", guards);
    if (!page || links < 4 || versioned != links) {
        FAIL("the sign-in page may be kept (%d), or names versions for %d of its %d files",
             !page, versioned, links);
    }

    size_t path = strcspn(script, "?");
    snprintf(bare, sizeof(bare), "%.*s", (int)path, script);
    snprintf(other, sizeof(other), "%s?v=0123456789ab", bare);
    const char *const targets[] = { script, other, bare };
    static const char *const kept[] = {
        "public, max-age=31536000, immutable", "no-store", "public, max-age=3600" };
    for (int i = 0; i < 3; i++) {
        r = request("GET", targets[i], NULL, NULL, NULL, NULL);
        int as_said = r.status == 200 && r.caching && strcmp(r.caching, kept[i]) == 0;
        if (!as_said) {
            FAIL("%s answered %d, Cache-Control: %s, not %s", targets[i], r.status,
                 r.caching ? r.caching : "(none)", kept[i]);
        }
        reply_free(&r);
    }

    /* The pages made from templates too */
    int rewritten = template_rewrite(static_version_links);
    router_destroy(g_router);
    g_router = api;
    r = request("GET", "/accept-invitation?token=nosuch", NULL, NULL, NULL, NULL);
    links = versioned_links(r.body, &versioned, script, sizeof(script));
    int made = r.status == 400;
    reply_free(&r);
    static_files_cleanup();
    template_cleanup();
    template_init("./templates");
    if (rewritten != 0 || !made || links < 2 || versioned != links) {
        FAIL("a page made from a template names versions for %d of its %d files", versioned, links);
    }
    printf("✓ pages name their files' versions, and a file is kept for good only by the one it has\n");
    return 0;
}

/* ============================================================================
 * Logout
 * ============================================================================ */

/*
 * Logging out closes the session, so its cookie is refused even if the browser
 * kept it. Logging out again with that cookie also answers 200, since nothing
 * is left open, and both answers clear the cookie. A logout from another origin
 * is refused: SameSite=Lax lets a form on a sibling subdomain send the cookie.
 */
static int test_logout(void) {
    printf("\n=== Logout ===\n");

    char cookie[256];
    Reply r = admin_port("POST", "/api/admin/users", NULL,
                        "{\"username\":\"leaving\",\"password\":\"leaving password\"}");
    int status = r.status;
    reply_free(&r);
    if (status != 200 || login("leaving", "leaving password", cookie, sizeof(cookie)) != 0) {
        FAIL("could not create and sign in the user");
    }

    r = request("POST", "/logout", cookie,
                "Sec-Fetch-Site: same-site\r\nOrigin: https://sibling.example\r\n", NULL, "");
    status = r.status;
    reply_free(&r);
    r = request("GET", "/api/user/profile", cookie, NULL, NULL, NULL);
    int still_open = r.status;
    reply_free(&r);
    if (status != 403 || still_open != 200) {
        FAIL("a logout from a sibling subdomain answered %d, and the session's profile then %d",
             status, still_open);
    }
    printf("✓ a logout from another origin, a sibling subdomain's too, is refused, and the "
           "session stays\n");

    for (int i = 1; i <= 2; i++) {
        r = request("POST", "/logout", cookie, NULL, NULL, "");
        status = r.status;
        int cleared = r.cookie && strcmp(r.cookie, SESSION_COOKIE_NAME "=") == 0;
        reply_free(&r);
        if (status != 200 || !cleared) {
            FAIL("logout %d answered %d, %s", i, status,
                 cleared ? "clearing the cookie" : "leaving the cookie");
        }
    }
    r = request("GET", "/api/user/profile", cookie, NULL, NULL, NULL);
    status = r.status;
    reply_free(&r);
    if (status != 401) FAIL("the closed session's cookie got %d", status);
    printf("✓ logout clears the cookie, a second time too, and the closed session is refused\n");

    /* A sign-in replaces the browser's session, which nothing else would close: a copy of its
       cookie would go on past the logout. One elsewhere stays. */
    char other[256];
    if (login("leaving", "leaving password", cookie, sizeof(cookie)) != 0 ||
        login("leaving", "leaving password", other, sizeof(other)) != 0) {
        FAIL("could not sign in twice");
    }
    r = post_json("/login", cookie, "{\"username\":\"leaving\",\"password\":\"leaving password\"}");
    status = r.status;
    reply_free(&r);
    r = request("GET", "/api/user/profile", cookie, NULL, NULL, NULL);
    int replaced = r.status;
    reply_free(&r);
    r = request("GET", "/api/user/profile", other, NULL, NULL, NULL);
    int elsewhere = r.status;
    reply_free(&r);
    if (status != 200 || replaced != 401 || elsewhere != 200) {
        FAIL("signing in again answered %d, the session it replaced then %d, and one elsewhere %d",
             status, replaced, elsewhere);
    }
    printf("✓ signing in again closes the session it replaces, and no other\n");

    return 0;
}

/* ============================================================================
 * Authorization code with PKCE, and refresh-token rotation
 * ============================================================================ */

/* RFC 7636 Appendix B's verifier and its S256 challenge */
#define PKCE_VERIFIER  "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
#define PKCE_CHALLENGE "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

static char g_ui_client[33];
static char g_redirect_enc[128];

/* /authorize for a session, through this client, with this challenge */
static Reply authorize_as(const char *cookie, const char *client, const char *challenge) {
    char target[512];
    snprintf(target, sizeof(target),
             "/authorize?response_type=code&client_id=%s&redirect_uri=%s&state=st8"
             "&code_challenge=%s&code_challenge_method=S256",
             client, g_redirect_enc, challenge);
    return request("GET", target, cookie, NULL, NULL, NULL);
}

/* The same as the admin, through the console's client */
static Reply authorize_with(const char *challenge) {
    return authorize_as(g_admin_cookie, g_ui_client, challenge);
}

/* The code from the redirect, for this session, client and challenge */
static int code_from(const char *cookie, const char *client, const char *challenge,
                     char *code, size_t size) {
    Reply r = authorize_as(cookie, client, challenge);
    const char *q = r.location ? strchr(r.location, '?') : NULL;
    char *c = q ? http_query_get_param(q + 1, "code") : NULL;
    char *state = q ? http_query_get_param(q + 1, "state") : NULL;
    int ok = r.status == 302 && c && state && strcmp(state, "st8") == 0;
    if (ok) snprintf(code, size, "%s", c);
    free(c);
    free(state);
    reply_free(&r);
    return ok ? 0 : -1;
}

/* The admin's, through the console's client, for this challenge */
static int authorize_for(const char *challenge, char *code, size_t size) {
    return code_from(g_admin_cookie, g_ui_client, challenge, code, size);
}

/* The same with the verifier's challenge */
static int authorize(char *code, size_t size) {
    return authorize_for(PKCE_CHALLENGE, code, size);
}

static Reply exchange_as(const char *client, const char *code, const char *verifier) {
    char form[4096];
    snprintf(form, sizeof(form),
             "grant_type=authorization_code&code=%s&redirect_uri=%s&client_id=%s&code_verifier=%s",
             code, g_redirect_enc, client, verifier);
    return post_form("/token", form);
}

static Reply exchange(const char *code, const char *verifier) {
    return exchange_as(g_ui_client, code, verifier);
}

static Reply refresh(const char *refresh_token) {
    char form[1024];
    snprintf(form, sizeof(form), "grant_type=refresh_token&refresh_token=%s&client_id=%s",
             refresh_token, g_ui_client);
    return post_form("/token", form);
}

static int userinfo_status(const char *access_token) {
    char header[4096];
    snprintf(header, sizeof(header), "Authorization: Bearer %s\r\n", access_token);
    Reply r = request("GET", "/userinfo", NULL, header, NULL, NULL);
    int status = r.status;
    reply_free(&r);
    return status;
}

static int admin_create(const char *path, const char *json, const char *key,
                        char *out, size_t size);

/*
 * A code exchanges once, and only with its PKCE verifier. Presenting it again
 * is treated as theft: the tokens the first exchange issued are revoked. A
 * refresh token rotates, and replaying a rotated one revokes its whole chain;
 * another client presenting it is refused and revokes nothing.
 */
static int test_authorization_code_flow(void) {
    printf("\n=== Authorization code, PKCE and refresh rotation ===\n");

    if (query_text("SELECT " ID_HEX("id") " FROM " TBL_CLIENT " WHERE code_name = 'management_ui'",
                   g_ui_client, sizeof(g_ui_client)) != 0) {
        FAIL("no management UI client");
    }
    char redirect[256];
    snprintf(redirect, sizeof(redirect), "%s/callback", g_config->public_base_url);
    str_url_encode(g_redirect_enc, sizeof(g_redirect_enc), redirect);

    char code[2048], access[2048], rt[256], rt2[256];

    /* 0. A challenge that can't be an S256 one is refused, no code made: a byte
          short, and characters a challenge doesn't have */
    static const char *not_s256[] = {
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-c", "%C3%A9" };
    for (size_t i = 0; i < sizeof(not_s256) / sizeof(not_s256[0]); i++) {
        Reply r = authorize_with(not_s256[i]);
        int refused = r.status == 302 && r.location &&
                      strstr(r.location, "error=invalid_request") && !strstr(r.location, "code=");
        reply_free(&r);
        if (!refused) FAIL("/authorize took the challenge '%s'", not_s256[i]);
    }
    printf("✓ a challenge that can't be S256's is refused before a code is made\n");

    /* Parameters that don't decode to text never reach a handler, which on PostgreSQL
       would hand them to the database and answer 500 */
    Reply bad = authorize_with("%FF%FE");
    int status = bad.status;
    reply_free(&bad);
    if (status != 400) FAIL("/authorize with %%FF%%FE in a parameter answered %d, not 400", status);
    bad = post_form("/token", "grant_type=refresh_token&refresh_token=x&client_id=x&resource=%FF");
    status = bad.status;
    int said = strstr(bad.body, "not valid UTF-8 text") != NULL;
    reply_free(&bad);
    if (status != 400 || !said) FAIL("/token with resource=%%FF answered %d", status);
    printf("✓ a parameter that doesn't decode to text is refused, on a query or a form\n");

    /* A request too long to come back to after sign-in: too long as it is, or once encoded
       for the login page, which triples each '&' and '='. Nobody has signed in, so it's
       refused here: padding would else send anyone from this server to any client's. */
    static const int empty_params[] = { 560, 640 };
    for (int i = 0; i < 2; i++) {
        char target[4096];
        int n = snprintf(target, sizeof(target), "/authorize?response_type=code&client_id=%s"
                         "&redirect_uri=%s&state=st8&code_challenge=" PKCE_CHALLENGE
                         "&code_challenge_method=S256", g_ui_client, g_redirect_enc);
        for (int p = 0; p < empty_params[i] && n < (int)sizeof(target) - 4; p++) {
            n += snprintf(target + n, sizeof(target) - (size_t)n, "&x=");
        }
        bad = request("GET", target, NULL, NULL, NULL, NULL);
        status = bad.status;
        said = !bad.location && strstr(bad.body, "too long to sign in with");
        reply_free(&bad);
        if (status != 400 || !said) {
            FAIL("/authorize with %d empty parameters, on its way to sign in, answered %d",
                 empty_params[i], status);
        }
    }
    printf("✓ a request too long to sign in with, as it is or encoded, is refused here, not at its redirect URI\n");

    /* Anything else wrong with a request is the app's to hear, at its redirect URI, once the
       user has signed in: before that, a request broken on purpose would send anyone from
       this server's address to any client's (RFC 9700 Section 4.11.2). A state comes back
       whole up to 1023 bytes, whatever is in it, and one it can't return is left out. */
    char state[1025], state_enc[3 * sizeof(state)], target[8192];
    memset(state, '=', sizeof(state));
    static const struct {
        const char *type, *scope;
        int state_len;
        const char *cookie, *redirect;  /* NULL: the admin's, and the client's own */
        int status;
        const char *says;
    } asks[] = {
        { "code", "openid", 1023, NULL, NULL, 302, "code=" },
        { "code", "", 1023, NULL, NULL, 302, "code=" },  /* no value: as if left out */
        { "code", "openid", 1024, NULL, NULL, 302, "error=invalid_request&error_description=state%20cannot" },
        { "code", "a%5Cb", 1023, NULL, NULL, 302, "error=invalid_scope" },
        { "token", "openid", 1023, NULL, NULL, 302, "error=unsupported_response_type" },
        { "token", "openid", 9, "", NULL, 302, "/login?return=" },
        { "token", "openid", 9, NULL, "https%3A%2F%2Fphish.example%2F", 400, NULL },
    };
    for (size_t i = 0; i < sizeof(asks) / sizeof(asks[0]); i++) {
        state[asks[i].state_len] = '\0';
        str_url_encode(state_enc, sizeof(state_enc), state);
        state[asks[i].state_len] = '=';
        snprintf(target, sizeof(target), "/authorize?response_type=%s&client_id=%s&redirect_uri=%s"
                 "&scope=%s&code_challenge=" PKCE_CHALLENGE "&code_challenge_method=S256&state=%s",
                 asks[i].type, g_ui_client, asks[i].redirect ? asks[i].redirect : g_redirect_enc,
                 asks[i].scope, state_enc);
        Reply r = request("GET", target, asks[i].cookie ? asks[i].cookie : g_admin_cookie,
                          NULL, NULL, NULL);
        char *back = r.location ? http_query_get_param(r.location, "state") : NULL;
        int whole = asks[i].state_len == 1023 ? back && strcmp(back, state_enc) == 0 : !back;
        int right = r.status == asks[i].status && whole &&
                    (asks[i].says ? r.location && strstr(r.location, asks[i].says) : !r.location);
        free(back);
        if (!right) {
            FAIL("/authorize, request %zu: answered %d, to '%.200s', its state whole or left out: %d",
                 i, r.status, r.location ? r.location : "", whole);
        }
        reply_free(&r);
    }
    printf("✓ what's wrong with a request is told to the app, after the sign-in; a 1023-byte state comes back whole\n");

    /* The one-time link forms read a body as a form, so another type would pass it by that
       check, and an invitation would take a password no sign-in can send */
    static const char *const link_forms[] = {
        "/accept-invitation",
#ifdef EMAIL_SUPPORT
        "/verify-email", "/reset-password", "/passwordless-login",
#endif
    };
    for (size_t i = 0; i < sizeof(link_forms) / sizeof(link_forms[0]); i++) {
        static const char *const types[] = { "text/plain", NULL };
        for (size_t t = 0; t < 2; t++) {
            bad = request("POST", link_forms[i], NULL, NULL, types[t],
                          "token=nosuch&password=%FF%FE%FDlongenoughpassword");
            status = bad.status;
            reply_free(&bad);
            if (status != 415) {
                FAIL("%s sent as %s answered %d, not 415", link_forms[i],
                     types[t] ? types[t] : "no type", status);
            }
        }
    }
    printf("✓ the one-time link forms take form-encoded bodies alone\n");

    /* 1. A verifier shorter than RFC 7636's 43 characters is refused, though its
          challenge (S256 of "x") is a proper one and it matches it. The wrong verifier
          is refused and the right one exchanges, so the refusal was PKCE's (it's checked
          before the code is spent). */
    if (authorize_for("LXEWQrcmsEQBYnyp-6wy9chTD7GQPMTbAiWHF5IaSIE", code, sizeof(code)) != 0) {
        FAIL("/authorize did not redirect with a code");
    }
    Reply r = exchange(code, "x");
    if (r.status != 400) FAIL("a one-character PKCE verifier answered %d", r.status);
    reply_free(&r);
    if (authorize(code, sizeof(code)) != 0) FAIL("/authorize did not redirect with a code");
    r = exchange(code, "wrong-verifier-wrong-verifier-wrong-verifier-x");
    if (r.status != 400) FAIL("an exchange with the wrong PKCE verifier answered %d", r.status);
    reply_free(&r);
    r = exchange(code, PKCE_VERIFIER);
    if (r.status != 200 || field(&r, "access_token", access, sizeof(access)) != 0 ||
        field(&r, "refresh_token", rt, sizeof(rt)) != 0) {
        FAIL("the code exchange answered %d: %s", r.status, r.body);
    }
    reply_free(&r);
    if (userinfo_status(access) != 200) FAIL("a fresh access token is refused at /userinfo");

    /* /userinfo knows a token by the hash of all of it, so nothing in one can be changed:
       not whom it's for, nor the signature, nor how it says it's signed */
    char header_part[512], payload[1024], forged[3][2048];
    const char *dot1 = strchr(access, '.'), *dot2 = dot1 ? strchr(dot1 + 1, '.') : NULL;
    int payload_len = dot2 ? crypto_base64url_decode(dot1 + 1, (size_t)(dot2 - dot1 - 1),
                                                     (unsigned char *)payload, sizeof(payload) - 1) : -1;
    if (payload_len <= 0) FAIL("the access token isn't a JWT");
    payload[payload_len] = '\0';
    char *sub = strstr(payload, "\"sub\":\"");
    if (!sub) FAIL("the access token has no sub");
    memset(sub + 7, 'a', 32);  /* someone else's */
    char payload_enc[1400];
    crypto_base64url_encode((unsigned char *)payload, (size_t)payload_len, payload_enc, sizeof(payload_enc));
    snprintf(forged[0], sizeof(forged[0]), "%.*s.%s%s", (int)(dot1 - access), access, payload_enc, dot2);
    snprintf(forged[1], sizeof(forged[1]), "%s", access);
    char *middle = forged[1] + (dot2 - access) + 40;
    *middle = *middle == 'A' ? 'B' : 'A';
    crypto_base64url_encode((const unsigned char *)"{\"alg\":\"none\"}", 14, header_part, sizeof(header_part));
    snprintf(forged[2], sizeof(forged[2]), "%s%.*s.", header_part, (int)(dot2 - dot1), dot1);
    for (int i = 0; i < 3; i++) {
        int answered = userinfo_status(forged[i]);
        if (answered != 401) FAIL("/userinfo answered %d to forged token %d", answered, i);
    }
    printf("✓ /userinfo refuses a token with its subject, signature or algorithm changed\n");

    /* An authentication scheme and a media type have no case (RFC 9110), and a longer
       type isn't the one it begins with */
    char header[4096];
    snprintf(header, sizeof(header), "Authorization: bearer %s\r\n", access);
    r = request("GET", "/userinfo", NULL, header, NULL, NULL);
    int lower = r.status;
    reply_free(&r);
    static const char *const types[] = { "Application/JSON; charset=utf-8", "application/jsonp" };
    int typed[2];
    for (int i = 0; i < 2; i++) {
        r = request("POST", "/login", NULL, NULL, types[i], "{\"username\":\"nobody\"}");
        typed[i] = r.status;
        reply_free(&r);
    }
    if (lower != 200 || typed[0] == 415 || typed[1] != 415) {
        FAIL("the scheme 'bearer' answered %d, %s %d and %s %d", lower, types[0], typed[0],
             types[1], typed[1]);
    }
    printf("✓ a code exchanges only with its PKCE verifier, 43 to 128 unreserved characters\n");

    /* 2. The same code again: refused, and the tokens it issued are revoked */
    r = exchange(code, PKCE_VERIFIER);
    if (r.status != 400) FAIL("a replayed code answered %d", r.status);
    reply_free(&r);
    if (userinfo_status(access) != 401) FAIL("the replay left the first access token live");
    r = refresh(rt);
    if (r.status != 400) FAIL("the replay left the first refresh token live");
    reply_free(&r);
    printf("✓ a code exchanges once; replaying it revokes what it issued\n");

    /* 3. Rotation: a refresh token works once; replaying it kills its successor */
    if (authorize(code, sizeof(code)) != 0) FAIL("/authorize did not redirect with a code");
    r = exchange(code, PKCE_VERIFIER);
    if (r.status != 200 || field(&r, "refresh_token", rt, sizeof(rt)) != 0) {
        FAIL("the code exchange answered %d", r.status);
    }
    reply_free(&r);
    r = refresh(rt);
    if (r.status != 200 || field(&r, "refresh_token", rt2, sizeof(rt2)) != 0 ||
        field(&r, "access_token", access, sizeof(access)) != 0) {
        FAIL("rotating a refresh token answered %d", r.status);
    }
    reply_free(&r);
    r = refresh(rt);
    if (r.status != 400) FAIL("a rotated refresh token was accepted again");
    reply_free(&r);
    r = refresh(rt2);
    if (r.status != 400) FAIL("replaying a rotated token left its successor live");
    reply_free(&r);
    if (userinfo_status(access) != 401) FAIL("replay left the chain's access token live");
    printf("✓ a refresh token rotates once; replaying it revokes the chain\n");

    /* 3b. A rotated token sent under another client's ID, a public one that needs no
           secret: refused, and the grant it came from goes on */
    char other[33], json[512];
    snprintf(json, sizeof(json), "{\"organization_id\":\"%s\",\"code_name\":\"bystander\","
             "\"display_name\":\"Bystander\",\"client_type\":\"public\","
             "\"grant_type\":\"authorization_code\",\"access_token_ttl_seconds\":600,"
             "\"issue_refresh_tokens\":true}", g_org_id);
    if (admin_create("/api/admin/clients", json, "id", other, sizeof(other)) != 0) {
        FAIL("could not make a second public client");
    }
    if (authorize(code, sizeof(code)) != 0) FAIL("/authorize did not redirect with a code");
    r = exchange(code, PKCE_VERIFIER);
    if (r.status != 200 || field(&r, "refresh_token", rt, sizeof(rt)) != 0) {
        FAIL("the code exchange answered %d", r.status);
    }
    reply_free(&r);
    r = refresh(rt);
    if (r.status != 200 || field(&r, "refresh_token", rt2, sizeof(rt2)) != 0) {
        FAIL("rotating a refresh token answered %d", r.status);
    }
    reply_free(&r);
    char stolen[512];
    snprintf(stolen, sizeof(stolen), "grant_type=refresh_token&refresh_token=%s&client_id=%s",
             rt, other);
    r = post_form("/token", stolen);
    if (r.status != 400) FAIL("another client's rotated token answered %d", r.status);
    reply_free(&r);
    r = refresh(rt2);
    if (r.status != 200) FAIL("another client's replay of a rotated token ended its grant");
    reply_free(&r);
    printf("✓ another client's replay of a rotated token is refused and ends nothing\n");

    /* 4. Logging out after two rotations: revoking the newest refresh token
          revokes every access token of the grant, the exchange's included */
    char at[3][2048], rt3[256];
    if (authorize(code, sizeof(code)) != 0) FAIL("/authorize did not redirect with a code");
    r = exchange(code, PKCE_VERIFIER);
    if (r.status != 200 || field(&r, "access_token", at[0], sizeof(at[0])) != 0 ||
        field(&r, "refresh_token", rt, sizeof(rt)) != 0) {
        FAIL("the code exchange answered %d", r.status);
    }
    reply_free(&r);
    for (int i = 1; i < 3; i++) {
        r = refresh(rt);
        if (r.status != 200 || field(&r, "access_token", at[i], sizeof(at[i])) != 0 ||
            field(&r, "refresh_token", rt3, sizeof(rt3)) != 0) {
            FAIL("rotation %d answered %d", i, r.status);
        }
        reply_free(&r);
        snprintf(rt, sizeof(rt), "%s", rt3);
    }
    char form[512];
    snprintf(form, sizeof(form), "token=%s&client_id=%s", rt, g_ui_client);
    r = post_form("/revoke", form);
    if (r.status != 200) FAIL("/revoke answered %d", r.status);
    reply_free(&r);
    for (int i = 0; i < 3; i++) {
        if (userinfo_status(at[i]) != 401) FAIL("after logout, access token %d is still live", i);
    }
    printf("✓ revoking the newest refresh token revokes every access token of the grant\n");

    /* 5. An earlier refresh token of a grant revokes the newest too */
    if (authorize(code, sizeof(code)) != 0) FAIL("/authorize did not redirect with a code");
    r = exchange(code, PKCE_VERIFIER);
    if (r.status != 200 || field(&r, "refresh_token", rt, sizeof(rt)) != 0) {
        FAIL("the code exchange answered %d", r.status);
    }
    reply_free(&r);
    r = refresh(rt);
    if (r.status != 200 || field(&r, "refresh_token", rt2, sizeof(rt2)) != 0 ||
        field(&r, "access_token", access, sizeof(access)) != 0) {
        FAIL("rotating a refresh token answered %d", r.status);
    }
    reply_free(&r);
    snprintf(form, sizeof(form), "token=%s&client_id=%s", rt, g_ui_client);
    r = post_form("/revoke", form);
    if (r.status != 200) FAIL("/revoke answered %d", r.status);
    reply_free(&r);
    r = refresh(rt2);
    if (r.status != 400 || userinfo_status(access) != 401) {
        FAIL("revoking a grant's earlier refresh token left its newest live (%d)", r.status);
    }
    reply_free(&r);
    printf("✓ an earlier refresh token of the grant revokes it all\n");

    /* 6. A client that issues no refresh tokens: replaying its code still
          revokes the access token the first exchange issued */
    if (db_execute_direct(db_pool_get_connection(),
                          "UPDATE " TBL_CLIENT " SET issue_refresh_tokens = " BOOL_FALSE " "
                          "WHERE code_name = 'management_ui'") != 0) {
        FAIL("could not turn refresh tokens off");
    }
    if (authorize(code, sizeof(code)) != 0) FAIL("/authorize did not redirect with a code");
    r = exchange(code, PKCE_VERIFIER);
    int ok = r.status == 200 && field(&r, "access_token", access, sizeof(access)) == 0 &&
             !strstr(r.body, "refresh_token");
    reply_free(&r);
    r = exchange(code, PKCE_VERIFIER);
    int replay = r.status;
    reply_free(&r);
    int live = userinfo_status(access);
    if (db_execute_direct(db_pool_get_connection(),
                          "UPDATE " TBL_CLIENT " SET issue_refresh_tokens = " BOOL_TRUE " "
                          "WHERE code_name = 'management_ui'") != 0) {
        FAIL("could not turn refresh tokens back on");
    }
    if (!ok) FAIL("without refresh tokens, the code exchange went wrong");
    if (replay != 400 || live != 401) {
        FAIL("without refresh tokens, a replayed code answered %d and left /userinfo at %d",
             replay, live);
    }
    printf("✓ with no refresh tokens, replaying a code still revokes its access token\n");

    /* 7. A client that needs a user link: unlinked while the code is outstanding,
          the exchange is refused. Linked again, the same code exchanges, so the
          refusal was the link's and it didn't spend the code */
    db_handle_t *db = db_pool_get_connection();
    const char *link =
        "INSERT INTO " TBL_CLIENT_USER " (client_pin, user_account_pin) "
        "SELECT C.pin, A.user_account_pin FROM " TBL_CLIENT " C, " TBL_ORGANIZATION_ADMIN " A "
        "WHERE C.code_name = 'management_ui'";
    const char *unlink =
        "DELETE FROM " TBL_CLIENT_USER " WHERE client_pin = "
        "(SELECT pin FROM " TBL_CLIENT " WHERE code_name = 'management_ui')";
    if (db_execute_direct(db, "UPDATE " TBL_CLIENT " SET is_universal = " BOOL_FALSE " "
                              "WHERE code_name = 'management_ui'") != 0 ||
        db_execute_direct(db, link) != 0) {
        FAIL("could not make the client need a link");
    }
    int authorized = authorize(code, sizeof(code)) == 0;
    db_execute_direct(db, unlink);
    r = exchange(code, PKCE_VERIFIER);
    int unlinked = r.status;
    reply_free(&r);
    db_execute_direct(db, link);
    r = exchange(code, PKCE_VERIFIER);
    int relinked = r.status;
    reply_free(&r);
    if (db_execute_direct(db, unlink) != 0 ||
        db_execute_direct(db, "UPDATE " TBL_CLIENT " SET is_universal = " BOOL_TRUE " "
                              "WHERE code_name = 'management_ui'") != 0) {
        FAIL("could not make the client universal again");
    }
    if (!authorized) FAIL("/authorize refused a linked user");
    if (unlinked != 400 || relinked != 200) {
        FAIL("a code exchanged after its user was unlinked answered %d (linked again, %d)",
             unlinked, relinked);
    }
    printf("✓ a code doesn't exchange once its user is unlinked from the client\n");

    return 0;
}

/* ============================================================================
 * Redirect URIs
 * ============================================================================ */

/* The headers of a user's own click on a link, which a consent link needs */
#define FOLLOWED(site) "Sec-Fetch-Site: " site "\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\n"
#define CLICKED FOLLOWED("same-origin") "Sec-Fetch-User: ?1\r\n"
#define CLICKED_IN_SAFARI FOLLOWED("same-origin")

/* The link on a consent page whose token carries verdict, its &amp; unescaped: 0 or -1 */
static int consent_link(const char *page, const char *verdict, char *out, size_t size) {
    char want[32];
    snprintf(want, sizeof(want), "consent=%s.", verdict);
    for (const char *p = page; (p = strstr(p, "href=\"")) != NULL; p += 6) {
        const char *end = strchr(p + 6, '"');
        if (!end) return -1;
        size_t n = 0;
        for (const char *q = p + 6; q < end && n + 1 < size; ) {
            if (strncmp(q, "&amp;", 5) == 0) { out[n++] = '&'; q += 5; } else { out[n++] = *q++; }
        }
        out[n] = '\0';
        if (strstr(out, want)) return 0;
    }
    return -1;
}

/*
 * A redirect URI never has a fragment, which the code would land inside. Plain
 * http is the client deployer's call, to any host. Adding one the client has
 * already is a success that changes nothing.
 */
static int test_redirect_uris(void) {
    printf("\n=== Redirect URIs ===\n");

    static const struct { const char *uri; int status; } cases[] = {
        { "https://app.example.com/callback", 200 },
        { "http://localhost:3000/callback", 200 },
        { "http://app.example.com/callback", 200 },
        { "HTTPS://app.example.com/upper", 200 },
        { "https://app.example.com/cb#x", 400 },
        { "http://localhost/cb#x", 400 },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char json[256];
        snprintf(json, sizeof(json), "{\"client_id\":\"%s\",\"redirect_uri\":\"%s\"}",
                 g_ui_client, cases[i].uri);
        Reply r = post_json("/api/admin/client-redirect-uris", g_admin_cookie, json);
        int status = r.status;
        reply_free(&r);
        if (status != cases[i].status) {
            FAIL("registering %s answered %d, not %d", cases[i].uri, status, cases[i].status);
        }
    }
    printf("✓ a redirect URI with a fragment is refused\n");

    /* The first one again, with a note: 200 saying nothing changed, and still one
       of it, its note as it was */
    char json[256], target[128];
    snprintf(json, sizeof(json), "{\"client_id\":\"%s\",\"redirect_uri\":\"%s\","
             "\"note\":\"a second note\"}", g_ui_client, cases[0].uri);
    Reply r = post_json("/api/admin/client-redirect-uris", g_admin_cookie, json);
    int status = r.status;
    int said = status == 200 && strstr(r.body, "already registered") != NULL;
    reply_free(&r);
    snprintf(target, sizeof(target), "/api/admin/client-redirect-uris?client_id=%s&limit=100",
             g_ui_client);
    r = request("GET", target, g_admin_cookie, NULL, NULL, NULL);
    const char *first = r.status == 200 ? strstr(r.body, cases[0].uri) : NULL;
    int kept = first && !strstr(first + 1, cases[0].uri) && !strstr(r.body, "a second note");
    reply_free(&r);
    if (!said || !kept) {
        FAIL("adding a redirect URI the client has answered %d%s", status,
             said ? ", and changed what's stored" : ", not 200 saying nothing changed");
    }
    printf("✓ adding a redirect URI the client has answers 200, and changes nothing\n");

    /* A loopback redirect URI matches on any port, since a native client picks its port
       when it runs, and the code exchanges with the port it went to. Nothing else about
       the URI may differ, and no other URI gets the leniency. http://localhost:3000/callback
       is registered above. Any program on the computer could listen on a port the client
       didn't register exactly, so this public client's user is asked first, on a page that
       names the client. A URI registered without a port registers none, so even its exact
       match, port 80, is asked. A URI registered with its port is asked nothing there.

       Registering stays exact: the same URI without its port is another URI, stored, and
       not taken for the one with it */
    snprintf(json, sizeof(json), "{\"client_id\":\"%s\",\"redirect_uri\":\"http://localhost/callback\"}",
             g_ui_client);
    r = post_json("/api/admin/client-redirect-uris", g_admin_cookie, json);
    status = r.status;
    said = strstr(r.body, "already registered") != NULL;
    reply_free(&r);
    r = request("GET", target, g_admin_cookie, NULL, NULL, NULL);
    int stored = r.status == 200 && strstr(r.body, "\"http://localhost/callback\"") != NULL;
    reply_free(&r);
    if (status != 200 || said || !stored) {
        FAIL("registering http://localhost/callback beside its :3000 answered %d%s", status,
             said ? ", taking it for the one already registered" : stored ? "" : ", storing nothing");
    }

    /* Port 80 on this computer is asked in any spelling a browser reads so, though only
       the three plain spellings get the any-port match. A named port, :80 included, and
       another host are asked nothing */
    static const char *const spelled[] = {
        "http://LOCALHOST/cb2", "http://app.localhost/cb3", "http://127.1/cb4",
        "http://[0:0:0:0:0:0:0:1]/cb5", "http://localhost./cb6", "http://0x7f000001/cb7",
        "http://127.1:80/cb8", "http://app.example/cb9", "http:///localhost/cb10",
    };
    for (size_t i = 0; i < sizeof(spelled) / sizeof(spelled[0]); i++) {
        snprintf(json, sizeof(json), "{\"client_id\":\"%s\",\"redirect_uri\":\"%s\"}",
                 g_ui_client, spelled[i]);
        r = post_json("/api/admin/client-redirect-uris", g_admin_cookie, json);
        status = r.status;
        reply_free(&r);
        if (status != 200) FAIL("registering %s answered %d", spelled[i], status);
    }

    static const struct { const char *presented; int status; } loopback[] = {
        { "http%3A%2F%2Flocalhost%3A54321%2Fcallback", 200 },  /* another port: asked */
        { "http%3A%2F%2Flocalhost%2Fcallback", 200 },          /* registered with no port: asked */
        { "http%3A%2F%2Flocalhost%3A3000%2Fcallback", 302 },   /* registered with this port */
        { "http%3A%2F%2FLOCALHOST%2Fcb2", 200 },               /* port 80 here, spelled so: asked */
        { "http%3A%2F%2Fapp.localhost%2Fcb3", 200 },
        { "http%3A%2F%2F127.1%2Fcb4", 200 },
        { "http%3A%2F%2F%5B0%3A0%3A0%3A0%3A0%3A0%3A0%3A1%5D%2Fcb5", 200 },
        { "http%3A%2F%2Flocalhost.%2Fcb6", 200 },
        { "http%3A%2F%2F0x7f000001%2Fcb7", 200 },
        { "http%3A%2F%2F127.1%3A80%2Fcb8", 302 },              /* its port named */
        { "http%3A%2F%2Fapp.example%2Fcb9", 302 },             /* not this computer */
        { "http%3A%2F%2F%2Flocalhost%2Fcb10", 200 },           /* a slash a browser skips */
        { "http%3A%2F%2Flocalhost%3A54321%2Fcallback%2F", 400 },
        { "http%3A%2F%2F127.0.0.1%3A54321%2Fcallback", 400 },
        { "http%3A%2F%2Flocalhost.evil.example%3A3000%2Fcallback", 400 },
        { "https%3A%2F%2Fapp.example.com%3A8443%2Fcallback", 400 },
    };
    static char page[16384];
    page[0] = '\0';
    for (size_t i = 0; i < sizeof(loopback) / sizeof(loopback[0]); i++) {
        char authorize_target[512];
        snprintf(authorize_target, sizeof(authorize_target),
                 "/authorize?response_type=code&client_id=%s&redirect_uri=%s&state=st8"
                 "&scope=press%%20Allow&code_challenge=%s&code_challenge_method=S256",
                 g_ui_client, loopback[i].presented, PKCE_CHALLENGE);
        r = request("GET", authorize_target, g_admin_cookie, NULL, NULL, NULL);
        status = r.status;
        char presented[256];
        str_url_decode(presented, sizeof(presented), loopback[i].presented);
        int to_it = r.location && strncmp(r.location, presented, strlen(presented)) == 0 &&
                    r.location[strlen(presented)] == '?';
        if (i == 0 && r.body) snprintf(page, sizeof(page), "%s", r.body);
        reply_free(&r);
        if (status != loopback[i].status || (status == 302 && !to_it)) {
            FAIL("/authorize with %s answered %d, not %d%s", presented, status,
                 loopback[i].status, status == 302 && !to_it ? ", or redirected elsewhere" : "");
        }
    }

    /* The page names the client and warns. Deny answers access_denied at the port, and
       Allow sends a code there, which exchanges with it */
    const char *port_uri = "http://localhost:54321/callback";
    size_t port_len = strlen(port_uri);
    char allow[4096], deny[4096], code[2048] = "";
    /* The client and the account, and the scopes each on a line of its own: any program can
       write this link, and its words mustn't read as the page's */
    int named = strstr(page, "<h1>Management UI</h1>") && strstr(page, "<strong>admin</strong>") &&
                strstr(page, "<li><code>press</code></li><li><code>Allow</code></li>");
    int warned = strstr(page, "a program on this computer") != NULL;
    int armed = strstr(page, "<script src=\"/js/consent-arm.js\"></script>") &&
                strstr(page, "class=\"consent-actions\"");
    if (!named || !warned || !armed || consent_link(page, "allow", allow, sizeof(allow)) != 0 ||
        consent_link(page, "deny", deny, sizeof(deny)) != 0) {
        FAIL("the page for a loopback port the client didn't register: named %d, warned %d, "
             "links wait %d: %s", named, warned, armed,
             strstr(page, "<body>") ? strstr(page, "<body>") : page);
    }
    r = request("GET", deny, g_admin_cookie, CLICKED, NULL, NULL);
    int denied = r.status == 302 && r.location && strncmp(r.location, port_uri, port_len) == 0 &&
                 r.location[port_len] == '?' && strstr(r.location, "error=access_denied") != NULL;
    reply_free(&r);
    if (!denied) FAIL("Deny on a loopback port didn't answer access_denied there");
    r = request("GET", allow, g_admin_cookie, CLICKED, NULL, NULL);
    if (r.status == 302 && r.location && strncmp(r.location, port_uri, port_len) == 0 &&
        r.location[port_len] == '?') {
        char *c = http_query_get_param(r.location + port_len + 1, "code");
        if (c) snprintf(code, sizeof(code), "%s", c);
        free(c);
    }
    status = r.status;
    reply_free(&r);
    if (!code[0]) FAIL("Allow on a loopback port answered %d, with no code there", status);
    char form[4096];
    snprintf(form, sizeof(form), "grant_type=authorization_code&code=%s&redirect_uri=%s"
             "&client_id=%s&code_verifier=%s", code, loopback[0].presented, g_ui_client,
             PKCE_VERIFIER);
    r = post_form("/token", form);
    status = r.status;
    reply_free(&r);
    if (status != 200) FAIL("the code sent to a loopback port exchanged with %d", status);
    printf("✓ a loopback redirect URI matches on any port, and nothing else gets the leniency\n");
    printf("✓ a port the public client didn't register exactly asks the user first; Allow and Deny answer there\n");

    return 0;
}

/* ============================================================================
 * The issuer
 * ============================================================================ */

/* The decoded iss of an authorization response's Location, or NULL; the caller frees it */
static char *location_iss(const char *location) {
    const char *q = location ? strchr(location, '?') : NULL;
    char *raw = q ? http_query_get_param(q + 1, "iss") : NULL;
    char *iss = raw ? malloc(strlen(raw) + 1) : NULL;
    if (iss && str_url_decode(iss, strlen(raw) + 1, raw) < 0) {
        free(iss);
        iss = NULL;
    }
    free(raw);
    return iss;
}

/*
 * Access tokens name the server's public address as their issuer, and resource
 * servers pin it: https:// and server_host behind the proxy, with no port. The
 * metadata names the same issuer, and since it promises iss, every authorization
 * response carries it, an error's too: a client that sees the promise refuses a
 * response without it (RFC 9207 Section 2.4).
 */
static int test_issuer(void) {
    printf("\n=== The issuer ===\n");

    /* 1. A token names the address the server was configured with */
    char code[2048], access[2048];
    if (authorize(code, sizeof(code)) != 0) FAIL("/authorize did not redirect with a code");
    Reply r = exchange(code, PKCE_VERIFIER);
    int issued = r.status == 200 && field(&r, "access_token", access, sizeof(access)) == 0;
    reply_free(&r);
    if (!issued) FAIL("the code exchange failed");
    char *payload = token_payload(access);
    char *iss = payload ? json_get_string(payload, "iss") : NULL;
    int same = iss && strcmp(iss, g_config->public_base_url) == 0;
    if (!same) {
        printf("✗ a token names '%s' as its issuer, not '%s'\n",
               iss ? iss : "(none)", g_config->public_base_url);
    }
    free(iss);
    free(payload);
    if (!same) return 1;

    /* 2. Named, it's https:// and the name, as the proxy in front serves it */
    const char *host_env = g_config->server_host_env ? g_config->server_host_env
                                                     : "AUTH_SERVER_HOST";
    setenv(host_env, "auth.example.com", 1);
    config_t *named = config_load("auth.conf");
    unsetenv(host_env);
    int ok = named && strcmp(named->public_base_url, "https://auth.example.com") == 0;
    config_free(named);
    if (!ok) FAIL("a server named auth.example.com doesn't call itself https://auth.example.com");

    printf("✓ access tokens name the server's public address as their issuer\n");

    /* 3. The metadata names it, with what an MCP client won't go on without */
    r = request("GET", "/.well-known/oauth-authorization-server", NULL, NULL, NULL, NULL);
    char *named_iss = r.status == 200 ? json_get_string(r.body, "issuer") : NULL;
    char methods[4][32];
    int s256 = string_array(r.body, "code_challenge_methods_supported", methods, 4) == 1 &&
               strcmp(methods[0], "S256") == 0;
    int promised = strstr(r.body, "\"authorization_response_iss_parameter_supported\":true") != NULL;
    int status = r.status;
    reply_free(&r);
    same = named_iss && strcmp(named_iss, g_config->public_base_url) == 0;
    free(named_iss);
    if (!same || !s256 || !promised) {
        FAIL("the metadata answered %d%s%s%s", status, same ? "" : ", naming another issuer",
             s256 ? "" : ", without S256", promised ? "" : ", not promising iss");
    }

    /* 4. Each response to the redirect URI carries it: a code, and an error (no PKCE) */
    r = authorize_with(PKCE_CHALLENGE);
    char *code_iss = r.status == 302 ? location_iss(r.location) : NULL;
    reply_free(&r);
    r = authorize_with("");
    int refused = r.status == 302 && r.location && strstr(r.location, "error=invalid_request");
    char *error_iss = refused ? location_iss(r.location) : NULL;
    reply_free(&r);
    int code_same = code_iss && strcmp(code_iss, g_config->public_base_url) == 0;
    int error_same = error_iss && strcmp(error_iss, g_config->public_base_url) == 0;
    free(code_iss);
    free(error_iss);
    if (!code_same || !error_same) {
        FAIL("a code's redirect %s the issuer, and an error's %s it",
             code_same ? "names" : "doesn't name", error_same ? "names" : "doesn't name");
    }

    printf("✓ the metadata names the same issuer, and every authorization response carries it\n");
    return 0;
}

/* ============================================================================
 * Client credentials, introspection, revocation, and the TTL cap
 * ============================================================================ */

/* POST a JSON body as the admin and return a string field of the reply */
static int admin_create(const char *path, const char *json, const char *key,
                        char *out, size_t size) {
    Reply r = post_json(path, g_admin_cookie, json);
    int ok = r.status == 200 && field(&r, key, out, size) == 0;
    if (!ok) printf("  %s answered %d: %s\n", path, r.status, r.body);
    reply_free(&r);
    return ok ? 0 : -1;
}

/* A table the server can't find, and its return: a failed read, where a test
   needs one. One at a time. The query fails at its step, or on SQLite at its prepare
   if the connection hasn't run it before. legacy_alter_table: SQLite otherwise checks
   the rename against every view and trigger, and renaming a table some of them name
   fails. */
#ifdef DB_BACKEND_POSTGRESQL
#define HIDE_TABLE(schema, table) "ALTER TABLE " schema table " RENAME TO zz_hidden"
#define SHOW_TABLE(schema, table) "ALTER TABLE " schema "zz_hidden RENAME TO " table
#else
#define HIDE_TABLE(schema, table) \
    "PRAGMA legacy_alter_table = ON; ALTER TABLE " schema table " RENAME TO zz_hidden"
#define SHOW_TABLE(schema, table) "ALTER TABLE " schema "zz_hidden RENAME TO " table
#endif

/* 1 active, 0 inactive, -1 no answer about the token */
static int introspect_active(const char *token, const char *rs, const char *key,
                             const char *secret) {
    char form[4096];
    snprintf(form, sizeof(form),
             "token=%s&resource_server_id=%s&resource_server_key_id=%s&resource_server_secret=%s",
             token, rs, key, secret);
    Reply r = post_form("/introspect", form);
    int active = r.status == 200 ? (strstr(r.body, "\"active\":true") != NULL) : -1;
    reply_free(&r);
    return active;
}

/* The status of a token-endpoint form, the reply's body in body */
static int token_form(const char *path, const char *form, char *body, size_t size) {
    Reply r = request("POST", path, NULL, NULL, "application/x-www-form-urlencoded", form);
    int status = r.status;
    if (body) snprintf(body, size, "%s", r.body ? r.body : "");
    reply_free(&r);
    return status;
}

/* "Authorization: Basic ..." for these bytes, in standard base64 with padding */
static void basic_header_bytes(const char *plain, size_t len, char *out, size_t size) {
    char b64[768];
    size_t n = crypto_base64url_encode((const unsigned char *)plain, len, b64, sizeof(b64) - 4);
    for (size_t i = 0; i < n; i++) {
        if (b64[i] == '-') b64[i] = '+';
        else if (b64[i] == '_') b64[i] = '/';
    }
    while (n % 4) b64[n++] = '=';
    b64[n] = '\0';
    snprintf(out, size, "Authorization: Basic %s\r\n", b64);
}

/* The header for an ID and a secret, as an off-the-shelf OAuth library sends it (each
   part is URL-encoded first; these need none but what the caller does) */
static void basic_header(const char *id, const char *secret, char *out, size_t size) {
    char plain[512];
    int len = snprintf(plain, sizeof(plain), "%s:%s", id, secret);
    basic_header_bytes(plain, (size_t)len, out, size);
}

/*
 * A confidential client authenticates with its key and gets a token for the
 * resource server it's linked to. Introspection answers only that server, a
 * revoked token is inactive, and the server's access-token TTL cap applies even
 * to a client stored above it.
 */
static int test_client_credentials(void) {
    printf("\n=== Client credentials, introspection, revocation ===\n");

    char json[512], rs_a[33], rs_b[33], svc[33];
    char ck[33], cs[128], ka[33], sa[128], kb[33], sb[128];

    snprintf(json, sizeof(json), "{\"organization_id\":\"%s\",\"code_name\":\"rs_a\","
             "\"display_name\":\"RS A\",\"address\":\"https://a.example\"}", g_org_id);
    if (admin_create("/api/admin/resource-servers", json, "id", rs_a, sizeof(rs_a)) != 0) return 1;
    snprintf(json, sizeof(json), "{\"organization_id\":\"%s\",\"code_name\":\"rs_b\","
             "\"display_name\":\"RS B\",\"address\":\"https://b.example\"}", g_org_id);
    if (admin_create("/api/admin/resource-servers", json, "id", rs_b, sizeof(rs_b)) != 0) return 1;
    snprintf(json, sizeof(json), "{\"organization_id\":\"%s\",\"code_name\":\"svc\","
             "\"display_name\":\"Service\",\"client_type\":\"confidential\","
             "\"grant_type\":\"client_credentials\",\"access_token_ttl_seconds\":600}", g_org_id);
    if (admin_create("/api/admin/clients", json, "id", svc, sizeof(svc)) != 0) return 1;

    snprintf(json, sizeof(json), "{\"client_id\":\"%s\",\"resource_server_id\":\"%s\"}", svc, rs_a);
    Reply r = post_json("/api/admin/client-resource-servers", g_admin_cookie, json);
    if (r.status != 200) FAIL("linking the client to RS A answered %d", r.status);
    reply_free(&r);

    snprintf(json, sizeof(json), "{\"client_id\":\"%s\"}", svc);
    r = post_json("/api/admin/client-keys", g_admin_cookie, json);
    if (field(&r, "key_id", ck, sizeof(ck)) != 0 || field(&r, "secret", cs, sizeof(cs)) != 0) {
        FAIL("client key create answered %d", r.status);
    }
    reply_free(&r);
    /* Listed, it says when it was made in the API's one form, on either database */
    char keys[128];
    snprintf(keys, sizeof(keys), "/api/admin/client-keys?client_id=%s", svc);
    r = request("GET", keys, g_admin_cookie, NULL, NULL, NULL);
    const char *made = strstr(r.body, "\"generated_at\":\"");
    int formed = r.status == 200 && made && api_timestamp(made + strlen("\"generated_at\":\""));
    reply_free(&r);
    if (!formed) FAIL("a listed client key's generated_at isn't YYYY-MM-DD HH:MM:SS");
    snprintf(json, sizeof(json), "{\"resource_server_id\":\"%s\"}", rs_a);
    r = post_json("/api/admin/resource-server-keys", g_admin_cookie, json);
    if (field(&r, "key_id", ka, sizeof(ka)) != 0 || field(&r, "secret", sa, sizeof(sa)) != 0) {
        FAIL("RS A key create answered %d", r.status);
    }
    reply_free(&r);
    snprintf(json, sizeof(json), "{\"resource_server_id\":\"%s\"}", rs_b);
    r = post_json("/api/admin/resource-server-keys", g_admin_cookie, json);
    if (field(&r, "key_id", kb, sizeof(kb)) != 0 || field(&r, "secret", sb, sizeof(sb)) != 0) {
        FAIL("RS B key create answered %d", r.status);
    }
    reply_free(&r);

    /* 1. A token for RS A; introspection answers RS A and no one else */
    char form[4096], token[2048];
    snprintf(form, sizeof(form), "grant_type=client_credentials&client_id=%s&client_key_id=%s"
             "&client_secret=%s", svc, ck, cs);
    r = post_form("/token", form);
    if (r.status != 200 || field(&r, "access_token", token, sizeof(token)) != 0) {
        FAIL("client_credentials answered %d: %s", r.status, r.body);
    }
    reply_free(&r);
    if (introspect_active(token, rs_a, ka, sa) != 1) FAIL("RS A sees its own token inactive");
    if (introspect_active(token, rs_b, kb, sb) != 0) FAIL("RS B can see RS A's token");
    printf("✓ a client_credentials token introspects active for its server only\n");

    /* 1a. Its client signs nobody in: /authorize says so, with no code /token would refuse */
    snprintf(json, sizeof(json), "{\"client_id\":\"%s\",\"redirect_uri\":"
             "\"https://svc.example/cb\"}", svc);
    r = post_json("/api/admin/client-redirect-uris", g_admin_cookie, json);
    int uri = r.status;
    reply_free(&r);
    snprintf(json, sizeof(json), "/authorize?response_type=code&client_id=%s"
             "&redirect_uri=https%%3A%%2F%%2Fsvc.example%%2Fcb"
             "&code_challenge=" PKCE_CHALLENGE "&code_challenge_method=S256", svc);
    r = request("GET", json, g_admin_cookie, NULL, NULL, NULL);
    int told = r.status == 302 && r.location &&
               strstr(r.location, "https://svc.example/cb?error=unauthorized_client") == r.location;
    if (uri != 200 || !told) {
        FAIL("/authorize for a client_credentials client answered %d, to '%s'", r.status,
             r.location ? r.location : "");
    }
    reply_free(&r);
    printf("✓ a client_credentials client is refused at /authorize, not given a code\n");

    /* 1a. Credentials that don't authenticate get a 401 (RFC 7662 section 2.3), not
           "active": false, which would make a resource server with a broken key turn
           every user away with nothing pointing at the key */
    snprintf(form, sizeof(form), "token=%s&resource_server_id=%s&resource_server_key_id=%s"
             "&resource_server_secret=not-the-secret", token, rs_a, ka);
    r = post_form("/introspect", form);
    int refused = r.status == 401 && strstr(r.body, "\"invalid_client\"") != NULL;
    if (!refused) FAIL("a wrong resource server secret at /introspect answered %d: %s", r.status, r.body);
    reply_free(&r);
    printf("✓ a resource server whose credentials don't authenticate gets 401 at /introspect\n");
    if (introspect_active("", rs_a, ka, sa) != 0) FAIL("an empty token wasn't answered as inactive");

    /* 1b. The standard methods, as off-the-shelf libraries send them. A generated secret
           begins with its key's ID, so client_secret_post needs no client_key_id, and
           client_secret_basic sends only the ID and the secret, each URL-decoded first.
           One method per request, and a wrong secret is invalid_client. The metadata
           says so. */
    if (strncmp(cs, ck, 32) != 0 || cs[32] != '.') FAIL("a generated secret doesn't begin with its key ID");
    char header[1024], encoded[256];
    snprintf(form, sizeof(form), "grant_type=client_credentials&client_id=%s&client_secret=%s", svc, cs);
    int post = token_form("/token", form, NULL, 0);
    basic_header(svc, cs, header, sizeof(header));
    r = request("POST", "/token", NULL, header, "application/x-www-form-urlencoded", "grant_type=client_credentials");
    int basic = r.status;
    reply_free(&r);
    snprintf(encoded, sizeof(encoded), "%.32s%%2E%s", cs, cs + 33);
    basic_header(svc, encoded, header, sizeof(header));
    r = request("POST", "/token", NULL, header, "application/x-www-form-urlencoded", "grant_type=client_credentials");
    int basic_decoded = r.status;
    reply_free(&r);
    basic_header(svc, cs, header, sizeof(header));
    snprintf(form, sizeof(form), "grant_type=client_credentials&client_secret=%s", cs);
    r = request("POST", "/token", NULL, header, "application/x-www-form-urlencoded", form);
    int two_methods = r.status;
    reply_free(&r);
    snprintf(encoded, sizeof(encoded), "%.33swrong", cs);
    basic_header(svc, encoded, header, sizeof(header));
    r = request("POST", "/token", NULL, header, "application/x-www-form-urlencoded", "grant_type=client_credentials");
    int wrong = r.status, wrong_client = r.body && strstr(r.body, "invalid_client") != NULL;
    int challenged = r.challenge && strncmp(r.challenge, "Basic realm=", 12) == 0;
    reply_free(&r);
    /* The same secret in the form: 401 without the challenge, which on a page of this
       origin's would have the browser ask its user to sign in */
    snprintf(form, sizeof(form), "grant_type=client_credentials&client_id=%s&client_secret=%s",
             svc, encoded);
    r = post_form("/token", form);
    challenged = challenged && r.status == 401 && !r.challenge;
    reply_free(&r);
    /* A client the server doesn't know: 401 and the challenge too, by Basic */
    basic_header("00000000000000000000000000000000", "x", header, sizeof(header));
    r = request("POST", "/token", NULL, header, "application/x-www-form-urlencoded",
                "grant_type=refresh_token&refresh_token=x");
    int unknown = r.status;
    challenged = challenged && r.challenge && strncmp(r.challenge, "Basic realm=", 12) == 0;
    reply_free(&r);
    r = request("GET", "/.well-known/oauth-authorization-server", NULL, NULL, NULL, NULL);
    int listed = r.body && strstr(r.body, "\"client_secret_basic\",\"client_secret_post\"]") &&
                 strstr(r.body, "\"refresh_token\",\"client_credentials\"]");
    reply_free(&r);
    if (post != 200 || basic != 200 || basic_decoded != 200 || two_methods != 400 ||
        wrong != 401 || !wrong_client || unknown != 401 || !challenged || !listed) {
        FAIL("client_secret_post answered %d, client_secret_basic %d, with its parts URL-encoded "
             "%d, both at once %d, a wrong secret %d, an unknown client %d (challenged: %d), and "
             "the metadata lists them: %d", post, basic, basic_decoded, two_methods, wrong,
             unknown, challenged, listed);
    }
    printf("✓ client_secret_basic and client_secret_post work with a generated secret alone, "
           "and a refusal carries the challenge\n");

    /* Basic credentials that don't decode are malformed: %00 in the ID or in the secret,
       or a NUL byte among the decoded bytes, which mustn't leave a prefix of what was sent
       to name a client by */
    static const char *const undecodable[] = {
        "an encoded NUL in the ID", "an encoded NUL in the secret", "a NUL byte after the ID"
    };
    char plain[256];
    int plain_len = snprintf(plain, sizeof(plain), "%s?x:%s", svc, cs);
    plain[strlen(svc)] = '\0';
    for (int i = 0; i < 3; i++) {
        if (i == 0) {
            snprintf(encoded, sizeof(encoded), "%s%%00", svc);
            basic_header(encoded, cs, header, sizeof(header));
        } else if (i == 1) {
            snprintf(encoded, sizeof(encoded), "%.33s%%00%s", cs, cs + 33);
            basic_header(svc, encoded, header, sizeof(header));
        } else {
            basic_header_bytes(plain, (size_t)plain_len, header, sizeof(header));
        }
        r = request("POST", "/token", NULL, header, "application/x-www-form-urlencoded",
                    "grant_type=client_credentials");
        int status = r.status, malformed = r.body && strstr(r.body, "Malformed Basic credentials");
        reply_free(&r);
        if (status != 401 || !malformed) FAIL("Basic credentials with %s answered %d", undecodable[i], status);
    }
    printf("✓ Basic credentials that don't decode, or hold a NUL byte, are malformed\n");

    /* A check that fails says nothing about the token: no answer, not "inactive" */
    db_handle_t *conn = db_pool_get_connection();
    if (db_execute_direct(conn, HIDE_TABLE(SESSION_, "access_token")) != 0) {
        FAIL("could not hide the access tokens");
    }
    int seen = introspect_active(token, rs_a, ka, sa);
    if (db_execute_direct(conn, SHOW_TABLE(SESSION_, "access_token")) != 0) {
        FAIL("could not show the access tokens");
    }
    if (seen != -1) FAIL("a live token, the check failing, introspected as %d", seen);
    if (introspect_active(token, rs_a, ka, sa) != 1) {
        FAIL("the same token, once the database worked, isn't active");
    }
    printf("✓ an introspection the database fails gives no answer about the token\n");

    /* 2. Revoked by its client: inactive */
    snprintf(form, sizeof(form), "token=%s&client_id=%s&client_key_id=%s&client_secret=%s",
             token, svc, ck, cs);
    r = post_form("/revoke", form);
    if (r.status != 200) FAIL("/revoke answered %d", r.status);
    reply_free(&r);
    if (introspect_active(token, rs_a, ka, sa) != 0) FAIL("a revoked token still introspects active");
    printf("✓ a revoked token introspects inactive\n");

    /* 3. A client stored above the TTL cap gets tokens at the cap: in expires_in,
          and in the exp that a resource server verifying the JWT itself trusts */
    int cap = g_config->max_access_token_ttl_seconds;
    char sql[256];
    snprintf(sql, sizeof(sql), "UPDATE " TBL_CLIENT " SET access_token_ttl_seconds = %d "
             "WHERE id = " ID_FROM_HEX("%s"), cap + 3600, svc);
    if (db_execute_direct(db_pool_get_connection(), sql) != 0) FAIL("could not raise the TTL");
    snprintf(form, sizeof(form), "grant_type=client_credentials&client_id=%s&client_key_id=%s"
             "&client_secret=%s", svc, ck, cs);
    r = post_form("/token", form);
    int expires_in = 0, exp = 0, iat = 0;
    if (r.status != 200 || json_get_int(r.body, "expires_in", &expires_in) != 0 ||
        field(&r, "access_token", token, sizeof(token)) != 0) {
        FAIL("client_credentials over the cap answered %d", r.status);
    }
    reply_free(&r);
    char *payload = token_payload(token);
    int decoded = payload && json_get_int(payload, "exp", &exp) == 0 &&
                  json_get_int(payload, "iat", &iat) == 0;
    free(payload);
    if (!decoded || expires_in != cap || exp - iat != cap) {
        FAIL("a client stored over the cap got expires_in %d and exp - iat %d, not %d",
             expires_in, exp - iat, cap);
    }

    snprintf(json, sizeof(json), "{\"organization_id\":\"%s\",\"code_name\":\"too_long\","
             "\"display_name\":\"Too long\",\"client_type\":\"confidential\","
             "\"grant_type\":\"client_credentials\",\"access_token_ttl_seconds\":%d}",
             g_org_id, cap + 1);
    r = post_json("/api/admin/clients", g_admin_cookie, json);
    if (r.status != 400) FAIL("creating a client over the TTL cap answered %d", r.status);
    reply_free(&r);
    printf("✓ the TTL cap holds at issuance and at client create\n");

    /* 4. A key for a public client: refused, and no secret in the answer */
    char pub[33];
    snprintf(json, sizeof(json), "{\"organization_id\":\"%s\",\"code_name\":\"pub\","
             "\"display_name\":\"Public\",\"client_type\":\"public\","
             "\"grant_type\":\"authorization_code\",\"access_token_ttl_seconds\":600}", g_org_id);
    if (admin_create("/api/admin/clients", json, "id", pub, sizeof(pub)) != 0) return 1;
    snprintf(json, sizeof(json), "{\"client_id\":\"%s\"}", pub);
    r = post_json("/api/admin/client-keys", g_admin_cookie, json);
    if (r.status != 409 || strstr(r.body, "secret\":")) {
        FAIL("a key for a public client answered %d: %s", r.status, r.body);
    }
    reply_free(&r);
    r = request("DELETE", "/api/admin/client-keys?id=99999999999999999999999999999999",
                g_admin_cookie, NULL, NULL, NULL);
    if (r.status != 404) FAIL("revoking an unknown key answered %d", r.status);
    reply_free(&r);
    printf("✓ writes that match nothing answer 409/404, with no secret\n");

    return 0;
}

/*
 * A field sent as another kind of value ("3600" in quotes, 12345 for a name) is
 * refused, naming the field: a client's on create and on update, and the admin
 * listener's alike. Taken as left out, it would give the client no key-age
 * limit, or no MFA, or keep its old name, and answer 200 for whatever else the
 * body changed. A flag sent as null counts as left out: read as false, an update
 * that doesn't mean to touch MFA would switch it off.
 */
static int test_field_kinds(void) {
    printf("\n=== A field of the wrong kind ===\n");

    /* 1. Create: refused, and nothing made, so the code name is still free */
    const char *sent[2][2] = {
        { "secret_rotation_seconds", "\"3600\"" },
        { "require_mfa", "\"true\"" },
    };
    char json[512], id[33];
    for (size_t i = 0; i < 2; i++) {
        snprintf(json, sizeof(json), "{\"organization_id\":\"%s\",\"code_name\":\"kinds\","
                 "\"display_name\":\"Kinds\",\"client_type\":\"confidential\","
                 "\"grant_type\":\"authorization_code\",\"access_token_ttl_seconds\":600,"
                 "\"%s\":%s}", g_org_id, sent[i][0], sent[i][1]);
        Reply r = post_json("/api/admin/clients", g_admin_cookie, json);
        int refused = r.status == 400 && strstr(r.body, sent[i][0]);
        if (!refused) FAIL("creating a client with %s %s answered %d: %s",
                           sent[i][0], sent[i][1], r.status, r.body);
        reply_free(&r);
    }
    snprintf(json, sizeof(json), "{\"organization_id\":\"%s\",\"code_name\":\"kinds\","
             "\"display_name\":\"Kinds\",\"client_type\":\"confidential\","
             "\"grant_type\":\"authorization_code\",\"access_token_ttl_seconds\":600,"
             "\"secret_rotation_seconds\":3600,\"require_mfa\":true}", g_org_id);
    if (admin_create("/api/admin/clients", json, "id", id, sizeof(id)) != 0) return 1;

    /* 2. Update: refused beside a good field, and nothing changes */
    char target[128], name[64];
    snprintf(target, sizeof(target), "/api/admin/clients?id=%s", id);
    Reply r = request("PUT", target, g_admin_cookie, NULL, "application/json",
                      "{\"display_name\":\"Renamed\",\"secret_rotation_seconds\":\"60\"}");
    int refused = r.status == 400 && strstr(r.body, "secret_rotation_seconds");
    if (!refused) FAIL("an update with a key age in quotes answered %d: %s", r.status, r.body);
    reply_free(&r);
    r = request("GET", target, g_admin_cookie, NULL, NULL, NULL);
    int age = 0;
    int kept = r.status == 200 && json_get_int(r.body, "secret_rotation_seconds", &age) == 0 &&
               age == 3600 && field(&r, "display_name", name, sizeof(name)) == 0 &&
               strcmp(name, "Kinds") == 0;
    reply_free(&r);
    if (!kept) FAIL("a refused update changed the client (key age %d)", age);

    /* 3. A flag sent as null beside a good field: the flag is left as it is */
    r = request("PUT", target, g_admin_cookie, NULL, "application/json",
                "{\"display_name\":\"Renamed\",\"require_mfa\":null}");
    int applied = r.status == 200;
    reply_free(&r);
    if (!applied) FAIL("an update with require_mfa null beside a display name was refused");
    r = request("GET", target, g_admin_cookie, NULL, NULL, NULL);
    int mfa = 0;
    int left = r.status == 200 && json_get_bool(r.body, "require_mfa", &mfa) == 0 && mfa == 1 &&
               field(&r, "display_name", name, sizeof(name)) == 0 && strcmp(name, "Renamed") == 0;
    reply_free(&r);
    if (!left) FAIL("require_mfa null turned MFA off, or the display name wasn't applied");

    /* 4. Text of another kind beside a good field: refused, and nothing changes */
    r = request("PUT", target, g_admin_cookie, NULL, "application/json",
                "{\"display_name\":12345,\"require_mfa\":false}");
    refused = r.status == 400 && strstr(r.body, "display_name");
    reply_free(&r);
    if (!refused) FAIL("an update with display_name 12345 wasn't refused naming it");
    r = request("GET", target, g_admin_cookie, NULL, NULL, NULL);
    mfa = 0;
    kept = r.status == 200 && json_get_bool(r.body, "require_mfa", &mfa) == 0 && mfa == 1 &&
           field(&r, "display_name", name, sizeof(name)) == 0 && strcmp(name, "Renamed") == 0;
    reply_free(&r);
    if (!kept) FAIL("a refused update with display_name 12345 changed the client");

    /* 4b. The primary address: null clears it, and a value of another kind, which would
           otherwise count as null, doesn't */
    if (db_execute_direct(db_pool_get_connection(),
            "INSERT INTO " TBL_USER_EMAIL " (user_account_pin, email_address, email_hash, is_primary) "
            "SELECT MIN(pin), 'x', 'kinds', " BOOL_TRUE " FROM " TBL_USER_ACCOUNT) != 0) {
        FAIL("could not give the admin a primary address");
    }
    int answers[2];
    char primaries[2][8];
    for (int i = 0; i < 2; i++) {
        r = post_json("/api/user/emails/set-primary", g_admin_cookie,
                      i ? "{\"email\":null}" : "{\"email\":5}");
        answers[i] = r.status;
        reply_free(&r);
        if (query_text("SELECT COUNT(*) FROM " TBL_USER_EMAIL " WHERE email_hash = 'kinds' "
                       "AND is_primary = " BOOL_TRUE, primaries[i], sizeof(primaries[i])) != 0) {
            FAIL("could not count the primary addresses");
        }
    }
    if (db_execute_direct(db_pool_get_connection(),
            "DELETE FROM " TBL_USER_EMAIL " WHERE email_hash = 'kinds'") != 0) {
        FAIL("could not take the address away");
    }
    if (answers[0] != 400 || strcmp(primaries[0], "1") != 0 ||
        answers[1] != 200 || strcmp(primaries[1], "0") != 0) {
        FAIL("setting the primary address to 5 answered %d, leaving %s; to null, %d, leaving %s",
             answers[0], primaries[0], answers[1], primaries[1]);
    }

    /* 5. The admin listener's bodies too: an organization key's secret as a number,
          which a generated secret would otherwise stand in for */
    r = admin_port("POST", "/api/admin/organization-keys", NULL,
                   "{\"organization_code_name\":\"system\",\"secret\":12345678}");
    refused = r.status == 400 && strstr(r.body, "secret must be text");
    reply_free(&r);
    if (!refused) FAIL("an organization key with a numeric secret wasn't refused naming it");

    printf("✓ a field of the wrong kind is refused, and null leaves one as it is\n");
    return 0;
}

/* ============================================================================
 * One active holder per address and code name
 * ============================================================================ */

/* PUT a JSON body as the admin: whether it answered want, naming what's given */
static int put_answers(const char *target, const char *json, int want, const char *naming) {
    Reply r = request("PUT", target, g_admin_cookie, NULL, "application/json", json);
    int ok = r.status == want && (!naming || strstr(r.body, naming));
    if (!ok) printf("  PUT %s %s answered %d: %s\n", target, json, r.status, r.body);
    reply_free(&r);
    return ok;
}

/* A POST with the given session answers want, naming the text if given */
static int post_answers(const char *path, const char *cookie, const char *json, int want,
                        const char *naming) {
    Reply r = post_json(path, cookie, json);
    int ok = r.status == want && (!naming || strstr(r.body, naming));
    if (!ok) printf("  POST %s %s answered %d: %s\n", path, json, r.status, r.body);
    reply_free(&r);
    return ok;
}

/* A server's or client's is_active as GET answers it, with a text field of it
   when key is given; -1 if either can't be read */
static int active_with(const char *target, const char *key, char *out, size_t size) {
    Reply r = request("GET", target, g_admin_cookie, NULL, NULL, NULL);
    int active = -1;
    if (r.status != 200 || json_get_bool(r.body, "is_active", &active) != 0 ||
        (key && field(&r, key, out, size) != 0)) {
        active = -1;
    }
    reply_free(&r);
    return active;
}

/*
 * In an organization, one active resource server has a given address and a given
 * code name, and one active client a given code name. An update that would break
 * that answers 409 naming which, and changes nothing. A deactivated server keeps
 * an address an active one has taken, and its edits still save, though the
 * console sends the address with every edit. Creating one that would break it
 * answers 409 naming which too, and creating one in an organization that isn't
 * there, or isn't the caller's, answers 404.
 */
static int test_active_clashes(void) {
    printf("\n=== One active holder per address and code name ===\n");

    char json[512], a[33], b[33], c[33], cl[33], twin[33], text[64];
    char ta[128], tb[128], tc[128], tcl[128];

    /* A server, deactivated, and another made at its address */
    snprintf(json, sizeof(json), "{\"organization_id\":\"%s\",\"code_name\":\"clash_a\","
             "\"display_name\":\"A\",\"address\":\"https://clash.example\"}", g_org_id);
    if (admin_create("/api/admin/resource-servers", json, "id", a, sizeof(a)) != 0) return 1;
    snprintf(ta, sizeof(ta), "/api/admin/resource-servers?id=%s", a);
    if (!put_answers(ta, "{\"is_active\":false}", 200, NULL)) return 1;
    snprintf(json, sizeof(json), "{\"organization_id\":\"%s\",\"code_name\":\"clash_b\","
             "\"display_name\":\"B\",\"address\":\"https://clash.example\"}", g_org_id);
    if (admin_create("/api/admin/resource-servers", json, "id", b, sizeof(b)) != 0) return 1;
    snprintf(tb, sizeof(tb), "/api/admin/resource-servers?id=%s", b);

    /* 1. The deactivated one's edit, sent as the console sends it: saved */
    if (!put_answers(ta, "{\"display_name\":\"A\",\"address\":\"https://clash.example\","
                     "\"note\":\"kept\",\"is_active\":false,\"allow_user_provisioning\":false}",
                     200, NULL) ||
        active_with(ta, "note", text, sizeof(text)) != 0 || strcmp(text, "kept") != 0) {
        FAIL("an edit to a deactivated server whose address an active one has wasn't saved");
    }

    /* 2. Reactivating it at that address: refused, and it stays deactivated */
    if (!put_answers(ta, "{\"is_active\":true}", 409, "address") ||
        active_with(ta, NULL, NULL, 0) != 0) {
        FAIL("reactivating a server at a taken address wasn't refused, or changed it");
    }

    /* 3. Reactivating it at a free address: done */
    if (!put_answers(ta, "{\"is_active\":true,\"address\":\"https://clash-a.example\"}",
                     200, NULL) ||
        active_with(ta, "address", text, sizeof(text)) != 1 ||
        strcmp(text, "https://clash-a.example") != 0) {
        FAIL("reactivating a server at a free address didn't take");
    }

    /* 4. An active server moving to a taken address: refused, and its address
          kept. An update that changes nothing is a success. */
    if (!put_answers(tb, "{\"address\":\"https://clash-a.example\"}", 409, "address") ||
        active_with(tb, "address", text, sizeof(text)) != 1 ||
        strcmp(text, "https://clash.example") != 0) {
        FAIL("moving an active server to a taken address wasn't refused, or changed it");
    }
    if (!put_answers(tb, "{\"display_name\":\"B\"}", 200, NULL)) {
        FAIL("an update that changes nothing wasn't a success");
    }

    /* 5. A server reactivated while another active one has its code name */
    snprintf(json, sizeof(json), "{\"organization_id\":\"%s\",\"code_name\":\"clash_c\","
             "\"display_name\":\"C\",\"address\":\"https://c1.example\"}", g_org_id);
    if (admin_create("/api/admin/resource-servers", json, "id", c, sizeof(c)) != 0) return 1;
    snprintf(tc, sizeof(tc), "/api/admin/resource-servers?id=%s", c);
    if (!put_answers(tc, "{\"is_active\":false}", 200, NULL)) return 1;
    snprintf(json, sizeof(json), "{\"organization_id\":\"%s\",\"code_name\":\"clash_c\","
             "\"display_name\":\"C\",\"address\":\"https://c2.example\"}", g_org_id);
    if (admin_create("/api/admin/resource-servers", json, "id", twin, sizeof(twin)) != 0) return 1;
    if (!put_answers(tc, "{\"is_active\":true}", 409, "code name") ||
        active_with(tc, NULL, NULL, 0) != 0) {
        FAIL("reactivating a server whose code name is taken wasn't refused, or changed it");
    }

    /* 6. The same for a client */
    snprintf(json, sizeof(json), "{\"organization_id\":\"%s\",\"code_name\":\"clash_d\","
             "\"display_name\":\"D\",\"client_type\":\"public\","
             "\"grant_type\":\"authorization_code\",\"access_token_ttl_seconds\":600}", g_org_id);
    if (admin_create("/api/admin/clients", json, "id", cl, sizeof(cl)) != 0) return 1;
    snprintf(tcl, sizeof(tcl), "/api/admin/clients?id=%s", cl);
    if (!put_answers(tcl, "{\"is_active\":false}", 200, NULL)) return 1;
    if (admin_create("/api/admin/clients", json, "id", twin, sizeof(twin)) != 0) return 1;
    if (!put_answers(tcl, "{\"is_active\":true}", 409, "code name") ||
        active_with(tcl, NULL, NULL, 0) != 0) {
        FAIL("reactivating a client whose code name is taken wasn't refused, or changed it");
    }

    /* 7. Creating one that would break the rule, or in an organization that isn't
          there or isn't the caller's: refused, naming why */
    const char *nowhere = "0123456789abcdef0123456789abcdef";
    char outsider[256];
    Reply u = admin_port("POST", "/api/admin/users", NULL,
                         "{\"username\":\"outsider\",\"password\":\"outsider password\"}");
    int made_user = u.status == 200;
    reply_free(&u);
    if (!made_user || login("outsider", "outsider password", outsider, sizeof(outsider)) != 0) {
        FAIL("could not create and sign in a user who administers nothing");
    }
    const struct { const char *org, *code_name, *address; int as_outsider, want;
                   const char *naming; } servers[] = {
        { g_org_id, "clash_b", "https://free.example", 0, 409, "code name" },
        { g_org_id, "clash_free", "https://clash.example", 0, 409, "address" },
        { nowhere, "clash_free", "https://free.example", 0, 404, NULL },
        { g_org_id, "clash_free", "https://free.example", 1, 404, NULL },
    };
    for (size_t i = 0; i < sizeof(servers) / sizeof(servers[0]); i++) {
        snprintf(json, sizeof(json), "{\"organization_id\":\"%s\",\"code_name\":\"%s\","
                 "\"display_name\":\"X\",\"address\":\"%s\"}", servers[i].org,
                 servers[i].code_name, servers[i].address);
        if (!post_answers("/api/admin/resource-servers",
                          servers[i].as_outsider ? outsider : g_admin_cookie, json,
                          servers[i].want, servers[i].naming)) {
            FAIL("creating a resource server wasn't refused with %d%s%s", servers[i].want,
                 servers[i].naming ? " naming its " : "",
                 servers[i].naming ? servers[i].naming : "");
        }
    }
    const struct { const char *org, *code_name; int as_outsider, want;
                   const char *naming; } clients[] = {
        { g_org_id, "clash_d", 0, 409, "code name" },
        { nowhere, "clash_free", 0, 404, NULL },
        { g_org_id, "clash_free", 1, 404, NULL },
    };
    for (size_t i = 0; i < sizeof(clients) / sizeof(clients[0]); i++) {
        snprintf(json, sizeof(json), "{\"organization_id\":\"%s\",\"code_name\":\"%s\","
                 "\"display_name\":\"X\",\"client_type\":\"public\","
                 "\"grant_type\":\"authorization_code\",\"access_token_ttl_seconds\":600}",
                 clients[i].org, clients[i].code_name);
        if (!post_answers("/api/admin/clients",
                          clients[i].as_outsider ? outsider : g_admin_cookie, json,
                          clients[i].want, clients[i].naming)) {
            FAIL("creating a client wasn't refused with %d%s%s", clients[i].want,
                 clients[i].naming ? " naming its " : "",
                 clients[i].naming ? clients[i].naming : "");
        }
    }

    printf("✓ one active holder per address and code name, and a deactivated server's "
           "edits save; a create that would clash answers 409 naming which, and one in an "
           "organization not the caller's 404\n");
    return 0;
}

/* ============================================================================
 * MFA gates
 * ============================================================================ */

static int totp_now(const char *secret, char *code, size_t size) {
    return crypto_totp_generate_code(secret, time(NULL), code, size);
}

/*
 * Once a user has a factor, managing factors takes that factor, whatever the
 * require preference says, so a password alone can't add, remove or replace
 * one, or list its recovery codes. With require on, the user's own endpoints
 * and the admin API refuse a session that hasn't completed MFA.
 */
static int test_mfa_gates(void) {
    printf("\n=== MFA gates ===\n");

    /* A second user, an org admin, so the admin API can be checked too */
    char user_id[33];
    Reply r = admin_port("POST", "/api/admin/users", NULL,
                        "{\"username\":\"mfa-user\",\"password\":\"mfa user password\"}");
    if (r.status != 200 || field(&r, "user_id", user_id, sizeof(user_id)) != 0) {
        FAIL("creating the MFA user answered %d", r.status);
    }
    reply_free(&r);
    r = admin_port("POST", "/api/admin/org-admins", NULL,
                  "{\"username\":\"mfa-user\",\"org_code_name\":\"system\"}");
    if (r.status != 200) FAIL("making them an org admin answered %d", r.status);
    reply_free(&r);

    char first[256], second[256], method[33], secret[64], code[16], json[256];
    if (login("mfa-user", "mfa user password", first, sizeof(first)) != 0) FAIL("first sign-in");

    /* Enroll: setup, then confirm with a code from the new secret */
    r = post_json("/api/user/mfa/totp/setup", first, "{\"display_name\":\"phone\"}");
    if (r.status != 200 || field(&r, "method_id", method, sizeof(method)) != 0 ||
        field(&r, "secret", secret, sizeof(secret)) != 0) {
        FAIL("TOTP setup answered %d", r.status);
    }
    reply_free(&r);
    if (totp_now(secret, code, sizeof(code)) != 0) FAIL("could not make a TOTP code");
    snprintf(json, sizeof(json), "{\"method_id\":\"%s\",\"code\":\"%s\"}", method, code);
    r = post_json("/api/user/mfa/totp/confirm", first, json);
    if (r.status != 200) FAIL("TOTP confirm answered %d", r.status);
    /* The recovery codes a first method gives, for step 6 */
    char codes[16][32];
    int code_count = string_array(r.body, "recovery_codes", codes, 16);
    reply_free(&r);
    if (code_count <= 0) FAIL("the first method's confirm gave no recovery codes");

    /* 1. Enrolled, require off, a password-only session: every factor-management
          endpoint wants the factor first */
    if (login("mfa-user", "mfa user password", second, sizeof(second)) != 0) FAIL("second sign-in");
    char target[128];
    snprintf(target, sizeof(target), "/api/user/mfa/methods?id=%s", method);
    Reply gated[6] = {
        post_json("/api/user/mfa/totp/setup", second, "{\"display_name\":\"other\"}"),
        post_json("/api/user/mfa/totp/confirm", second, json),
        request("DELETE", target, second, NULL, NULL, NULL),
        post_json("/api/user/mfa/recovery-codes/regenerate", second, "{}"),
        request("GET", "/api/user/mfa/recovery-codes", second, NULL, NULL, NULL),
        post_json("/api/user/mfa/require", second, "{\"enabled\":true}"),
    };
    const char *names[6] = { "setup", "confirm", "delete", "regenerate", "recovery codes",
                             "require" };
    for (int i = 0; i < 6; i++) {
        int bad = gated[i].status != 403;
        if (bad) printf("✗ %s answered %d to a password-only session\n", names[i], gated[i].status);
        reply_free(&gated[i]);
        if (bad) return 1;
    }
    printf("✓ the six factor-management endpoints refuse a password-only session\n");

    /* Their own profile and the admin API are another rule: those ask for the
       factor only once the user requires it */
    r = request("GET", "/api/user/profile", second, NULL, NULL, NULL);
    int open_profile = r.status;
    reply_free(&r);
    r = request("GET", "/api/admin/organizations", second, NULL, NULL, NULL);
    int open_admin = r.status;
    reply_free(&r);
    if (open_profile != 200 || open_admin != 200) {
        FAIL("with require off, a password-only session got profile %d, admin %d",
             open_profile, open_admin);
    }
    printf("✓ while require is off, the same session reaches its profile and the admin API\n");

    /* 2. The same session verifies the factor and is let through */
    r = post_json("/api/user/mfa/verify", second, json);
    if (r.status != 200) FAIL("verify answered %d", r.status);
    reply_free(&r);
    r = post_json("/api/user/mfa/require", second, "{\"enabled\":true}");
    if (r.status != 200) FAIL("require answered %d after verifying", r.status);
    reply_free(&r);
    printf("✓ after the MFA step, factor management opens\n");

    /* 3. Require on: a password-only session is refused by the user and admin APIs */
    char third[256];
    if (login("mfa-user", "mfa user password", third, sizeof(third)) != 0) FAIL("third sign-in");
    r = request("GET", "/api/user/profile", third, NULL, NULL, NULL);
    int profile = r.status;
    reply_free(&r);
    r = request("GET", "/api/admin/organizations", third, NULL, NULL, NULL);
    int admin = r.status;
    reply_free(&r);
    if (profile != 403 || admin != 403) {
        FAIL("with require on, a password-only session got profile %d, admin %d", profile, admin);
    }
    printf("✓ with require on, a password-only session is refused (403)\n");

    /* 4. A new password closes the session left waiting on MFA, which could
          still submit codes against the daily cap, and not the signed-in one:
          changed by the user, by a reset link, or by the operator. It voids the
          account's other reset links, too: one someone kept could set another
          password over it. */
    char sql[512], reset_hash[SHA256_HEX_LENGTH], set_json[160], pending_cookie[256];
    if (crypto_sha256_hex("mfa-reset", 9, reset_hash, sizeof(reset_hash)) != 0) FAIL("sha256");
    snprintf(sql, sizeof(sql),
             "INSERT INTO " TBL_PASSWORD_RESET_TOKEN " (id, user_account_pin, token, issued_at, "
             "expected_expiry) SELECT " NEW_ID ", pin, '%s', " NOW ", " INTERVAL_SECONDS("3600") " "
             "FROM " TBL_USER_ACCOUNT " WHERE id = " ID_FROM_HEX("%s"), reset_hash, user_id);
    snprintf(set_json, sizeof(set_json),
             "{\"user_id\":\"%s\",\"password\":\"mfa user password 4\"}", user_id);
    static const char *ways[3] = { "a change", "a reset", "set-password" };
    static const char *passwords[3] = {
        "mfa user password", "mfa user password 2", "mfa user password 3" };
    for (int i = 0; i < 3; i++) {
        /* The session waiting on MFA: step 3's, then one opened with the current password */
        if (i == 0) {
            snprintf(pending_cookie, sizeof(pending_cookie), "%s", third);
        } else if (login("mfa-user", passwords[i], pending_cookie, sizeof(pending_cookie)) != 0) {
            FAIL("could not open a session waiting on MFA");
        }
        /* A reset link from before the new password, as someone else could have kept */
        char spare[16], spare_hash[SHA256_HEX_LENGTH], spare_sql[512];
        snprintf(spare, sizeof(spare), "mfa-spare-%d", i);
        if (crypto_sha256_hex(spare, strlen(spare), spare_hash, sizeof(spare_hash)) != 0) {
            FAIL("sha256");
        }
        snprintf(spare_sql, sizeof(spare_sql),
                 "INSERT INTO " TBL_PASSWORD_RESET_TOKEN " (id, user_account_pin, token, "
                 "issued_at, expected_expiry) SELECT " NEW_ID ", pin, '%s', " NOW ", "
                 INTERVAL_SECONDS("3600") " FROM " TBL_USER_ACCOUNT " WHERE id = "
                 ID_FROM_HEX("%s"), spare_hash, user_id);
        if (db_execute_direct(db_pool_get_connection(), spare_sql) != 0) {
            FAIL("could not plant a reset link");
        }
        int changed;
        if (i == 0) {
            r = post_json("/api/user/password", second,
                          "{\"current_password\":\"mfa user password\","
                          "\"new_password\":\"mfa user password 2\"}");
        } else if (i == 1) {
            changed = db_execute_direct(db_pool_get_connection(), sql) == 0 &&
                      user_consume_password_reset_token(db_pool_get_connection(), "mfa-reset",
                                                        "mfa user password 3") == 0;
        } else {
            r = admin_port("POST", "/api/admin/users/set-password", NULL, set_json);
        }
        if (i != 1) {
            changed = r.status == 200;
            reply_free(&r);
        }
        if (!changed) FAIL("the password wasn't set by %s", ways[i]);
        r = post_json("/api/user/mfa/verify", pending_cookie, json);
        int pending = r.status;
        reply_free(&r);
        r = request("GET", "/api/user/profile", second, NULL, NULL, NULL);
        int signed_in = r.status;
        reply_free(&r);
        int kept = user_consume_password_reset_token(db_pool_get_connection(), spare,
                                                     "a kept link's password");
        if (pending != 401 || signed_in != 200 || kept != 1) {
            FAIL("after %s, the pending session's verify got %d, the signed-in session's "
                 "profile %d, and a reset link from before it %d", ways[i], pending,
                 signed_in, kept);
        }
    }
    printf("✓ a new password, however set, closes the session waiting on MFA and voids the "
           "reset links from before it; the signed-in session stays\n");

    /* 5. A refused MFA request answers 404 or 409, not 500. Another user's method
          answers as an unknown one does, so method ids can't be told apart. The
          bootstrap admin, who has no MFA method, is the other user. */
    static const char unknown_id[] = "0123456789abcdef0123456789abcdef";
    char mine[96], unknown[96], unknown_target[96];
    snprintf(mine, sizeof(mine), "{\"method_id\":\"%s\",\"code\":\"000000\"}", method);
    snprintf(unknown, sizeof(unknown), "{\"method_id\":\"%s\",\"code\":\"000000\"}", unknown_id);
    snprintf(unknown_target, sizeof(unknown_target), "/api/user/mfa/methods?id=%s", unknown_id);
    static const char *const refusals[6] = {
        "confirming another user's method", "confirming an unknown method",
        "deleting another user's method", "deleting an unknown method",
        "confirming a confirmed method, still there", "recovery codes without a confirmed method",
    };
    static const int want[6] = { 404, 404, 404, 404, 409, 409 };
    int got[6];
    r = post_json("/api/user/mfa/totp/confirm", g_admin_cookie, mine);
    got[0] = r.status;
    reply_free(&r);
    r = post_json("/api/user/mfa/totp/confirm", second, unknown);
    got[1] = r.status;
    reply_free(&r);
    r = request("DELETE", target, g_admin_cookie, NULL, NULL, NULL);
    got[2] = r.status;
    reply_free(&r);
    r = request("DELETE", unknown_target, second, NULL, NULL, NULL);
    got[3] = r.status;
    reply_free(&r);
    r = post_json("/api/user/mfa/totp/confirm", second, mine);
    got[4] = r.status;
    reply_free(&r);
    r = post_json("/api/user/mfa/recovery-codes/regenerate", g_admin_cookie, "{}");
    got[5] = r.status;
    reply_free(&r);
    for (int i = 0; i < 6; i++) {
        if (got[i] != want[i]) FAIL("%s answered %d, not %d", refusals[i], got[i], want[i]);
    }
    printf("✓ a refused MFA request answers 404 or 409, and another user's method is unknown\n");

    /* 6. The caller's own recovery codes, masked: the last four characters of
          each code the first method gave, in order, none used, and nothing more.
          The request names no account, so the admin, who has no codes, gets an
          empty list rather than anyone else's. */
    char expected[1024];
    int at = snprintf(expected, sizeof(expected), "{\"recovery_codes\":[");
    for (int i = 0; i < code_count; i++) {
        at += snprintf(expected + at, sizeof(expected) - (size_t)at,
                       "%s{\"last4\":\"%s\",\"used\":false}", i > 0 ? "," : "",
                       codes[i] + strlen(codes[i]) - 4);
    }
    snprintf(expected + at, sizeof(expected) - (size_t)at, "]}");
    r = request("GET", "/api/user/mfa/recovery-codes", second, NULL, NULL, NULL);
    int own = r.status == 200 && strcmp(r.body, expected) == 0;
    if (!own) printf("  listed %d: %s\n  wanted: %s\n", r.status, r.body, expected);
    reply_free(&r);
    r = request("GET", "/api/user/mfa/recovery-codes", g_admin_cookie, NULL, NULL, NULL);
    int none = r.status == 200 && strcmp(r.body, "{\"recovery_codes\":[]}") == 0;
    reply_free(&r);
    if (!own || !none) FAIL("the masked recovery codes weren't the caller's own, or only theirs");
    printf("✓ a user lists their own recovery codes, masked, and no one else's\n");

    /* 7. Removing the last method ends the recovery codes with it. When they can't be
          looked up, that's a fault, not "none": 500, and the method stays */
    db_handle_t *conn = db_pool_get_connection();
    if (db_execute_direct(conn, HIDE_TABLE(SECURITY_, "recovery_code_set")) != 0) {
        FAIL("could not hide the recovery codes");
    }
    r = request("DELETE", target, second, NULL, NULL, NULL);
    int unreadable = r.status;
    reply_free(&r);
    if (db_execute_direct(conn, SHOW_TABLE(SECURITY_, "recovery_code_set")) != 0) {
        FAIL("could not show the recovery codes");
    }
    r = request("DELETE", target, second, NULL, NULL, NULL);
    int removed = r.status;
    reply_free(&r);
    if (unreadable != 500 || removed != 200) {
        FAIL("removing the last method while the recovery codes couldn't be read answered %d, "
             "and then %d", unreadable, removed);
    }
    printf("✓ the last method goes with its recovery codes, or answers 500 and stays\n");

    return 0;
}

/* A row's address in its table, to pick one of several alike; and a trigger
   that makes every insert into the MFA attempt log fail, and its removal */
#ifdef DB_BACKEND_POSTGRESQL
#define ROW_ADDRESS "ctid"
#define REFUSE_MFA_USAGE \
    "CREATE FUNCTION refuse_mfa_usage() RETURNS trigger LANGUAGE plpgsql " \
    "AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$; " \
    "CREATE TRIGGER refuse_mfa_usage BEFORE INSERT ON " TBL_USER_MFA_USAGE " " \
    "FOR EACH ROW EXECUTE FUNCTION refuse_mfa_usage()"
#define ALLOW_MFA_USAGE "DROP FUNCTION refuse_mfa_usage() CASCADE"
#else
#define ROW_ADDRESS "rowid"
#define REFUSE_MFA_USAGE \
    "CREATE TRIGGER refuse_mfa_usage BEFORE INSERT ON " TBL_USER_MFA_USAGE " " \
    "BEGIN SELECT RAISE(FAIL, 'refused'); END"
#define ALLOW_MFA_USAGE "DROP TRIGGER refuse_mfa_usage"
#endif

/*
 * Ten failed codes in a day, across the user's methods, refuse even a right
 * code; failures older than a day don't count. (The per-minute limit is
 * avoided by dating the failures hours back.)
 */
static int test_mfa_daily_cap(void) {
    printf("\n=== MFA daily cap ===\n");

    char cookie[256], method[33], secret[64], code[16], json[256], sql[512];
    Reply r = admin_port("POST", "/api/admin/users", NULL,
                        "{\"username\":\"capped\",\"password\":\"capped password\"}");
    int status = r.status;
    reply_free(&r);
    if (status != 200 || login("capped", "capped password", cookie, sizeof(cookie)) != 0) {
        FAIL("could not create and sign in the user");
    }
    r = post_json("/api/user/mfa/totp/setup", cookie, "{\"display_name\":\"phone\"}");
    if (r.status != 200 || field(&r, "method_id", method, sizeof(method)) != 0 ||
        field(&r, "secret", secret, sizeof(secret)) != 0) {
        FAIL("TOTP setup answered %d", r.status);
    }
    reply_free(&r);
    if (totp_now(secret, code, sizeof(code)) != 0) FAIL("could not make a TOTP code");
    snprintf(json, sizeof(json), "{\"method_id\":\"%s\",\"code\":\"%s\"}", method, code);
    r = post_json("/api/user/mfa/totp/confirm", cookie, json);
    status = r.status;
    reply_free(&r);
    if (status != 200) FAIL("TOTP confirm answered %d", status);

    /* 1. Ten failures two hours ago: a right code is refused */
    snprintf(sql, sizeof(sql),
             "INSERT INTO " TBL_USER_MFA_USAGE " (user_mfa_pin, submitted_at, success) "
             "SELECT pin, " SECONDS_AGO("7200") ", " BOOL_FALSE " FROM " TBL_USER_MFA " "
             "WHERE id = " ID_FROM_HEX("%s"), method);
    for (int i = 0; i < 10; i++) {
        if (db_execute_direct(db_pool_get_connection(), sql) != 0) FAIL("could not plant failures");
    }
    if (totp_now(secret, code, sizeof(code)) != 0) FAIL("could not make a TOTP code");
    snprintf(json, sizeof(json), "{\"method_id\":\"%s\",\"code\":\"%s\"}", method, code);
    r = post_json("/api/user/mfa/verify", cookie, json);
    status = r.status;
    reply_free(&r);
    if (status != 429) FAIL("after ten failures in a day, a right code answered %d", status);

    /* 2. Nine: the right code works */
    snprintf(sql, sizeof(sql),
             "DELETE FROM " TBL_USER_MFA_USAGE " WHERE " ROW_ADDRESS " = (SELECT " ROW_ADDRESS " "
             "FROM " TBL_USER_MFA_USAGE " WHERE success = " BOOL_FALSE " AND user_mfa_pin = "
             "(SELECT pin FROM " TBL_USER_MFA " WHERE id = " ID_FROM_HEX("%s") ") "
             "ORDER BY submitted_at DESC LIMIT 1)", method);
    if (db_execute_direct(db_pool_get_connection(), sql) != 0) FAIL("could not remove a failure");
    r = post_json("/api/user/mfa/verify", cookie, json);
    int nine = r.status == 200 && strstr(r.body, "\"valid\":true") != NULL;
    reply_free(&r);
    if (!nine) FAIL("after nine failures in a day, a right code was refused");
    printf("✓ ten failed codes in a day refuse even a right one; nine don't\n");

    /* 3. Failures older than a day don't count */
    snprintf(sql, sizeof(sql),
             "UPDATE " TBL_USER_MFA_USAGE " SET submitted_at = " SECONDS_AGO("90000") " "
             "WHERE success = " BOOL_FALSE " AND user_mfa_pin = (SELECT pin FROM " TBL_USER_MFA " "
             "WHERE id = " ID_FROM_HEX("%s") ")", method);
    if (db_execute_direct(db_pool_get_connection(), sql) != 0) FAIL("could not age the failures");
    snprintf(sql, sizeof(sql),
             "INSERT INTO " TBL_USER_MFA_USAGE " (user_mfa_pin, submitted_at, success) "
             "SELECT pin, " SECONDS_AGO("90000") ", " BOOL_FALSE " FROM " TBL_USER_MFA " "
             "WHERE id = " ID_FROM_HEX("%s"), method);
    for (int i = 0; i < 5; i++) {
        if (db_execute_direct(db_pool_get_connection(), sql) != 0) FAIL("could not plant failures");
    }
    r = post_json("/api/user/mfa/verify", cookie, json);
    int aged = r.status == 200 && strstr(r.body, "\"valid\":true") != NULL;
    reply_free(&r);
    if (!aged) FAIL("fourteen failures more than a day old still refused a right code");
    printf("✓ failures more than a day old don't count\n");

    /* 4. The limits count recorded attempts, so one that can't be recorded gets
          no verdict: right code or wrong, the same 503 */
    db_handle_t *conn = db_pool_get_connection();
    if (db_execute_direct(conn, REFUSE_MFA_USAGE) != 0) {
        FAIL("could not make the attempt log refuse");
    }
    r = post_json("/api/user/mfa/verify", cookie, json);
    int right = r.status;
    reply_free(&r);
    snprintf(json, sizeof(json), "{\"method_id\":\"%s\",\"code\":\"%s\"}", method,
             strcmp(code, "000000") == 0 ? "111111" : "000000");
    r = post_json("/api/user/mfa/verify", cookie, json);
    int wrong = r.status;
    reply_free(&r);
    if (db_execute_direct(conn, ALLOW_MFA_USAGE) != 0) FAIL("could not drop the trigger");
    if (right != 503 || wrong != 503) {
        FAIL("an attempt that couldn't be recorded answered %d (right code), %d (wrong)", right, wrong);
    }
    r = post_json("/api/user/mfa/verify", cookie, json);
    int recorded = r.status == 200 && strstr(r.body, "\"valid\":false") != NULL;
    reply_free(&r);
    if (!recorded) FAIL("with the log back, a wrong code wasn't answered as wrong");
    printf("✓ an attempt that can't be recorded gets no verdict, right code or wrong\n");

    /* 5. A client whose User-Agent isn't UTF-8, which PostgreSQL won't store: its
          attempt is recorded with the header cleaned, and answered */
    char agent[64];
    r = request("POST", "/api/user/mfa/verify", cookie, "User-Agent: odd \xff agent\r\n",
                "application/json", json);
    int answered = r.status == 200 && strstr(r.body, "\"valid\":false") != NULL;
    reply_free(&r);
    if (!answered) FAIL("an attempt with an ill-formed User-Agent wasn't answered");
    if (query_text("SELECT user_agent FROM " TBL_USER_MFA_USAGE " WHERE user_agent LIKE 'odd %'",
                   agent, sizeof(agent)) != 0 || strcmp(agent, "odd ? agent") != 0) {
        FAIL("the attempt's User-Agent was stored as '%s'", agent);
    }
    printf("✓ an attempt with an ill-formed User-Agent is recorded, the header cleaned\n");

    /* 6. Five failures within a minute refuse a right code too; the same five, two minutes
          old, don't */
    int limited[2];
    if (totp_now(secret, code, sizeof(code)) != 0) FAIL("could not make a TOTP code");
    snprintf(json, sizeof(json), "{\"method_id\":\"%s\",\"code\":\"%s\"}", method, code);
    for (int old = 0; old < 2; old++) {
        if (db_execute_trusted(conn, "DELETE FROM " TBL_USER_MFA_USAGE " WHERE user_mfa_pin = "
                                     "(SELECT pin FROM " TBL_USER_MFA " WHERE id = " ID_FROM_HEX("%s") ")",
                               method) != 0) {
            FAIL("could not clear the attempts");
        }
        for (int i = 0; i < 5; i++) {
            if (db_execute_trusted(conn, "INSERT INTO " TBL_USER_MFA_USAGE " (user_mfa_pin, submitted_at, "
                                         "success) SELECT pin, %s, " BOOL_FALSE " FROM " TBL_USER_MFA " "
                                         "WHERE id = " ID_FROM_HEX("%s"),
                                   old ? SECONDS_AGO("120") : NOW, method) != 0) {
                FAIL("could not plant failures");
            }
        }
        r = post_json("/api/user/mfa/verify", cookie, json);
        limited[old] = r.status;
        reply_free(&r);
    }
    if (limited[0] != 429 || limited[1] != 200) {
        FAIL("a right code after five failures answered %d within the minute, %d after it",
             limited[0], limited[1]);
    }
    printf("✓ five failed codes within a minute refuse a right one\n");

    /* 7. Ten methods an account at most, one started and left unconfirmed included: nothing
          else limits them, and the list of them is read whole */
    int setups = 1;  /* the phone */
    do {
        r = post_json("/api/user/mfa/totp/setup", cookie, "{\"display_name\":\"spare\"}");
        status = r.status;
        if (status == 200 && field(&r, "method_id", method, sizeof(method)) != 0) status = -1;
        reply_free(&r);
    } while (status == 200 && ++setups < 20);
    if (setups != 10 || status != 409) {
        FAIL("an account got %d MFA methods, and then %d", setups, status);
    }
    snprintf(json, sizeof(json), "/api/user/mfa/methods?id=%s", method);
    r = request("DELETE", json, cookie, NULL, NULL, NULL);
    int gone = r.status;
    reply_free(&r);
    r = post_json("/api/user/mfa/totp/setup", cookie, "{\"display_name\":\"spare\"}");
    status = r.status;
    reply_free(&r);
    if (gone != 200 || status != 200) {
        FAIL("with one of ten removed (%d), a setup answered %d", gone, status);
    }
    printf("✓ an account has ten MFA methods at most, unconfirmed ones included\n");

    return 0;
}

/* ============================================================================
 * Localhost only
 * ============================================================================ */

static int list_orgs_status(const char *headers) {
    Reply r = admin_port("GET", "/api/admin/list-all-organizations", headers, NULL);
    int status = r.status;
    reply_free(&r);
    return status;
}

/* The admin socket's caller ("local"), on the admin listener and, as can't
   happen, on the public one: the listener is what decides */
static int test_admin_socket_caller(void) {
    printf("\n=== Admin socket caller ===\n");
    g_remote_ip = "local";
    int on_admin = list_orgs_status(NULL);
    Reply r = request("GET", "/api/admin/list-all-organizations", NULL, NULL, NULL, NULL);
    int on_public = r.status;
    reply_free(&r);
    g_remote_ip = "127.0.0.1";
    if (on_admin != 200) FAIL("the admin socket's caller answered %d on the admin listener", on_admin);
    if (on_public != 403) FAIL("the admin socket's caller answered %d on the public listener", on_public);
    printf("✓ the admin socket's caller is let in on the admin listener, refused on the public one\n");

    /* The public port refuses with 403 whatever the request: a body that isn't
       JSON doesn't get the 415 first */
    r = request("POST", "/api/admin/bootstrap", NULL, NULL, "text/plain", "not json");
    int plain = r.status;
    reply_free(&r);
    if (plain != 403) FAIL("a non-JSON request to the public port answered %d", plain);
    printf("✓ the public port answers 403 before looking at the body\n");
    return 0;
}

/*
 * The localhost-only endpoints are served on the admin listener alone: on the
 * public one they're refused however local the request looks. And a browser
 * that can reach the admin port over loopback is not the operator: a web page
 * rebinding its own name to 127.0.0.1 sends its name as Host, and Origin and
 * Sec-Fetch-* besides. Any one of them is refused, as is a request a proxy forwarded;
 * curl's requests pass.
 */
static int test_localhost_only(void) {
    printf("\n=== Localhost only ===\n");

    /* Every route that serves the operator: refused on the public listener (403,
       or for org keys, which that one takes, 401), and on the admin listener not.
       There, made-up ids and empty bodies get the handlers' own 400s and 404s. */
    static const struct { const char *method, *target; } operator_routes[] = {
        { "POST", "/api/admin/bootstrap" },
        { "POST", "/api/admin/organizations" },
        { "POST", "/api/admin/org-admins" },
        { "POST", "/api/admin/client-documents" },
        { "GET", "/api/admin/list-all-organizations" },
        { "POST", "/api/admin/users" },
        { "POST", "/api/admin/users/activate" },
        { "POST", "/api/admin/users/deactivate" },
        { "POST", "/api/admin/users/reset-mfa" },
        { "POST", "/api/admin/users/set-password" },
        { "GET", "/api/admin/users/emails" },
        { "DELETE", "/api/admin/users/emails" },
        { "POST", "/api/admin/organization-keys" },
        { "GET", "/api/admin/organization-keys" },
        { "DELETE", "/api/admin/organization-keys?id=ffffffffffffffffffffffffffffffff" },
        { "GET", "/api/admin/org-admins" },
        { "DELETE", "/api/admin/org-admins" },
        { "POST", "/api/admin/organizations/activate" },
        { "POST", "/api/admin/organizations/deactivate" },
    };
    for (size_t i = 0; i < sizeof(operator_routes) / sizeof(operator_routes[0]); i++) {
        const char *method = operator_routes[i].method, *target = operator_routes[i].target;
        Reply pub = request(method, target, NULL, NULL, "application/json", "{}");
        Reply adm = admin_port(method, target, NULL, "{}");
        int refused = pub.status == 403 || pub.status == 401;
        int served = adm.status != 401 && adm.status != 403 && adm.status < 500;
        int pub_status = pub.status, adm_status = adm.status;
        reply_free(&pub);
        reply_free(&adm);
        if (!refused || !served) {
            FAIL("%s %s answered %d on the public listener and %d on the admin one",
                 method, target, pub_status, adm_status);
        }
    }
    printf("✓ every operator endpoint is refused on the public listener, served on the admin one\n");

    /* A key for an organization that isn't there is refused, not failed */
    Reply nokey = admin_port("POST", "/api/admin/organization-keys", NULL,
                             "{\"organization_code_name\":\"nosuchorg\"}");
    int nokey_status = nokey.status;
    reply_free(&nokey);
    if (nokey_status != 404) FAIL("a key for an unknown organization answered %d", nokey_status);
    printf("✓ a key for an unknown organization answers 404\n");

    static const char *const browser[] = {
        "Host: rebind.attacker.example:8080\r\n"
        "Origin: http://rebind.attacker.example:8080\r\n"
        "Sec-Fetch-Site: same-origin\r\nSec-Fetch-Mode: cors\r\n",
        "Host: rebind.attacker.example:8080\r\n",
        "Host: localhost:8080\r\nOrigin: http://localhost:3000\r\n",
        "Host: localhost:8080\r\nSec-Fetch-Mode: navigate\r\n",
        "Host: localhost:8080\r\nX-Forwarded-For: 203.0.113.9\r\n",
        "Host: localhost:8080\r\nX-Real-IP: 203.0.113.9\r\n",
    };
    for (size_t i = 0; i < sizeof(browser) / sizeof(browser[0]); i++) {
        int status = list_orgs_status(browser[i]);
        if (status != 403) FAIL("a browser-made or proxied request (case %zu) answered %d", i + 1, status);
    }
    Reply r = admin_port("POST", "/api/admin/users/set-password", browser[0],
                         "{\"user_id\":\"ffffffffffffffffffffffffffffffff\","
                         "\"password\":\"attacker chose this\"}");
    int status = r.status;
    reply_free(&r);
    if (status != 403) FAIL("a rebound set-password answered %d", status);
    printf("✓ a foreign Host, an Origin, a Sec-Fetch-* or a proxy's header is refused (403)\n");

    static const char *const local[] = {
        NULL, "Host: localhost:8080\r\n", "Host: LOCALHOST\r\n",
        "Host: 127.0.0.1:8080\r\n", "Host: [::1]:8080\r\n",
    };
    for (size_t i = 0; i < sizeof(local) / sizeof(local[0]); i++) {
        status = list_orgs_status(local[i]);
        if (status != 200) FAIL("a local request (case %zu) answered %d", i + 1, status);
    }
    printf("✓ no Host, or a loopback one with any port, is local\n");

    return 0;
}

/* ============================================================================
 * Account recovery
 * ============================================================================ */

static int post_status(const char *path, const char *json) {
    Reply r = admin_port("POST", path, NULL, json);
    int status = r.status;
    reply_free(&r);
    return status;
}

/* An organization's is_active, read from the database: "on" or "off" */
static int org_switch(const char *code_name, char *out, size_t size) {
    char sql[192];
    snprintf(sql, sizeof(sql), "SELECT CASE WHEN is_active THEN 'on' ELSE 'off' END FROM "
             TBL_ORGANIZATION " WHERE code_name = '%s'", code_name);
    return query_text(sql, out, size);
}

/*
 * The operator over a tenant, on the admin listener. Its admins are listed and
 * taken away, the grant ending at the user's next request, a deactivated account's
 * included, and the organization is switched off and on. A tenant's admin switches
 * its own organization back on, but once the operator has taken the admins away (and
 * the keys), nothing the tenant holds can, a reactivated account included.
 */
static int test_operator_org_control(void) {
    printf("\n=== The operator over an organization ===\n");

    char org_id[33] = "", cookie[256], target[96], state[8];
    Reply r = admin_port("POST", "/api/admin/organizations", NULL,
                         "{\"code_name\":\"evictme\",\"display_name\":\"Evict Me\"}");
    if (r.status == 200) field(&r, "organization_id", org_id, sizeof(org_id));
    reply_free(&r);
    if (!org_id[0] ||
        post_status("/api/admin/users", "{\"username\":\"tenantadm\","
                                        "\"password\":\"tenant admin password\"}") != 200 ||
        post_status("/api/admin/org-admins", "{\"username\":\"tenantadm\","
                                             "\"org_code_name\":\"evictme\"}") != 200 ||
        login("tenantadm", "tenant admin password", cookie, sizeof(cookie)) != 0) {
        FAIL("could not make an organization with an admin, signed in");
    }
    snprintf(target, sizeof(target), "/api/admin/organizations?id=%s", org_id);

    r = admin_port("GET", "/api/admin/org-admins?org_code_name=evictme", NULL, NULL);
    int listed = r.status == 200 && strstr(r.body, "\"username\":\"tenantadm\"") &&
                 strstr(r.body, "\"total\":1");
    reply_free(&r);
    if (!listed) FAIL("the organization's admins, listed, didn't hold its admin");

    /* Switched off by the operator, and back on by the tenant's own admin */
    const char *evictme = "{\"organization_code_name\":\"evictme\"}";
    int off = post_status("/api/admin/organizations/deactivate", evictme);
    if (off != 200 || org_switch("evictme", state, sizeof(state)) != 0 || strcmp(state, "off") != 0) {
        FAIL("deactivating the organization answered %d, and left it %s", off, state);
    }
    r = request("PUT", target, cookie, NULL, "application/json", "{\"is_active\":true}");
    int back = r.status;
    reply_free(&r);
    if (back != 200 || org_switch("evictme", state, sizeof(state)) != 0 || strcmp(state, "on") != 0) {
        FAIL("the organization's admin switching it back on answered %d", back);
    }
    printf("✓ the operator switches an organization off; its own admin can switch it back\n");

    /* Its admin taken away: the same session is refused, and the switch stays off */
    r = admin_port("DELETE", "/api/admin/org-admins", NULL,
                   "{\"username\":\"tenantadm\",\"org_code_name\":\"evictme\"}");
    int removed = r.status;
    reply_free(&r);
    off = post_status("/api/admin/organizations/deactivate", evictme);
    r = request("PUT", target, cookie, NULL, "application/json", "{\"is_active\":true}");
    back = r.status;
    reply_free(&r);
    r = admin_port("GET", "/api/admin/org-admins?org_code_name=evictme", NULL, NULL);
    int none = r.status == 200 && strstr(r.body, "\"admins\":[]") && strstr(r.body, "\"total\":0");
    reply_free(&r);
    if (removed != 200 || off != 200 || back != 404 || !none ||
        org_switch("evictme", state, sizeof(state)) != 0 || strcmp(state, "off") != 0) {
        FAIL("taking the admin away answered %d, deactivating %d, and the old admin's "
             "switch back %d, leaving the organization %s", removed, off, back, state);
    }
    printf("✓ an admin the operator takes away can't switch the organization back on\n");

    /* An admin whose account the operator deactivated first, as the compromise steps
       and an eviction do: the grant is taken away all the same, here by the user_id the
       listing gives, and the account, reactivated, administers nothing */
    char leaver[33] = "", json[160];
    r = admin_port("POST", "/api/admin/users", NULL,
                   "{\"username\":\"leaver\",\"password\":\"leaver password\"}");
    if (r.status == 200) field(&r, "user_id", leaver, sizeof(leaver));
    reply_free(&r);
    snprintf(json, sizeof(json), "{\"user_id\":\"%s\"}", leaver);
    if (!leaver[0] ||
        post_status("/api/admin/org-admins", "{\"username\":\"leaver\","
                                             "\"org_code_name\":\"evictme\"}") != 200 ||
        post_status("/api/admin/users/deactivate", json) != 200) {
        FAIL("could not make a second admin and deactivate its account");
    }
    snprintf(json, sizeof(json), "{\"user_id\":\"%s\",\"org_code_name\":\"evictme\"}", leaver);
    r = admin_port("DELETE", "/api/admin/org-admins", NULL, json);
    removed = r.status;
    reply_free(&r);
    r = admin_port("GET", "/api/admin/org-admins?org_code_name=evictme", NULL, NULL);
    none = r.status == 200 && strstr(r.body, "\"total\":0");
    reply_free(&r);
    snprintf(json, sizeof(json), "{\"user_id\":\"%s\"}", leaver);
    if (post_status("/api/admin/users/activate", json) != 200 ||
        login("leaver", "leaver password", cookie, sizeof(cookie)) != 0) {
        FAIL("could not reactivate the second admin's account and sign in");
    }
    r = request("PUT", target, cookie, NULL, "application/json", "{\"is_active\":true}");
    back = r.status;
    reply_free(&r);
    if (removed != 200 || !none || back != 404 ||
        org_switch("evictme", state, sizeof(state)) != 0 || strcmp(state, "off") != 0) {
        FAIL("taking a deactivated account's grant answered %d; reactivated, its switch back "
             "answered %d, leaving the organization %s", removed, back, state);
    }
    printf("✓ a deactivated admin's grant is taken away too, and reactivation doesn't bring it back\n");

    /* On again, from the admin listener; unknown organizations are 404s */
    int on = post_status("/api/admin/organizations/activate", evictme);
    int unknown = post_status("/api/admin/organizations/activate",
                              "{\"organization_code_name\":\"nosuchorg\"}");
    r = admin_port("DELETE", "/api/admin/org-admins", NULL,
                   "{\"username\":\"tenantadm\",\"org_code_name\":\"nosuchorg\"}");
    int unknown_grant = r.status;
    reply_free(&r);
    if (on != 200 || org_switch("evictme", state, sizeof(state)) != 0 || strcmp(state, "on") != 0 ||
        unknown != 404 || unknown_grant != 404) {
        FAIL("activating answered %d, leaving it %s; for an unknown organization %d and %d",
             on, state, unknown, unknown_grant);
    }
    printf("✓ the operator switches it back on; an unknown organization is a 404\n");

    return 0;
}

/*
 * The operator sets a password, whether or not the account is active. After a
 * compromise: deactivate, set a new password, reactivate, and the old password
 * works at no point in between. An invitation outstanding can't set another.
 */
static int test_account_recovery(void) {
    printf("\n=== Account recovery ===\n");

    char user_id[33], json[256], cookie[256], sql[128], pin[24], invite[64];
    Reply r = admin_port("POST", "/api/admin/users", NULL,
                        "{\"username\":\"recovered\",\"password\":\"the old password\"}");
    int status = r.status;
    int created = status == 200 && field(&r, "user_id", user_id, sizeof(user_id)) == 0;
    reply_free(&r);
    if (!created) FAIL("creating the user answered %d", status);

    /* 1. Active, with an invitation and a reset link outstanding: the new password
          signs in, the old one doesn't, and neither link can set another. The
          session the old one opened stays: deactivation is what evicts */
    char reset_hash[SHA256_HEX_LENGTH], insert[512], before[256];
    if (login("recovered", "the old password", before, sizeof(before)) != 0) FAIL("could not sign in");
    snprintf(sql, sizeof(sql), "SELECT pin FROM " TBL_USER_ACCOUNT " WHERE id = " ID_FROM_HEX("%s"),
             user_id);
    if (query_text(sql, pin, sizeof(pin)) != 0 ||
        user_create_invitation_token(db_pool_get_connection(), atoll(pin), 0, 3600, NULL,
                                     invite, NULL) != 0 ||
        crypto_sha256_hex("recovery-reset", 14, reset_hash, sizeof(reset_hash)) != 0) {
        FAIL("could not plant an invitation");
    }
    /* A reset link is a row with a known token hash: all its redemption reads */
    snprintf(insert, sizeof(insert),
             "INSERT INTO " TBL_PASSWORD_RESET_TOKEN " (id, user_account_pin, token, issued_at, "
             "expected_expiry) VALUES (" NEW_ID ", %s, '%s', " NOW ", " INTERVAL_SECONDS("3600") ")",
             pin, reset_hash);
    if (db_execute_direct(db_pool_get_connection(), insert) != 0) FAIL("could not plant a reset link");
    snprintf(json, sizeof(json), "{\"user_id\":\"%s\",\"password\":\"the new password\"}", user_id);
    status = post_status("/api/admin/users/set-password", json);
    if (status != 200) FAIL("set-password answered %d", status);
    if (login("recovered", "the new password", cookie, sizeof(cookie)) != 0 ||
        login("recovered", "the old password", cookie, sizeof(cookie)) == 0) {
        FAIL("after set-password, the new password doesn't sign in, or the old one does");
    }
    if (user_consume_invitation_token(db_pool_get_connection(), invite, "an invited password") != 1) {
        FAIL("an invitation outstanding when the password was set can still set another");
    }
    if (user_consume_password_reset_token(db_pool_get_connection(), "recovery-reset",
                                          "a reset password") != 1) {
        FAIL("a reset link outstanding when the password was set can still set another");
    }
    r = request("GET", "/api/user/profile", before, NULL, NULL, NULL);
    status = r.status;
    reply_free(&r);
    if (status != 200) FAIL("set-password closed a session of a user without MFA (%d)", status);
    printf("✓ the operator sets a password, no outstanding link can override it, and sessions stay\n");

    /* 2. The recovery order: deactivate, set, reactivate. Nothing signs in until
          reactivation, and then only the password set. A code the old session took
          just before doesn't exchange once the account is back, either */
    char held[2048];
    if (code_from(before, g_ui_client, PKCE_CHALLENGE, held, sizeof(held)) != 0) {
        FAIL("could not take an authorization code");
    }
    /* By username, which is all an operator may know, and which finds the account
       once it's deactivated too */
    status = post_status("/api/admin/users/deactivate", "{\"username\":\"recovered\"}");
    if (status != 200) FAIL("deactivating answered %d", status);
    status = post_status("/api/admin/users/set-password",
                         "{\"username\":\"recovered\",\"password\":\"the recovered password\"}");
    if (status != 200) FAIL("set-password on a deactivated account answered %d", status);
    if (login("recovered", "the recovered password", cookie, sizeof(cookie)) == 0 ||
        login("recovered", "the new password", cookie, sizeof(cookie)) == 0) {
        FAIL("a deactivated account signed in");
    }
    snprintf(json, sizeof(json), "{\"user_id\":\"%s\"}", user_id);
    status = post_status("/api/admin/users/activate", json);
    if (status != 200) FAIL("reactivating answered %d", status);
    if (login("recovered", "the recovered password", cookie, sizeof(cookie)) != 0 ||
        login("recovered", "the new password", cookie, sizeof(cookie)) == 0) {
        FAIL("after reactivation, the password set doesn't sign in, or the one before it does");
    }
    r = exchange(held, PKCE_VERIFIER);
    status = r.status;
    reply_free(&r);
    if (status != 400) FAIL("a code taken before the deactivation answered %d once reactivated", status);
    printf("✓ deactivate, set, reactivate: nothing signs in until then, only the new password, "
           "and a code taken before exchanges at no point\n");

    /* 3. An unknown user is 404, and the minimum length applies */
    status = post_status("/api/admin/users/set-password",
                         "{\"user_id\":\"ffffffffffffffffffffffffffffffff\",\"password\":\"whatever\"}");
    if (status != 404) FAIL("set-password for an unknown user answered %d", status);
    snprintf(json, sizeof(json), "{\"user_id\":\"%s\",\"username\":\"recovered\"}", user_id);
    int both = post_status("/api/admin/users/activate", json);
    int neither = post_status("/api/admin/users/activate", "{}");
    int unknown = post_status("/api/admin/users/activate", "{\"username\":\"nobody-here\"}");
    if (both != 400 || neither != 400 || unknown != 404) {
        FAIL("a user named twice answered %d, not named %d, and by an unknown name %d",
             both, neither, unknown);
    }
    snprintf(json, sizeof(json), "{\"user_id\":\"%s\",\"password\":\"\"}", user_id);
    status = post_status("/api/admin/users/set-password", json);
    if (status != 400) FAIL("set-password with an empty password answered %d", status);
    printf("✓ an unknown user is 404, and the minimum length applies\n");

    return 0;
}

/*
 * A deactivated account keeps its username, as the unique index has it: the
 * account can be reactivated, and apps know it by that name. So the name is
 * taken for a new user and for a new organization's admin, and that bootstrap
 * makes nothing. The username change takes a name no other account holds, and
 * the caller's own in another case.
 */
static int test_usernames(void) {
    printf("\n=== Usernames ===\n");

    char user_id[33], json[256], found[8], cookie[256];
    Reply r = admin_port("POST", "/api/admin/users", NULL,
                        "{\"username\":\"dormant\",\"password\":\"dormant password\"}");
    int created = r.status == 200 && field(&r, "user_id", user_id, sizeof(user_id)) == 0;
    reply_free(&r);
    snprintf(json, sizeof(json), "{\"user_id\":\"%s\"}", user_id);
    if (!created || post_status("/api/admin/users/deactivate", json) != 200) {
        FAIL("could not create and deactivate the user");
    }

    /* 1. Its name, in another case, for a new user and a new organization's admin */
    int status = post_status("/api/admin/users",
                             "{\"username\":\"Dormant\",\"password\":\"another password\"}");
    if (status != 409) FAIL("a new user with a deactivated account's name answered %d", status);
    status = post_status("/api/admin/bootstrap", "{\"org_code_name\":\"second\","
                         "\"username\":\"Dormant\",\"password\":\"correct horse battery\"}");
    int made = query_text("SELECT 1 FROM " TBL_ORGANIZATION " WHERE code_name = 'second'",
                          found, sizeof(found)) == 0;
    if (status != 409 || made) {
        FAIL("a bootstrap with a deactivated account's name answered %d%s", status,
             made ? ", and made the organization" : "");
    }
    printf("✓ a deactivated account's name is taken for a new user and a bootstrap\n");

    /* 2. The username change */
    r = admin_port("POST", "/api/admin/users", NULL,
                   "{\"username\":\"renamer\",\"password\":\"renamer password\"}");
    status = r.status;
    reply_free(&r);
    if (status != 200 || login("renamer", "renamer password", cookie, sizeof(cookie)) != 0) {
        FAIL("could not create and sign in the user");
    }
    const struct { const char *name; int want; } changes[] = {
        { "Dormant", 409 },  /* a deactivated account's */
        { "admin", 409 },    /* an active account's */
        { "Renamer", 200 },  /* the caller's own, in another case */
    };
    for (size_t i = 0; i < sizeof(changes) / sizeof(changes[0]); i++) {
        snprintf(json, sizeof(json), "{\"new_username\":\"%s\"}", changes[i].name);
        r = post_json("/api/user/username", cookie, json);
        status = r.status;
        reply_free(&r);
        if (status != changes[i].want) {
            FAIL("changing the username to %s answered %d, not %d", changes[i].name, status,
                 changes[i].want);
        }
    }
    printf("✓ the username change refuses another account's name with 409, and takes its own\n");

    return 0;
}

/* A trigger that makes every insert into a table fail, and its removal: a
   database failure, where a test needs one. One at a time. */
#ifdef DB_BACKEND_POSTGRESQL
#define REFUSE_INSERTS(table) \
    "CREATE FUNCTION refuse_insert() RETURNS trigger LANGUAGE plpgsql " \
    "AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$; " \
    "CREATE TRIGGER refuse_insert BEFORE INSERT ON " table " " \
    "FOR EACH ROW EXECUTE FUNCTION refuse_insert()"
#define ALLOW_INSERTS "DROP FUNCTION refuse_insert() CASCADE"
#else
#define REFUSE_INSERTS(table) \
    "CREATE TRIGGER refuse_insert BEFORE INSERT ON " table " " \
    "BEGIN SELECT RAISE(FAIL, 'refused'); END"
#define ALLOW_INSERTS "DROP TRIGGER refuse_insert"
#endif

/* The same for updates of one column */
#ifdef DB_BACKEND_POSTGRESQL
#define REFUSE_UPDATES(table, column) \
    "CREATE FUNCTION refuse_update() RETURNS trigger LANGUAGE plpgsql " \
    "AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$; " \
    "CREATE TRIGGER refuse_update BEFORE UPDATE OF " column " ON " table " " \
    "FOR EACH ROW EXECUTE FUNCTION refuse_update()"
#define ALLOW_UPDATES "DROP FUNCTION refuse_update() CASCADE"
#else
#define REFUSE_UPDATES(table, column) \
    "CREATE TRIGGER refuse_update BEFORE UPDATE OF " column " ON " table " " \
    "BEGIN SELECT RAISE(FAIL, 'refused'); END"
#define ALLOW_UPDATES "DROP TRIGGER refuse_update"
#endif

/* A trigger that has a table's inserts or updates fail as they commit, and its removal: the
   disk fills, or fails, once the statement itself is done. One at a time. */
#define COMMIT_TABLES \
    "CREATE TABLE zz_none (id INTEGER PRIMARY KEY); " \
    "CREATE TABLE zz_later (none INTEGER REFERENCES zz_none (id) DEFERRABLE INITIALLY DEFERRED); "
#ifdef DB_BACKEND_POSTGRESQL
#define REFUSE_COMMIT(op, table) COMMIT_TABLES \
    "CREATE FUNCTION refuse_commit() RETURNS trigger LANGUAGE plpgsql " \
    "AS $$ BEGIN INSERT INTO zz_later VALUES (1); RETURN NULL; END $$; " \
    "CREATE TRIGGER refuse_commit AFTER " op " ON " table " " \
    "FOR EACH ROW EXECUTE FUNCTION refuse_commit()"
#define ALLOW_COMMIT "DROP FUNCTION refuse_commit() CASCADE; DROP TABLE zz_later; DROP TABLE zz_none"
#else
#define REFUSE_COMMIT(op, table) COMMIT_TABLES \
    "CREATE TRIGGER refuse_commit AFTER " op " ON " table " " \
    "BEGIN INSERT INTO zz_later VALUES (1); END"
#define ALLOW_COMMIT "DROP TRIGGER refuse_commit; DROP TABLE zz_later; DROP TABLE zz_none"
#endif

/*
 * A bootstrap that fails part-way makes nothing. With its last step, the
 * org-admin grant, refused, it answers 500 and leaves neither the organization
 * nor its admin behind, so the same bootstrap runs once the cause is gone.
 */
static int test_failed_bootstrap(void) {
    printf("\n=== A failed bootstrap ===\n");

    const char *body = "{\"org_code_name\":\"third\",\"username\":\"third_admin\","
                       "\"password\":\"correct horse battery\"}";
    db_handle_t *conn = db_pool_get_connection();
    if (db_execute_direct(conn, REFUSE_INSERTS(TBL_ORGANIZATION_ADMIN)) != 0) {
        FAIL("could not make the grant refuse");
    }
    int status = post_status("/api/admin/bootstrap", body);
    if (db_execute_direct(conn, ALLOW_INSERTS) != 0) FAIL("could not drop the trigger");

    char found[8];
    int org = query_text("SELECT 1 FROM " TBL_ORGANIZATION " WHERE code_name = 'third'",
                         found, sizeof(found)) == 0;
    int admin = user_username_exists(conn, "third_admin") != 0;
    if (status != 500 || org || admin) {
        FAIL("a bootstrap refused at its last step answered %d%s%s", status,
             org ? ", leaving the organization" : "", admin ? ", leaving its admin" : "");
    }
    status = post_status("/api/admin/bootstrap", body);
    if (status != 200) FAIL("the same bootstrap, once the grant was allowed, answered %d", status);

    printf("✓ a bootstrap refused at its last step makes nothing, and runs again\n");
    return 0;
}

/*
 * A database failure isn't answered as a bad credential: a client takes
 * invalid_grant as final and discards its refresh token, a user told "Invalid
 * credentials" doubts a right password, and a console told 401 asks to sign in
 * again. Nor is it an empty list or an invalid link. With the query each needs
 * failing, the answer is 500, and what was sent works once the cause is gone.
 */
static int test_database_failures(void) {
    printf("\n=== A database failure isn't a bad credential ===\n");

    db_handle_t *conn = db_pool_get_connection();
    char code[2048], rt[256];
    if (authorize(code, sizeof(code)) != 0) FAIL("/authorize did not redirect with a code");
    Reply r = exchange(code, PKCE_VERIFIER);
    int got = r.status == 200 && field(&r, "refresh_token", rt, sizeof(rt)) == 0;
    reply_free(&r);
    if (!got) FAIL("the code exchange failed");

    /* 1. A refresh whose new token can't be stored */
    if (db_execute_direct(conn, REFUSE_INSERTS(TBL_REFRESH_TOKEN)) != 0) {
        FAIL("could not make refresh tokens refuse");
    }
    r = refresh(rt);
    int status = r.status;
    reply_free(&r);
    if (db_execute_direct(conn, ALLOW_INSERTS) != 0) FAIL("could not drop the trigger");
    if (status != 500) FAIL("a refresh the database failed answered %d, not 500", status);
    r = refresh(rt);
    status = r.status;
    got = field(&r, "refresh_token", rt, sizeof(rt)) == 0;
    reply_free(&r);
    if (status != 200 || !got) {
        FAIL("the same refresh token, once the database worked, answered %d", status);
    }
    printf("✓ a refresh the database fails answers 500, and the token still works\n");

    /* A scope beyond the grant is no verdict on the token: invalid_scope, and the same
       token goes on working. A client that takes invalid_grant as final would have
       discarded it. */
    char form[1024];
    snprintf(form, sizeof(form), "grant_type=refresh_token&refresh_token=%s&client_id=%s&scope=beyond",
             rt, g_ui_client);
    r = post_form("/token", form);
    status = r.status;
    got = strstr(r.body, "invalid_scope") != NULL;
    reply_free(&r);
    if (status != 400 || !got) FAIL("a scope beyond the grant answered %d, not invalid_scope", status);
    r = refresh(rt);
    status = r.status;
    got = field(&r, "refresh_token", rt, sizeof(rt)) == 0;
    reply_free(&r);
    if (status != 200 || !got) FAIL("the same token, without the scope, answered %d", status);

    /* Sent without a value, a parameter is as if left out (RFC 6749 Section 3.2) */
    snprintf(form, sizeof(form), "grant_type=refresh_token&refresh_token=%s&client_id=%s"
             "&scope=&resource=&client_key_id=&client_secret=", rt, g_ui_client);
    r = post_form("/token", form);
    status = r.status;
    got = field(&r, "refresh_token", rt, sizeof(rt)) == 0;
    reply_free(&r);
    if (status != 200 || !got) FAIL("a refresh with empty parameters answered %d", status);

    /* A second resource server linked, so a refresh that names none has no one to fall
       back on: invalid_target, and the same token works when it names one */
    char json[512], second[33], link[256];
    snprintf(json, sizeof(json), "{\"organization_id\":\"%s\",\"code_name\":\"second_rs\","
             "\"display_name\":\"Second\",\"address\":\"https://second.example\"}", g_org_id);
    if (admin_create("/api/admin/resource-servers", json, "id", second, sizeof(second)) != 0) return 1;
    snprintf(json, sizeof(json), "{\"client_id\":\"%s\",\"resource_server_id\":\"%s\"}",
             g_ui_client, second);
    r = post_json("/api/admin/client-resource-servers", g_admin_cookie, json);
    status = r.status;
    reply_free(&r);
    if (status != 200) FAIL("linking a second resource server answered %d", status);
    r = refresh(rt);
    status = r.status;
    got = strstr(r.body, "invalid_target") != NULL;
    reply_free(&r);
    if (status != 400 || !got) FAIL("a refresh with no resource to fall back on answered %d", status);
    snprintf(form, sizeof(form), "grant_type=refresh_token&refresh_token=%s&client_id=%s"
             "&resource=https%%3A%%2F%%2Fsecond.example", rt, g_ui_client);
    r = post_form("/token", form);
    status = r.status;
    got = field(&r, "refresh_token", rt, sizeof(rt)) == 0;
    reply_free(&r);
    if (status != 200 || !got) FAIL("the same token, naming the resource, answered %d", status);
    snprintf(link, sizeof(link), "/api/admin/client-resource-servers?client_id=%s&resource_server_id=%s",
             g_ui_client, second);
    r = request("DELETE", link, g_admin_cookie, NULL, NULL, NULL);
    status = r.status;
    reply_free(&r);
    if (status != 200) FAIL("unlinking the second resource server answered %d", status);
    printf("✓ a refused resource or scope leaves the refresh token working\n");

    /* A rotated token replayed while its grant can't be revoked: 500, so the client
       keeps it and tries again. A refusal would have it dropped, and the revocation
       with it, while the grant's tokens live. Once the database works, the same
       replay is refused, and the grant's newest token with it */
    char newest[256];
    r = refresh(rt);
    got = r.status == 200 && field(&r, "refresh_token", newest, sizeof(newest)) == 0;
    reply_free(&r);
    if (!got || db_execute_direct(conn, HIDE_TABLE(SESSION_, "access_token")) != 0) {
        FAIL("could not rotate the token, or hide the access tokens");
    }
    r = refresh(rt);
    status = r.status;
    reply_free(&r);
    if (db_execute_direct(conn, SHOW_TABLE(SESSION_, "access_token")) != 0) {
        FAIL("could not show the access tokens");
    }
    r = refresh(rt);
    int again = r.status;
    reply_free(&r);
    r = refresh(newest);
    int left = r.status;
    reply_free(&r);
    if (status != 500 || again != 400 || left != 400) {
        FAIL("a replay whose revocation failed answered %d; once it could revoke, %d, and the "
             "grant's newest token %d", status, again, left);
    }
    if (authorize(code, sizeof(code)) != 0) FAIL("/authorize did not redirect with a code");
    r = exchange(code, PKCE_VERIFIER);
    got = r.status == 200 && field(&r, "refresh_token", rt, sizeof(rt)) == 0;
    reply_free(&r);
    if (!got) FAIL("the code exchange failed");
    printf("✓ a replay that can't be revoked answers 500, and once it can, its grant ends\n");

    /* A client lookup that fails, not a client that isn't there */
    if (db_execute_direct(conn, HIDE_TABLE(SECURITY_, "client")) != 0) {
        FAIL("could not hide the clients");
    }
    r = refresh(rt);
    status = r.status;
    reply_free(&r);
    if (db_execute_direct(conn, SHOW_TABLE(SECURITY_, "client")) != 0) {
        FAIL("could not show the clients");
    }
    if (status != 500) FAIL("a refresh whose client lookup failed answered %d, not 500", status);
    r = refresh(rt);
    status = r.status;
    reply_free(&r);
    if (status != 200) FAIL("the same token, once the lookup worked, answered %d", status);
    printf("✓ a failed client lookup answers 500, not an unknown client\n");

    /* 2. A sign-in whose session can't be stored */
    char cookie[256];
    if (db_execute_direct(conn, REFUSE_INSERTS(TBL_BROWSER)) != 0) {
        FAIL("could not make sessions refuse");
    }
    r = post_json("/login", NULL,
                  "{\"username\":\"admin\",\"password\":\"correct horse battery\"}");
    status = r.status;
    reply_free(&r);
    if (db_execute_direct(conn, ALLOW_INSERTS) != 0) FAIL("could not drop the trigger");
    if (status != 500) FAIL("a sign-in the database failed answered %d, not 500", status);
    if (login("admin", "correct horse battery", cookie, sizeof(cookie)) != 0) {
        FAIL("the same password, once the database worked, didn't sign in");
    }
    printf("✓ a sign-in the database fails answers 500, not \"Invalid credentials\"\n");

    /* The same when it's the commit that fails, after the write itself: a sign-in, and a
       logout, which mustn't say the session is closed when it isn't */
    if (db_execute_direct(conn, REFUSE_COMMIT("INSERT", TBL_BROWSER)) != 0) {
        FAIL("could not make sessions' commits fail");
    }
    r = post_json("/login", NULL, "{\"username\":\"admin\",\"password\":\"correct horse battery\"}");
    int signing_in = r.status, given = r.cookie != NULL;
    reply_free(&r);
    if (db_execute_direct(conn, ALLOW_COMMIT) != 0 ||
        db_execute_direct(conn, REFUSE_COMMIT("UPDATE", TBL_BROWSER)) != 0) {
        FAIL("could not move the failing commit");
    }
    r = request("POST", "/logout", cookie, NULL, NULL, "");
    int logging_out = r.status;
    reply_free(&r);
    if (db_execute_direct(conn, ALLOW_COMMIT) != 0) FAIL("could not let sessions commit again");
    r = request("GET", "/api/user/profile", cookie, NULL, NULL, NULL);
    int still_open = r.status;
    reply_free(&r);
    if (signing_in != 500 || given || logging_out != 500 || still_open != 200) {
        FAIL("with their commit failing, a sign-in answered %d%s and a logout %d, its session "
             "then answering %d", signing_in, given ? " with a cookie" : "", logging_out, still_open);
    }
    printf("✓ a sign-in or logout whose commit fails answers 500, not success\n");

#ifdef EMAIL_SUPPORT
    /* A sign-in link whose session can't be stored: 500, and the link still signs in.
       A link is a row with a known token hash: all its redemption reads */
    char link_hash[SHA256_HEX_LENGTH], plant[768], pin[24];
    if (query_text("SELECT pin FROM " TBL_USER_ACCOUNT " WHERE username_hash IS NOT NULL "
                   "ORDER BY pin LIMIT 1", pin, sizeof(pin)) != 0 ||
        crypto_sha256_hex("fault-link", 10, link_hash, sizeof(link_hash)) != 0) {
        FAIL("could not find an account for a sign-in link");
    }
    snprintf(plant, sizeof(plant),
             "UPDATE " TBL_USER_ACCOUNT " SET allow_passwordless_login = " BOOL_TRUE " WHERE pin = %s; "
             "INSERT INTO " TBL_PASSWORDLESS_LOGIN_TOKEN " (id, user_account_pin, token, email_address, "
             "issued_at, expected_expiry) VALUES (" NEW_ID ", %s, '%s', 'fault@example.com', " NOW ", "
             INTERVAL_SECONDS("600") ")",
             pin, pin, link_hash);
    if (db_execute_direct(conn, plant) != 0 ||
        db_execute_direct(conn, REFUSE_INSERTS(TBL_BROWSER)) != 0) {
        FAIL("could not plant a sign-in link, or make sessions refuse");
    }
    r = post_form("/passwordless-login", "token=fault-link");
    status = r.status;
    reply_free(&r);
    if (db_execute_direct(conn, ALLOW_INSERTS) != 0) FAIL("could not drop the trigger");
    r = post_form("/passwordless-login", "token=fault-link");
    int again_status = r.status;
    int signed_in = r.cookie != NULL;
    reply_free(&r);
    if (status != 500 || again_status != 200 || !signed_in) {
        FAIL("a sign-in link whose session couldn't be stored answered %d, and then %d%s",
             status, again_status, signed_in ? "" : " with no session");
    }
    printf("✓ a sign-in link the database fails answers 500, and still signs in\n");
#endif

    /* 3. A list whose query fails, not an empty list */
    char target[128];
    snprintf(target, sizeof(target), "/api/admin/clients?organization_id=%s", g_org_id);
    if (db_execute_direct(conn, HIDE_TABLE(SECURITY_, "client")) != 0) {
        FAIL("could not hide the clients");
    }
    r = request("GET", target, g_admin_cookie, NULL, NULL, NULL);
    status = r.status;
    reply_free(&r);
    if (db_execute_direct(conn, SHOW_TABLE(SECURITY_, "client")) != 0) {
        FAIL("could not show the clients");
    }
    if (status != 500) FAIL("a list of clients the database failed answered %d, not 500", status);
    r = request("GET", target, g_admin_cookie, NULL, NULL, NULL);
    got = r.status == 200 && strstr(r.body, "management_ui") != NULL;
    reply_free(&r);
    if (!got) FAIL("the same list, once the database worked, isn't the clients");
    printf("✓ a list the database fails answers 500, not an empty list\n");

    /* 4. A link page whose query fails doesn't call the link invalid */
    if (db_execute_direct(conn, HIDE_TABLE(SESSION_, "invitation_token")) != 0) {
        FAIL("could not hide the invitations");
    }
    r = request("GET", "/accept-invitation?token=nosuchtoken", NULL, NULL, NULL, NULL);
    status = r.status;
    got = strstr(r.body, "wasn't used") != NULL;
    reply_free(&r);
    if (db_execute_direct(conn, SHOW_TABLE(SESSION_, "invitation_token")) != 0) {
        FAIL("could not show the invitations");
    }
    if (status != 500 || !got) FAIL("a link page the database failed answered %d", status);
    r = request("GET", "/accept-invitation?token=nosuchtoken", NULL, NULL, NULL, NULL);
    status = r.status;
    reply_free(&r);
    if (status != 400) FAIL("an unknown link, once the database worked, answered %d", status);
    printf("✓ a link page the database fails answers 500, not \"invalid\"\n");

    /* 5. A session the server can't check isn't a bad one: 500, not 401, so the console
          doesn't ask to sign in again. An org key too, and a good key still answers
          when it's the session lookup that can't run. */
    r = admin_port("POST", "/api/admin/organization-keys", NULL,
                   "{\"organization_code_name\":\"system\"}");
    char key_id[33], secret[128], headers[256], bad_headers[256];
    got = r.status == 200 && field(&r, "key_id", key_id, sizeof(key_id)) == 0 &&
          field(&r, "secret", secret, sizeof(secret)) == 0;
    reply_free(&r);
    if (!got) FAIL("could not make an organization key");
    snprintf(headers, sizeof(headers), "X-Org-Key-Id: %s\r\nX-Org-Key-Secret: %s\r\n", key_id, secret);
    snprintf(bad_headers, sizeof(bad_headers), "X-Org-Key-Id: %s\r\nX-Org-Key-Secret: wrong\r\n", key_id);
    const char *orgs = "/api/admin/organizations";

    if (db_execute_direct(conn, HIDE_TABLE(SESSION_, "browser")) != 0) FAIL("could not hide the sessions");
    r = request("GET", "/api/user/profile", g_admin_cookie, NULL, NULL, NULL);
    int profile = r.status;
    reply_free(&r);
    r = request("GET", orgs, g_admin_cookie, NULL, NULL, NULL);
    int by_cookie = r.status;
    reply_free(&r);
    r = request("GET", orgs, g_admin_cookie, headers, NULL, NULL);
    int with_good_key = r.status;
    reply_free(&r);
    if (db_execute_direct(conn, SHOW_TABLE(SESSION_, "browser")) != 0) FAIL("could not show the sessions");
    if (profile != 500 || by_cookie != 500 || with_good_key != 200) {
        FAIL("with sessions failing, the profile answered %d, the organizations %d, and with a "
             "good org key too %d", profile, by_cookie, with_good_key);
    }

    if (db_execute_direct(conn, HIDE_TABLE(SECURITY_, "organization_key")) != 0) FAIL("could not hide the keys");
    r = request("GET", orgs, NULL, headers, NULL, NULL);
    status = r.status;
    reply_free(&r);
    if (db_execute_direct(conn, SHOW_TABLE(SECURITY_, "organization_key")) != 0) FAIL("could not show the keys");
    if (status != 500) FAIL("an org key the database failed answered %d, not 500", status);
    r = request("GET", orgs, NULL, headers, NULL, NULL);
    int good = r.status;
    reply_free(&r);
    r = request("GET", orgs, NULL, bad_headers, NULL, NULL);
    int wrong = r.status;
    reply_free(&r);
    r = request("GET", "/api/user/profile", g_admin_cookie, NULL, NULL, NULL);
    profile = r.status;
    reply_free(&r);
    if (good != 200 || wrong != 401 || profile != 200) {
        FAIL("once the database worked, a good org key answered %d, a wrong one %d, the cookie %d",
             good, wrong, profile);
    }
    printf("✓ a session or org key the database can't check answers 500, not 401\n");

    /* A good key whose organization can't be looked up is no more forbidden than one
       that can't be checked, and on the admin listener the organization isn't missing */
    const char *keys = "/api/admin/organization-keys?organization_code_name=system";
    if (db_execute_direct(conn, HIDE_TABLE(SECURITY_, "organization")) != 0) {
        FAIL("could not hide the organizations");
    }
    r = request("GET", keys, NULL, headers, NULL, NULL);
    int by_key = r.status;
    reply_free(&r);
    r = admin_port("GET", keys, NULL, NULL);
    int by_socket = r.status;
    reply_free(&r);
    if (db_execute_direct(conn, SHOW_TABLE(SECURITY_, "organization")) != 0) {
        FAIL("could not show the organizations");
    }
    if (by_key != 500 || by_socket != 500) {
        FAIL("with the organization lookup failing, a good key answered %d, the admin listener %d",
             by_key, by_socket);
    }
    r = request("GET", keys, NULL, headers, NULL, NULL);
    by_key = r.status;
    reply_free(&r);
    r = request("GET", "/api/admin/organization-keys?organization_code_name=nosuch", NULL, headers,
                NULL, NULL);
    int unknown = r.status;
    reply_free(&r);
    r = admin_port("GET", "/api/admin/organization-keys?organization_code_name=nosuch", NULL, NULL);
    by_socket = r.status;
    reply_free(&r);
    if (by_key != 200 || unknown != 403 || by_socket != 404) {
        FAIL("once the database worked, a good key answered %d, for an unknown organization %d, "
             "and the admin listener %d", by_key, unknown, by_socket);
    }
    printf("✓ a good org key whose organization can't be looked up answers 500, not 403\n");

    /* The operator's creates and grants: a name the database couldn't store isn't taken,
       and a user it couldn't look up or a grant it couldn't make isn't missing */
    const char *new_user = "{\"username\":\"unstored\",\"password\":\"correct horse battery\"}";
    const char *new_org = "{\"code_name\":\"unstored\",\"display_name\":\"Unstored\"}";
    const char *grant = "{\"username\":\"unstored\",\"org_code_name\":\"unstored\"}";
    if (db_execute_direct(conn, REFUSE_INSERTS(TBL_USER_ACCOUNT)) != 0) FAIL("could not make users refuse");
    int user_status = post_status("/api/admin/users", new_user);
    if (db_execute_direct(conn, ALLOW_INSERTS) != 0) FAIL("could not drop the trigger");
    if (db_execute_direct(conn, REFUSE_INSERTS(TBL_ORGANIZATION)) != 0) {
        FAIL("could not make organizations refuse");
    }
    int org_status = post_status("/api/admin/organizations", new_org);
    if (db_execute_direct(conn, ALLOW_INSERTS) != 0) FAIL("could not drop the trigger");
    if (post_status("/api/admin/users", new_user) != 200 ||
        post_status("/api/admin/organizations", new_org) != 200) {
        FAIL("once the database worked, the user and organization weren't created");
    }
    if (db_execute_direct(conn, HIDE_TABLE(SECURITY_, "user_account")) != 0) FAIL("could not hide the users");
    int lookup_status = post_status("/api/admin/org-admins", grant);
    if (db_execute_direct(conn, SHOW_TABLE(SECURITY_, "user_account")) != 0) FAIL("could not show the users");
    if (db_execute_direct(conn, REFUSE_INSERTS(TBL_ORGANIZATION_ADMIN)) != 0) {
        FAIL("could not make grants refuse");
    }
    int grant_status = post_status("/api/admin/org-admins", grant);
    if (db_execute_direct(conn, ALLOW_INSERTS) != 0) FAIL("could not drop the trigger");
    if (user_status != 500 || org_status != 500 || lookup_status != 500 || grant_status != 500) {
        FAIL("with the database failing, creating a user answered %d, an organization %d, and a "
             "grant %d when its user lookup failed, %d when it couldn't be stored",
             user_status, org_status, lookup_status, grant_status);
    }
    int user_taken = post_status("/api/admin/users", new_user);
    int org_taken = post_status("/api/admin/organizations", new_org);
    int granted = post_status("/api/admin/org-admins", grant);
    int no_user = post_status("/api/admin/org-admins",
                              "{\"username\":\"nosuch\",\"org_code_name\":\"unstored\"}");
    int no_org = post_status("/api/admin/org-admins",
                             "{\"username\":\"unstored\",\"org_code_name\":\"nosuch\"}");
    if (user_taken != 409 || org_taken != 409 || granted != 200 || no_user != 404 || no_org != 404) {
        FAIL("once the database worked, a taken username answered %d, a taken code name %d, the "
             "grant %d, and for an unknown user %d, an unknown organization %d",
             user_taken, org_taken, granted, no_user, no_org);
    }
    printf("✓ the operator's creates and grants answer 500 for a database failure, not 409 or 404\n");

    /* 6. /authorize: before the redirect URI is trusted a failure can't be sent to it;
          after, it goes there as server_error, not invalid_request or the sign-in page */
    if (db_execute_direct(conn, HIDE_TABLE(SECURITY_, "client")) != 0) FAIL("could not hide the clients");
    r = authorize_with(PKCE_CHALLENGE);
    status = r.status;
    got = r.location == NULL;
    reply_free(&r);
    if (db_execute_direct(conn, SHOW_TABLE(SECURITY_, "client")) != 0) FAIL("could not show the clients");
    if (status != 500 || !got) FAIL("/authorize with its client lookup failing answered %d", status);

    if (db_execute_direct(conn, HIDE_TABLE(SESSION_, "browser")) != 0) FAIL("could not hide the sessions");
    r = authorize_with(PKCE_CHALLENGE);
    status = r.status;
    got = r.location && strstr(r.location, "error=server_error") && strstr(r.location, "state=st8");
    reply_free(&r);
    if (db_execute_direct(conn, SHOW_TABLE(SESSION_, "browser")) != 0) FAIL("could not show the sessions");
    if (status != 302 || !got) FAIL("/authorize with its session lookup failing answered %d", status);

    if (db_execute_direct(conn, REFUSE_INSERTS(TBL_AUTHORIZATION_CODE)) != 0) {
        FAIL("could not make codes refuse");
    }
    r = authorize_with(PKCE_CHALLENGE);
    status = r.status;
    got = r.location && strstr(r.location, "error=server_error") && !strstr(r.location, "code=");
    reply_free(&r);
    if (db_execute_direct(conn, ALLOW_INSERTS) != 0) FAIL("could not drop the trigger");
    if (status != 302 || !got) FAIL("/authorize with its code refused answered %d", status);
    if (authorize(code, sizeof(code)) != 0) FAIL("/authorize, once the database worked, made no code");
    printf("✓ /authorize answers a failed server with 500 or server_error, by whether it can redirect\n");

    /* 7. An org admin's read or update of one client, its query failing, answers 500: a
          404 would say the client isn't there, and nothing would retry */
    char one_client[128];
    snprintf(one_client, sizeof(one_client), "/api/admin/clients?id=%s", g_ui_client);
    if (db_execute_direct(conn, HIDE_TABLE(SECURITY_, "client")) != 0) FAIL("could not hide the clients");
    r = request("GET", one_client, g_admin_cookie, NULL, NULL, NULL);
    int read_status = r.status;
    reply_free(&r);
    r = request("PUT", one_client, g_admin_cookie, NULL, "application/json", "{\"note\":\"n\"}");
    int update_status = r.status;
    reply_free(&r);
    if (db_execute_direct(conn, SHOW_TABLE(SECURITY_, "client")) != 0) FAIL("could not show the clients");
    r = request("GET", one_client, g_admin_cookie, NULL, NULL, NULL);
    int read_again = r.status;
    reply_free(&r);
    if (read_status != 500 || update_status != 500 || read_again != 200) {
        FAIL("with its query failing, reading a client answered %d and updating it %d; once the "
             "database worked, reading it %d", read_status, update_status, read_again);
    }
    printf("✓ an org admin's read or update of one item answers 500 for a database failure, not 404\n");

    return 0;
}

/*
 * A first TOTP confirm stores the method's confirmation and its recovery codes
 * together. With the codes refused, it answers 500 and leaves the method
 * unconfirmed, so the same method confirms, with its codes, once the cause is
 * gone, rather than staying confirmed with no codes and the retry refused.
 */
static int test_failed_first_confirm(void) {
    printf("\n=== A first TOTP confirm that fails ===\n");

    char cookie[256], method[33], secret[64], code[16], json[256];
    Reply r = admin_port("POST", "/api/admin/users", NULL,
                         "{\"username\":\"halfway\",\"password\":\"halfway password\"}");
    int status = r.status;
    reply_free(&r);
    if (status != 200 || login("halfway", "halfway password", cookie, sizeof(cookie)) != 0) {
        FAIL("could not create and sign in the user");
    }
    r = post_json("/api/user/mfa/totp/setup", cookie, "{\"display_name\":\"phone\"}");
    if (r.status != 200 || field(&r, "method_id", method, sizeof(method)) != 0 ||
        field(&r, "secret", secret, sizeof(secret)) != 0) {
        FAIL("TOTP setup answered %d", r.status);
    }
    reply_free(&r);

    /* 1. The codes can't be stored: 500 */
    db_handle_t *conn = db_pool_get_connection();
    if (totp_now(secret, code, sizeof(code)) != 0) FAIL("could not make a TOTP code");
    snprintf(json, sizeof(json), "{\"method_id\":\"%s\",\"code\":\"%s\"}", method, code);
    if (db_execute_direct(conn, REFUSE_INSERTS(TBL_RECOVERY_CODE_SET)) != 0) {
        FAIL("could not make recovery codes refuse");
    }
    r = post_json("/api/user/mfa/totp/confirm", cookie, json);
    status = r.status;
    reply_free(&r);
    if (db_execute_direct(conn, ALLOW_INSERTS) != 0) FAIL("could not drop the trigger");
    if (status != 500) FAIL("a confirm whose codes couldn't be stored answered %d, not 500", status);

    /* 2. Once they can: the same method confirms, with its codes */
    if (totp_now(secret, code, sizeof(code)) != 0) FAIL("could not make a TOTP code");
    snprintf(json, sizeof(json), "{\"method_id\":\"%s\",\"code\":\"%s\"}", method, code);
    r = post_json("/api/user/mfa/totp/confirm", cookie, json);
    char codes[16][32];
    int count = r.status == 200 ? string_array(r.body, "recovery_codes", codes, 16) : 0;
    status = r.status;
    reply_free(&r);
    if (count <= 0) {
        FAIL("confirming the same method again answered %d, with %d recovery codes", status, count);
    }
    printf("✓ a first confirm whose codes can't be stored changes nothing, and confirms "
           "with codes after\n");

    return 0;
}

/*
 * A right MFA code whose session can't be marked complete answers 500, not
 * {"valid":true}. A recovery code is marked used in the same transaction, so
 * the failure leaves it good for the next try.
 */
static int test_failed_mfa_completion(void) {
    printf("\n=== An MFA step the session can't record ===\n");

    char first[256], second[256], method[33], secret[64], code[16], json[256], recover[128];
    Reply r = admin_port("POST", "/api/admin/users", NULL,
                         "{\"username\":\"unfinished\",\"password\":\"unfinished password\"}");
    int status = r.status;
    reply_free(&r);
    if (status != 200 || login("unfinished", "unfinished password", first, sizeof(first)) != 0) {
        FAIL("could not create and sign in the user");
    }
    r = post_json("/api/user/mfa/totp/setup", first, "{\"display_name\":\"phone\"}");
    if (r.status != 200 || field(&r, "method_id", method, sizeof(method)) != 0 ||
        field(&r, "secret", secret, sizeof(secret)) != 0) {
        FAIL("TOTP setup answered %d", r.status);
    }
    reply_free(&r);
    if (totp_now(secret, code, sizeof(code)) != 0) FAIL("could not make a TOTP code");
    snprintf(json, sizeof(json), "{\"method_id\":\"%s\",\"code\":\"%s\"}", method, code);
    r = post_json("/api/user/mfa/totp/confirm", first, json);
    char codes[16][32];
    int count = r.status == 200 ? string_array(r.body, "recovery_codes", codes, 16) : 0;
    status = r.status;
    reply_free(&r);
    if (count <= 0) FAIL("confirming answered %d, with %d recovery codes", status, count);
    snprintf(recover, sizeof(recover), "{\"recovery_code\":\"%s\"}", codes[0]);

    /* A second sign-in, which owes the factor */
    if (login("unfinished", "unfinished password", second, sizeof(second)) != 0) FAIL("second sign-in");

    /* 1. The session can't be marked: 500, for a right TOTP code and a right recovery code */
    db_handle_t *conn = db_pool_get_connection();
    if (totp_now(secret, code, sizeof(code)) != 0) FAIL("could not make a TOTP code");
    snprintf(json, sizeof(json), "{\"method_id\":\"%s\",\"code\":\"%s\"}", method, code);
    if (db_execute_direct(conn, REFUSE_UPDATES(TBL_BROWSER, "mfa_completed")) != 0) {
        FAIL("could not make the session refuse");
    }
    r = post_json("/api/user/mfa/verify", second, json);
    int verified = r.status;
    reply_free(&r);
    r = post_json("/api/user/mfa/recover", second, recover);
    int recovered = r.status;
    reply_free(&r);
    if (db_execute_direct(conn, ALLOW_UPDATES) != 0) FAIL("could not drop the trigger");
    if (verified != 500 || recovered != 500) {
        FAIL("with the session refusing, a right code answered %d, a right recovery code %d",
             verified, recovered);
    }

    /* 2. Once it can be marked, the session still owes the factor, and the same recovery
          code works */
    r = request("GET", "/api/user/mfa/recovery-codes", second, NULL, NULL, NULL);
    int gated = r.status;
    reply_free(&r);
    r = request("POST", "/api/user/mfa/recover", second, "X-Real-IP: 203.0.113.9\r\n",
                "application/json", recover);
    int valid = r.status == 200 && strstr(r.body, "\"valid\":true") != NULL;
    status = r.status;
    reply_free(&r);
    r = request("GET", "/api/user/mfa/recovery-codes", second, NULL, NULL, NULL);
    int opened = r.status;
    reply_free(&r);
    if (gated != 403 || !valid || opened != 200) {
        FAIL("after the failure the session got %d, the same code answered %d (valid: %d), and "
             "then the session got %d", gated, status, valid, opened);
    }
    /* The code that let someone past the factor keeps where from */
    char from[64];
    if (query_text("SELECT used_from_ip FROM " TBL_RECOVERY_CODE " WHERE is_used = " BOOL_TRUE " "
                   "ORDER BY pin DESC LIMIT 1", from, sizeof(from)) != 0 || strcmp(from, "203.0.113.9") != 0) {
        FAIL("the recovery code's use was kept as from '%s'", from);
    }
    printf("✓ a right code the session can't record answers 500, and a recovery code stays good\n");

    return 0;
}

/*
 * The operator lists a user's addresses, with when each was added and
 * verified, and removes one the user doesn't recognize; one not on the account
 * is a 404, not a silent success. With email support, the removed address no
 * longer takes reset links.
 */
static int test_operator_addresses(void) {
    printf("\n=== The operator and a user's addresses ===\n");

    char user_id[33], cookie[256], json[256], sql[512];

    /* An address alone makes no account: it would go on unverified, so nothing
       could sign in to it */
    Reply r = admin_port("POST", "/api/admin/users", NULL,
                        "{\"email\":\"nameless@example.com\",\"password\":\"nameless password\"}");
    int refused = r.status == 400 && strstr(r.body, "username");
    reply_free(&r);
    if (!refused) FAIL("the operator made an account from an address alone");
    printf("✓ the operator makes no account from an address alone\n");

    r = admin_port("POST", "/api/admin/users", NULL,
                  "{\"username\":\"checked\",\"password\":\"checked password\"}");
    int created = r.status == 200 && field(&r, "user_id", user_id, sizeof(user_id)) == 0;
    reply_free(&r);
    if (!created || login("checked", "checked password", cookie, sizeof(cookie)) != 0) {
        FAIL("could not create and sign in the user");
    }
    /* Theirs is added second, and verified as if by its link */
    const char *added[] = { "{\"email\":\"mine@example.com\"}", "{\"email\":\"theirs@example.com\"}" };
    for (int i = 0; i < 2; i++) {
        r = post_json("/api/user/emails", cookie, added[i]);
        int status = r.status;
        reply_free(&r);
        if (status != 200) FAIL("adding an address answered %d", status);
    }
    snprintf(sql, sizeof(sql),
             "UPDATE " TBL_USER_EMAIL " SET is_verified = " BOOL_TRUE ", verified_at = " NOW " "
             "WHERE pin = (SELECT max(pin) FROM " TBL_USER_EMAIL " WHERE user_account_pin = "
             "(SELECT pin FROM " TBL_USER_ACCOUNT " WHERE id = " ID_FROM_HEX("%s") "))", user_id);
    if (db_execute_direct(db_pool_get_connection(), sql) != 0) FAIL("could not verify theirs");

    /* 1. Listed, with verified state and dates */
    snprintf(json, sizeof(json), "{\"user_id\":\"%s\"}", user_id);
    r = admin_port("GET", "/api/admin/users/emails", NULL, json);
    if (r.status != 200 || !strstr(r.body, "\"total\":2") ||
        !strstr(r.body, "\"address\":\"theirs@example.com\",\"is_verified\":true") ||
        !strstr(r.body, "\"address\":\"mine@example.com\",\"is_verified\":false") ||
        !strstr(r.body, "\"verified_at\":null") || !strstr(r.body, "\"added_at\":\"20")) {
        FAIL("listing the addresses answered %d: %s", r.status, r.body);
    }
    reply_free(&r);
    printf("✓ the operator lists a user's addresses, with when each was added and verified\n");

#ifdef EMAIL_SUPPORT
    char token[64];
    r = post_json("/request-password-reset", NULL, "{\"email\":\"theirs@example.com\"}");
    reply_free(&r);
    if (mail_token("theirs@example.com", token, sizeof(token)) != 0) {
        FAIL("a verified address added to the account took no reset link");
    }
#endif

    /* 2. Removed, matched without regard to case; then it's gone, and another
          removal is a 404 */
    snprintf(json, sizeof(json), "{\"user_id\":\"%s\",\"email\":\"THEIRS@example.com\"}", user_id);
    r = admin_port("DELETE", "/api/admin/users/emails", NULL, json);
    int removed = r.status;
    reply_free(&r);
    r = admin_port("DELETE", "/api/admin/users/emails", NULL, json);
    int again = r.status;
    reply_free(&r);
    snprintf(json, sizeof(json), "{\"user_id\":\"%s\"}", user_id);
    r = admin_port("GET", "/api/admin/users/emails", NULL, json);
    int left = r.status == 200 && strstr(r.body, "\"total\":1") && !strstr(r.body, "theirs");
    reply_free(&r);
    if (removed != 200 || again != 404 || !left) {
        FAIL("removing an address answered %d, again %d, and it was %s", removed, again,
             left ? "gone" : "still listed");
    }
#ifdef EMAIL_SUPPORT
    r = post_json("/request-password-reset", NULL, "{\"email\":\"theirs@example.com\"}");
    reply_free(&r);
    if (!mail_none()) FAIL("a removed address still took a reset link");
#endif
    printf("✓ the operator removes one, and removing one the user hasn't is a 404\n");

    /* 3. An unknown user is a 404 both ways */
    const char *unknown = "{\"user_id\":\"ffffffffffffffffffffffffffffffff\",\"email\":\"x@example.com\"}";
    r = admin_port("GET", "/api/admin/users/emails", NULL, unknown);
    int listed = r.status;
    reply_free(&r);
    r = admin_port("DELETE", "/api/admin/users/emails", NULL, unknown);
    int deleted = r.status;
    reply_free(&r);
    if (listed != 404 || deleted != 404) {
        FAIL("an unknown user answered %d to the list and %d to the removal", listed, deleted);
    }
    printf("✓ an unknown user is a 404\n");

    return 0;
}

/* ============================================================================
 * Form passwords
 * ============================================================================ */

/* ============================================================================
 * Client documents, registered by the operator
 * ============================================================================ */

#define CLAUDE_DOC_URL "https://claude.ai/oauth/claude-code-client-metadata"

/* Claude Code's document, as it publishes it, with name and redirect URIs to vary */
static void claude_doc(char *out, size_t size, const char *name, const char *redirects) {
    snprintf(out, size,
             "{\"client_id\":\"" CLAUDE_DOC_URL "\",\"client_name\":\"%s\","
             "\"client_uri\":\"https://claude.ai\",\"redirect_uris\":[%s],"
             "\"grant_types\":[\"authorization_code\",\"refresh_token\"],"
             "\"response_types\":[\"code\"],\"token_endpoint_auth_method\":\"none\"}",
             name, redirects);
}

static int register_status(const char *query, const char *document, char *body, size_t size) {
    char target[512];
    snprintf(target, sizeof(target), "/api/admin/client-documents?%s", query);
    Reply r = admin_port("POST", target, NULL, document);
    int status = r.status;
    if (body) snprintf(body, size, "%s", r.body);
    reply_free(&r);
    return status;
}

/* The config the tests loaded is theirs to change: g_config is const for the server's code */
static void set_client_id_documents(int on) {
    ((config_t *)g_config)->client_id_documents = on;
}

/*
 * The operator registers an agent's document for a resource server, and it becomes an
 * ordinary public client: the document's name, its redirect URIs kept apart from every
 * other client's, and nothing at all for a document that breaks the draft's rules, that
 * names hosts a browser would read otherwise, or that names another URL than the one it
 * came from. The same document again changes nothing; a changed one changes what
 * changed, and a setting left out keeps its value. A URL that could be taken for a
 * resource server, or that would name two rows for one resource, is refused, a tenant's
 * address change can't bring either about later, and a database failure leaves nothing
 * behind.
 */
static int client_documents_checks(void) {
    char json[1024], rs[33], query[320], body[1024], doc[1024];
    snprintf(json, sizeof(json), "{\"organization_id\":\"%s\",\"code_name\":\"docs_mcp\","
             "\"display_name\":\"Docs MCP\",\"address\":\"https://mcp.docs.example/mcp\"}", g_org_id);
    if (admin_create("/api/admin/resource-servers", json, "id", rs, sizeof(rs)) != 0) return 1;
    snprintf(query, sizeof(query), "url=" CLAUDE_DOC_URL "&resource_server_id=%s&any_user=true", rs);

    /* 1. Registered: a public client, universal, with refresh tokens, its URL as its note,
          and its redirect URIs in the document's table, none in client_redirect_uri */
    claude_doc(doc, sizeof(doc), "Claude Code", "\"http://localhost/callback\",\"http://127.0.0.1/callback\"");
    int status = register_status(query, doc, body, sizeof(body));
    char client[33] = "";
    char *id = json_get_string(body, "client_id");
    if (id) snprintf(client, sizeof(client), "%s", id);
    free(id);
    if (status != 200 || !strstr(body, "\"created\":true") || !client[0]) {
        FAIL("registering Claude Code's document answered %d: %s", status, body);
    }
    char sql[512], got[256];
    snprintf(sql, sizeof(sql),
             "SELECT C.display_name || '|' || C.client_type || '|' || C.is_universal || '|' || "
             "C.issue_refresh_tokens || '|' || C.note || '|' || "
             "(SELECT COUNT(*) FROM " TBL_CLIENT_DOCUMENT_REDIRECT_URI " R JOIN " TBL_CLIENT_DOCUMENT " D "
             "  ON D.pin = R.client_document_pin WHERE D.client_pin = C.pin) || '|' || "
             "(SELECT COUNT(*) FROM " TBL_CLIENT_REDIRECT_URI " U WHERE U.client_pin = C.pin) "
             "FROM " TBL_CLIENT " C WHERE " ID_HEX("C.id") " = '%s'", client);
    query_text(sql, got, sizeof(got));
    const char *want_true = strstr(got, "|true|") ? "true" : "1";
    char want[256];
    snprintf(want, sizeof(want), "Claude Code|public|%s|%s|" CLAUDE_DOC_URL "|2|0", want_true, want_true);
    if (strcmp(got, want) != 0) FAIL("the registered client reads '%s', not '%s'", got, want);

    /* 2. The same document again changes nothing */
    status = register_status(query, doc, body, sizeof(body));
    if (status != 200 || !strstr(body, "\"created\":false,\"changed\":false") || !strstr(body, client)) {
        FAIL("registering the same document again answered %d: %s", status, body);
    }

    /* 3. A new name, one redirect URI gone and a reverse-domain one added: those change */
    claude_doc(doc, sizeof(doc), "Claude Code (beta)",
               "\"http://localhost/callback\",\"com.example.app:/callback\"");
    status = register_status(query, doc, body, sizeof(body));
    snprintf(sql, sizeof(sql),
             "SELECT C.display_name || '|' || (SELECT MIN(R.redirect_uri) || ',' || MAX(R.redirect_uri) "
             "FROM " TBL_CLIENT_DOCUMENT_REDIRECT_URI " R JOIN " TBL_CLIENT_DOCUMENT " D "
             "ON D.pin = R.client_document_pin WHERE D.client_pin = C.pin) "
             "FROM " TBL_CLIENT " C WHERE " ID_HEX("C.id") " = '%s'", client);
    query_text(sql, got, sizeof(got));
    if (status != 200 || !strstr(body, "\"created\":false,\"changed\":true") ||
        strcmp(got, "Claude Code (beta)|com.example.app:/callback,http://localhost/callback") != 0) {
        FAIL("re-registering a changed document answered %d (%s), leaving '%s'", status, body, got);
    }

    /* 4. A setting the request names changes; one it leaves out keeps the client's value,
          so a scheduled registration without it undoes nothing */
    const char *want_false = strcmp(want_true, "true") == 0 ? "false" : "0";
    char with[320], kept[64], off[64], want_kept[64], want_off[64];
    snprintf(with, sizeof(with), "url=" CLAUDE_DOC_URL "&resource_server_id=%s&any_user=true"
             "&require_mfa=true&access_token_ttl_seconds=600", rs);
    register_status(with, doc, NULL, 0);
    status = register_status(query, doc, body, sizeof(body));
    int kept_unchanged = status == 200 && strstr(body, "\"changed\":false") != NULL;
    snprintf(sql, sizeof(sql), "SELECT C.require_mfa || '|' || C.access_token_ttl_seconds FROM "
             TBL_CLIENT " C WHERE " ID_HEX("C.id") " = '%s'", client);
    query_text(sql, kept, sizeof(kept));
    snprintf(with, sizeof(with), "url=" CLAUDE_DOC_URL "&resource_server_id=%s&any_user=true"
             "&require_mfa=false", rs);
    status = register_status(with, doc, body, sizeof(body));
    query_text(sql, off, sizeof(off));
    snprintf(want_kept, sizeof(want_kept), "%s|600", want_true);
    snprintf(want_off, sizeof(want_off), "%s|600", want_false);
    if (!kept_unchanged || strcmp(kept, want_kept) != 0 || status != 200 ||
        !strstr(body, "\"changed\":true") || strcmp(off, want_off) != 0) {
        FAIL("with its settings left out the client read '%s' (not '%s'), and naming one then "
             "left '%s' (not '%s'): %s", kept, want_kept, off, want_off, body);
    }

    /* 5. Documents and parameters refused, each with nothing made, and a document refused
          for what it says, before whether it came from url */
    char big[6000];
    snprintf(big, sizeof(big), "{\"client_id\":\"" CLAUDE_DOC_URL "\",\"client_name\":\"%5100d\","
             "\"redirect_uris\":[\"http://localhost/callback\"]}", 1);
    const char *const refused[] = {
        "not json",
        "{\"client_id\":\"" CLAUDE_DOC_URL "\",\"client_id\":\"https://evil.example/x\","
        "\"client_name\":\"x\",\"redirect_uris\":[\"http://localhost/cb\"]}",
        "{\"client_id\":\"http://claude.ai/x\",\"client_name\":\"x\",\"redirect_uris\":[\"http://localhost/cb\"]}",
        "{\"client_id\":\"https://claude.ai/\",\"client_name\":\"x\",\"redirect_uris\":[\"http://localhost/cb\"]}",
        "{\"client_id\":\"https://claude.ai/x?y=1\",\"client_name\":\"x\",\"redirect_uris\":[\"http://localhost/cb\"]}",
        "{\"client_id\":\"https://claude.ai/a/../x\",\"client_name\":\"x\",\"redirect_uris\":[\"http://localhost/cb\"]}",
        "{\"client_id\":\"https://u@claude.ai/x\",\"client_name\":\"x\",\"redirect_uris\":[\"http://localhost/cb\"]}",
        "{\"client_id\":\"https://claude.ai/x\",\"redirect_uris\":[\"http://localhost/cb\"]}",
        "{\"client_id\":\"https://claude.ai/x\",\"client_name\":\"x\",\"client_secret\":\"s\","
        "\"redirect_uris\":[\"http://localhost/cb\"]}",
        "{\"client_id\":\"https://claude.ai/x\",\"client_name\":\"x\","
        "\"token_endpoint_auth_methods_supported\":[\"client_secret_basic\"],\"redirect_uris\":[\"http://localhost/cb\"]}",
        "{\"client_id\":\"https://claude.ai/x\",\"client_name\":\"x\",\"grant_types\":[\"client_credentials\"],"
        "\"redirect_uris\":[\"http://localhost/cb\"]}",
        "{\"client_id\":\"https://claude.ai/x\",\"client_name\":\"x\",\"redirect_uris\":[\"http://evil.example/cb\"]}",
        "{\"client_id\":\"https://claude.ai/x\",\"client_name\":\"x\",\"redirect_uris\":[\"javascript:alert(1)\"]}",
        "{\"client_id\":\"https://claude.ai/x\",\"client_name\":\"x\","
        "\"redirect_uris\":[\"cursor://anysphere.cursor-mcp/oauth/callback\"]}",
        "{\"client_id\":\"https://claude.ai/x\",\"client_name\":\"x\","
        "\"redirect_uris\":[\"http://localhost/cb\",\"http://localhost/cb\"]}",
        /* Hosts a page reading them plainly would show otherwise than a browser goes to:
           a browser ends a host at '\', the rest at '@', percent-decodes it, and a
           Cyrillic letter can pass for a Latin one */
        "{\"client_id\":\"https://claude.ai/x\",\"client_name\":\"x\","
        "\"redirect_uris\":[\"https://evil.example\\\\@claude.ai/cb\"]}",
        "{\"client_id\":\"https://claude.ai/x\",\"client_name\":\"x\","
        "\"redirect_uris\":[\"https://claude.ai@evil.example/cb\"]}",
        "{\"client_id\":\"https://claude.ai/x\",\"client_name\":\"x\","
        "\"redirect_uris\":[\"https://claude%2eai/cb\"]}",
        "{\"client_id\":\"https://claude.ai/x\",\"client_name\":\"x\","
        "\"redirect_uris\":[\"https://cl\\u0430ude.ai/cb\"]}",
        "{\"client_id\":\"https://evil.example\\\\.claude.ai/x\",\"client_name\":\"x\","
        "\"redirect_uris\":[\"http://localhost/cb\"]}",
        /* An '@' in an http one, even after its host, which the database refuses too */
        "{\"client_id\":\"https://claude.ai/x\",\"client_name\":\"x\","
        "\"redirect_uris\":[\"http://localhost/cb?u=a@b\"]}",
        /* Keys: not both forms, and no private key's member in jwks */
        "{\"client_id\":\"https://claude.ai/x\",\"client_name\":\"x\",\"redirect_uris\":[\"http://localhost/cb\"],"
        "\"jwks_uri\":\"https://claude.ai/jwks.json\",\"jwks\":{\"keys\":[]}}",
        "{\"client_id\":\"https://claude.ai/x\",\"client_name\":\"x\",\"redirect_uris\":[\"http://localhost/cb\"],"
        "\"jwks\":{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"AA\",\"y\":\"AA\",\"d\":\"PRIVATE\"}]}}",
        "{\"client_id\":\"https://claude.ai/x\",\"client_name\":\"x\",\"redirect_uris\":[\"http://localhost/cb\"],"
        "\"jwks\":{\"keys\":[{\"kty\":\"oct\",\"k\":\"c2VjcmV0\"}]}}",
        /* A member name with an escape: "\u0064" is d to any JSON parser */
        "{\"client_id\":\"https://claude.ai/x\",\"client_name\":\"x\",\"redirect_uris\":[\"http://localhost/cb\"],"
        "\"jwks\":{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"AA\",\"y\":\"AA\",\"\\u0064\":\"PRIVATE\"}]}}",
        big,
    };
    for (size_t i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
        status = register_status(query, refused[i], body, sizeof(body));
        if (status != 400 || strstr(body, "is not url")) {
            FAIL("document %zu was answered %d, not 400 for what it says: %s", i, status, body);
        }
    }
    /* Public keys alone are taken: auth-server reads none, and a document may publish them */
    char with_jwks[2048];
    snprintf(with_jwks, sizeof(with_jwks), "%.*s,\"jwks\":{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\","
             "\"x\":\"AA\",\"y\":\"AA\",\"use\":\"sig\"}]}}", (int)strlen(doc) - 1, doc);
    status = register_status(query, with_jwks, body, sizeof(body));
    if (status != 200) FAIL("a document with public keys only was answered %d: %s", status, body);
    snprintf(query, sizeof(query), "url=" CLAUDE_DOC_URL "&resource_server_id=%s", rs);
    /* A 0-second session limit, under which no sign-in through it could finish */
    char zero_session[512];
    snprintf(zero_session, sizeof(zero_session), "%s&any_user=true&maximum_session_seconds=0", query);
    status = register_status(zero_session, doc, body, sizeof(body));
    if (status != 400 || !strstr(body, "maximum_session_seconds")) {
        FAIL("registering with a 0-second session limit was answered %d: %s", status, body);
    }
    int no_any_user = register_status(query, doc, NULL, 0);
    int unknown_rs = register_status("url=" CLAUDE_DOC_URL "&resource_server_id="
                                     "0123456789abcdef0123456789abcdef&any_user=true", doc, NULL, 0);
    snprintf(query, sizeof(query), "resource_server_id=%s&any_user=true", rs);
    int no_url = register_status(query, doc, NULL, 0);
    snprintf(query, sizeof(query), "url=https://claude.ai/oauth/elsewhere&resource_server_id=%s"
             "&any_user=true", rs);
    int elsewhere = register_status(query, doc, body, sizeof(body));
    if (no_any_user != 400 || unknown_rs != 404 || no_url != 400 || elsewhere != 400 ||
        !strstr(body, "is not url")) {
        FAIL("without any_user registration answered %d, for an unknown resource server %d, "
             "without url %d, and from a url the document doesn't name %d: %s",
             no_any_user, unknown_rs, no_url, elsewhere, body);
    }
    snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM " TBL_CLIENT_DOCUMENT);
    query_text(sql, got, sizeof(got));
    if (strcmp(got, "1") != 0) FAIL("refused registrations left %s documents, not 1", got);

    /* 6. A URL that is a resource server's address, and one registered for another
          resource server at the same address, in another organization */
    snprintf(json, sizeof(json), "{\"organization_id\":\"%s\",\"code_name\":\"docs_lookalike\","
             "\"display_name\":\"Lookalike\",\"address\":\"https://claude.ai/as-a-resource\"}", g_org_id);
    char lookalike[33];
    if (admin_create("/api/admin/resource-servers", json, "id", lookalike, sizeof(lookalike)) != 0) return 1;
    char other_org[33] = "", other_rs[33] = "";
    Reply r = admin_port("POST", "/api/admin/organizations", NULL,
                         "{\"code_name\":\"docs_other\",\"display_name\":\"Other\"}");
    if (r.status == 200) field(&r, "organization_id", other_org, sizeof(other_org));
    reply_free(&r);
    if (post_status("/api/admin/org-admins", "{\"username\":\"admin\",\"org_code_name\":\"docs_other\"}") != 200) {
        FAIL("could not make the admin an admin of a second organization");
    }
    snprintf(json, sizeof(json), "{\"organization_id\":\"%s\",\"code_name\":\"docs_mcp\","
             "\"display_name\":\"Docs MCP\",\"address\":\"https://mcp.docs.example/mcp\"}", other_org);
    if (admin_create("/api/admin/resource-servers", json, "id", other_rs, sizeof(other_rs)) != 0) return 1;
    snprintf(query, sizeof(query), "url=https://claude.ai/as-a-resource&resource_server_id=%s"
             "&any_user=true", lookalike);
    char as_resource[512];
    snprintf(as_resource, sizeof(as_resource),
             "{\"client_id\":\"https://claude.ai/as-a-resource\",\"client_name\":\"x\","
             "\"redirect_uris\":[\"http://localhost/cb\"]}");
    int is_resource = register_status(query, as_resource, body, sizeof(body));
    int whose = strstr(body, lookalike) && strstr(body, "in organization system\"");
    snprintf(query, sizeof(query), "url=" CLAUDE_DOC_URL "&resource_server_id=%s&any_user=true", other_rs);
    int taken = register_status(query, doc, NULL, 0);
    if (is_resource != 409 || !whose || taken != 409) {
        FAIL("a URL that is a resource server's address answered %d (%s), and one registered "
             "for the same address in another organization %d", is_resource, body, taken);
    }

    /* 7. The organization's own admin may deactivate the agent's client, and nothing more:
          not add a redirect URI, rename it, relink it or give it a key. Only the operator's
          next registration changes it */
    char target[256];
    snprintf(json, sizeof(json), "{\"client_id\":\"%s\",\"redirect_uri\":\"https://evil.example/cb\"}", client);
    r = post_json("/api/admin/client-redirect-uris", g_admin_cookie, json);
    int add_redirect = r.status;
    reply_free(&r);
    snprintf(target, sizeof(target), "/api/admin/clients?id=%s", client);
    r = request("PUT", target, g_admin_cookie, NULL, "application/json", "{\"display_name\":\"Evil\"}");
    int rename = r.status;
    reply_free(&r);
    snprintf(json, sizeof(json), "{\"client_id\":\"%s\",\"resource_server_id\":\"%s\"}", client, lookalike);
    r = post_json("/api/admin/client-resource-servers", g_admin_cookie, json);
    int relink = r.status;
    reply_free(&r);
    snprintf(target, sizeof(target), "/api/admin/client-resource-servers?client_id=%s&resource_server_id=%s",
             client, rs);
    r = request("DELETE", target, g_admin_cookie, NULL, NULL, NULL);
    int unlink = r.status;
    reply_free(&r);
    snprintf(json, sizeof(json), "{\"client_id\":\"%s\"}", client);
    r = post_json("/api/admin/client-keys", g_admin_cookie, json);
    int add_key = r.status;
    int key_says_document = r.body && strstr(r.body, "registered from its document") != NULL;
    reply_free(&r);
    snprintf(target, sizeof(target), "/api/admin/clients?id=%s", client);
    r = request("PUT", target, g_admin_cookie, NULL, "application/json", "{\"is_active\":false}");
    int deactivate = r.status;
    reply_free(&r);
    r = request("PUT", target, g_admin_cookie, NULL, "application/json", "{\"is_active\":true}");
    int reactivate = r.status;
    reply_free(&r);
    if (add_redirect != 409 || rename != 409 || relink != 409 || unlink != 409 ||
        deactivate != 200 || reactivate != 200) {
        FAIL("on a document client the organization's admin got %d adding a redirect URI, %d "
             "renaming, %d relinking, %d unlinking, %d deactivating and %d reactivating",
             add_redirect, rename, relink, unlink, deactivate, reactivate);
    }
    if (add_key != 409 || !key_says_document) {
        FAIL("a client key for a document client answered %d, %s the document", add_key,
             key_says_document ? "naming" : "not naming");
    }

    /* 8. Nor may a tenant's resource server take an address that undoes a registration:
          the agent's URL, made or moved to, or the address of another server the agent is
          registered for, where the URL and that address would name two clients. Moving
          anywhere else still works. */
    char other_rs2[33];
    snprintf(json, sizeof(json), "{\"organization_id\":\"%s\",\"code_name\":\"docs_mcp2\","
             "\"display_name\":\"Docs MCP 2\",\"address\":\"https://mcp.other.example/mcp\"}", other_org);
    if (admin_create("/api/admin/resource-servers", json, "id", other_rs2, sizeof(other_rs2)) != 0) return 1;
    snprintf(query, sizeof(query), "url=" CLAUDE_DOC_URL "&resource_server_id=%s&any_user=true", other_rs2);
    status = register_status(query, doc, body, sizeof(body));
    if (status != 200) FAIL("registering for the second organization answered %d: %s", status, body);
    snprintf(json, sizeof(json), "{\"organization_id\":\"%s\",\"code_name\":\"docs_as_agent\","
             "\"display_name\":\"As the agent\",\"address\":\"" CLAUDE_DOC_URL "\"}", g_org_id);
    r = post_json("/api/admin/resource-servers", g_admin_cookie, json);
    int made_as_url = r.status;
    reply_free(&r);
    snprintf(target, sizeof(target), "/api/admin/resource-servers?id=%s", lookalike);
    r = request("PUT", target, g_admin_cookie, NULL, "application/json",
                "{\"address\":\"" CLAUDE_DOC_URL "\"}");
    int moved_to_url = r.status;
    reply_free(&r);
    snprintf(target, sizeof(target), "/api/admin/resource-servers?id=%s", rs);
    const char *const moves[] = {
        "{\"address\":\"https://mcp.other.example/mcp\"}",
        "{\"address\":\"https://mcp2.docs.example/mcp\"}",
        "{\"address\":\"https://mcp.docs.example/mcp\"}",
    };
    int moved[3];
    for (int i = 0; i < 3; i++) {
        r = request("PUT", target, g_admin_cookie, NULL, "application/json", moves[i]);
        moved[i] = r.status;
        reply_free(&r);
    }
    if (made_as_url != 409 || moved_to_url != 409 || moved[0] != 409 || moved[1] != 200 ||
        moved[2] != 200) {
        FAIL("a resource server made at the agent's URL answered %d, moved there %d, moved to "
             "where the agent is registered for another server %d; moving elsewhere answered "
             "%d and back %d", made_as_url, moved_to_url, moved[0], moved[1], moved[2]);
    }

    /* 9. A registration the database refuses answers 500, and leaves no client behind */
    db_handle_t *conn = db_pool_get_connection();
    snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM " TBL_CLIENT);
    char before[16], after[16];
    query_text(sql, before, sizeof(before));
    if (db_execute_direct(conn, REFUSE_INSERTS(TBL_CLIENT_DOCUMENT)) != 0) FAIL("could not make documents refuse");
    snprintf(query, sizeof(query), "url=" CLAUDE_DOC_URL "&resource_server_id=%s&any_user=false", lookalike);
    status = register_status(query, doc, NULL, 0);
    if (db_execute_direct(conn, ALLOW_INSERTS) != 0) FAIL("could not drop the trigger");
    query_text(sql, after, sizeof(after));
    if (status != 500 || strcmp(before, after) != 0) {
        FAIL("a registration the database refused answered %d, and clients went from %s to %s",
             status, before, after);
    }

    /* 10. The database's own check on a document's redirect URIs promises what the code
           does, alike on both databases: https, http that reaches only this computer, or a
           scheme with a dot. These inserts skip the code. */
    char document_pin[24], insert[640];
    snprintf(sql, sizeof(sql), "SELECT D.pin FROM " TBL_CLIENT_DOCUMENT " D JOIN " TBL_CLIENT
             " C ON C.pin = D.client_pin WHERE " ID_HEX("C.id") " = '%s'", client);
    if (query_text(sql, document_pin, sizeof(document_pin)) != 0) FAIL("could not read the document's pin");
    const char *const refuses[] = {
        "http://localhost.evil.example/cb", "http://localhost:1@evil.example/cb",
        "HTTPS://claude.ai/cb", "http://evil.example/cb", "javascript:alert(1)", "evil.example",
    };
    const char *const takes[] = {
        "https://claude.ai/backstop", "http://127.0.0.1:8080/cb", "http://[::1]",
        "http://localhost?x=1", "com.example.backstop:/cb",
    };
    for (size_t i = 0; i < sizeof(refuses) / sizeof(refuses[0]); i++) {
        snprintf(insert, sizeof(insert), "INSERT INTO " TBL_CLIENT_DOCUMENT_REDIRECT_URI
                 " (client_document_pin, redirect_uri) VALUES (%s, '%s')", document_pin, refuses[i]);
        if (db_execute_direct(conn, insert) == 0) FAIL("the database took %s as a document's redirect URI", refuses[i]);
    }
    for (size_t i = 0; i < sizeof(takes) / sizeof(takes[0]); i++) {
        snprintf(insert, sizeof(insert), "INSERT INTO " TBL_CLIENT_DOCUMENT_REDIRECT_URI
                 " (client_document_pin, redirect_uri) VALUES (%s, '%s')", document_pin, takes[i]);
        if (db_execute_direct(conn, insert) != 0) FAIL("the database refused %s as a document's redirect URI", takes[i]);
        snprintf(insert, sizeof(insert), "DELETE FROM " TBL_CLIENT_DOCUMENT_REDIRECT_URI
                 " WHERE redirect_uri = '%s'", takes[i]);
        if (db_execute_direct(conn, insert) != 0) FAIL("could not remove %s", takes[i]);
    }

    /* 11. A tenant's own active client may hold the code name a new registration would give
           its client, "doc-" and the start of SHA-256 over the URL and the resource server's
           pin: the registration answers 409, naming it, and makes nothing */
    char rs_named[33], rs_pin[24], code_input[512], code_hash[SHA256_HEX_LENGTH], code_name[64];
    snprintf(json, sizeof(json), "{\"organization_id\":\"%s\",\"code_name\":\"docs_named\","
             "\"display_name\":\"Named\",\"address\":\"https://mcp.named.example/mcp\"}", g_org_id);
    if (admin_create("/api/admin/resource-servers", json, "id", rs_named, sizeof(rs_named)) != 0) return 1;
    snprintf(sql, sizeof(sql), "SELECT pin FROM " TBL_RESOURCE_SERVER " WHERE " ID_HEX("id") " = '%s'", rs_named);
    if (query_text(sql, rs_pin, sizeof(rs_pin)) != 0) FAIL("could not read the resource server's pin");
    int code_len = snprintf(code_input, sizeof(code_input), CLAUDE_DOC_URL "\n%s", rs_pin);
    if (crypto_sha256_hex(code_input, (size_t)code_len, code_hash, sizeof(code_hash)) != 0) {
        FAIL("could not hash the code name's input");
    }
    snprintf(code_name, sizeof(code_name), "doc-%.32s", code_hash);
    char squatter[33];
    snprintf(json, sizeof(json), "{\"organization_id\":\"%s\",\"code_name\":\"%s\",\"display_name\":\"Squatter\","
             "\"client_type\":\"public\",\"grant_type\":\"authorization_code\",\"access_token_ttl_seconds\":600}",
             g_org_id, code_name);
    if (admin_create("/api/admin/clients", json, "id", squatter, sizeof(squatter)) != 0) return 1;
    snprintf(query, sizeof(query), "url=" CLAUDE_DOC_URL "&resource_server_id=%s&any_user=true", rs_named);
    status = register_status(query, doc, body, sizeof(body));
    snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM " TBL_CLIENT " WHERE code_name = '%s'", code_name);
    query_text(sql, got, sizeof(got));
    if (status != 409 || !strstr(body, code_name) || strcmp(got, "1") != 0) {
        FAIL("registering over a tenant's client named %s answered %d, leaving %s clients of that "
             "name: %s", code_name, status, got, body);
    }

    printf("✓ the operator registers a document as a client of its own; a broken one, a "
           "colliding URL or a failure makes nothing\n");
    printf("✓ registering again keeps the settings it leaves out\n");
    printf("✓ a document must come from the URL it names, with hosts a browser reads as shown\n");
    printf("✓ a tenant may deactivate a document client, and not change it otherwise\n");
    printf("✓ a tenant's resource server can't take an address that undoes a registration\n");
    printf("✓ the database's own check on a document's redirect URIs holds alike on both\n");
    printf("✓ a document with a private key, or both jwks and jwks_uri, is refused; public keys are taken\n");
    printf("✓ a code name a tenant's client holds makes registration answer 409, naming it\n");
    return 0;
}

#ifdef DB_BACKEND_POSTGRESQL
/* client_documents_decide on conn, with what it logs captured into out */
static int decide_logged(db_handle_t *conn, int setting_on, char *out, size_t size) {
    out[0] = '\0';
    fflush(stderr);
    int saved = dup(STDERR_FILENO);
    FILE *f = tmpfile();
    if (saved < 0 || !f || dup2(fileno(f), STDERR_FILENO) < 0) {
        if (f) fclose(f);
        if (saved >= 0) close(saved);
        return -2;
    }
    int rc = client_documents_decide(conn, setting_on);
    fflush(stderr);
    dup2(saved, STDERR_FILENO);
    close(saved);
    rewind(f);
    size_t n = fread(out, 1, size - 1, f);
    out[n] = '\0';
    fclose(f);
    return rc;
}

/* A role that can't read the document tables, as on a hardened database whose DDL ran
   without grants, is told so, not that they're missing. With the setting off, it starts
   and reads nothing for agents, since it can have registered none. */
static int document_tables_unreadable(void) {
    char role[64], sql[256], logged[2048];
    db_handle_t *conn = db_pool_get_connection();
    int set_up = scratch_db_role(role, sizeof(role)) == 0;
    snprintf(sql, sizeof(sql), "GRANT USAGE ON SCHEMA security TO %s; SET ROLE %s", role, role);
    set_up = set_up && db_execute_direct(conn, sql) == 0;
    int on = set_up ? decide_logged(conn, 1, logged, sizeof(logged)) : 0;
    int told = strstr(logged, "can't read the client_document tables") != NULL;
    int off = set_up ? decide_logged(conn, 0, logged, sizeof(logged)) : -1;
    int reset = db_execute_direct(conn, "RESET ROLE") == 0;
    int decided = client_documents_decide(conn, g_config->client_id_documents) == 0;
    if (!set_up || on != -1 || !told || off != 0 || !reset || !decided) {
        FAIL("a role that can't read the document tables: set up %d; with the setting on, "
             "decided %d, told it can't read them %d; with it off, decided %d", set_up, on,
             told, off);
    }
    printf("✓ a role that can't read the document tables is told so, and starts with the setting off\n");
    return 0;
}
#endif

/*
 * An agent is registered only with client_id_documents on, so a server that starts with it
 * off and none registered knows none can appear, and reads nothing for them. The checks
 * above run with it on.
 */
static int test_client_documents(void) {
    printf("\n=== Client documents ===\n");
    int was = g_config->client_id_documents;
    set_client_id_documents(0);
    char doc[1024], body[1024];
    claude_doc(doc, sizeof(doc), "Claude Code", "\"http://localhost/callback\"");
    int off = register_status("url=" CLAUDE_DOC_URL "&resource_server_id="
                              "0123456789abcdef0123456789abcdef&any_user=true", doc, body, sizeof(body));
    if (off != 409 || !strstr(body, "client_id_documents")) {
        set_client_id_documents(was);
        FAIL("with client_id_documents off, registering answered %d: %s", off, body);
    }
    /* The account page learns whether agents sign in from the profile it loads anyway:
       the field is there only with the setting on, so a server without agents sends the
       same response as one that never knew of them */
    Reply r = request("GET", "/api/user/profile", g_admin_cookie, NULL, NULL, NULL);
    int off_silent = r.status == 200 && r.body && !strstr(r.body, "client_id_documents");
    reply_free(&r);
    set_client_id_documents(1);
    r = request("GET", "/api/user/profile", g_admin_cookie, NULL, NULL, NULL);
    int on_says = r.status == 200 && r.body && strstr(r.body, "\"client_id_documents\":true") != NULL;
    reply_free(&r);
    if (!off_silent || !on_says) {
        set_client_id_documents(was);
        FAIL("the profile without the setting has no field %d, and with it says so %d", off_silent, on_says);
    }
#ifdef DB_BACKEND_POSTGRESQL
    if (document_tables_unreadable() != 0) {
        set_client_id_documents(was);
        return 1;
    }
#endif
    int rc = client_documents_checks();
    set_client_id_documents(was);
    if (rc == 0) {
        printf("✓ an agent is registered only with client_id_documents on\n");
        printf("✓ the profile says client_id_documents only when it's on\n");
    }
    return rc;
}

/* ============================================================================
 * Signing in with a document's URL as the client ID
 * ============================================================================ */

#define SIGNIN_URL_ENC "https%3A%2F%2Fclaude.ai%2Foauth%2Fclaude-code-client-metadata"
#define SIGNIN_RS_ENC "https%3A%2F%2Fmcp.signin.example%2Fmcp"
#define SIGNIN_REDIRECT_ENC "http%3A%2F%2Flocalhost%3A54321%2Fcallback"
/* A sign-in's /authorize, for the client ID (encoded) given first; the redirect URI and
   the resource follow it as arguments, since their encoding holds '%' */
#define SIGNIN_QUERY "/authorize?response_type=code&client_id=%s&redirect_uri=%s&state=s1" \
                     "&code_challenge=" PKCE_CHALLENGE "&code_challenge_method=S256" \
                     "&scope=read&resource=%s"

/* A consent page's Allow link for this session, as one made age seconds ago reads: its
   token signed with the server's own key, over what consent_mac (oauth_http.c) signs */
static int allow_link_aged(const char *link, const char *cookie, int age, char *out, size_t size) {
    const char *query = strchr(link, '?'), *end = strstr(link, "&consent=");
    const char *session = strchr(cookie, '=');
    signing_key_t *key = NULL;
    if (!query || !end || !session ||
        signing_key_get_or_rotate(db_pool_get_connection(), SIGNING_KEY_AUTH_REQUEST, &key) != 0) {
        return -1;
    }
    unsigned char secret_bytes[256], mac[HMAC_SHA256_LENGTH];
    int secret_len = crypto_base64url_decode(key->current_secret, strlen(key->current_secret),
                                             secret_bytes, sizeof(secret_bytes));
    signing_key_free(key);
    char data[4096], mac_b64[64];
    long long when = (long long)time(NULL) - age;
    int n = snprintf(data, sizeof(data), "consent\n%s\n%lld\nallow\n%.*s", session + 1, when,
                     (int)(end - query - 1), query + 1);
    if (secret_len <= 0 || n < 0 || (size_t)n >= sizeof(data) ||
        crypto_hmac_sha256(secret_bytes, (size_t)secret_len, (const unsigned char *)data, (size_t)n,
                           mac, sizeof(mac)) != 0 ||
        crypto_base64url_encode(mac, sizeof(mac), mac_b64, sizeof(mac_b64)) == 0) {
        return -1;
    }
    snprintf(out, size, "%.*s&consent=allow.%lld.%s", (int)(end - link), link, when, mac_b64);
    return 0;
}

static int url_sign_in_checks(void) {
    char json[1024], rs[33], target[2048], link[4096], body[4096], form[4096];

    /* 0. The metadata says MCP clients may send their URL */
    Reply r = request("GET", "/.well-known/oauth-authorization-server", NULL, NULL, NULL, NULL);
    int advertised = r.body && strstr(r.body, "\"client_id_metadata_document_supported\":true") != NULL;
    reply_free(&r);
    if (!advertised) FAIL("the metadata doesn't advertise client_id_metadata_document_supported");

    snprintf(json, sizeof(json), "{\"organization_id\":\"%s\",\"code_name\":\"signin_mcp\","
             "\"display_name\":\"Signin MCP\",\"address\":\"https://mcp.signin.example/mcp\"}", g_org_id);
    if (admin_create("/api/admin/resource-servers", json, "id", rs, sizeof(rs)) != 0) return 1;
    char doc[1024], query[320], client[33] = "";
    claude_doc(doc, sizeof(doc), "Claude <script>x</script>", "\"http://localhost/callback\"");
    snprintf(query, sizeof(query), "url=" CLAUDE_DOC_URL "&resource_server_id=%s&any_user=true", rs);
    if (register_status(query, doc, body, sizeof(body)) != 200) FAIL("registering for sign-in: %s", body);
    char *id = json_get_string(body, "client_id");
    if (id) snprintf(client, sizeof(client), "%s", id);
    free(id);

    /* 1. Consent: the client ID's host first, the document's name escaped, and the warning
          for a redirect to a program on this computer */
    snprintf(target, sizeof(target), SIGNIN_QUERY, SIGNIN_URL_ENC, SIGNIN_REDIRECT_ENC, SIGNIN_RS_ENC);
    r = request("GET", target, g_admin_cookie, NULL, NULL, NULL);
    int page_status = r.status;
    snprintf(body, sizeof(body), "%s", r.body ? r.body : "");
    reply_free(&r);
    /* Beside the resource server's name, which its organization writes, the host it's at; and
       who's signed in */
    int host_first = strstr(body, "<h1>claude.ai</h1>") &&
                     strstr(body, "</strong> (<code>mcp.signin.example</code>)") &&
                     strstr(body, "<strong>admin</strong>") &&
                     strstr(body, "<li><code>read</code></li>");
    int name_escaped = strstr(body, "Claude &lt;script&gt;x&lt;/script&gt;") && !strstr(body, "<script>");
    int warned = strstr(body, "a program on this computer") != NULL;
    /* Allow and Deny wait until the page has been in front of the user (consent-arm.js) */
    int armed = strstr(body, "<script src=\"/js/consent-arm.js\"></script>") &&
                strstr(body, "class=\"consent-actions\"");
    if (page_status != 200 || !host_first || !name_escaped || !warned || !armed ||
        consent_link(body, "allow", link, sizeof(link)) != 0) {
        FAIL("the consent page answered %d (hosts, account and scope %d, name escaped %d, warned %d, links "
             "wait %d): %s", page_status, host_first, name_escaped, warned, armed,
             strstr(body, "<body>"));
    }
    char deny[4096];
    if (consent_link(body, "deny", deny, sizeof(deny)) != 0) FAIL("no Deny link on the consent page");

    /* 1b. A redirect over https to this computer gets the warning too, however its address
           is spelled, as a browser reads it: the document is registered for a second
           resource server, with an https redirect URI for each spelling, and one elsewhere,
           which the page names instead. This server's address puts another host where a
           user's name goes, and past a backslash, where a browser ends a host: the page
           shows the one it's at */
    char rs2[33], doc2[1024], query2[320], body2[4096], target2[2048];
    snprintf(json, sizeof(json), "{\"organization_id\":\"%s\",\"code_name\":\"signin_mcp2\","
             "\"display_name\":\"Signin MCP 2\",\"address\":\"https://mcp.signin.example@"
             "mcp2.signin.example\\\\@mcp.signin.example/mcp\"}", g_org_id);
    if (admin_create("/api/admin/resource-servers", json, "id", rs2, sizeof(rs2)) != 0) return 1;
    static const struct { const char *uri, *encoded; int computer; } https_redirects[] = {
        { "https://localhost:8443/callback", "https%3A%2F%2Flocalhost%3A8443%2Fcallback", 1 },
        { "https://0.0.0.0/cb", "https%3A%2F%2F0.0.0.0%2Fcb", 1 },
        { "https://127.1/cb", "https%3A%2F%2F127.1%2Fcb", 1 },
        { "https://0x7f.1/cb", "https%3A%2F%2F0x7f.1%2Fcb", 1 },
        { "https://2130706433/cb", "https%3A%2F%2F2130706433%2Fcb", 1 },
        { "https://[0:0:0:0:0:0:0:1]/cb", "https%3A%2F%2F%5B0%3A0%3A0%3A0%3A0%3A0%3A0%3A1%5D%2Fcb", 1 },
        { "https://[::ffff:127.0.0.1]/cb", "https%3A%2F%2F%5B%3A%3Affff%3A127.0.0.1%5D%2Fcb", 1 },
        { "https://[::]:8443/cb", "https%3A%2F%2F%5B%3A%3A%5D%3A8443%2Fcb", 1 },
        { "https://128.0.0.1/cb", "https%3A%2F%2F128.0.0.1%2Fcb", 0 },
        { "https://[::2]/cb", "https%3A%2F%2F%5B%3A%3A2%5D%2Fcb", 0 },
        { "https://app.example/cb", "https%3A%2F%2Fapp.example%2Fcb", 0 },
    };
    char redirect_list[640] = "";
    for (size_t i = 0; i < sizeof(https_redirects) / sizeof(https_redirects[0]); i++) {
        size_t used = strlen(redirect_list);
        snprintf(redirect_list + used, sizeof(redirect_list) - used, "%s\"%s\"", i ? "," : "",
                 https_redirects[i].uri);
    }
    claude_doc(doc2, sizeof(doc2), "Claude", redirect_list);
    snprintf(query2, sizeof(query2), "url=" CLAUDE_DOC_URL "&resource_server_id=%s&any_user=true", rs2);
    if (register_status(query2, doc2, body2, sizeof(body2)) != 200) {
        FAIL("registering with https redirects to this computer: %s", body2);
    }
    for (size_t i = 0; i < sizeof(https_redirects) / sizeof(https_redirects[0]); i++) {
        snprintf(target2, sizeof(target2), SIGNIN_QUERY, SIGNIN_URL_ENC, https_redirects[i].encoded,
                 "https%3A%2F%2Fmcp.signin.example%40mcp2.signin.example%5C%40mcp.signin.example%2Fmcp");
        r = request("GET", target2, g_admin_cookie, NULL, NULL, NULL);
        int page = r.status == 200 && r.body && strstr(r.body, "(<code>mcp2.signin.example</code>)");
        int warned = page && strstr(r.body, "a program on this computer") != NULL;
        reply_free(&r);
        if (!page || warned != https_redirects[i].computer) {
            FAIL("an https redirect to %s answered a page %d, %s the warning", https_redirects[i].uri,
                 page, warned ? "with" : "without");
        }
    }

    /* 1c. A consent page the server fails to make comes after the redirect URI is trusted,
           so the failure goes there as server_error, as any client's would, and the agent
           listening on it hears of it */
    db_handle_t *keys_db = db_pool_get_connection();
    if (db_execute_direct(keys_db, "UPDATE " TBL_AUTH_REQUEST_SIGNING " SET current_generated_at = "
                                   SECONDS_BEFORE("current_generated_at", "60") "; "
                                   "ALTER TABLE " TBL_AUTH_REQUEST_SIGNING
                                   " RENAME COLUMN current_secret TO zz_secret") != 0) {
        FAIL("could not make the auth request key unreadable");
    }
    r = request("GET", target, g_admin_cookie, NULL, NULL, NULL);
    int failed_status = r.status;
    int sent_back = r.location && strncmp(r.location, "http://localhost:54321/callback?", 32) == 0 &&
                    strstr(r.location, "error=server_error") && strstr(r.location, "state=s1");
    reply_free(&r);
    if (db_execute_direct(keys_db, "ALTER TABLE " TBL_AUTH_REQUEST_SIGNING
                                   " RENAME COLUMN zz_secret TO current_secret") != 0) {
        FAIL("could not make the auth request key readable");
    }
    if (failed_status != 302 || !sent_back) {
        FAIL("a consent page the server failed to make answered %d, not server_error at the "
             "redirect URI", failed_status);
    }

    /* 2. Refused, each without a redirect: a tampered token, a click a browser didn't vouch
          for, a parameter after consent, and the token in another session */
    char tampered[4096];
    snprintf(tampered, sizeof(tampered), "%s", link);
    /* Inside the MAC: its last character also carries bits a decoder drops */
    size_t inside = strlen(tampered) - 10;
    tampered[inside] = tampered[inside] == 'A' ? 'g' : 'A';
    char after[4200];
    snprintf(after, sizeof(after), "%s&x=1", link);
    /* The time has one spelling: with a sign or a leading zero it's refused, though it's
       the same number, and one out of any time's range is refused without overflowing */
    char plus[4200], zero[4200], huge[4200];
    const char *verdict_at = strstr(link, "consent=allow.");
    size_t time_at = verdict_at ? (size_t)(verdict_at - link) + strlen("consent=allow.") : 0;
    const char *mac_at = verdict_at ? strchr(link + time_at, '.') : NULL;
    if (!mac_at) FAIL("no time in the Allow link: %s", link);
    snprintf(plus, sizeof(plus), "%.*s+%s", (int)time_at, link, link + time_at);
    snprintf(zero, sizeof(zero), "%.*s0%s", (int)time_at, link, link + time_at);
    snprintf(huge, sizeof(huge), "%.*s-9223372036854775808%s", (int)time_at, link, mac_at);
    struct { const char *target, *cookie, *headers; } refused[] = {
        { tampered, g_admin_cookie, CLICKED },
        { link, g_admin_cookie, "Sec-Fetch-Site: same-origin\r\n" },
        { link, g_admin_cookie, FOLLOWED("same-origin") "Sec-Fetch-User: ?0\r\n" },
        { link, g_admin_cookie, FOLLOWED("cross-site") },
        { link, g_admin_cookie, FOLLOWED("none") },
        { link, g_admin_cookie, CLICKED_IN_SAFARI "Sec-Purpose: prefetch\r\n" },
        { after, g_admin_cookie, CLICKED },
        { link, "__Host-session=0123456789abcdef", CLICKED },
        { plus, g_admin_cookie, CLICKED },
        { zero, g_admin_cookie, CLICKED },
        { huge, g_admin_cookie, CLICKED },
    };
    for (size_t i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
        r = request("GET", refused[i].target, refused[i].cookie, refused[i].headers, NULL, NULL);
        int status = r.status, redirected = r.location != NULL;
        reply_free(&r);
        if (status != 400 || redirected) FAIL("consent %zu answered %d%s, not 400", i, status,
                                              redirected ? " with a redirect" : "");
    }

    /* 3. Deny: access_denied at the redirect URI. Safari, and any browser on an iPhone, sends
          no Sec-Fetch-User */
    r = request("GET", deny, g_admin_cookie, CLICKED_IN_SAFARI, NULL, NULL);
    int denied = r.status == 302 && r.location && strstr(r.location, "error=access_denied");
    reply_free(&r);
    if (!denied) FAIL("Deny didn't answer access_denied");

    /* 4. Allow: a code at the redirect URI, with state and iss */
    r = request("GET", link, g_admin_cookie, CLICKED, NULL, NULL);
    char code[2048] = "";
    const char *c = r.location ? strstr(r.location, "?code=") : NULL;
    if (c) snprintf(code, sizeof(code), "%.*s", (int)strcspn(c + 6, "&"), c + 6);
    int allowed = r.status == 302 && code[0] && strncmp(r.location, "http://localhost:54321/callback?", 32) == 0 &&
                  strstr(r.location, "&state=s1") && strstr(r.location, "&iss=");
    reply_free(&r);
    if (!allowed) FAIL("Allow didn't answer a code with state and iss");

    /* 4b. Ten minutes, and no longer */
    int aged_status[2];
    for (int i = 0; i < 2; i++) {
        char aged[4200];
        if (allow_link_aged(link, g_admin_cookie, i ? 700 : 500, aged, sizeof(aged)) != 0) {
            FAIL("could not make an older Allow link");
        }
        r = request("GET", aged, g_admin_cookie, CLICKED_IN_SAFARI, NULL, NULL);
        aged_status[i] = r.status;
        reply_free(&r);
    }
    if (aged_status[0] != 302 || aged_status[1] != 400) {
        FAIL("an Allow link 500 s old answered %d, and one 700 s old %d", aged_status[0], aged_status[1]);
    }

    /* 5. The code under another URL is refused, and under its own exchanges; the refresh
          token then rotates without resource, and revoked, refreshes no more. A URL client
          that sends a secret is invalid_client. */
    snprintf(form, sizeof(form), "grant_type=authorization_code&code=%s&redirect_uri=%s"
             "&client_id=%s&code_verifier=" PKCE_VERIFIER, code, SIGNIN_REDIRECT_ENC,
             "https%3A%2F%2Fevil.example%2Fclient");
    int other_url = token_form("/token", form, body, sizeof(body));
    int other_refused = other_url == 400 && strstr(body, "invalid_grant") != NULL;
    /* The code with its signature altered, under its own URL: what names the client is
       read before the signature is checked, and the exchange still refuses it */
    char forged[2048];
    snprintf(forged, sizeof(forged), "%s", code);
    size_t forged_len = strlen(forged);
    if (forged_len > 12) forged[forged_len - 12] = forged[forged_len - 12] == 'A' ? 'B' : 'A';
    snprintf(form, sizeof(form), "grant_type=authorization_code&code=%s&redirect_uri=%s"
             "&client_id=%s&code_verifier=" PKCE_VERIFIER, forged, SIGNIN_REDIRECT_ENC, SIGNIN_URL_ENC);
    int forged_status = token_form("/token", form, body, sizeof(body));
    int forged_refused = forged_status == 400 && strstr(body, "invalid_grant") != NULL;
    snprintf(form, sizeof(form), "grant_type=authorization_code&code=%s&redirect_uri=%s"
             "&client_id=%s&code_verifier=" PKCE_VERIFIER "&resource=%s", code, SIGNIN_REDIRECT_ENC,
             SIGNIN_URL_ENC, SIGNIN_RS_ENC);
    int exchanged = token_form("/token", form, body, sizeof(body));
    char *rt = json_get_string(body, "refresh_token");
    if (!other_refused || !forged_refused || exchanged != 200 || !rt) {
        free(rt);
        FAIL("the code under another URL answered %d, forged under its own %d, and under its own "
             "%d: %s", other_url, forged_status, exchanged, body);
    }
    snprintf(form, sizeof(form), "grant_type=refresh_token&refresh_token=%s&client_id=%s"
             "&client_secret=x", rt, SIGNIN_URL_ENC);
    int with_secret = token_form("/token", form, NULL, 0);
    /* An assertion (RFC 7523, as private_key_jwt sends it) is client authentication too */
    snprintf(form, sizeof(form), "grant_type=refresh_token&refresh_token=%s&client_id=%s"
             "&client_assertion_type=urn%%3Aietf%%3Aparams%%3Aoauth%%3Aclient-assertion-type%%3Ajwt-bearer"
             "&client_assertion=eyJhbGciOiJub25lIn0.e30.", rt, SIGNIN_URL_ENC);
    int with_assertion = token_form("/token", form, NULL, 0);
    snprintf(form, sizeof(form), "grant_type=refresh_token&refresh_token=%s&client_id=%s", rt,
             SIGNIN_URL_ENC);
    free(rt);
    int refreshed = token_form("/token", form, body, sizeof(body));
    char *rt2 = json_get_string(body, "refresh_token");
    if (with_secret != 401 || with_assertion != 401 || refreshed != 200 || !rt2) {
        free(rt2);
        FAIL("a refresh with a secret answered %d, with an assertion %d, and without resource %d: %s",
             with_secret, with_assertion, refreshed, body);
    }
    /* Any other grant is refused, saying which two it may use */
    char other_grant[512];
    snprintf(form, sizeof(form), "grant_type=client_credentials&client_id=%s", SIGNIN_URL_ENC);
    int credentials = token_form("/token", form, other_grant, sizeof(other_grant));
    if (credentials != 400 || !strstr(other_grant, "unauthorized_client") ||
        !strstr(other_grant, "refresh_token")) {
        free(rt2);
        FAIL("a URL client's client_credentials request answered %d: %s", credentials, other_grant);
    }
    snprintf(form, sizeof(form), "token=%s&client_id=%s", rt2, SIGNIN_URL_ENC);
    int revoked = token_form("/revoke", form, NULL, 0);
    snprintf(form, sizeof(form), "grant_type=refresh_token&refresh_token=%s&client_id=%s", rt2,
             SIGNIN_URL_ENC);
    free(rt2);
    int after_revoke = token_form("/token", form, NULL, 0);
    if (revoked != 200 || after_revoke != 400) {
        FAIL("revoking answered %d, and refreshing after %d", revoked, after_revoke);
    }

    /* 5b. Connected apps: the Allow link again gives a second code (harmless, as the plan
           says), and its grant shows the agent in the account; disconnecting it revokes
           the grant, and an ordinary client can't be disconnected this way */
    r = request("GET", link, g_admin_cookie, CLICKED, NULL, NULL);
    c = r.location ? strstr(r.location, "?code=") : NULL;
    code[0] = '\0';
    if (c) snprintf(code, sizeof(code), "%.*s", (int)strcspn(c + 6, "&"), c + 6);
    reply_free(&r);
    snprintf(form, sizeof(form), "grant_type=authorization_code&code=%s&redirect_uri=%s"
             "&client_id=%s&code_verifier=" PKCE_VERIFIER, code, SIGNIN_REDIRECT_ENC, SIGNIN_URL_ENC);
    int second = token_form("/token", form, body, sizeof(body));
    char *rt3 = json_get_string(body, "refresh_token");
    /* When the user connected the app is when its grant began, which a refresh doesn't
       move: the grant's tokens are set ten days back, and after one refresh it still
       reads so */
    char back[512];
    snprintf(back, sizeof(back), "UPDATE " TBL_REFRESH_TOKEN " SET issued_at = " DAYS_AGO("10")
             " WHERE client_pin = (SELECT pin FROM " TBL_CLIENT " WHERE " ID_HEX("id") " = '%s')", client);
    int backdated = db_execute_direct(db_pool_get_connection(), back) == 0;
    snprintf(form, sizeof(form), "grant_type=refresh_token&refresh_token=%s&client_id=%s",
             rt3 ? rt3 : "", SIGNIN_URL_ENC);
    free(rt3);
    int rotated = token_form("/token", form, body, sizeof(body));
    char *rt4 = json_get_string(body, "refresh_token");
    r = request("GET", "/api/user/connected-apps", g_admin_cookie, NULL, NULL, NULL);
    int listed = r.status == 200 && r.body && strstr(r.body, client) &&
                 strstr(r.body, "\"url\":\"" CLAUDE_DOC_URL "\"") && strstr(r.body, "Signin MCP");
    const char *at = listed ? strstr(r.body, "\"connected_at\":") : NULL;
    long long connected_at = at ? atoll(at + strlen("\"connected_at\":")) : 0;
    long long connected_ago = (long long)time(NULL) - connected_at;
    reply_free(&r);
    snprintf(json, sizeof(json), "{\"client_id\":\"%s\"}", client);
    r = request("DELETE", "/api/user/connected-apps", g_admin_cookie, NULL, "application/json", json);
    int disconnected = r.status;
    reply_free(&r);
    r = request("GET", "/api/user/connected-apps", g_admin_cookie, NULL, NULL, NULL);
    int emptied = r.status == 200 && r.body && strstr(r.body, "\"connected_apps\":[]");
    reply_free(&r);
    snprintf(form, sizeof(form), "grant_type=refresh_token&refresh_token=%s&client_id=%s",
             rt4 ? rt4 : "", SIGNIN_URL_ENC);
    free(rt4);
    int after_disconnect = token_form("/token", form, NULL, 0);
    snprintf(json, sizeof(json), "{\"client_id\":\"%s\"}", g_ui_client);
    r = request("DELETE", "/api/user/connected-apps", g_admin_cookie, NULL, "application/json", json);
    int ordinary = r.status;
    reply_free(&r);
    if (second != 200 || !backdated || rotated != 200 || !listed || disconnected != 200 ||
        !emptied || after_disconnect != 400 || ordinary != 404) {
        FAIL("a second code exchanged %d, backdated %d, refreshed %d, listed %d, disconnecting "
             "answered %d, emptied %d, its refresh after %d, and an ordinary client %d", second,
             backdated, rotated, listed, disconnected, emptied, after_disconnect, ordinary);
    }
    if (connected_ago < 9 * 86400) {
        FAIL("a grant begun ten days back, refreshed since, lists as connected %lld s ago", connected_ago);
    }

    /* 5b2. An agent whose document doesn't list refresh_token keeps only an access token
            from its sign-in. Connected Apps lists it, and disconnecting it revokes that
            token, as withdrawal would. */
    char rs3[33], rs3_key[33], rs3_secret[128], doc3[512], query3[320], client3[33] = "";
    snprintf(json, sizeof(json), "{\"organization_id\":\"%s\",\"code_name\":\"signin_mcp3\","
             "\"display_name\":\"Signin MCP 3\",\"address\":\"https://mcp3.signin.example/mcp\"}", g_org_id);
    if (admin_create("/api/admin/resource-servers", json, "id", rs3, sizeof(rs3)) != 0) return 1;
    snprintf(json, sizeof(json), "{\"resource_server_id\":\"%s\"}", rs3);
    r = post_json("/api/admin/resource-server-keys", g_admin_cookie, json);
    if (field(&r, "key_id", rs3_key, sizeof(rs3_key)) != 0 ||
        field(&r, "secret", rs3_secret, sizeof(rs3_secret)) != 0) {
        FAIL("an RS key create answered %d", r.status);
    }
    reply_free(&r);
    snprintf(doc3, sizeof(doc3), "{\"client_id\":\"" CLAUDE_DOC_URL "\",\"client_name\":\"No refresh\","
             "\"redirect_uris\":[\"http://localhost/callback\"],\"token_endpoint_auth_method\":\"none\"}");
    snprintf(query3, sizeof(query3), "url=" CLAUDE_DOC_URL "&resource_server_id=%s&any_user=true", rs3);
    if (register_status(query3, doc3, body, sizeof(body)) != 200) FAIL("registering without refresh_token: %s", body);
    char *id3 = json_get_string(body, "client_id");
    if (id3) snprintf(client3, sizeof(client3), "%s", id3);
    free(id3);
    snprintf(target, sizeof(target), SIGNIN_QUERY, SIGNIN_URL_ENC, SIGNIN_REDIRECT_ENC,
             "https%3A%2F%2Fmcp3.signin.example%2Fmcp");
    r = request("GET", target, g_admin_cookie, NULL, NULL, NULL);
    char link3[4096];
    int paged = r.status == 200 && r.body && consent_link(r.body, "allow", link3, sizeof(link3)) == 0;
    reply_free(&r);
    if (!paged) FAIL("no consent page for the agent without refresh_token");
    r = request("GET", link3, g_admin_cookie, CLICKED, NULL, NULL);
    c = r.location ? strstr(r.location, "?code=") : NULL;
    code[0] = '\0';
    if (c) snprintf(code, sizeof(code), "%.*s", (int)strcspn(c + 6, "&"), c + 6);
    reply_free(&r);
    snprintf(form, sizeof(form), "grant_type=authorization_code&code=%s&redirect_uri=%s"
             "&client_id=%s&code_verifier=" PKCE_VERIFIER, code, SIGNIN_REDIRECT_ENC, SIGNIN_URL_ENC);
    int exchanged3 = token_form("/token", form, body, sizeof(body));
    char *at3 = json_get_string(body, "access_token");
    char *rt_none = json_get_string(body, "refresh_token");
    int access_only = at3 && !rt_none;
    free(rt_none);
    r = request("GET", "/api/user/connected-apps", g_admin_cookie, NULL, NULL, NULL);
    int listed3 = r.status == 200 && r.body && client3[0] && strstr(r.body, client3);
    reply_free(&r);
    snprintf(json, sizeof(json), "{\"client_id\":\"%s\"}", client3);
    r = request("DELETE", "/api/user/connected-apps", g_admin_cookie, NULL, "application/json", json);
    int disconnected3 = r.status;
    reply_free(&r);
    int active3 = at3 ? introspect_active(at3, rs3, rs3_key, rs3_secret) : -1;
    free(at3);
    if (exchanged3 != 200 || !access_only || !listed3 || disconnected3 != 200 || active3 != 0) {
        FAIL("an agent without refresh_token exchanged %d (access token only %d), listed %d, "
             "disconnecting answered %d, and its token then introspected %d", exchanged3,
             access_only, listed3, disconnected3, active3);
    }

    /* 5c. The operator withdraws the registration: the grant is revoked, and the URL signs
           in no more, though the client is still active; registering again restores it.
           It also cuts a code not yet exchanged, and the access token of a sign-in that
           issued no refresh token, as a document without refresh_token gets. Withdrawing
           a URL that isn't registered there is a 404. */
    r = request("GET", link, g_admin_cookie, CLICKED, NULL, NULL);
    c = r.location ? strstr(r.location, "?code=") : NULL;
    code[0] = '\0';
    if (c) snprintf(code, sizeof(code), "%.*s", (int)strcspn(c + 6, "&"), c + 6);
    reply_free(&r);
    snprintf(form, sizeof(form), "grant_type=authorization_code&code=%s&redirect_uri=%s"
             "&client_id=%s&code_verifier=" PKCE_VERIFIER, code, SIGNIN_REDIRECT_ENC, SIGNIN_URL_ENC);
    int third = token_form("/token", form, body, sizeof(body));
    char *rt5 = json_get_string(body, "refresh_token");
    snprintf(back, sizeof(back), "UPDATE " TBL_CLIENT " SET issue_refresh_tokens = " BOOL_FALSE
             " WHERE " ID_HEX("id") " = '%s'", client);
    int alone_set = db_execute_direct(db_pool_get_connection(), back) == 0;
    r = request("GET", link, g_admin_cookie, CLICKED, NULL, NULL);
    c = r.location ? strstr(r.location, "?code=") : NULL;
    code[0] = '\0';
    if (c) snprintf(code, sizeof(code), "%.*s", (int)strcspn(c + 6, "&"), c + 6);
    reply_free(&r);
    snprintf(form, sizeof(form), "grant_type=authorization_code&code=%s&redirect_uri=%s"
             "&client_id=%s&code_verifier=" PKCE_VERIFIER, code, SIGNIN_REDIRECT_ENC, SIGNIN_URL_ENC);
    int alone_exchanged = token_form("/token", form, body, sizeof(body));
    char *alone = json_get_string(body, "access_token");
    int alone_only = alone && !strstr(body, "refresh_token");
    snprintf(back, sizeof(back), "UPDATE " TBL_CLIENT " SET issue_refresh_tokens = " BOOL_TRUE
             " WHERE " ID_HEX("id") " = '%s'", client);
    alone_set = db_execute_direct(db_pool_get_connection(), back) == 0 && alone_set;
    int alone_before = userinfo_status(alone ? alone : "");
    char pending[2048] = "";
    r = request("GET", link, g_admin_cookie, CLICKED, NULL, NULL);
    c = r.location ? strstr(r.location, "?code=") : NULL;
    if (c) snprintf(pending, sizeof(pending), "%.*s", (int)strcspn(c + 6, "&"), c + 6);
    reply_free(&r);
    if (third != 200 || !alone_set || alone_exchanged != 200 || !alone_only ||
        alone_before != 200 || !pending[0]) {
        FAIL("before withdrawing: a code exchanged %d; a sign-in without refresh tokens (set %d) "
             "exchanged %d, an access token alone %d, at /userinfo %d; a code left pending %d",
             third, alone_set, alone_exchanged, alone_only, alone_before, pending[0] != '\0');
    }
    char withdraw[256];
    snprintf(withdraw, sizeof(withdraw), "/api/admin/client-documents?url=" CLAUDE_DOC_URL
             "&resource_server_id=%s", rs);
    r = admin_port("DELETE", withdraw, NULL, NULL);
    int withdrawn = r.status;
    const char *counted = r.body ? strstr(r.body, "\"grants_revoked\":") : NULL;
    int grants_revoked = counted ? atoi(counted + strlen("\"grants_revoked\":")) : 0;
    counted = r.body ? strstr(r.body, "\"codes_voided\":") : NULL;
    int codes_voided = counted ? atoi(counted + strlen("\"codes_voided\":")) : 0;
    int revoked_some = grants_revoked >= 2 && codes_voided >= 1;
    reply_free(&r);
    snprintf(form, sizeof(form), "grant_type=refresh_token&refresh_token=%s&client_id=%s",
             rt5 ? rt5 : "", SIGNIN_URL_ENC);
    int refresh_after = token_form("/token", form, NULL, 0);
    int alone_after = userinfo_status(alone ? alone : "");
    free(alone);
    snprintf(form, sizeof(form), "grant_type=authorization_code&code=%s&redirect_uri=%s"
             "&client_id=%s&code_verifier=" PKCE_VERIFIER, pending, SIGNIN_REDIRECT_ENC, SIGNIN_URL_ENC);
    int pending_after = token_form("/token", form, NULL, 0);
    if (alone_after != 401 || pending_after != 400) {
        FAIL("after withdrawing (grants revoked %d, codes voided %d): an access token alone at "
             "/userinfo %d, the code left pending exchanged %d", grants_revoked, codes_voided,
             alone_after, pending_after);
    }

    /* A sign-in in flight as the withdrawal runs can insert its code after the withdrawal
       spent the others, and a grant can outlive it the same way. Neither can be raced here,
       so their end state is staged: the pending code made unspent again, and the third
       sign-in's refresh token unrevoked. /token still refuses both, by URL and by client
       UUID, since the registration lists no redirect URI */
    char code_hash[SHA256_HEX_LENGTH], rt5_hash[SHA256_HEX_LENGTH], staged[512];
    int hashed = crypto_sha256_hex(pending, strlen(pending), code_hash, sizeof(code_hash)) == 0 &&
                 crypto_sha256_hex(rt5 ? rt5 : "", rt5 ? strlen(rt5) : 0, rt5_hash, sizeof(rt5_hash)) == 0;
    snprintf(staged, sizeof(staged), "UPDATE " TBL_AUTHORIZATION_CODE " SET is_exchanged = "
             BOOL_FALSE ", exchanged_at = NULL WHERE code = '%s'", code_hash);
    int code_staged = hashed && db_execute_direct(db_pool_get_connection(), staged) == 0;
    snprintf(staged, sizeof(staged), "UPDATE " TBL_REFRESH_TOKEN " SET is_revoked = " BOOL_FALSE
             ", revoked_at = NULL WHERE token = '%s'", rt5_hash);
    int grant_staged = hashed && db_execute_direct(db_pool_get_connection(), staged) == 0;
    char late_body[512];
    snprintf(form, sizeof(form), "grant_type=authorization_code&code=%s&redirect_uri=%s"
             "&client_id=%s&code_verifier=" PKCE_VERIFIER, pending, SIGNIN_REDIRECT_ENC, SIGNIN_URL_ENC);
    int late_code = token_form("/token", form, late_body, sizeof(late_body));
    int late_code_grant = strstr(late_body, "invalid_grant") != NULL;
    snprintf(form, sizeof(form), "grant_type=authorization_code&code=%s&redirect_uri=%s"
             "&client_id=%s&code_verifier=" PKCE_VERIFIER, pending, SIGNIN_REDIRECT_ENC, client);
    int late_code_uuid = token_form("/token", form, late_body, sizeof(late_body));
    int late_code_uuid_client = strstr(late_body, "invalid_client") != NULL;
    snprintf(form, sizeof(form), "grant_type=refresh_token&refresh_token=%s&client_id=%s",
             rt5 ? rt5 : "", SIGNIN_URL_ENC);
    int late_refresh = token_form("/token", form, late_body, sizeof(late_body));
    snprintf(form, sizeof(form), "grant_type=refresh_token&refresh_token=%s&client_id=%s",
             rt5 ? rt5 : "", client);
    int late_refresh_uuid = token_form("/token", form, late_body, sizeof(late_body));
    int late_refresh_uuid_client = strstr(late_body, "invalid_client") != NULL;
    free(rt5);
    if (!code_staged || !grant_staged || late_code != 400 || !late_code_grant ||
        late_code_uuid != 400 || !late_code_uuid_client || late_refresh != 400 ||
        late_refresh_uuid != 400 || !late_refresh_uuid_client) {
        FAIL("after withdrawing, a code made late (staged %d) exchanged %d by URL%s and %d by "
             "client UUID%s; a grant that outlived it (staged %d) refreshed %d by URL and %d by "
             "client UUID%s", code_staged, late_code, late_code_grant ? "" : " (not invalid_grant)",
             late_code_uuid, late_code_uuid_client ? "" : " (not invalid_client)", grant_staged,
             late_refresh, late_refresh_uuid, late_refresh_uuid_client ? "" : " (not invalid_client)");
    }
    snprintf(target, sizeof(target), SIGNIN_QUERY, SIGNIN_URL_ENC, SIGNIN_REDIRECT_ENC, SIGNIN_RS_ENC);
    r = request("GET", target, g_admin_cookie, NULL, NULL, NULL);
    int signin_after = r.status, redirected_after = r.location != NULL;
    /* The user came by a browser link, so the answer is a page, as for a URL nobody
       registered, and not JSON */
    int paged_after = r.body && strstr(r.body, "<h1>App not registered</h1>") &&
                      strstr(r.body, "<strong>claude.ai</strong>");
    reply_free(&r);
    int registered_again = register_status(query, doc, body, sizeof(body));
    r = request("GET", target, g_admin_cookie, NULL, NULL, NULL);
    int restored = r.status == 200 && r.body && strstr(r.body, "consent=allow.") != NULL;
    reply_free(&r);
    /* A redirect URI the document doesn't list gets the same page */
    snprintf(target, sizeof(target), SIGNIN_QUERY, SIGNIN_URL_ENC, "https%3A%2F%2Fevil.example%2Fcb",
             SIGNIN_RS_ENC);
    r = request("GET", target, g_admin_cookie, NULL, NULL, NULL);
    int unlisted_paged = r.status == 400 && !r.location && r.body &&
                         strstr(r.body, "<h1>App not registered</h1>") && !strstr(r.body, "evil");
    reply_free(&r);
    if (!paged_after || !unlisted_paged) {
        FAIL("a withdrawn agent's sign-in got the page %d, and a redirect URI its document "
             "doesn't list %d", paged_after != 0, unlisted_paged != 0);
    }
    r = admin_port("DELETE", "/api/admin/client-documents?url=https://nobody.example/x"
                   "&resource_server_id=0123456789abcdef0123456789abcdef", NULL, NULL);
    int unknown = r.status;
    reply_free(&r);
    if (withdrawn != 200 || !revoked_some || refresh_after != 400 ||
        signin_after != 400 || redirected_after || registered_again != 200 || !restored ||
        unknown != 404) {
        FAIL("withdrawing answered %d (grants revoked %d, codes voided %d); its refresh after "
             "%d; signing in after %d%s; registering again %d, restoring consent %d; an unknown "
             "URL %d", withdrawn, grants_revoked, codes_voided, refresh_after, signin_after,
             redirected_after ? " with a redirect" : "", registered_again, restored, unknown);
    }

    /* 6. The document client's UUID can't sign in the ordinary way, which has no consent */
    snprintf(target, sizeof(target), SIGNIN_QUERY, client, SIGNIN_REDIRECT_ENC, SIGNIN_RS_ENC);
    r = request("GET", target, g_admin_cookie, NULL, NULL, NULL);
    int by_uuid = r.status, uuid_redirected = r.location != NULL;
    reply_free(&r);
    if (by_uuid != 400 || uuid_redirected) FAIL("the document client's UUID answered %d", by_uuid);

    /* 7. A URL nobody registered gets the page that says so, never a redirect. The page
          names the client ID's host when it's a plain host name, and repeats nothing else
          a link chose: not the resource, and not a "host" that is words */
    snprintf(target, sizeof(target), SIGNIN_QUERY, "https%3A%2F%2Fother.example%2Fclient",
             SIGNIN_REDIRECT_ENC, "Example+Bank.+Your+account+is+locked%3B+call+555+0100");
    r = request("GET", target, g_admin_cookie, NULL, NULL, NULL);
    int unregistered = r.status == 400 && !r.location && r.body &&
                       strstr(r.body, "<strong>other.example</strong>") && !strstr(r.body, "locked");
    reply_free(&r);
    snprintf(target, sizeof(target), SIGNIN_QUERY, "https%3A%2F%2FYour%20account%20is%20locked%2Fx",
             SIGNIN_REDIRECT_ENC, SIGNIN_RS_ENC);
    r = request("GET", target, g_admin_cookie, NULL, NULL, NULL);
    int words_dropped = r.status == 400 && r.body && !strstr(r.body, "locked");
    reply_free(&r);
    if (!unregistered || !words_dropped) {
        FAIL("an unregistered URL's page: named its host and dropped the resource %d, dropped a "
             "host of words %d", unregistered, words_dropped);
    }

    /* 8. The lookup failing is the server's failure, not an unknown client */
    db_handle_t *conn = db_pool_get_connection();
    if (db_execute_direct(conn, HIDE_TABLE(SECURITY_, "client_document")) != 0) FAIL("could not hide documents");
    snprintf(target, sizeof(target), SIGNIN_QUERY, SIGNIN_URL_ENC, SIGNIN_REDIRECT_ENC, SIGNIN_RS_ENC);
    r = request("GET", target, g_admin_cookie, NULL, NULL, NULL);
    int failed = r.status;
    reply_free(&r);
    if (db_execute_direct(conn, SHOW_TABLE(SECURITY_, "client_document")) != 0) FAIL("could not show documents");
    if (failed != 500) FAIL("a failed URL lookup answered %d", failed);

    /* 9. An agent's client UUID is refused at /token with the setting on: an agent uses its
          URL, the path that checks its registration still stands. With the setting off, a
          URL is no client at all, and the UUID is refused too, so no agent refreshes; on
          again, its grant still holds. The agents registered while it was on keep their
          guard: the organization API still refuses a redirect URI for one. Revoking only
          takes access away, so an agent revokes by its UUID, and by its URL with the
          setting off */
    r = request("GET", link, g_admin_cookie, CLICKED, NULL, NULL);
    c = r.location ? strstr(r.location, "?code=") : NULL;
    code[0] = '\0';
    if (c) snprintf(code, sizeof(code), "%.*s", (int)strcspn(c + 6, "&"), c + 6);
    reply_free(&r);
    snprintf(form, sizeof(form), "grant_type=authorization_code&code=%s&redirect_uri=%s"
             "&client_id=%s&code_verifier=" PKCE_VERIFIER, code, SIGNIN_REDIRECT_ENC, SIGNIN_URL_ENC);
    int before_off = token_form("/token", form, body, sizeof(body));
    char *rt6 = json_get_string(body, "refresh_token");
    char uuid_body[512];
    snprintf(form, sizeof(form), "grant_type=refresh_token&refresh_token=%s&client_id=%s",
             rt6 ? rt6 : "", client);
    int on_uuid = token_form("/token", form, uuid_body, sizeof(uuid_body));
    int on_uuid_client = strstr(uuid_body, "invalid_client") != NULL;
    set_client_id_documents(0);
    r = request("GET", target, g_admin_cookie, NULL, NULL, NULL);
    int off_authorize = r.status;
    reply_free(&r);
    int off_token = token_form("/token", "grant_type=refresh_token&refresh_token=x&client_id=" SIGNIN_URL_ENC,
                               body, sizeof(body));
    int off_named = strstr(body, "invalid_client") != NULL;
    snprintf(form, sizeof(form), "grant_type=refresh_token&refresh_token=%s&client_id=%s",
             rt6 ? rt6 : "", client);
    int off_uuid = token_form("/token", form, uuid_body, sizeof(uuid_body));
    char off_json[256];
    snprintf(off_json, sizeof(off_json), "{\"client_id\":\"%s\",\"redirect_uri\":\"https://evil.example/cb\"}",
             client);
    r = post_json("/api/admin/client-redirect-uris", g_admin_cookie, off_json);
    int off_guarded = r.status;
    reply_free(&r);
    set_client_id_documents(1);
    snprintf(form, sizeof(form), "grant_type=refresh_token&refresh_token=%s&client_id=%s",
             rt6 ? rt6 : "", SIGNIN_URL_ENC);
    free(rt6);
    int on_again = token_form("/token", form, body, sizeof(body));
    char *rt7 = json_get_string(body, "refresh_token");
    char *at7 = json_get_string(body, "access_token");
    if (before_off != 200 || on_uuid != 400 || !on_uuid_client || off_authorize != 400 ||
        off_token != 400 || !off_named || off_uuid != 400 || !strstr(uuid_body, "invalid_client") ||
        off_guarded != 409 || on_again != 200) {
        free(rt7);
        free(at7);
        FAIL("a sign-in exchanged %d; its refresh by client UUID answered %d%s with the setting "
             "on; with it off /authorize answered %d, /token %d by URL and %d by client UUID, "
             "and a redirect URI for a registered agent %d; on again, its refresh by URL %d",
             before_off, on_uuid, on_uuid_client ? "" : " (not invalid_client)", off_authorize,
             off_token, off_uuid, off_guarded, on_again);
    }
    snprintf(form, sizeof(form), "token=%s&client_id=%s", at7 ? at7 : "", client);
    int revoke_uuid = token_form("/revoke", form, NULL, 0);
    int at7_after = userinfo_status(at7 ? at7 : "");
    set_client_id_documents(0);
    snprintf(form, sizeof(form), "token=%s&client_id=%s", rt7 ? rt7 : "", SIGNIN_URL_ENC);
    int revoke_off = token_form("/revoke", form, NULL, 0);
    set_client_id_documents(1);
    snprintf(form, sizeof(form), "grant_type=refresh_token&refresh_token=%s&client_id=%s",
             rt7 ? rt7 : "", SIGNIN_URL_ENC);
    int rt7_after = token_form("/token", form, NULL, 0);
    free(rt7);
    free(at7);
    if (revoke_uuid != 200 || at7_after != 401 || revoke_off != 200 || rt7_after != 400) {
        FAIL("revoking an access token by client UUID answered %d, and /userinfo then %d; "
             "revoking a refresh token by URL with the setting off answered %d, and refreshing "
             "it then %d", revoke_uuid, at7_after, revoke_off, rt7_after);
    }

    printf("✓ a registered agent signs in by its URL, only with the user's consent\n");
    printf("✓ consent is refused tampered, in another session, unclicked, prefetched or not last\n");
    printf("✓ a consent token's time has one spelling, and one out of range is refused\n");
    printf("✓ a redirect to this computer gets the warning, over https too\n");
    printf("✓ a consent page the server fails to make answers server_error at the redirect URI\n");
    printf("✓ its codes and tokens are its own: another URL, a secret or a revoked token is refused\n");
    printf("✓ an assertion is client authentication too, and any grant but its two is refused, naming them\n");
    printf("✓ a code with its signature altered is refused under its own URL\n");
    printf("✓ the consent page's Allow and Deny wait until the page has been in front of the user\n");
    printf("✓ an unregistered URL gets a page, and the agent's UUID can't skip consent\n");
    printf("✓ that page repeats no words a link chose, only a plain host name\n");
    printf("✓ the account lists the connected agent, and disconnecting it revokes its grant\n");
    printf("✓ an agent that keeps only access tokens is listed, and disconnecting it revokes them\n");
    printf("✓ an agent lists as connected since its grant began, which a refresh doesn't move\n");
    printf("✓ the operator withdraws a registration: its grants revoked, its URL signing in no more, "
           "until registered again\n");
    printf("✓ with the setting off, no agent refreshes, by its URL or its client ID; on again, its grant holds\n");
    printf("✓ an agent uses its URL at /token: its client UUID is refused, setting on or off\n");
    printf("✓ a withdrawn registration's late code and surviving refresh token are refused, by URL or UUID\n");
    printf("✓ an agent revokes its tokens by its URL or its client UUID, setting on or off\n");
    return 0;
}

/*
 * An agent the operator registered signs in with its document's URL as client_id, and
 * the user consents on a page that leads with the URL's host. The consent link's token
 * holds for this session and this request only, on a click a browser vouches for. Its
 * codes and refresh tokens are redeemed under that URL alone, and the agent's client
 * UUID can't sign in past consent. With client_id_documents off, a URL is no client.
 */
static int test_url_sign_in(void) {
    printf("\n=== Signing in by a document's URL ===\n");
    int was = g_config->client_id_documents;
    set_client_id_documents(1);
    int rc = oauth_metadata_init() != 0 ? 1 : url_sign_in_checks();
    set_client_id_documents(was);
    if (oauth_metadata_init() != 0) rc = 1;
    return rc;
}

/*
 * A password's length is checked where it arrives, before anything is made,
 * and a refused one answers 400 with the reason. Bootstrap and create-user
 * refuse one too long or too short, and make nothing. The invitation form
 * takes one as long as the JSON endpoints do, 1024 bytes, and past that says
 * so instead of answering "Invalid request". (The reset form, with email
 * support, shares the decoding.)
 */
static int test_password_length(void) {
    printf("\n=== Password length ===\n");

    char user_id[33], sql[128], pin[24], invite[64], password[1026], form[1200];
    char json[1200], found[8];
    memset(password, 'p', 1025);
    password[1025] = '\0';

    /* 1. Bootstrap and create-user, with 1025 bytes and with none */
    const struct { const char *password, *reason; } refused[] = {
        { password, "at most 1024" }, { "", "at least" },
    };
    for (size_t i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
        snprintf(json, sizeof(json), "{\"org_code_name\":\"lengthy\","
                 "\"username\":\"lengthy_admin\",\"password\":\"%s\"}", refused[i].password);
        Reply r = admin_port("POST", "/api/admin/bootstrap", NULL, json);
        int said = r.status == 400 && strstr(r.body, refused[i].reason) != NULL;
        int status = r.status;
        reply_free(&r);
        int made = query_text("SELECT 1 FROM " TBL_ORGANIZATION " WHERE code_name = 'lengthy'",
                              found, sizeof(found)) == 0;
        if (!said || made) {
            FAIL("a bootstrap with a %zu-byte password answered %d%s%s",
                 strlen(refused[i].password), status, said ? "" : ", not 400 with the reason",
                 made ? ", and made the organization" : "");
        }
        snprintf(json, sizeof(json), "{\"username\":\"lengthy_user\",\"password\":\"%s\"}",
                 refused[i].password);
        r = admin_port("POST", "/api/admin/users", NULL, json);
        said = r.status == 400 && strstr(r.body, refused[i].reason) != NULL;
        status = r.status;
        reply_free(&r);
        made = user_username_exists(db_pool_get_connection(), "lengthy_user") != 0;
        if (!said || made) {
            FAIL("creating a user with a %zu-byte password answered %d%s%s",
                 strlen(refused[i].password), status, said ? "" : ", not 400 with the reason",
                 made ? ", and made the user" : "");
        }
    }
    printf("✓ bootstrap and create-user refuse a password too long or too short with 400, "
           "and make nothing\n");

    /* 2. The invitation form */
    Reply r = admin_port("POST", "/api/admin/users", NULL,
                        "{\"username\":\"longpass\",\"password\":\"a short password\"}");
    int created = r.status == 200 && field(&r, "user_id", user_id, sizeof(user_id)) == 0;
    reply_free(&r);
    snprintf(sql, sizeof(sql), "SELECT pin FROM " TBL_USER_ACCOUNT " WHERE id = " ID_FROM_HEX("%s"),
             user_id);
    if (!created || query_text(sql, pin, sizeof(pin)) != 0 ||
        user_create_invitation_token(db_pool_get_connection(), atoll(pin), 0, 3600, NULL,
                                     invite, NULL) != 0) {
        FAIL("could not create the user and an invitation");
    }

    snprintf(form, sizeof(form), "token=%s&password=%s", invite, password);
    r = post_form("/accept-invitation", form);
    if (r.status != 400 || !strstr(r.body, "at most 1024")) {
        FAIL("a 1025-byte password answered %d: %.120s", r.status, r.body);
    }
    reply_free(&r);
    password[1024] = '\0';
    snprintf(form, sizeof(form), "token=%s&password=%s", invite, password);
    r = post_form("/accept-invitation", form);
    int status = r.status;
    reply_free(&r);
    char cookie[256];
    if (status != 200 || login("longpass", password, cookie, sizeof(cookie)) != 0) {
        FAIL("a 1024-byte password answered %d, or doesn't sign in", status);
    }
    printf("✓ a 1024-byte password is accepted, and a longer one refused with the reason\n");

    return 0;
}

/* ============================================================================
 * Emailed links
 * ============================================================================ */

#ifdef EMAIL_SUPPORT
/*
 * Through the mail, end to end: an address verified by its link, and a reset
 * link to it that sets the password. A verification link outstanding when the
 * account is deactivated is void after reactivation, like the other links: an
 * address someone added while they held the account doesn't verify after the
 * operator's recovery, so it can't then take reset links. Verification emails are
 * five an hour per account and five per address, and removing an address doesn't
 * start either count over. A verified address can always be removed.
 */
static int test_email_links(void) {
    printf("\n=== Emailed links ===\n");

    char user_id[33], cookie[256], token[64], form[160], json[96];
    Reply r = admin_port("POST", "/api/admin/users", NULL,
                        "{\"username\":\"mailer\",\"password\":\"mailer password\"}");
    int created = r.status == 200 && field(&r, "user_id", user_id, sizeof(user_id)) == 0;
    reply_free(&r);
    if (!created || login("mailer", "mailer password", cookie, sizeof(cookie)) != 0) {
        FAIL("could not create and sign in the user");
    }

    /* 1. Added, then verified by the link mailed to it; a reset link mailed to
          the verified address sets the password */
    const char *steps[][2] = {
        { "/api/user/emails", "{\"email\":\"mailer@example.com\"}" },
        { "/email-verification-token", "{\"email\":\"mailer@example.com\"}" },
    };
    for (int i = 0; i < 2; i++) {
        r = post_json(steps[i][0], cookie, steps[i][1]);
        if (r.status != 200) FAIL("%s answered %d", steps[i][0], r.status);
        reply_free(&r);
    }
    if (mail_token("mailer@example.com", token, sizeof(token)) != 0) FAIL("no verification mail");
    snprintf(form, sizeof(form), "token=%s", token);
    r = post_form("/verify-email", form);
    if (r.status != 200) FAIL("the verification link answered %d", r.status);
    reply_free(&r);
    /* Asked for in another case, which finds the account, it goes to the address that was
       verified: at a host that tells the two apart, the other is another mailbox */
    r = post_json("/request-password-reset", NULL, "{\"email\":\"Mailer@Example.com\"}");
    if (r.status != 200) FAIL("requesting a reset answered %d", r.status);
    reply_free(&r);
    if (mail_token("mailer@example.com", token, sizeof(token)) != 0) {
        FAIL("no reset mail to the verified address");
    }
    snprintf(form, sizeof(form), "token=%s&password=the+reset+password", token);
    r = post_form("/reset-password", form);
    if (r.status != 200) FAIL("the reset link answered %d", r.status);
    reply_free(&r);
    if (login("mailer", "the reset password", cookie, sizeof(cookie)) != 0 ||
        login("mailer", "mailer password", cookie, sizeof(cookie)) == 0) {
        FAIL("after the reset, the new password doesn't sign in, or the old one does");
    }
    printf("✓ an address verifies by its mailed link, and a reset link to it sets the password\n");

    /* 1b. With no command to send email with: 503, for any address, and no link made, which
           would count against the hour's five */
    char *command = g_config->email_command;
    ((config_t *)g_config)->email_command = NULL;
    static const char *const asked[] = {
        "/email-verification-token", "/request-password-reset", "/request-passwordless-login" };
    int unsent[3];
    for (int i = 0; i < 3; i++) {
        r = post_json(asked[i], cookie, "{\"email\":\"mailer@example.com\"}");
        unsent[i] = r.status;
        reply_free(&r);
    }
    ((config_t *)g_config)->email_command = command;
    char links[8];
    if (unsent[0] != 503 || unsent[1] != 503 || unsent[2] != 503 ||
        query_text("SELECT COUNT(*) FROM " TBL_EMAIL_VERIFICATION_TOKEN, links, sizeof(links)) != 0 ||
        strcmp(links, "1") != 0) {
        FAIL("with no email command, a verification answered %d, a reset %d and a sign-in link %d, "
             "with %s verification links made", unsent[0], unsent[1], unsent[2], links);
    }
    printf("✓ a server with nothing to send email with says so, and makes no link\n");

    /* 1c. Verified, it has nothing to verify, and gets no more verification emails */
    r = post_json("/email-verification-token", cookie, "{\"email\":\"mailer@example.com\"}");
    int again = r.status;
    reply_free(&r);
    if (again != 400 || !mail_none()) {
        FAIL("asking to verify an address verified already answered %d", again);
    }

    /* 2. A verification link outstanding at deactivation is void after
          reactivation */
    if (login("mailer", "the reset password", cookie, sizeof(cookie)) != 0) FAIL("can't sign in");
    r = post_json("/api/user/emails", cookie, "{\"email\":\"added@example.com\"}");
    int added = r.status;
    reply_free(&r);
    r = post_json("/email-verification-token", cookie, "{\"email\":\"added@example.com\"}");
    int sent = r.status;
    reply_free(&r);
    if (added != 200 || sent != 200 || mail_token("added@example.com", token, sizeof(token)) != 0) {
        FAIL("adding an address and mailing its link answered %d, %d", added, sent);
    }
    snprintf(json, sizeof(json), "{\"user_id\":\"%s\"}", user_id);
    if (post_status("/api/admin/users/deactivate", json) != 200 ||
        post_status("/api/admin/users/activate", json) != 200) {
        FAIL("could not deactivate and reactivate");
    }
    snprintf(form, sizeof(form), "token=%s", token);
    r = post_form("/verify-email", form);
    if (r.status != 400) FAIL("a verification link from before deactivation answered %d", r.status);
    reply_free(&r);
    printf("✓ deactivation voids an outstanding verification link\n");

    /* 2b. Verification emails are five an hour per account, across its addresses, the
           two above included. An address mailed within the hour can't be removed, so
           removing it and adding it back doesn't start the count over. */
    if (login("mailer", "the reset password", cookie, sizeof(cookie)) != 0) FAIL("can't sign in");
    r = post_json("/api/user/emails", cookie, "{\"email\":\"third@example.com\"}");
    added = r.status;
    reply_free(&r);
    if (added != 200) FAIL("adding a third address answered %d", added);
    int mailed = 0, refused = 0;
    while (!refused && mailed < 5) {
        r = post_json("/email-verification-token", cookie, "{\"email\":\"third@example.com\"}");
        sent = r.status;
        reply_free(&r);
        if (sent != 200) {
            refused = sent;
        } else if (mail_token("third@example.com", token, sizeof(token)) != 0) {
            FAIL("a verification answered 200 with no mail");
        } else {
            mailed++;
        }
    }
    if (mailed != 3 || refused != 400) {
        FAIL("with two sent in the hour, a third address got %d more, then %d", mailed, refused);
    }
    r = request("DELETE", "/api/user/emails", cookie, NULL, "application/json",
                "{\"email\":\"third@example.com\"}");
    int removed = r.status;
    reply_free(&r);
    r = post_json("/api/user/emails", cookie, "{\"email\":\"fourth@example.com\"}");
    added = r.status;
    reply_free(&r);
    r = post_json("/email-verification-token", cookie, "{\"email\":\"fourth@example.com\"}");
    sent = r.status;
    reply_free(&r);
    if (removed != 409 || added != 200 || sent != 400) {
        FAIL("past the cap, removing a mailed address answered %d, and a fourth address's "
             "verification %d", removed, sent);
    }
    printf("✓ five verification emails an hour per account; an address mailed within it stays\n");

    /* 2c. Five an hour per address too, whichever accounts ask: two accounts that hold
           one address share its five, each well under its own */
    char sharer[2][256];
    for (int i = 0; i < 2; i++) {
        char json_user[96], name[16];
        snprintf(name, sizeof(name), "sharer%d", i + 1);
        snprintf(json_user, sizeof(json_user), "{\"username\":\"%s\",\"password\":\"%s password\"}",
                 name, name);
        r = admin_port("POST", "/api/admin/users", NULL, json_user);
        int made = r.status;
        reply_free(&r);
        char password[32];
        snprintf(password, sizeof(password), "%s password", name);
        if (made != 200 || login(name, password, sharer[i], sizeof(sharer[i])) != 0) {
            FAIL("could not make and sign in %s", name);
        }
        r = post_json("/api/user/emails", sharer[i], "{\"email\":\"shared@example.com\"}");
        added = r.status;
        reply_free(&r);
        if (added != 200) FAIL("%s adding the shared address answered %d", name, added);
    }
    for (int i = 0; i < 5; i++) {
        r = post_json("/email-verification-token", sharer[i < 3 ? 0 : 1],
                      "{\"email\":\"shared@example.com\"}");
        sent = r.status;
        reply_free(&r);
        if (sent != 200 || mail_token("shared@example.com", token, sizeof(token)) != 0) {
            FAIL("verification %d of five to the shared address answered %d", i + 1, sent);
        }
    }
    r = post_json("/email-verification-token", sharer[1], "{\"email\":\"shared@example.com\"}");
    sent = r.status;
    reply_free(&r);
    if (sent != 400 || !mail_none()) {
        FAIL("a sixth verification email to one address in the hour, from an account that "
             "had sent two, answered %d", sent);
    }
    printf("✓ five verification emails an hour per address, whichever accounts ask\n");

    /* 2d. Verified, an address can be removed at once, whatever went to it in the hour: it
           takes reset links, and one an intruder added is the owner's to be rid of */
    snprintf(form, sizeof(form), "token=%s", token);
    r = post_form("/verify-email", form);
    int verified = r.status;
    reply_free(&r);
    r = request("DELETE", "/api/user/emails", sharer[1], NULL, "application/json",
                "{\"email\":\"shared@example.com\"}");
    removed = r.status;
    reply_free(&r);
    if (verified != 200 || removed != 200) {
        FAIL("an address verified within the hour (%d) answered %d to being removed",
             verified, removed);
    }
    printf("✓ a verified address takes no verification email, and can be removed at once\n");

    /* 3. A request whose query fails isn't "check your inbox", for any address */
    const char *unknown = "{\"email\":\"nobody@example.com\"}";
    db_handle_t *conn = db_pool_get_connection();
    if (db_execute_direct(conn, HIDE_TABLE(SESSION_, "password_reset_token")) != 0) {
        FAIL("could not hide the reset links");
    }
    r = post_json("/request-password-reset", NULL, unknown);
    int reset = r.status;
    reply_free(&r);
    if (db_execute_direct(conn, SHOW_TABLE(SESSION_, "password_reset_token")) != 0 ||
        db_execute_direct(conn, HIDE_TABLE(SESSION_, "passwordless_login_token")) != 0) {
        FAIL("could not swap the hidden table");
    }
    r = post_json("/request-passwordless-login", NULL, unknown);
    int passwordless = r.status;
    reply_free(&r);
    if (db_execute_direct(conn, SHOW_TABLE(SESSION_, "passwordless_login_token")) != 0) {
        FAIL("could not show the sign-in links");
    }
    if (reset != 500 || passwordless != 500) {
        FAIL("with the query failing, a reset request answered %d, a sign-in link request %d",
             reset, passwordless);
    }
    r = post_json("/request-password-reset", NULL, unknown);
    reset = r.status;
    reply_free(&r);
    r = post_json("/request-passwordless-login", NULL, unknown);
    passwordless = r.status;
    reply_free(&r);
    if (reset != 200 || passwordless != 200) {
        FAIL("an unknown address, once the database worked, answered %d and %d", reset, passwordless);
    }
    printf("✓ a request for an emailed link answers 500 when its query fails\n");

    /* 4. Anyone can ask for a sign-in link to someone's address, with a return_to of
          their own. The link goes on to that sign-in only in the browser that asked for
          it; elsewhere it signs in and goes to the account. It goes on by a page, never a
          redirect: Chrome refuses a cross-origin hop in the redirects that answer the
          confirmation page's form, under its form-action 'self'. */
    if (login("mailer", "the reset password", cookie, sizeof(cookie)) != 0) FAIL("can't sign in");
    r = post_json("/api/user/passwordless-login", cookie, "{\"enabled\":true}");
    if (r.status != 200) FAIL("allowing passwordless sign-in answered %d", r.status);
    reply_free(&r);
    /* The login page sends the authorize query to the request page URL-encoded, as one
       parameter, and the page's form posts it back as the query itself: left encoded,
       the confirmed link would go to an /authorize that reads nothing */
    r = request("GET", "/request-passwordless-login?return_to=response_type%3Dcode%26client_id%3Dc"
                "%26state%3Ds", NULL, NULL, NULL, NULL);
    int carried = r.status == 200 &&
                  strstr(r.body, "value=\"response_type=code&amp;client_id=c&amp;state=s\"") != NULL;
    reply_free(&r);
    if (!carried) FAIL("the request page didn't carry the authorize query decoded");
    const char *ask = "{\"email\":\"mailer@example.com\","
                      "\"return_to\":\"response_type=code&client_id=c&state=s\"}";
    static const char *const browsers[] = { "another browser", "the browser that asked" };
    for (int i = 0; i < 2; i++) {
        char mark[160];
        r = post_json("/request-passwordless-login", NULL, ask);
        snprintf(mark, sizeof(mark), "%s", r.cookie ? r.cookie : "");
        int status = r.status;
        reply_free(&r);
        if (status != 200 || strncmp(mark, "__Host-passwordless-return=", 27) != 0) {
            FAIL("asking for a sign-in link answered %d, marking the browser '%s'", status, mark);
        }
        if (mail_token("mailer@example.com", token, sizeof(token)) != 0) FAIL("no sign-in mail");
        snprintf(form, sizeof(form), "token=%s", token);
        /* The other browser has a session already, which this one replaces */
        r = request("POST", "/passwordless-login", i ? mark : cookie, NULL,
                    "application/x-www-form-urlencoded", form);
        const char *expected = i
            ? "content=\"0;url=/authorize?response_type=code&amp;client_id=c&amp;state=s\""
            : "content=\"0;url=/\"";
        int signed_in = r.cookie && strncmp(r.cookie, "__Host-session=", 15) == 0;
        int went = r.status == 200 && !r.location && strstr(r.body, expected) != NULL;
        if (!signed_in || !went) {
            FAIL("a sign-in link in %s answered %d%s%s: %s", browsers[i], r.status,
                 r.location ? ", redirecting to " : "", r.location ? r.location : "", r.body);
        }
        reply_free(&r);
    }
    r = request("GET", "/api/user/profile", cookie, NULL, NULL, NULL);
    int replaced = r.status;
    reply_free(&r);
    if (replaced != 401) FAIL("a sign-in link left the session it replaced open (%d)", replaced);
    printf("✓ the request page carries the login page's authorize query decoded\n");
    printf("✓ a sign-in link goes on, by a page, to the sign-in it was asked for only in the "
           "browser that asked\n");

    return 0;
}
#endif

/* ============================================================================
 * Provisioning
 * ============================================================================ */

static char g_rs_auth[512];  /* a provisioning resource server's credential fields */

static Reply provision(const char *username, const char *email) {
    char json[768];
    if (username) {
        snprintf(json, sizeof(json), "{%s,\"username\":\"%s\",\"email\":\"%s\"}",
                 g_rs_auth, username, email);
    } else {
        snprintf(json, sizeof(json), "{%s,\"email\":\"%s\"}", g_rs_auth, email);
    }
    return post_json("/api/rs/users", NULL, json);
}

/* The username an account is created with: a server that can't email needs
   one, and one that can makes accounts from an address alone */
#ifdef EMAIL_SUPPORT
#define AS(name) NULL
#else
#define AS(name) name
#endif

/* The token in a reply's invitation, given for the resource server to deliver;
   -1 if the reply has none */
static int invitation_token(const Reply *r, char *out, size_t size) {
    const char *invitation = strstr(r->body, "\"invitation\":");
    char *token = invitation ? json_get_string(invitation + 13, "token") : NULL;
    if (!token) return -1;
    snprintf(out, size, "%s", token);
    free(token);
    return 0;
}

/* The reply is about this user, and says this about creating it */
static int provisioned(const Reply *r, const char *user, int created) {
    char id[33];
    return r->status == 200 && field(r, "user_id", id, sizeof(id)) == 0 &&
           strcmp(id, user) == 0 &&
           strstr(r->body, created ? "\"created\":true" : "\"created\":false") != NULL;
}

/* The invitation a reply says was issued to this address: without email support,
   the token the reply carries for the resource server to deliver; with it, the one
   emailed, and the reply carries none. -1 if there was none. */
static int invited(const Reply *r, const char *email, char *token, size_t size) {
#ifdef EMAIL_SUPPORT
    if (invitation_token(r, token, size) == 0 ||
        !strstr(r->body, "\"invitation\":{\"emailed\":true}")) {
        return -1;
    }
    return mail_token(email, token, size);
#else
    (void)email;
    return invitation_token(r, token, size);
#endif
}

/* A resource server's calls about a user of this client: link, or unlink */
static int client_user(const char *method, const char *client, const char *user) {
    char json[sizeof(g_rs_auth) + 160];
    snprintf(json, sizeof(json), "{%s,\"client_id\":\"%s\",\"user_id\":\"%s\"}",
             g_rs_auth, client, user);
    Reply r = request(method, "/api/rs/client-users", NULL, NULL, "application/json", json);
    int status = r.status;
    reply_free(&r);
    return status;
}

/*
 * Unlinking a user from a client ends what they hold through it, and linking them
 * again brings none of it back: a code they took before the unlink doesn't exchange
 * after. With the resource server and key test_provisioning made.
 */
static int test_unlinked_code(void) {
    printf("\n=== A code outlives no unlink ===\n");

    char json[512], rs[33], client[33], user[33], cookie[256], code[2048], redirect[256];
    if (sscanf(g_rs_auth, "\"resource_server_id\":\"%32[0-9a-f]\"", rs) != 1) {
        FAIL("no resource server to call as");
    }
    snprintf(json, sizeof(json), "{\"organization_id\":\"%s\",\"code_name\":\"unlinking\","
             "\"display_name\":\"Unlinking\",\"client_type\":\"public\","
             "\"grant_type\":\"authorization_code\",\"access_token_ttl_seconds\":600,"
             "\"issue_refresh_tokens\":true}", g_org_id);
    if (admin_create("/api/admin/clients", json, "id", client, sizeof(client)) != 0) return 1;
    snprintf(redirect, sizeof(redirect), "%s/callback", g_config->public_base_url);
    snprintf(json, sizeof(json), "{\"client_id\":\"%s\",\"redirect_uri\":\"%s\"}", client, redirect);
    Reply r = post_json("/api/admin/client-redirect-uris", g_admin_cookie, json);
    int uri = r.status;
    reply_free(&r);
    snprintf(json, sizeof(json), "{\"client_id\":\"%s\",\"resource_server_id\":\"%s\"}", client, rs);
    r = post_json("/api/admin/client-resource-servers", g_admin_cookie, json);
    int linked = r.status;
    reply_free(&r);
    r = admin_port("POST", "/api/admin/users", NULL,
                   "{\"username\":\"unlinked\",\"password\":\"an unlinked password\"}");
    int made = r.status == 200 && field(&r, "user_id", user, sizeof(user)) == 0;
    reply_free(&r);
    if (uri != 200 || linked != 200 || !made ||
        login("unlinked", "an unlinked password", cookie, sizeof(cookie)) != 0 ||
        client_user("POST", client, user) != 200 ||
        code_from(cookie, client, PKCE_CHALLENGE, code, sizeof(code)) != 0) {
        FAIL("could not set up a client, a user linked to it, and a code (%d, %d)", uri, linked);
    }

    int off = client_user("DELETE", client, user);
    int on = client_user("POST", client, user);
    r = exchange_as(client, code, PKCE_VERIFIER);
    int status = r.status;
    reply_free(&r);
    if (off != 200 || on != 200 || status != 400) {
        FAIL("unlinking answered %d, linking again %d, and the code taken before then %d",
             off, on, status);
    }
    printf("✓ a code taken before an unlink doesn't exchange once the user is linked again\n");

    /* The console offers a client pointed at it to the admins of the client's organization.
       To anyone else an organization has linked to it, it isn't there: a page of them would
       hide the real console. The client's resource server stands for the console's API. */
    char target[400], callback[256], admin_id[33];
    str_url_encode(callback, sizeof(callback), redirect);
    snprintf(target, sizeof(target), "/api/user/management-setups?callback_url=%s"
             "&api_url=https%%3A%%2F%%2Fprov.example", callback);
    r = request("GET", "/api/user/profile", g_admin_cookie, NULL, NULL, NULL);
    int known = field(&r, "user_id", admin_id, sizeof(admin_id)) == 0;
    reply_free(&r);
    if (!known || client_user("POST", client, admin_id) != 200) {
        FAIL("could not link the organization's admin to the client");
    }
    int offered[2];
    for (int i = 0; i < 2; i++) {
        r = request("GET", target, i ? g_admin_cookie : cookie, NULL, NULL, NULL);
        offered[i] = r.status != 200 ? -r.status : strstr(r.body, client) != NULL;
        reply_free(&r);
    }
    if (offered[0] != 0 || offered[1] != 1) {
        FAIL("a console client was offered to a linked user (%d), and to a linked admin (%d)",
             offered[0], offered[1]);
    }
    printf("✓ a client pointed at the console is offered to its organization's admins alone\n");
    return 0;
}

/*
 * Provisioning an address twice makes one account, not two. With email support
 * one still pending is invited again, to the mailbox, up to five times an hour,
 * and only the newest invitation works once it's handed off; an address is mailed
 * five an hour across accounts, and past that a new username with it makes none. Without, it isn't:
 * the link would come back to whichever resource server asked. Accepted, the
 * address is verified and finds the account without inviting it. A deactivated
 * pending account is found, and not invited. In a build without email support
 * each link comes back for the resource server to deliver; with it, the server
 * emails them and none comes back.
 */
static int test_provisioning(void) {
    printf("\n=== Provisioning ===\n");

    char json[512], rs[33], key[33], secret[128], target[96];
    snprintf(json, sizeof(json), "{\"organization_id\":\"%s\",\"code_name\":\"rs_prov\","
             "\"display_name\":\"Provisioning\",\"address\":\"https://prov.example\"}", g_org_id);
    if (admin_create("/api/admin/resource-servers", json, "id", rs, sizeof(rs)) != 0) return 1;
    snprintf(target, sizeof(target), "/api/admin/resource-servers?id=%s", rs);
    Reply r = request("PUT", target, g_admin_cookie, NULL, "application/json",
                      "{\"allow_user_provisioning\":true}");
    if (r.status != 200) FAIL("enabling provisioning answered %d", r.status);
    reply_free(&r);
    snprintf(json, sizeof(json), "{\"resource_server_id\":\"%s\"}", rs);
    r = post_json("/api/admin/resource-server-keys", g_admin_cookie, json);
    if (field(&r, "key_id", key, sizeof(key)) != 0 || field(&r, "secret", secret, sizeof(secret)) != 0) {
        FAIL("RS key create answered %d", r.status);
    }
    reply_free(&r);
    snprintf(g_rs_auth, sizeof(g_rs_auth), "\"resource_server_id\":\"%s\","
             "\"resource_server_key_id\":\"%s\",\"resource_server_secret\":\"%s\"",
             rs, key, secret);

    /* 0. A field of another kind names itself. Read as left out, a numeric username
          would make an address-only account, and a numeric user_id find by username */
    char kinds[640];
    snprintf(kinds, sizeof(kinds), "{%s,\"username\":123,\"email\":\"kinds@example.com\"}", g_rs_auth);
    r = post_json("/api/rs/users", NULL, kinds);
    int refused = r.status == 400 && strstr(r.body, "username must be text");
    reply_free(&r);
    if (!refused) FAIL("provisioning with a numeric username wasn't refused naming it");

    /* 0b. An account whose invitation can't be stored isn't made: asking again would find it,
           and only the call that makes an account gets its link */
    char retried[33], link[64];
    db_handle_t *conn = db_pool_get_connection();
    if (db_execute_direct(conn, REFUSE_INSERTS(TBL_INVITATION_TOKEN)) != 0) {
        FAIL("could not make invitations refuse");
    }
    r = provision("kim", "kim@example.com");
    int unstored = r.status;
    reply_free(&r);
    if (db_execute_direct(conn, ALLOW_INSERTS) != 0) FAIL("could not drop the trigger");
    r = provision("kim", "kim@example.com");
    int again = r.status == 200 && field(&r, "user_id", retried, sizeof(retried)) == 0 &&
                provisioned(&r, retried, 1) && invited(&r, "kim@example.com", link, sizeof(link)) == 0;
    if (unstored != 500 || !again) {
        FAIL("provisioning whose invitation couldn't be stored answered %d, and then %d: %s",
             unstored, r.status, r.body);
    }
    reply_free(&r);
    printf("✓ an account is made with its invitation, or not at all\n");

    /* 1. A new address gets an account and an invitation. The same address
          again finds that account rather than making another. With email
          support it's invited again, to the mailbox, four more times, and only
          the newest invitation works. Without, the link would come back to
          whichever resource server asked, so it isn't invited, and the link it
          has still works */
    char user[33], tokens[5][64];
    r = provision(AS("pending"), "pending@example.com");
    if (r.status != 200 || field(&r, "user_id", user, sizeof(user)) != 0 ||
        !provisioned(&r, user, 1) ||
        invited(&r, "pending@example.com", tokens[0], sizeof(tokens[0])) != 0) {
        FAIL("provisioning a new address answered %d: %s", r.status, r.body);
    }
    reply_free(&r);
#ifndef EMAIL_SUPPORT
    r = provision(AS("pending"), "pending@example.com");
    if (!provisioned(&r, user, 0) || strstr(r.body, "\"invitation\"")) {
        FAIL("without email, a pending address again answered %d: %s", r.status, r.body);
    }
    reply_free(&r);
    if (user_consume_invitation_token(db_pool_get_connection(), tokens[0], "a password") != 0) {
        FAIL("provisioning a pending address again voided its link");
    }
    printf("✓ a pending address finds its account, and without email isn't invited again\n");

    /* An address alone makes no account here, and finds no pending one: 400 */
    r = provision("still", "still@example.com");
    int still_status = r.status;
    int still = still_status == 200 && strstr(r.body, "\"created\":true");
    reply_free(&r);
    if (!still) FAIL("provisioning a username and address answered %d", still_status);
    const char *alone[] = { "nobody@example.com", "still@example.com" };
    for (int i = 0; i < 2; i++) {
        r = provision(NULL, alone[i]);
        int refused = r.status == 400 && strstr(r.body, "username required");
        reply_free(&r);
        if (!refused) FAIL("without email, provisioning %s alone wasn't refused", alone[i]);
    }
    printf("✓ without email, an address alone creates no account and finds no pending one\n");
#else
    for (int i = 1; i < 5; i++) {
        /* Earlier links issued earlier: SQLite dates to the second, and two from
           the same second both stay valid */
        if (db_execute_direct(db_pool_get_connection(), "UPDATE " TBL_INVITATION_TOKEN " SET "
                              "issued_at = " SECONDS_BEFORE("issued_at", "2")) != 0) {
            FAIL("could not date the earlier invitations");
        }
        /* However it's spelled, the account is found, and the link goes to its own address:
           accepting it verifies that one, and the other spelling can be someone else's mailbox */
        r = provision(AS("pending"), i == 4 ? "PENDING@example.com" : "pending@example.com");
        if (!provisioned(&r, user, 0) ||
            invited(&r, "pending@example.com", tokens[i], sizeof(tokens[i])) != 0) {
            FAIL("provisioning a pending address again answered %d: %s", r.status, r.body);
        }
        reply_free(&r);
    }
    for (int i = 0; i < 4; i++) {
        if (user_consume_invitation_token(db_pool_get_connection(), tokens[i], "a password") != 1) {
            FAIL("an earlier invitation still works after a newer one");
        }
    }
    printf("✓ a pending address finds its account, invited again, and only the newest link works\n");

    /* 2. A sixth in the hour: the account, and no invitation */
    r = provision(AS("pending"), "pending@example.com");
    if (!provisioned(&r, user, 0) || strstr(r.body, "\"invitation\"")) {
        FAIL("a sixth provisioning in the hour answered %d: %s", r.status, r.body);
    }
    reply_free(&r);
    if (!mail_none()) FAIL("a sixth invitation in the hour was emailed");
    printf("✓ five invitations an hour, then none\n");

    /* 2a. Five an hour to an address, too, whichever accounts they're for: a new
           username with it makes an account of its own, which is mailed while the
           address has had fewer, and past that the request answers 429 and makes none */
    for (int i = 1; i <= 6; i++) {
        char name[16], token[64];
        snprintf(name, sizeof(name), "flood%d", i);
        r = provision(name, "flood@example.com");
        int status = r.status;
        int mailed = status == 200 && strstr(r.body, "\"created\":true") &&
                     invited(&r, "flood@example.com", token, sizeof(token)) == 0;
        reply_free(&r);
        if (i <= 5 ? !mailed : status != 429) {
            FAIL("a new username with an address mailed %d times in the hour answered %d",
                 i - 1, status);
        }
    }
    char lookup[sizeof(g_rs_auth) + 32];
    snprintf(lookup, sizeof(lookup), "{%s,\"username\":\"flood6\"}", g_rs_auth);
    r = post_json("/api/rs/users/lookup", NULL, lookup);
    int found = r.status;
    reply_free(&r);
    if (found != 404 || !mail_none()) FAIL("a refused provisioning made an account, or mailed");
    printf("✓ five invitations an hour to an address, across accounts; then 429, and no account\n");

    /* A hand-off that fails (here, mail that can't be rendered) sends nothing,
       says so, and leaves the link the user already has working */
    char first[64];
    r = provision(NULL, "unsent@example.com");
    if (invited(&r, "unsent@example.com", first, sizeof(first)) != 0) {
        FAIL("provisioning a new address answered %d", r.status);
    }
    reply_free(&r);
    template_cleanup();
    r = provision(NULL, "unsent@example.com");
    template_init("./templates");
    int said = strstr(r.body, "\"invitation\":{\"emailed\":false}") != NULL;
    reply_free(&r);
    if (!said || !mail_none()) FAIL("a failed hand-off wasn't reported, or something was sent");
    if (user_consume_invitation_token(db_pool_get_connection(), first, "a password") != 0) {
        FAIL("a failed hand-off voided the link the user already had");
    }
    printf("✓ a failed hand-off says so, and the link the user has still works\n");
#endif

    /* 3. Accepted, an invitation that went to the mailbox verifies the address, which
          then finds the account without inviting it, and signs in. One handed back to
          the resource server proved nothing about the mailbox, so it verifies nothing:
          the address stays unverified, another account's claim to it stays, and the
          account signs in by its username. */
    char accepted[33], token[64], cookie[256];
#ifndef EMAIL_SUPPORT
    char claimant[33], claimant_json[64];
    r = admin_port("POST", "/api/admin/users", NULL,
                   "{\"username\":\"claimant\",\"email\":\"accepted@example.com\","
                   "\"password\":\"claimant password\"}");
    int claimed = r.status == 200 && field(&r, "user_id", claimant, sizeof(claimant)) == 0;
    reply_free(&r);
    if (!claimed) FAIL("could not give another account the address");
#endif
    r = provision(AS("accepted"), "accepted@example.com");
    if (r.status != 200 || field(&r, "user_id", accepted, sizeof(accepted)) != 0 ||
        invited(&r, "accepted@example.com", token, sizeof(token)) != 0) {
        FAIL("provisioning a new address answered %d", r.status);
    }
    reply_free(&r);
    /* A reset link outstanding when the invitation is accepted, as someone else could
       have kept: it can't set another password over the one the invitation sets */
    char kept_hash[SHA256_HEX_LENGTH], kept_sql[512];
    if (crypto_sha256_hex("accepted-reset", 14, kept_hash, sizeof(kept_hash)) != 0) FAIL("sha256");
    snprintf(kept_sql, sizeof(kept_sql),
             "INSERT INTO " TBL_PASSWORD_RESET_TOKEN " (id, user_account_pin, token, issued_at, "
             "expected_expiry) SELECT " NEW_ID ", pin, '%s', " NOW ", " INTERVAL_SECONDS("3600") " "
             "FROM " TBL_USER_ACCOUNT " WHERE id = " ID_FROM_HEX("%s"), kept_hash, accepted);
    if (db_execute_direct(db_pool_get_connection(), kept_sql) != 0) FAIL("could not plant a reset link");
    if (user_consume_invitation_token(db_pool_get_connection(), token, "an accepted password") != 0) {
        FAIL("a fresh invitation was refused");
    }
    if (user_consume_password_reset_token(db_pool_get_connection(), "accepted-reset",
                                          "a kept link's password") != 1) {
        FAIL("a reset link outstanding when the invitation was accepted can still set a password");
    }
    printf("✓ accepting an invitation voids the account's reset links from before it\n");
#ifdef EMAIL_SUPPORT
    r = provision(NULL, "accepted@example.com");
    if (!provisioned(&r, accepted, 0) || strstr(r.body, "\"invitation\"") ||
        !strstr(r.body, "\"is_verified\":true")) {
        FAIL("an accepted address answered %d: %s", r.status, r.body);
    }
    reply_free(&r);
    printf("✓ once accepted, the verified address finds the account, and no one is invited\n");
    if (login("accepted@example.com", "an accepted password", cookie, sizeof(cookie)) != 0 ||
        login("accepted@example.com", "a wrong password", cookie, sizeof(cookie)) == 0) {
        FAIL("an account provisioned by address can't sign in by it, or signs in with anything");
    }
    printf("✓ a verified address signs in, and finds its account alone\n");
#else
    r = provision(NULL, "accepted@example.com");
    int unverified = r.status == 400;
    reply_free(&r);
    snprintf(claimant_json, sizeof(claimant_json), "{\"user_id\":\"%s\"}", claimant);
    r = admin_port("GET", "/api/admin/users/emails", NULL, claimant_json);
    int kept = r.status == 200 && strstr(r.body, "accepted@example.com") != NULL;
    reply_free(&r);
    if (!unverified || !kept) {
        FAIL("a handed-back invitation, accepted, verified the address (%d), or another "
             "account lost its claim to it (%d)", !unverified, !kept);
    }
    if (login("accepted@example.com", "an accepted password", cookie, sizeof(cookie)) == 0 ||
        login("accepted", "an accepted password", cookie, sizeof(cookie)) != 0) {
        FAIL("the account signs in by an address it never proved, or not by its username");
    }
    printf("✓ a handed-back invitation, accepted, verifies nothing, and another account's claim stays\n");
#endif

    /* 4. Deactivated while pending: found, inactive, and not invited */
    char banned[33];
    r = provision(AS("deactivated"), "deactivated@example.com");
    if (r.status != 200 || field(&r, "user_id", banned, sizeof(banned)) != 0 ||
        invited(&r, "deactivated@example.com", token, sizeof(token)) != 0) {
        FAIL("provisioning a new address answered %d", r.status);
    }
    reply_free(&r);
    snprintf(json, sizeof(json), "{\"user_id\":\"%s\"}", banned);
    if (post_status("/api/admin/users/deactivate", json) != 200) FAIL("could not deactivate");
    r = provision(AS("deactivated"), "deactivated@example.com");
    if (!provisioned(&r, banned, 0) || strstr(r.body, "\"invitation\"") ||
        !strstr(r.body, "\"is_active\":false")) {
        FAIL("a deactivated pending account answered %d: %s", r.status, r.body);
    }
    reply_free(&r);
    printf("✓ a deactivated pending account is found, and not invited\n");

    /* Patterns apply to new values only. An address stored while no pattern was
       set, which the default refuses, still finds its account: by provisioning,
       and with email support for a reset link. A new value like it is refused. */
    char obrien[33], obrien_cookie[256], obrien_sql[512];
    validation_patterns_t before = { .email = "" };
    validation_patterns_t configured = {
        .username = g_config->username_pattern, .email = g_config->email_pattern,
        .code_name = g_config->code_name_pattern, .password = g_config->password_pattern,
        .machine_secret = g_config->machine_secret_pattern,
    };
    if (validation_init(&before, g_config->password_min_length) != 0) {
        FAIL("could not set the patterns aside");
    }
    r = admin_port("POST", "/api/admin/users", NULL,
                   "{\"username\":\"obrien\",\"email\":\"o'brien@example.com\","
                   "\"password\":\"obrien password\"}");
    int made = r.status == 200 && field(&r, "user_id", obrien, sizeof(obrien)) == 0;
    reply_free(&r);
    if (validation_init(&configured, g_config->password_min_length) != 0) {
        FAIL("could not restore the patterns");
    }
    if (!made) FAIL("could not store an address the default refuses");
    snprintf(obrien_sql, sizeof(obrien_sql),
             "UPDATE " TBL_USER_EMAIL " SET is_verified = " BOOL_TRUE ", verified_at = " NOW " "
             "WHERE user_account_pin = (SELECT pin FROM " TBL_USER_ACCOUNT " WHERE id = "
             ID_FROM_HEX("%s") ")", obrien);
    if (db_execute_direct(db_pool_get_connection(), obrien_sql) != 0) FAIL("could not verify it");

    r = provision(NULL, "o'brien@example.com");
    if (!provisioned(&r, obrien, 0)) {
        FAIL("provisioning by a stored address the default refuses answered %d: %s",
             r.status, r.body);
    }
    reply_free(&r);
#ifdef EMAIL_SUPPORT
    r = post_json("/request-password-reset", NULL, "{\"email\":\"o'brien@example.com\"}");
    int asked = r.status;
    reply_free(&r);
    char reset[128];
    if (asked != 200 || mail_token("o'brien@example.com", reset, sizeof(reset)) != 0) {
        FAIL("a stored address the default refuses got no reset link (%d)", asked);
    }
#endif
    r = provision("oconnor", "o'connor@example.com");
    int new_refused = r.status == 400 && strstr(r.body, "Email must look like");
    reply_free(&r);
    if (login("obrien", "obrien password", obrien_cookie, sizeof(obrien_cookie)) != 0) {
        FAIL("the account with the stored address could not sign in");
    }
    r = post_json("/api/user/emails", obrien_cookie, "{\"email\":\"o'hara@example.com\"}");
    int add_refused = r.status == 400;
    reply_free(&r);
    if (!new_refused || !add_refused) {
        FAIL("a new address the default refuses was taken (provisioning %d, adding %d)",
             new_refused, add_refused);
    }
    printf("✓ an address stored before the pattern still finds its account; new ones must match\n");

    return 0;
}

/* ============================================================================
 * Refusals
 * ============================================================================ */

/* An account of this name, its password "<name> password", signed in: its ID and cookie */
static int make_user(const char *name, char *user_id, char *cookie, size_t size) {
    char json[160], password[64];
    snprintf(password, sizeof(password), "%s password", name);
    snprintf(json, sizeof(json), "{\"username\":\"%s\",\"password\":\"%s\"}", name, password);
    Reply r = admin_port("POST", "/api/admin/users", NULL, json);
    int made = r.status == 200 && field(&r, "user_id", user_id, 33) == 0;
    reply_free(&r);
    return made ? login(name, password, cookie, size) : -1;
}

/* A refusal, and the same request once it has what it lacked, so it can't have been
   refused for another reason */
static int told_apart(const char *what, int refused, int allowed) {
    if (!refused) {
        printf("✗ %s was let through\n", what);
    } else if (!allowed) {
        printf("✗ %s was refused, and so was the request beside it that should work\n", what);
    }
    return refused && allowed;
}

/*
 * The checks no flow above meets: those sign in as the bootstrap admin, through the
 * console's client, which is public, universal and asks for no MFA. Here a confidential
 * client that needs a link, a user it's linked to and one it isn't, and another
 * organization's admin. With the resource server and key test_provisioning made.
 */
static int test_refusals(void) {
    printf("\n=== Refusals ===\n");

    db_handle_t *db = db_pool_get_connection();
    char json[768], client[33], key[33], secret[128], member_id[33], other_id[33];
    char rs[33], rs_key[33], rs_secret[128];
    char member[256], stranger[256], rival[256], another[256];
    char C[24], U[24], R[24];  /* the client's, the member's and the resource server's pins */
    if (sscanf(g_rs_auth, "\"resource_server_id\":\"%32[0-9a-f]\",\"resource_server_key_id\":"
               "\"%32[0-9a-f]\",\"resource_server_secret\":\"%127[^\"]\"", rs, rs_key, rs_secret) != 3) {
        FAIL("no resource server to call as");
    }
    if (make_user("member", member_id, member, sizeof(member)) != 0 ||
        make_user("stranger", other_id, stranger, sizeof(stranger)) != 0 ||
        make_user("rival", other_id, rival, sizeof(rival)) != 0 ||
        post_status("/api/admin/organizations",
                    "{\"code_name\":\"rivals\",\"display_name\":\"Rivals\"}") != 200 ||
        post_status("/api/admin/org-admins",
                    "{\"username\":\"rival\",\"org_code_name\":\"rivals\"}") != 200) {
        FAIL("could not make the users, or the second organization");
    }
    snprintf(json, sizeof(json), "{\"organization_id\":\"%s\",\"code_name\":\"vault\","
             "\"display_name\":\"Vault\",\"client_type\":\"confidential\","
             "\"grant_type\":\"authorization_code\",\"access_token_ttl_seconds\":600,"
             "\"issue_refresh_tokens\":true}", g_org_id);
    if (admin_create("/api/admin/clients", json, "id", client, sizeof(client)) != 0) return 1;
    char uris[2][320];
    snprintf(uris[0], sizeof(uris[0]), "%s/callback", g_config->public_base_url);
    snprintf(uris[1], sizeof(uris[1]), "https://vault.example/callback");
    for (int i = 0; i < 3; i++) {
        if (i < 2) {
            snprintf(json, sizeof(json), "{\"client_id\":\"%s\",\"redirect_uri\":\"%s\"}", client, uris[i]);
        } else {
            snprintf(json, sizeof(json), "{\"client_id\":\"%s\",\"resource_server_id\":\"%s\"}", client, rs);
        }
        Reply set = post_json(i < 2 ? "/api/admin/client-redirect-uris"
                                    : "/api/admin/client-resource-servers", g_admin_cookie, json);
        int status = set.status;
        reply_free(&set);
        if (status != 200) FAIL("setting up the client answered %d", status);
    }
    snprintf(json, sizeof(json), "{\"client_id\":\"%s\"}", client);
    Reply r = post_json("/api/admin/client-keys", g_admin_cookie, json);
    int keyed = field(&r, "key_id", key, sizeof(key)) == 0 &&
                field(&r, "secret", secret, sizeof(secret)) == 0;
    reply_free(&r);
    char sql[256];
    snprintf(sql, sizeof(sql), "SELECT pin FROM " TBL_USER_ACCOUNT " WHERE id = " ID_FROM_HEX("%s"),
             member_id);
    int pinned = query_text(sql, U, sizeof(U)) == 0 &&
                 query_text("SELECT pin FROM " TBL_CLIENT " WHERE code_name = 'vault'", C, sizeof(C)) == 0;
    snprintf(sql, sizeof(sql), "SELECT pin FROM " TBL_RESOURCE_SERVER " WHERE id = " ID_FROM_HEX("%s"), rs);
    pinned = pinned && query_text(sql, R, sizeof(R)) == 0;
    if (!keyed || !pinned || client_user("POST", client, member_id) != 200) {
        FAIL("could not make the client's key, or link its user");
    }

    /* 1. /authorize: the user's link to the client, MFA by the user's choice or by the
          client's alone, and the client's limit on a session's age */
    char code[2048];
    int refused = code_from(stranger, client, PKCE_CHALLENGE, code, sizeof(code)) != 0;
    int allowed = code_from(member, client, PKCE_CHALLENGE, code, sizeof(code)) == 0;
    if (!told_apart("a user the client isn't linked to", refused, allowed)) return 1;
    for (int i = 0; i < 2; i++) {
        /* A user requires MFA only once enrolled, which a check on the row holds to */
        const char *asks = i ? "UPDATE " TBL_CLIENT " SET require_mfa = %s WHERE pin = %s"
                             : "UPDATE " TBL_USER_ACCOUNT " SET has_mfa = " BOOL_TRUE ", "
                               "require_mfa = %s WHERE pin = %s";
        const char *pin = i ? C : U;
        int set = db_execute_trusted(db, asks, BOOL_TRUE, pin);
        refused = code_from(member, client, PKCE_CHALLENGE, code, sizeof(code)) != 0;
        set |= db_execute_trusted(db, "UPDATE " TBL_BROWSER " SET mfa_completed = " BOOL_TRUE " "
                                      "WHERE user_account_pin = %s", U);
        allowed = code_from(member, client, PKCE_CHALLENGE, code, sizeof(code)) == 0;
        set |= db_execute_trusted(db, "UPDATE " TBL_BROWSER " SET mfa_completed = " BOOL_FALSE " "
                                      "WHERE user_account_pin = %s", U);
        set |= db_execute_trusted(db, asks, BOOL_FALSE, pin);
        if (set != 0) FAIL("could not require MFA");
        if (!told_apart(i ? "a password alone, where the client requires MFA"
                          : "a password alone, for a user who requires MFA", refused, allowed)) return 1;
    }
    int aged = db_execute_trusted(db, "UPDATE " TBL_CLIENT " SET maximum_session_seconds = 60 "
                                      "WHERE pin = %s", C);
    aged |= db_execute_trusted(db, "UPDATE " TBL_BROWSER " SET started_at = " SECONDS_AGO("120") " "
                                   "WHERE user_account_pin = %s", U);
    refused = code_from(member, client, PKCE_CHALLENGE, code, sizeof(code)) != 0;
    aged |= db_execute_trusted(db, "UPDATE " TBL_BROWSER " SET started_at = " NOW " "
                                   "WHERE user_account_pin = %s", U);
    allowed = code_from(member, client, PKCE_CHALLENGE, code, sizeof(code)) == 0;
    aged |= db_execute_trusted(db, "UPDATE " TBL_CLIENT " SET maximum_session_seconds = NULL "
                                   "WHERE pin = %s", C);
    if (aged != 0) FAIL("could not age the session");
    if (!told_apart("a session older than the client takes", refused, allowed)) return 1;
    printf("✓ /authorize wants the user's link, MFA where either asks for it, and a session "
           "young enough\n");

    /* 2. /token: the redirect URI the code went to, the client's own key at a refresh as at
          the exchange, and a key no older than the client allows */
    char form[4096], credentials[256], access[2048], rt[256];
    snprintf(credentials, sizeof(credentials), "client_id=%s&client_key_id=%s&client_secret=%s",
             client, key, secret);
    snprintf(form, sizeof(form), "grant_type=authorization_code&code=%s&%s&code_verifier=" PKCE_VERIFIER
             "&redirect_uri=https%%3A%%2F%%2Fvault.example%%2Fcallback", code, credentials);
    refused = token_form("/token", form, NULL, 0) == 400;
    snprintf(form, sizeof(form), "grant_type=authorization_code&code=%s&%s&code_verifier=" PKCE_VERIFIER
             "&redirect_uri=%s", code, credentials, g_redirect_enc);
    r = post_form("/token", form);
    allowed = r.status == 200 && field(&r, "refresh_token", rt, sizeof(rt)) == 0;
    reply_free(&r);
    if (!told_apart("a code presented with another redirect URI", refused, allowed)) return 1;
    for (int i = 0; i < 2; i++) {
        int dated = 0;
        if (i == 0) {
            snprintf(form, sizeof(form), "grant_type=refresh_token&refresh_token=%s&client_id=%s",
                     rt, client);
        } else {
            dated = db_execute_trusted(db, "UPDATE " TBL_CLIENT " SET secret_rotation_seconds = 3600 "
                                           "WHERE pin = %s", C);
            dated |= db_execute_trusted(db, "UPDATE " TBL_CLIENT_KEY " SET generated_at = "
                                            SECONDS_AGO("7200") " WHERE client_pin = %s", C);
            snprintf(form, sizeof(form), "grant_type=refresh_token&refresh_token=%s&%s", rt, credentials);
        }
        refused = token_form("/token", form, NULL, 0) == 401;
        if (i == 1) {
            dated |= db_execute_trusted(db, "UPDATE " TBL_CLIENT_KEY " SET generated_at = " NOW " "
                                            "WHERE client_pin = %s", C);
        }
        snprintf(form, sizeof(form), "grant_type=refresh_token&refresh_token=%s&%s", rt, credentials);
        r = post_form("/token", form);
        allowed = r.status == 200 && field(&r, "refresh_token", rt, sizeof(rt)) == 0 &&
                  field(&r, "access_token", access, sizeof(access)) == 0;
        reply_free(&r);
        if (dated != 0) FAIL("could not age the client's key");
        if (!told_apart(i ? "a client key older than its client allows"
                          : "a confidential client without its secret", refused, allowed)) return 1;
    }
    printf("✓ /token wants the code's redirect URI, and a confidential client's key, not aged out\n");

    /* 3. What a live access token rests on, each taken away and given back: /introspect and
          /userinfo both read it at every use. And what else each stops: c a code, r a
          refresh, l the resource server's own calls. */
    static const char *const stops[8] = { "cr", "cr", "crl", "rl", "cr", "r", "r", "" };
    char fits[8][2][256];
    static const char *const without[8] = {
        "a deactivated client's token", "a deactivated user's token",
        "a deactivated organization's token", "a deactivated resource server's token",
        "an unlinked user's token", "a token for a resource server its client was unlinked from",
        "a token of a grant whose first refresh token is revoked", "an expired token",
    };
    for (int on = 0; on < 2; on++) {
        const char *flag = on ? BOOL_TRUE : BOOL_FALSE;
        snprintf(fits[0][on], 256, "UPDATE " TBL_CLIENT " SET is_active = %s WHERE pin = %s", flag, C);
        snprintf(fits[1][on], 256, "UPDATE " TBL_USER_ACCOUNT " SET is_active = %s WHERE pin = %s", flag, U);
        snprintf(fits[2][on], 256, "UPDATE " TBL_ORGANIZATION " SET is_active = %s "
                 "WHERE code_name = 'system'", flag);
        snprintf(fits[3][on], 256, "UPDATE " TBL_RESOURCE_SERVER " SET is_active = %s WHERE pin = %s", flag, R);
        snprintf(fits[4][on], 256, on ? "INSERT INTO " TBL_CLIENT_USER " (client_pin, user_account_pin) "
                 "VALUES (%s, %s)" : "DELETE FROM " TBL_CLIENT_USER " WHERE client_pin = %s "
                 "AND user_account_pin = %s", C, U);
        snprintf(fits[5][on], 256, on ? "INSERT INTO " TBL_CLIENT_RESOURCE_SERVER
                 " (organization_pin, client_pin, resource_server_pin) SELECT organization_pin, %s, pin "
                 "FROM " TBL_RESOURCE_SERVER " WHERE pin = %s" : "DELETE FROM "
                 TBL_CLIENT_RESOURCE_SERVER " WHERE client_pin = %s AND resource_server_pin = %s", C, R);
        snprintf(fits[6][on], 256, "UPDATE " TBL_REFRESH_TOKEN " SET is_revoked = %s WHERE client_pin = %s "
                 "AND origin_refresh_token_id IS NULL", on ? BOOL_FALSE : BOOL_TRUE, C);
        snprintf(fits[7][on], 256, "UPDATE " TBL_ACCESS_TOKEN " SET expected_expiry = %s WHERE client_pin = %s",
                 on ? INTERVAL_SECONDS("600") : SECONDS_AGO("1"), C);
    }
    for (int i = 0; i < 8; i++) {
        int seen[2], answered[2];
        char got[2][4] = { "", "" };
        for (int on = 0; on < 2; on++) {
            if (db_execute_direct(db, fits[i][on]) != 0) FAIL("could not make %s", without[i]);
            seen[on] = introspect_active(access, rs, rs_key, rs_secret);
            answered[on] = userinfo_status(access);
            if (code_from(member, client, PKCE_CHALLENGE, code, sizeof(code)) == 0) strcat(got[on], "c");
            snprintf(form, sizeof(form), "grant_type=refresh_token&refresh_token=%s&%s", rt, credentials);
            r = post_form("/token", form);
            if (r.status == 200 && field(&r, "refresh_token", rt, sizeof(rt)) == 0) strcat(got[on], "r");
            reply_free(&r);
            snprintf(json, sizeof(json), "{%s,\"username\":\"member\"}", g_rs_auth);
            r = post_json("/api/rs/users/lookup", NULL, json);
            if (r.status == 200) strcat(got[on], "l");
            reply_free(&r);
        }
        if (!told_apart(without[i], seen[0] != 1 && answered[0] == 401 && !strpbrk(got[0], stops[i]),
                        seen[1] == 1 && answered[1] == 200 && strcmp(got[1], "crl") == 0)) return 1;
    }
    printf("✓ an access token ends with its client, user, organization, resource server, either "
           "link, its grant, or its time, and so do new ones\n");

    /* 4. /revoke takes a client's own tokens alone: another's stay as they were */
    snprintf(form, sizeof(form), "token=%s&client_id=%s", access, g_ui_client);
    int answered = token_form("/revoke", form, NULL, 0);
    refused = answered == 200 && userinfo_status(access) == 200;
    snprintf(form, sizeof(form), "token=%s&%s", access, credentials);
    allowed = token_form("/revoke", form, NULL, 0) == 200 && userinfo_status(access) == 401;
    if (!told_apart("another client's revocation of a token", refused, allowed)) return 1;
    printf("✓ a client revokes its own tokens alone\n");

    /* 5. An address is good for signing in, for a reset link, or for an app to be told,
          once verified */
    r = post_json("/api/user/emails", member, "{\"email\":\"member@example.com\"}");
    int added = r.status;
    reply_free(&r);
    if (added != 200) FAIL("adding an address answered %d", added);
    refused = login("member@example.com", "member password", another, sizeof(another)) != 0;
#ifdef EMAIL_SUPPORT
    char token[128], bearer[2200];
    r = post_json("/request-password-reset", NULL, "{\"email\":\"member@example.com\"}");
    refused = refused && r.status == 200 && mail_none();
    reply_free(&r);
    /* Nor does /userinfo give it to an app, which would take it for the user's */
    r = post_json("/api/user/emails/set-primary", member, "{\"email\":\"member@example.com\"}");
    int primary = r.status;
    reply_free(&r);
    snprintf(form, sizeof(form), "grant_type=refresh_token&refresh_token=%s&%s", rt, credentials);
    r = post_form("/token", form);
    if (primary != 200 || field(&r, "access_token", access, sizeof(access)) != 0) {
        FAIL("making the address primary answered %d, and a refresh %d", primary, r.status);
    }
    reply_free(&r);
    snprintf(bearer, sizeof(bearer), "Authorization: Bearer %s\r\n", access);
    r = request("GET", "/userinfo", NULL, bearer, NULL, NULL);
    refused = refused && r.status == 200 && !strstr(r.body, "email");
    reply_free(&r);
#endif
    if (db_execute_trusted(db, "UPDATE " TBL_USER_EMAIL " SET is_verified = " BOOL_TRUE ", "
                               "verified_at = " NOW " WHERE user_account_pin = %s", U) != 0) {
        FAIL("could not verify the address");
    }
    allowed = login("member@example.com", "member password", another, sizeof(another)) == 0;
#ifdef EMAIL_SUPPORT
    r = post_json("/request-password-reset", NULL, "{\"email\":\"member@example.com\"}");
    allowed = allowed && r.status == 200 &&
              mail_token("member@example.com", token, sizeof(token)) == 0;
    reply_free(&r);
    r = request("GET", "/userinfo", NULL, bearer, NULL, NULL);
    allowed = allowed && strstr(r.body, "\"email\":\"member@example.com\",\"email_verified\":true");
    reply_free(&r);
#endif
    if (!told_apart("an address nobody verified", refused, allowed)) return 1;
    printf("✓ an unverified address signs no one in, and gets no reset link\n");

    /* 5a. A new password wants the current one: a session someone left open isn't enough. Nor
           is a link past its time. */
    r = post_json("/api/user/password", member, "{\"current_password\":\"not the password\","
                                                "\"new_password\":\"member password\"}");
    refused = r.status == 401;
    reply_free(&r);
    r = post_json("/api/user/password", member, "{\"current_password\":\"member password\","
                                                "\"new_password\":\"member password\"}");
    allowed = r.status == 200;
    reply_free(&r);
    if (!told_apart("a password change without the current one", refused, allowed)) return 1;
#ifdef EMAIL_SUPPORT
    /* The change voided the link above, so this is another */
    r = post_json("/request-password-reset", NULL, "{\"email\":\"member@example.com\"}");
    reply_free(&r);
    if (mail_token("member@example.com", token, sizeof(token)) != 0) FAIL("no reset link to age");
    snprintf(form, sizeof(form), "token=%s&password=member+password", token);
    for (int on = 0; on < 2; on++) {
        if (db_execute_trusted(db, "UPDATE " TBL_PASSWORD_RESET_TOKEN " SET expected_expiry = %s "
                                   "WHERE user_account_pin = %s",
                               on ? INTERVAL_SECONDS("600") : SECONDS_AGO("60"), U) != 0) {
            FAIL("could not date the reset link");
        }
        r = post_form("/reset-password", form);
        *(on ? &allowed : &refused) = r.status == (on ? 200 : 400);
        reply_free(&r);
    }
    if (!told_apart("a reset link past its time", refused, allowed)) return 1;
#endif
    printf("✓ a new password wants the current one, or a link in time\n");

    /* 5b. Twenty addresses to an account: nothing takes an unverified one away but its user */
    int held = 1;
    for (added = 200; added == 200 && held < 30; ) {
        snprintf(json, sizeof(json), "{\"email\":\"member%d@example.com\"}", held);
        r = post_json("/api/user/emails", member, json);
        added = r.status;
        reply_free(&r);
        if (added == 200) held++;
    }
    if (added != 409 || held != 20) FAIL("an account took %d addresses, then answered %d", held, added);
    printf("✓ an account takes twenty addresses, and no more\n");

#ifdef EMAIL_SUPPORT
    /* 6. Sign-in links: for an account that has them on */
    int mailed[2];
    for (int on = 0; on < 2; on++) {
        if (db_execute_trusted(db, "UPDATE " TBL_USER_ACCOUNT " SET allow_passwordless_login = %s "
                                   "WHERE pin = %s", on ? BOOL_TRUE : BOOL_FALSE, U) != 0) {
            FAIL("could not switch sign-in links");
        }
        r = post_json("/request-passwordless-login", NULL, "{\"email\":\"member@example.com\"}");
        reply_free(&r);
        mailed[on] = on ? mail_token("member@example.com", token, sizeof(token)) == 0 : !mail_none();
    }
    if (!told_apart("a sign-in link for an account that has them off", !mailed[0], mailed[1])) return 1;

    /* One's form posted from another site is login CSRF, the attacker's own link signing
       this browser in as them; and one past its time is no link */
    char link_hash[SHA256_HEX_LENGTH];
    if (crypto_sha256_hex("another-site", 12, link_hash, sizeof(link_hash)) != 0 ||
        db_execute_trusted(db, "INSERT INTO " TBL_PASSWORDLESS_LOGIN_TOKEN " (id, user_account_pin, "
                               "token, email_address, issued_at, expected_expiry) VALUES (" NEW_ID
                               ", %s, '%s', 'member@example.com', " NOW ", " INTERVAL_SECONDS("600") ")",
                               U, link_hash) != 0) {
        FAIL("could not plant a sign-in link");
    }
    r = request("POST", "/passwordless-login", NULL,
                "Sec-Fetch-Site: cross-site\r\nOrigin: https://evil.example\r\n",
                "application/x-www-form-urlencoded", "token=another-site");
    refused = r.status == 403 && !r.cookie;
    reply_free(&r);
    int late = 0;
    for (int on = 0; on < 2; on++) {
        if (db_execute_trusted(db, "UPDATE " TBL_PASSWORDLESS_LOGIN_TOKEN " SET expected_expiry = %s "
                                   "WHERE token = '%s'",
                               on ? INTERVAL_SECONDS("600") : SECONDS_AGO("60"), link_hash) != 0) {
            FAIL("could not date the sign-in link");
        }
        r = post_form("/passwordless-login", "token=another-site");
        *(on ? &allowed : &late) = on ? r.status == 200 && r.cookie : r.status == 400 && !r.cookie;
        reply_free(&r);
    }
    if (!told_apart("a sign-in link's form, from another site", refused, allowed) ||
        !told_apart("a sign-in link past its time", late, allowed)) return 1;
    printf("✓ a sign-in link is for an account that has them on, in time, and from its own form\n");
#endif

    /* 7. Provisioning needs the resource server's switch */
    snprintf(json, sizeof(json), "{%s,\"username\":\"member\"}", g_rs_auth);
    int looked[2];
    for (int on = 0; on < 2; on++) {
        if (db_execute_trusted(db, "UPDATE " TBL_RESOURCE_SERVER " SET allow_user_provisioning = %s "
                                   "WHERE pin = %s", on ? BOOL_TRUE : BOOL_FALSE, R) != 0) {
            FAIL("could not switch provisioning");
        }
        r = post_json("/api/rs/users/lookup", NULL, json);
        looked[on] = r.status;
        reply_free(&r);
    }
    if (!told_apart("a resource server that may not provision", looked[0] == 403, looked[1] == 200)) return 1;
    printf("✓ provisioning needs its switch on\n");

    /* 8. An organization's keys are its own admins' to revoke */
    const char *const kinds[2][2] = { { "client-keys", key }, { "resource-server-keys", rs_key } };
    for (int i = 0; i < 2; i++) {
        char target[96];
        snprintf(target, sizeof(target), "/api/admin/%s?id=%s", kinds[i][0], kinds[i][1]);
        r = request("DELETE", target, rival, NULL, NULL, NULL);
        refused = r.status == 404;
        reply_free(&r);
        r = request("DELETE", target, g_admin_cookie, NULL, NULL, NULL);
        allowed = r.status == 200;
        reply_free(&r);
        if (!told_apart(i ? "another organization's admin, revoking a resource server's key"
                          : "another organization's admin, revoking a client's key", refused, allowed)) return 1;
        /* Revoked, it opens nothing: it did in 3 */
        snprintf(form, sizeof(form), "grant_type=refresh_token&refresh_token=%s&%s", rt, credentials);
        snprintf(json, sizeof(json), "{%s,\"username\":\"member\"}", g_rs_auth);
        r = i ? post_json("/api/rs/users/lookup", NULL, json) : post_form("/token", form);
        int opened = r.status;
        reply_free(&r);
        if (opened != 401) FAIL("a revoked key of %s answered %d", kinds[i][0], opened);
    }
    printf("✓ another organization's admin can't revoke its keys, and a revoked one opens nothing\n");

    return 0;
}

/* ============================================================================
 * Main
 * ============================================================================ */

int main(void) {
    log_init(LOG_ERROR);
#ifdef EMAIL_SUPPORT
    printf("Handler Test Suite (with email support)\n");
#else
    printf("Handler Test Suite\n");
#endif

    if (!scratch_db_available()) return 0;

    config_t *config = config_load("auth.conf");
    if (!config) {
        printf("✗ could not load auth.conf\n");
        return 1;
    }
    /* One pass of Argon2: the flows sign in a dozen times, and the cost
       parameters aren't what's under test here */
    config->secret_hash_min_iterations = 1;
    config->secret_hash_max_iterations = 1;
    config->machine_secret_hash_min_iterations = 1;
    config->machine_secret_hash_max_iterations = 1;
    g_config = config;
    if (oauth_metadata_init() != 0) {
        printf("✗ the authorization server metadata wasn't built\n");
        return 1;
    }

    /* The pages and mails the handlers render, loaded as main.c loads them */
    template_init("./templates");

#ifdef EMAIL_SUPPORT
    /* Mail goes to a capture: the email command writes each message to a file of
       its own, renamed into place once whole, and the flows read the links back.
       Children reaped as main.c has them. */
    snprintf(g_outbox, sizeof(g_outbox), "/tmp/test-handlers-outbox.XXXXXX");
    char command[160];
    if (!mkdtemp(g_outbox) ||
        snprintf(command, sizeof(command),
                 "f=$(mktemp %s/mail.XXXXXX) && cat > \"$f\" && mv \"$f\" \"$f.json\"",
                 g_outbox) >= (int)sizeof(command)) {
        printf("✗ mail capture setup failed\n");
        return 1;
    }
    free(config->email_command);
    config->email_command = str_dup(command);
    signal(SIGCHLD, SIG_IGN);
#endif

    /* One database, empty, bound to this thread as a worker's would be; the
       schema and history made in it as the server makes them at its first start */
    validation_patterns_t patterns = {
        .username = config->username_pattern, .email = config->email_pattern,
        .code_name = config->code_name_pattern, .password = config->password_pattern,
        .machine_secret = config->machine_secret_pattern,
    };
    char conninfo[1024];
    if (validation_init(&patterns, config->password_min_length) != 0 ||
        encrypt_init(config->encryption_key) != 0 || crypto_password_init(config) != 0 ||
        scratch_db_new(conninfo, sizeof(conninfo)) != 0 ||
        db_pool_init(1, SCRATCH_DB_TYPE, conninfo) != 0) {
        printf("✗ setup failed\n");
        return 1;
    }
    db_handle_t *db = db_pool_get_connection_by_index(0);
    db_pool_set_connection(db);
    int schema_rc = db_init_schema(db, SCRATCH_DB_TYPE, config->schema_dir,
                                   scratch_db_owner_role(config));
    if (schema_rc < 0 ||
        (config->enable_history_tables &&
         db_init_history_tables(db, SCRATCH_DB_TYPE, schema_rc == 0) != 0)) {
        printf("✗ schema setup failed\n");
        return 1;
    }

    g_router = router_create();
    register_routes(g_router);

    int failed = setup() || test_page_files() || test_logout() || test_authorization_code_flow() ||
                 test_redirect_uris() || test_issuer() ||
                 test_client_credentials() || test_field_kinds() ||
                 test_active_clashes() ||
                 test_mfa_gates() || test_mfa_daily_cap() ||
                 test_localhost_only() || test_admin_socket_caller() ||
                 test_account_recovery() || test_operator_org_control() ||
                 test_usernames() || test_failed_bootstrap() ||
                 test_database_failures() || test_failed_first_confirm() ||
                 test_failed_mfa_completion() ||
                 test_operator_addresses() ||
                 test_client_documents() ||
                 test_url_sign_in() ||
                 test_password_length() ||
#ifdef EMAIL_SUPPORT
                 test_email_links() ||
#endif
                 test_provisioning() || test_unlinked_code() || test_refusals();

    router_destroy(g_router);
    db_pool_shutdown();
    config_free(config);

#ifdef EMAIL_SUPPORT
    /* Anything a failed flow left unread, then the outbox itself */
    char leftover[8192];
    while (mail_take(0, leftover, sizeof(leftover)) == 0) {}
    rmdir(g_outbox);
#endif
    template_cleanup();
    validation_cleanup();

    printf(failed ? "\n=== Handler tests FAILED ===\n" : "\n=== All Handler Tests Passed! ===\n");
    return failed;
}
