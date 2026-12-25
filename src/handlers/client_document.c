#include "handlers/client_document.h"
#include "handlers.h"
#include "db/db_sql.h"
#include "db/db_pool.h"
#include "db/queries/client.h"
#include "db/queries/client_document.h"
#include "db/queries/oauth.h"
#include "crypto/sha256.h"
#include "util/data.h"
#include "util/json.h"
#include "util/log.h"
#include "util/str.h"
#include "util/validation.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define REFUSE(...) do { snprintf(err, err_size, __VA_ARGS__); return -1; } while (0)

/* Whether text holds anything but printable ASCII without spaces: a space, a control
   character or a byte outside ASCII. Hosts are ASCII, so an internationalized one shows
   as its punycode, and a lookalike in another script can't pass for a familiar name. */
static int has_unprintable(const char *text) {
    for (const unsigned char *p = (const unsigned char *)text; *p; p++) {
        if (*p <= 0x20 || *p >= 0x7F) return 1;
    }
    return 0;
}

/* Whether the host of an https URL, after "https://" up to the first '/', '?' or '#', is
   there and plain: no '@' or '%'. A browser ends the host at '\' too, where a standards-
   style parser reads on to an '@', so with '\' refused as well, the host a page shows,
   read plainly, is the host the browser goes to. */
static int host_plain(const char *after_scheme) {
    size_t len = strcspn(after_scheme, "/?#");
    return len > 0 && after_scheme[0] != ':' &&
           !memchr(after_scheme, '@', len) && !memchr(after_scheme, '%', len);
}

/* A path segment of "." or "..", spelled plainly or percent-encoded */
static int dot_segment(const char *segment, size_t len) {
    char plain[8];
    size_t n = 0;
    for (size_t i = 0; i < len && n < sizeof(plain) - 1; ) {
        if (segment[i] == '%' && i + 3 <= len && strncasecmp(segment + i, "%2e", 3) == 0) {
            plain[n++] = '.';
            i += 3;
        } else {
            plain[n++] = segment[i++];
        }
    }
    plain[n] = '\0';
    return strcmp(plain, ".") == 0 || strcmp(plain, "..") == 0;
}

/* The draft's rules for a Client Identifier URL */
static int url_valid(const char *url, char *err, size_t err_size) {
    if (strlen(url) > CLIENT_DOCUMENT_URL_MAX) REFUSE("client_id is longer than %d bytes", CLIENT_DOCUMENT_URL_MAX);
    if (strncmp(url, "https://", 8) != 0) REFUSE("client_id must be an https URL");
    if (has_unprintable(url)) REFUSE("client_id must be printable ASCII, without spaces");
    if (strchr(url, '\\')) REFUSE("client_id must not contain \\");
    const char *host = url + 8;
    size_t host_len = strcspn(host, "/?#");
    if (host_len == 0 || host[0] == ':') REFUSE("client_id has no host");
    if (memchr(host, '@', host_len)) REFUSE("client_id must not contain userinfo");
    if (!host_plain(host)) REFUSE("client_id's host must not contain %%");
    const char *path = host + host_len;
    if (*path != '/' || strcmp(path, "/") == 0) REFUSE("client_id needs a path other than /");
    if (strchr(path, '#')) REFUSE("client_id must not contain a fragment");
    if (strchr(path, '?')) REFUSE("client_id must not contain a query");
    for (const char *s = path + 1; ; ) {
        size_t len = strcspn(s, "/");
        if (dot_segment(s, len)) REFUSE("client_id must not contain . or .. path segments");
        if (s[len] == '\0') break;
        s += len + 1;
    }
    return 0;
}

/* A private-use scheme in RFC 8252's reverse-domain form: lowercase, a dot in it, then ':' */
static int reverse_domain_scheme(const char *uri) {
    if (uri[0] < 'a' || uri[0] > 'z') return 0;
    size_t len = strspn(uri, "abcdefghijklmnopqrstuvwxyz0123456789+.-");
    return uri[len] == ':' && uri[len + 1] != '\0' && memchr(uri, '.', len) != NULL;
}

static int redirect_valid(const char *uri, char *err, size_t err_size) {
    if (strlen(uri) > 500) REFUSE("A redirect URI is longer than 500 bytes");
    if (has_unprintable(uri)) REFUSE("A redirect URI must be printable ASCII, without spaces");
    if (strchr(uri, '\\')) REFUSE("A redirect URI must not contain \\");
    if (strchr(uri, '#')) REFUSE("A redirect URI must not contain a fragment");
    if (strncmp(uri, "https://", 8) == 0) {
        if (!host_plain(uri + 8)) REFUSE("An https redirect URI needs a host, with no @ or %% in it");
        return 0;
    }
    /* The loopback match reads the host exactly. With no '@' anywhere, the database's
       backstop (ck_client_document_redirect_uri_scheme) can promise the same: an http
       redirect URI reaches only this computer. */
    if (strncmp(uri, "http://", 7) == 0 && strchr(uri, '@')) REFUSE("An http redirect URI must not contain @");
    if (redirect_uri_is_loopback(uri) || reverse_domain_scheme(uri)) return 0;
    REFUSE("A redirect URI must be https, http on 127.0.0.1, [::1] or localhost, or a "
           "reverse-domain scheme such as com.example.app:");
}

/* Whether one of values is wanted */
static int has_value(char **values, int count, const char *wanted) {
    for (int i = 0; i < count; i++) {
        if (strcmp(values[i], wanted) == 0) return 1;
    }
    return 0;
}

/* The auth method resolves to none: the list if present, else the single method, else none */
static int auth_method_none(const char *body, char *err, size_t err_size) {
    char **methods = NULL;
    int count = 0;
    int rc = json_get_string_array(body, "token_endpoint_auth_methods_supported", 16, &methods, &count);
    if (rc == 0) {
        int none = has_value(methods, count, "none");
        json_free_string_array(methods, count);
        if (!none) REFUSE("This server supports only the auth method none for a client document");
        return 0;
    }
    if (rc < 0) REFUSE("token_endpoint_auth_methods_supported must be an array of strings");

    char *method = NULL;
    rc = json_get_text(body, "token_endpoint_auth_method", &method);
    if (rc < 0) REFUSE("token_endpoint_auth_method must be a string");
    int none = rc == 1 || strcmp(method, "none") == 0;
    free(method);
    if (!none) REFUSE("This server supports only the auth method none for a client document");
    return 0;
}

/* Among the array's values, or the default when it's left out */
static int lists(const char *body, const char *key, const char *wanted, const char *fallback,
                 int *out_listed, char *err, size_t err_size) {
    char **values = NULL;
    int count = 0;
    int rc = json_get_string_array(body, key, 16, &values, &count);
    if (rc < 0) REFUSE("%s must be an array of at most 16 strings", key);
    *out_listed = rc == 1 ? strcmp(wanted, fallback) == 0 : has_value(values, count, wanted);
    json_free_string_array(values, count);
    return 0;
}

/* Past a JSON string at its opening quote, escapes included; NULL if it doesn't end */
static const char *past_string(const char *p) {
    for (p++; *p && *p != '"'; p += (*p == '\\' && p[1]) ? 2 : 1) {}
    return *p ? p + 1 : NULL;
}

static const char *past_space(const char *p) {
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    return p;
}

/* Whether the document's jwks holds a private key's member at any depth: d, p, q, dp, dq,
   qi or oth (RSA's and EC's private parts), or k (a symmetric key). The document was
   checked well-formed, so a scan of its strings and brackets is enough; a member is a
   string followed by ':', its name as written. A name with an escape in it answers 2,
   since "\u0064" is d to every JSON parser: no key needs one. 0 if there's no jwks, or
   none of these. */
static int jwks_private_member(const char *body) {
    static const char *const private_names[] = { "d", "p", "q", "dp", "dq", "qi", "oth", "k" };
    const char *value = NULL;
    int depth = 0;
    for (const char *p = body; *p && !value; ) {
        if (*p == '"') {
            const char *end = past_string(p);
            if (!end) return 0;
            const char *after = past_space(end);
            if (depth == 1 && *after == ':' && end - p == 6 && memcmp(p, "\"jwks\"", 6) == 0) {
                value = past_space(after + 1);
            }
            p = end;
        } else {
            depth += (*p == '{' || *p == '[') - (*p == '}' || *p == ']');
            p++;
        }
    }
    if (!value || (*value != '{' && *value != '[')) return 0;

    depth = 0;
    const char *p = value;
    do {
        if (*p == '"') {
            const char *end = past_string(p);
            if (!end) return 0;
            if (*past_space(end) == ':') {
                size_t len = (size_t)(end - p) - 2;
                if (memchr(p + 1, '\\', len)) return 2;
                for (size_t i = 0; i < sizeof(private_names) / sizeof(private_names[0]); i++) {
                    if (strlen(private_names[i]) == len && memcmp(p + 1, private_names[i], len) == 0) {
                        return 1;
                    }
                }
            }
            p = end;
        } else {
            depth += (*p == '{' || *p == '[') - (*p == '}' || *p == ']');
            p++;
        }
    } while (*p && depth > 0);
    return 0;
}

int client_document_read(const char *body, client_document_t *out, char *err, size_t err_size) {
    memset(out, 0, sizeof(*out));
    if (!body || !err) return -1;
    err[0] = '\0';

    if (strlen(body) > CLIENT_DOCUMENT_MAX_BYTES) {
        snprintf(err, err_size, "The document is over %d bytes", CLIENT_DOCUMENT_MAX_BYTES);
        return -1;
    }
    if (!json_object_valid(body)) {
        snprintf(err, err_size, "The document isn't one well-formed JSON object with each name once");
        return -1;
    }

    int rc = json_get_text(body, "client_id", &out->url);
    if (rc != 0 || url_valid(out->url, err, err_size) != 0) {
        if (rc != 0) snprintf(err, err_size, "client_id is required, as a string");
        goto refuse;
    }

    rc = json_get_text(body, "client_name", &out->client_name);
    if (rc != 0) {
        snprintf(err, err_size, "client_name is required, as a string");
        goto refuse;
    }
    if (validate_display_name(out->client_name, err, err_size) != 0) goto refuse;

    /* The draft forbids shared secrets in a public document: one there means the document
       is broken, whatever else it says */
    static const char *const secret_keys[] = { "client_secret", "client_secret_expires_at" };
    for (size_t i = 0; i < sizeof(secret_keys) / sizeof(secret_keys[0]); i++) {
        char *ignored = NULL;
        if (json_get_text(body, secret_keys[i], &ignored) != 1) {
            free(ignored);
            snprintf(err, err_size, "A client document must not contain %s", secret_keys[i]);
            goto refuse;
        }
    }
    if (auth_method_none(body, err, err_size) != 0) goto refuse;

    /* The draft (Section 4.1): public keys only, and not both jwks and jwks_uri. auth-server
       never reads either, since a document client's method is none. But a document that
       breaks the rule is malformed, or its publisher has leaked a key, and the operator
       should hear that rather than register it. */
    char *jwks = NULL, *jwks_uri = NULL;
    int has_jwks = json_get_text(body, "jwks", &jwks) != 1;
    int has_jwks_uri = json_get_text(body, "jwks_uri", &jwks_uri) != 1;
    free(jwks);
    free(jwks_uri);
    if (has_jwks && has_jwks_uri) {
        snprintf(err, err_size, "A client document must not contain both jwks and jwks_uri");
        goto refuse;
    }
    int private_member = has_jwks ? jwks_private_member(body) : 0;
    if (private_member == 1) {
        snprintf(err, err_size, "A client document's jwks must hold public keys only: it has a "
                 "private key's member (d, p, q, dp, dq, qi, oth or k)");
        goto refuse;
    }
    if (private_member == 2) {
        snprintf(err, err_size, "A client document's jwks must spell its member names plainly, "
                 "without escapes");
        goto refuse;
    }

    int authorization_code = 0, code = 0;
    if (lists(body, "grant_types", "authorization_code", "authorization_code",
              &authorization_code, err, err_size) != 0 ||
        lists(body, "grant_types", "refresh_token", "authorization_code",
              &out->refresh_tokens, err, err_size) != 0 ||
        lists(body, "response_types", "code", "code", &code, err, err_size) != 0) {
        goto refuse;
    }
    if (!authorization_code || !code) {
        snprintf(err, err_size, "The document's grant types must include authorization_code, "
                 "and its response types code");
        goto refuse;
    }

    rc = json_get_string_array(body, "redirect_uris", CLIENT_DOCUMENT_MAX_REDIRECT_URIS,
                               &out->redirect_uris, &out->redirect_count);
    if (rc != 0 || out->redirect_count == 0) {
        snprintf(err, err_size, "redirect_uris is required: an array of 1 to %d strings",
                 CLIENT_DOCUMENT_MAX_REDIRECT_URIS);
        goto refuse;
    }
    for (int i = 0; i < out->redirect_count; i++) {
        if (redirect_valid(out->redirect_uris[i], err, err_size) != 0) goto refuse;
        for (int j = 0; j < i; j++) {
            if (strcmp(out->redirect_uris[i], out->redirect_uris[j]) == 0) {
                snprintf(err, err_size, "The document lists a redirect URI twice");
                goto refuse;
            }
        }
    }
    return 0;

refuse:
    client_document_free(out);
    return -1;
}

void client_document_free(client_document_t *doc) {
    if (!doc) return;
    free(doc->url);
    free(doc->client_name);
    json_free_string_array(doc->redirect_uris, doc->redirect_count);
    memset(doc, 0, sizeof(*doc));
}

/* A code name that follows from the pair, so the same registration names the same row:
   "doc-" and the start of SHA-256 over the URL and the resource server's pin */
static int document_code_name(const char *url, long long resource_server_pin,
                              char *out, size_t size) {
    char input[CLIENT_DOCUMENT_URL_MAX + 32];
    char hash[SHA256_HEX_LENGTH];
    int n = snprintf(input, sizeof(input), "%s\n%lld", url, resource_server_pin);
    if (n < 0 || (size_t)n >= sizeof(input) ||
        crypto_sha256_hex(input, (size_t)n, hash, sizeof(hash)) != 0) {
        return -1;
    }
    return snprintf(out, size, "doc-%.32s", hash) >= (int)size ? -1 : 0;
}

/* Make the document's redirect URIs the row's: remove the ones it no longer lists, add the
   ones it does. Returns how many changed, or -1. */
static int sync_redirect_uris(db_handle_t *db, long long document_pin, const client_document_t *doc) {
    char **stored = NULL;
    int count = 0, changed = 0;
    if (client_document_redirect_uris(db, document_pin, 2 * CLIENT_DOCUMENT_MAX_REDIRECT_URIS,
                                      &stored, &count) != 0) {
        return -1;
    }
    for (int i = 0; i < count; i++) {
        if (!has_value(doc->redirect_uris, doc->redirect_count, stored[i])) {
            if (client_document_redirect_uri_remove(db, document_pin, stored[i]) != 0) goto fail;
            changed++;
        }
    }
    for (int i = 0; i < doc->redirect_count; i++) {
        if (!has_value(stored, count, doc->redirect_uris[i])) {
            if (client_document_redirect_uri_add(db, document_pin, doc->redirect_uris[i]) != 0) goto fail;
            changed++;
        }
    }
    json_free_string_array(stored, count);
    return changed;

fail:
    json_free_string_array(stored, count);
    return -1;
}

int client_document_register(db_handle_t *db, const client_document_t *doc,
                             const unsigned char *resource_server_id,
                             const client_document_options_t *options,
                             unsigned char *out_client_id, int *out_created, int *out_changed,
                             char *err, size_t err_size) {
    *out_created = 0;
    *out_changed = 0;
    err[0] = '\0';

    if (db_execute_trusted(db, BEGIN_WRITE) != 0) {
        log_error("Failed to begin a client document's registration");
        return -1;
    }

    long long rs_pin = 0, org_pin = 0, document_pin = 0, client_pin = 0;
    char address[2001];
    int rc = client_document_resource_server(db, resource_server_id, &rs_pin, &org_pin,
                                             address, sizeof(address));
    if (rc != 0) goto end;

    /* The draft's client identifier confusion: a URL equal to a resource server's address
       would make a token about one look like it's about the other. The issuer, the other
       identifier the draft names, has no path, and a client ID needs one, so it can't be
       equal to a client ID. */
    unsigned char holder[16];
    char holder_org[128];
    rc = client_document_url_is_resource(db, doc->url, holder, holder_org, sizeof(holder_org));
    if (rc == 1) {
        /* Any organization can take a URL so: the operator is told whose it is, to clear it */
        char holder_hex[33];
        bytes_to_hex(holder, sizeof(holder), holder_hex, sizeof(holder_hex));
        snprintf(err, err_size, "The URL is the address of resource server %s, in organization %s",
                 holder_hex, holder_org);
        rc = 2;
        goto end;
    }
    if (rc != 0) goto end;

    rc = client_document_address_taken(db, doc->url, address, rs_pin);
    if (rc == 1) {
        snprintf(err, err_size, "The URL is registered for another resource server at the same address");
        rc = 2;
        goto end;
    }
    if (rc != 0) goto end;

    /* The operator's settings start from the defaults, for a new client */
    client_document_fields_t fields = {
        .display_name = doc->client_name,
        .note = doc->url,
        .is_universal = options->any_user,
        .issue_refresh_tokens = doc->refresh_tokens,
        .require_mfa = 0,
        .access_token_ttl_seconds = 3600,
        .refresh_token_ttl_seconds = -1,
        .maximum_session_seconds = -1,
    };

    rc = client_document_find(db, doc->url, rs_pin, &document_pin, &client_pin, out_client_id);
    if (rc < 0) goto end;

    /* A registered client keeps each setting the request leaves out, so a scheduled
       registration without it undoes nothing the operator set */
    if (rc == 0 && (!options->require_mfa || !options->access_token_ttl_seconds ||
                    !options->refresh_token_ttl_seconds || !options->maximum_session_seconds) &&
        client_document_settings(db, client_pin, &fields) != 0) {
        rc = -1;
        goto end;
    }
    if (options->require_mfa) fields.require_mfa = *options->require_mfa;
    if (options->access_token_ttl_seconds) fields.access_token_ttl_seconds = *options->access_token_ttl_seconds;
    if (options->refresh_token_ttl_seconds) fields.refresh_token_ttl_seconds = *options->refresh_token_ttl_seconds;
    if (options->maximum_session_seconds) fields.maximum_session_seconds = *options->maximum_session_seconds;

    if (rc == 1) {
        char code_name[64];
        if (document_code_name(doc->url, rs_pin, code_name, sizeof(code_name)) != 0) {
            rc = -1;
            goto end;
        }
        /* A tenant's own active client may hold the name already: that's said here, since
           the insert would fail on uix_client_org_code */
        int taken = client_active_code_name_taken(db, org_pin, -1, code_name);
        if (taken == 1) {
            snprintf(err, err_size, "An active client in the resource server's organization has "
                     "the code name %s: rename or deactivate it, then register again", code_name);
            rc = 2;
            goto end;
        }
        if (taken != 0 ||
            client_document_create(db, org_pin, rs_pin, doc->url, code_name, &fields,
                                   out_client_id, &document_pin) != 0 ||
            sync_redirect_uris(db, document_pin, doc) < 0) {
            rc = -1;
            goto end;
        }
        *out_created = 1;
        *out_changed = 1;
    } else {
        int differ = client_document_fields_differ(db, client_pin, &fields);
        if (differ < 0 || (differ && client_document_update_client(db, client_pin, &fields) != 0)) {
            rc = -1;
            goto end;
        }
        int synced = sync_redirect_uris(db, document_pin, doc);
        if (synced < 0) {
            rc = -1;
            goto end;
        }
        *out_changed = differ || synced > 0;
    }
    rc = 0;

end:
    if (rc == 0) {
        if (db_execute_trusted(db, "COMMIT") == 0) return 0;
        log_error("Failed to commit a client document's registration");
        rc = -1;
    }
    /* After a failed COMMIT too: on SQLite it leaves the transaction open */
    db_execute_trusted(db, "ROLLBACK");
    *out_created = 0;
    *out_changed = 0;
    return rc;
}

/* Whether document clients can exist in this run, and the client_id_documents value that
   was decided for (-1: not yet). The server decides at start, before its workers run, and
   the setting doesn't change while it serves; a test that changes it gets a new decision. */
static int documents_live = 0;
static int documents_decided_for = -1;

/* How many of the two document tables the database has, or -1 if that couldn't be read;
   readable says whether this connection's role may read both. On PostgreSQL the catalog
   answers whatever the role's privileges, where information_schema would hide a table the
   role has none on, and so call a hardened database's ungranted tables missing. */
static int document_tables(db_handle_t *db, int *readable) {
#ifdef DB_BACKEND_POSTGRESQL
    const char *sql =
        "SELECT (to_regclass('" TBL_CLIENT_DOCUMENT "') IS NOT NULL)::int"
        " + (to_regclass('" TBL_CLIENT_DOCUMENT_REDIRECT_URI "') IS NOT NULL)::int,"
        " (coalesce(has_table_privilege(to_regclass('" TBL_CLIENT_DOCUMENT "'), 'SELECT'), false)"
        " AND coalesce(has_table_privilege(to_regclass('" TBL_CLIENT_DOCUMENT_REDIRECT_URI "'),"
        " 'SELECT'), false))::int";
#else
    const char *sql =
        "SELECT COUNT(*), COUNT(*) = 2 FROM sqlite_master WHERE type = 'table' "
        "AND name IN ('client_document', 'client_document_redirect_uri')";
#endif
    *readable = 0;
    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare the check for the client document tables");
        return -1;
    }
    int rc = db_step(stmt);
    int count = rc == DB_ROW ? (int)db_column_int64(stmt, 0) : -1;
    if (rc == DB_ROW) *readable = db_column_int(stmt, 1) != 0;
    db_finalize(stmt);
    if (count < 0) log_error("Failed to check for the client document tables");
    return count;
}

int client_documents_decide(db_handle_t *db, int setting_on) {
    if (!db) return -1;
    int readable = 0;
    int tables = document_tables(db, &readable);
    if (tables < 0) return -1;
    if (setting_on) {
        if (tables != 2) {
            log_error("client_id_documents is on, but the database lacks the client_document "
                      "tables: apply their DDL (sql/README.md), then start again");
            return -1;
        }
        if (!readable) {
            log_error("client_id_documents is on, but this server's database role can't read "
                      "the client_document tables: grant it the privileges it has on the other "
                      "security tables (sql/postgresql/setup_reference.sql), then start again");
            return -1;
        }
        documents_live = 1;
        documents_decided_for = 1;
        return 0;
    }

    /* Off: registration is refused, so document clients exist only if registered while it
       was on. Then their guards stay; otherwise nothing reads the tables, which a database
       then needn't have. A role that can't read them registered none. */
    int live = 0;
    if (tables == 2 && readable) {
        db_stmt_t *stmt = NULL;
        if (db_prepare(db, &stmt, "SELECT 1 FROM " TBL_CLIENT_DOCUMENT " LIMIT 1") != 0) {
            log_error("Failed to prepare the check for registered client documents");
            return -1;
        }
        int rc = db_step(stmt);
        db_finalize(stmt);
        if (rc != DB_ROW && rc != DB_DONE) {
            log_error("Failed to check for registered client documents");
            return -1;
        }
        live = rc == DB_ROW;
    }
    if (live) {
        log_info("client_id_documents is off, but agents are registered: their clients stay "
                 "guarded, and they can't sign in");
    }
    documents_live = live;
    documents_decided_for = 0;
    return 0;
}

int client_documents_live(void) {
    int setting = g_config && g_config->client_id_documents ? 1 : 0;
    if (documents_decided_for != setting &&
        client_documents_decide(db_pool_get_connection(), setting) != 0) {
        return 1;  /* undecided: guard, as if they may exist (logged) */
    }
    return documents_live;
}

int client_document_withdraw(db_handle_t *db, const char *url,
                             const unsigned char *resource_server_id,
                             unsigned char *out_client_id, int *out_grants, int *out_codes) {
    *out_grants = 0;
    *out_codes = 0;
    if (db_execute_trusted(db, BEGIN_WRITE) != 0) {
        log_error("Failed to begin withdrawing a client document");
        return -1;
    }

    /* The registration stays, so the client is still one the organization API guards;
       without redirect URIs, /authorize matches none for it whatever its active flag says,
       and the ordinary path has none to match either */
    long long document_pin = 0, client_pin = 0;
    int rc = client_document_find_for_withdraw(db, url, resource_server_id, &document_pin,
                                               &client_pin, out_client_id);
    if (rc == 0) rc = client_document_redirect_uris_clear(db, document_pin);
    if (rc == 0 &&
        oauth_revoke_client_credentials_in(db, client_pin, out_grants, out_codes) != 0) {
        rc = -1;
    }
    if (rc == 0) {
        if (db_execute_trusted(db, "COMMIT") == 0) {
            log_info("Withdrew a client document's registration: %d grant(s) revoked, %d "
                     "code(s) spent", *out_grants, *out_codes);
            return 0;
        }
        log_error("Failed to commit withdrawing a client document");
        rc = -1;
    }
    /* After a failed COMMIT too: on SQLite it leaves the transaction open */
    db_execute_trusted(db, "ROLLBACK");
    *out_grants = 0;
    *out_codes = 0;
    return rc;
}
