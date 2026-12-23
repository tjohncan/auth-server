/* Define POSIX features before including headers */
#define _POSIX_C_SOURCE 200809L

#include "handlers.h"
#include "handlers/admin.h"
#include "handlers/client_document.h"
#include "db/db.h"
#include "db/db_pool.h"
#include "db/queries/user.h"
#include "db/queries/org.h"
#include "db/queries/mfa.h"
#include "crypto/password.h"
#include "crypto/random.h"
#include "util/config.h"
#include "util/log.h"
#include "util/str.h"
#include "util/data.h"
#include "util/validation.h"
#include "util/json.h"
#include <string.h>
#include <strings.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <limits.h>
#include <openssl/crypto.h>

/* ============================================================================
 * Authentication Helpers
 * ========================================================================== */

/* Host names the loopback interface: localhost, 127.0.0.1 or [::1], with any port */
static int host_is_loopback(const char *host) {
    static const char *const names[] = {"localhost", "127.0.0.1", "[::1]"};
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        size_t n = strlen(names[i]);
        if (strncasecmp(host, names[i], n) != 0) continue;
        if (host[n] == '\0') return 1;
        if (host[n] == ':' && strspn(host + n + 1, "0123456789") == strlen(host + n + 1)) return 1;
    }
    return 0;
}

/*
 * is_localhost - Check if request is from direct localhost connection
 *
 * Security policy: Localhost-only endpoints MUST be accessed via direct
 * connection (not through reverse proxy). This prevents header spoofing.
 *
 * And only on the admin listener (admin_port), which listens on loopback
 * alone: the public port, which every interface reaches and a proxy forwards
 * to, serves none of these. That holds for any endpoint that calls this, so a
 * new one can't be left on the public port by mistake.
 *
 * Nor from a browser. A web page the operator's browser loads can reach a
 * loopback port too: a browser on the server itself, or one using an
 * `ssh -L` tunnel. A page that rebinds its own DNS name to 127.0.0.1 even
 * makes same-origin requests, which need no CORS preflight and whose
 * responses it can read. Such a request still names the page's host in Host,
 * and browsers mark their requests with Origin or Sec-Fetch-* headers. curl,
 * wget and docker exec send Host: localhost (or the address) and neither.
 *
 * Returns: 1 if localhost, 0 if not
 */
static int is_localhost(const HttpRequest *req) {
    if (!req->admin_listener) {
        return 0;
    }

    /* Reject any request with proxy headers (X-Real-IP, X-Forwarded-For) */
    /* These indicate the request came through a reverse proxy */
    const char *real_ip = http_request_get_header(req, "X-Real-IP");
    const char *forwarded = http_request_get_header(req, "X-Forwarded-For");

    if ((real_ip && real_ip[0] != '\0') || (forwarded && forwarded[0] != '\0')) {
        /* Request came through proxy - reject for localhost-only endpoints */
        return 0;
    }

    /* Browser-made: a Host other than loopback, an Origin, or any Sec-Fetch-* */
    const char *host = http_request_get_header(req, "Host");
    if ((host && !host_is_loopback(host)) || http_request_get_header(req, "Origin")) {
        return 0;
    }
    for (int i = 0; i < req->header_count; i++) {
        if (req->headers[i].name && strncasecmp(req->headers[i].name, "Sec-Fetch-", 10) == 0) {
            return 0;
        }
    }

    /* Direct connection - check socket IP: loopback, or the admin socket's
       "local", whose file mode already decided who could connect */
    const char *socket_ip = req->remote_ip;
    return (strcmp(socket_ip, "127.0.0.1") == 0 ||
            strcmp(socket_ip, "::1") == 0 ||
            strcmp(socket_ip, "::ffff:127.0.0.1") == 0 ||
            strcmp(socket_ip, "local") == 0);
}

/* ============================================================================
 * POST /api/admin/bootstrap
 * ========================================================================== */

HttpResponse *admin_bootstrap_handler(const HttpRequest *req) {
    /* The admin listener first: the public port refuses these with 403,
       whatever the request */
    if (!is_localhost(req)) {
        return response_json_error(403, "Admin endpoints are served only on the admin listener, from this host");
    }

    HttpResponse *ct_err = require_content_type(req, "application/json");
    if (ct_err) return ct_err;

    /* Get database connection from pool */
    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    /* Parse request body */
    if (!req->body || req->body_length == 0) {
        return response_json_error(400, "Request body required");
    }

    /* Extract parameters; the organization's names have defaults when left out,
       but one of another kind is refused, not replaced by the default */
    HttpResponse *resp = NULL, *bad = NULL;
    char *org_code_name = read_text_field(req->body, "org_code_name", &bad);
    char *org_display_name = read_text_field(req->body, "org_display_name", &bad);
    char *username = read_text_field(req->body, "username", &bad);
    char *password = read_text_field(req->body, "password", &bad);
    if (bad) {
        resp = bad;
        goto cleanup;
    }
    if (!org_code_name) {
        org_code_name = str_dup("system");
    }
    if (!org_display_name) {
        org_display_name = str_dup("System Organization");
    }

    /* Validate required fields */
    char validation_error[256];

    if (!username || !password) {
        resp = response_json_error(400, "username and password are required");
        goto cleanup;
    }

    /* Validate input formats: all three are created here */
    if (validate_new_code_name(org_code_name, validation_error, sizeof(validation_error)) != 0) {
        resp = response_json_error(400, validation_error);
        goto cleanup;
    }

    if (validate_display_name(org_display_name, validation_error, sizeof(validation_error)) != 0) {
        resp = response_json_error(400, validation_error);
        goto cleanup;
    }

    if (validate_new_username(username, validation_error, sizeof(validation_error)) != 0 ||
        validate_new_password(password, validation_error, sizeof(validation_error)) != 0) {
        resp = response_json_error(400, validation_error);
        goto cleanup;
    }

    /* Check if organization already exists (409 Conflict) */
    int org_ex = org_exists(db, org_code_name);
    if (org_ex < 0) {
        resp = response_json_error(500, "Failed to check organization existence");
        goto cleanup;
    } else if (org_ex == 1) {
        char error_msg[256];
        snprintf(error_msg, sizeof(error_msg),
                 "Organization '%s' already exists. Use a different org_code_name.",
                 org_code_name);
        resp = response_json_error(409, error_msg);
        goto cleanup;
    }

    /* Check if username already exists (409 Conflict) */
    int user_ex = user_username_exists(db, username);
    if (user_ex < 0) {
        resp = response_json_error(500, "Failed to check username existence");
        goto cleanup;
    } else if (user_ex == 1) {
        char error_msg[256];
        snprintf(error_msg, sizeof(error_msg),
                 "Username '%s' already exists. Use a different username.",
                 username);
        resp = response_json_error(409, error_msg);
        goto cleanup;
    }

    /* Call bootstrap handler */
    int result = admin_bootstrap(db, g_config, org_code_name, org_display_name,
                                 username, password);

    if (result != 0) {
        resp = response_json_error(500, "Bootstrap failed");
    } else {
        JsonBuf *jb = jsonbuf_new(2048);
        jsonbuf_appendf(jb, "{\"message\":\"Bootstrap successful\",\"organization_code_name\":\"");
        jsonbuf_append_escaped(jb, org_code_name);
        jsonbuf_appendf(jb, "\"}");
        resp = jsonbuf_to_response(jb, 200);
    }

cleanup:
    free(org_code_name);
    free(org_display_name);
    free(username);
    if (password) OPENSSL_cleanse(password, strlen(password));
    free(password);

    return resp;
}

/* ============================================================================
 * POST /api/admin/organizations
 * ========================================================================== */

HttpResponse *admin_create_organization_handler(const HttpRequest *req) {
    /* The admin listener first: the public port refuses these with 403,
       whatever the request */
    if (!is_localhost(req)) {
        return response_json_error(403, "Admin endpoints are served only on the admin listener, from this host");
    }

    HttpResponse *ct_err = require_content_type(req, "application/json");
    if (ct_err) return ct_err;

    /* Get database connection from pool */
    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    /* Parse request body */
    if (!req->body || req->body_length == 0) {
        return response_json_error(400, "Request body required");
    }

    HttpResponse *resp = NULL, *bad = NULL;
    char *code_name = read_text_field(req->body, "code_name", &bad);
    char *display_name = read_text_field(req->body, "display_name", &bad);
    char *note = read_text_field(req->body, "note", &bad);
    if (bad) {
        resp = bad;
        goto cleanup;
    }

    /* Validate required fields */
    if (!code_name || !*code_name || !display_name || !*display_name) {
        resp = response_json_error(400, "code_name and display_name are required");
        goto cleanup;
    }

    /* Validate input formats */
    char validation_error[256];

    if (validate_new_code_name(code_name, validation_error, sizeof(validation_error)) != 0) {
        resp = response_json_error(400, validation_error);
        goto cleanup;
    }

    if (validate_display_name(display_name, validation_error, sizeof(validation_error)) != 0) {
        resp = response_json_error(400, validation_error);
        goto cleanup;
    }

    if (validate_note(note, validation_error, sizeof(validation_error)) != 0) {
        resp = response_json_error(400, validation_error);
        goto cleanup;
    }

    /* Call handler */
    unsigned char org_id[16];
    int result = admin_create_organization(db, code_name, display_name, note, org_id);

    /* Build response */
    if (result == 0) {
        char org_id_hex[33];
        bytes_to_hex(org_id, 16, org_id_hex, sizeof(org_id_hex));

        JsonBuf *jb = jsonbuf_new(2048);
        jsonbuf_appendf(jb, "{\"organization_id\":\"%s\",\"code_name\":\"", org_id_hex);
        jsonbuf_append_escaped(jb, code_name);
        jsonbuf_appendf(jb, "\",\"display_name\":\"");
        jsonbuf_append_escaped(jb, display_name);
        jsonbuf_appendf(jb, "\"}");
        resp = jsonbuf_to_response(jb, 200);
    } else if (result == 1) {
        resp = response_json_error(409, "Organization already exists");
    } else {
        resp = response_json_error(500, "Internal server error");  /* logged */
    }

cleanup:
    free(code_name);
    free(display_name);
    free(note);
    return resp;
}

/* ============================================================================
 * POST /api/admin/users
 * ========================================================================== */

HttpResponse *admin_create_user_handler(const HttpRequest *req) {
    /* The admin listener first: the public port refuses these with 403,
       whatever the request */
    if (!is_localhost(req)) {
        return response_json_error(403, "Admin endpoints are served only on the admin listener, from this host");
    }

    HttpResponse *ct_err = require_content_type(req, "application/json");
    if (ct_err) return ct_err;

    /* Get database connection from pool */
    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    /* Parse request body */
    if (!req->body || req->body_length == 0) {
        return response_json_error(400, "Request body required");
    }

    HttpResponse *resp = NULL, *bad = NULL;
    char *username = read_text_field(req->body, "username", &bad);
    char *email = read_text_field(req->body, "email", &bad);
    char *password = read_text_field(req->body, "password", &bad);
    if (bad) {
        resp = bad;
        goto cleanup;
    }

    /* Validate required fields. A username is one: an address given here goes on
       the account unverified, and nothing sends it a link, so it can't be signed
       in with until the user verifies it from their account. */
    if (!username || !password) {
        resp = response_json_error(400, "username and password are required");
        goto cleanup;
    }

    /* Validate input formats */
    char validation_error[256];

    if (validate_new_username(username, validation_error, sizeof(validation_error)) != 0 ||
        validate_new_password(password, validation_error, sizeof(validation_error)) != 0) {
        resp = response_json_error(400, validation_error);
        goto cleanup;
    }

    if (email && validate_new_email(email, validation_error, sizeof(validation_error)) != 0) {
        resp = response_json_error(400, validation_error);
        goto cleanup;
    }

    /* Call handler */
    unsigned char user_id[16];
    int result = admin_create_user(db, username, email, password, user_id);

    /* Build response */
    if (result == 0) {
        char user_id_hex[33];
        bytes_to_hex(user_id, 16, user_id_hex, sizeof(user_id_hex));

        JsonBuf *jb = jsonbuf_new(2048);
        jsonbuf_appendf(jb, "{\"user_id\":\"%s\",\"username\":\"", user_id_hex);
        jsonbuf_append_escaped(jb, username);
        jsonbuf_appendf(jb, "\"");
        if (email) {
            jsonbuf_appendf(jb, ",\"email\":\"");
            jsonbuf_append_escaped(jb, email);
            jsonbuf_appendf(jb, "\"");
        }

        jsonbuf_appendf(jb, "}");
        resp = jsonbuf_to_response(jb, 200);
    } else if (result == 1) {
        resp = response_json_error(409, "User already exists");
    } else {
        resp = response_json_error(500, "Internal server error");  /* logged */
    }

cleanup:
    free(username);
    free(email);
    if (password) OPENSSL_cleanse(password, strlen(password));
    free(password);
    return resp;
}

/* ============================================================================
 * POST /api/admin/org-admins
 * ========================================================================== */

HttpResponse *admin_make_org_admin_handler(const HttpRequest *req) {
    /* The admin listener first: the public port refuses these with 403,
       whatever the request */
    if (!is_localhost(req)) {
        return response_json_error(403, "Admin endpoints are served only on the admin listener, from this host");
    }

    HttpResponse *ct_err = require_content_type(req, "application/json");
    if (ct_err) return ct_err;

    /* Get database connection from pool */
    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    /* Parse request body */
    if (!req->body || req->body_length == 0) {
        return response_json_error(400, "Request body required");
    }

    HttpResponse *resp = NULL, *bad = NULL;
    char *username = read_text_field(req->body, "username", &bad);
    char *org_code_name = read_text_field(req->body, "org_code_name", &bad);
    if (bad) {
        resp = bad;
        goto cleanup;
    }

    /* Validate required fields */
    if (!username || !org_code_name) {
        resp = response_json_error(400, "username and org_code_name are required");
        goto cleanup;
    }

    /* Validate input formats */
    char validation_error[256];

    if (validate_username(username, validation_error, sizeof(validation_error)) != 0) {
        resp = response_json_error(400, validation_error);
        goto cleanup;
    }

    if (validate_code_name(org_code_name, validation_error, sizeof(validation_error)) != 0) {
        resp = response_json_error(400, validation_error);
        goto cleanup;
    }

    /* Look up user by username to get user_id */
    unsigned char user_id[16];
    int found = user_lookup_id_by_username(db, username, 1, user_id);
    if (found != 0) {
        resp = found > 0 ? response_json_error(404, "User not found")
                         : response_json_error(500, "Internal server error");  /* logged */
        goto cleanup;
    }

    /* Call handler */
    int result = admin_make_org_admin(db, user_id, org_code_name);

    /* Build response */
    if (result == 0) {
        char user_id_hex[33];
        bytes_to_hex(user_id, 16, user_id_hex, sizeof(user_id_hex));

        JsonBuf *jb = jsonbuf_new(2048);
        jsonbuf_appendf(jb, "{\"user_id\":\"%s\",\"message\":\"User '", user_id_hex);
        jsonbuf_append_escaped(jb, username);
        jsonbuf_appendf(jb, "' is now an admin of organization '");
        jsonbuf_append_escaped(jb, org_code_name);
        jsonbuf_appendf(jb, "'\"}");
        resp = jsonbuf_to_response(jb, 200);
    } else if (result == 1) {
        resp = response_json_error(404, "User not found");
    } else if (result == 2) {
        resp = response_json_error(404, "Organization not found");
    } else {
        resp = response_json_error(500, "Internal server error");  /* logged */
    }

cleanup:
    free(username);
    free(org_code_name);
    return resp;
}

/* ============================================================================
 * GET /api/admin/org-admins
 * DELETE /api/admin/org-admins
 * ========================================================================== */

static int query_value(const HttpRequest *req, const char *name, char *out, size_t size);

/*
 * An organization's admins, for the operator: up to 100, oldest grant first, and
 * how many in all. Who to take away (below) to evict a tenant.
 */
HttpResponse *admin_list_org_admins_handler(const HttpRequest *req) {
    if (!is_localhost(req)) {
        return response_json_error(403, "Admin endpoints are served only on the admin listener, from this host");
    }

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    char org_code_name[256];
    int q = query_value(req, "org_code_name", org_code_name, sizeof(org_code_name));
    if (q != 0) {
        return response_json_error(400, q > 0 ? "org_code_name is required" : "Invalid org_code_name");
    }
    char validation_error[256];
    if (validate_code_name(org_code_name, validation_error, sizeof(validation_error)) != 0) {
        return response_json_error(400, validation_error);
    }

    int exists = org_exists(db, org_code_name);
    if (exists < 0) return response_json_error(500, "Internal server error");  /* logged */
    if (exists == 0) return response_json_error(404, "Organization not found");

    org_admin_t *admins = NULL;
    int count = 0, total = 0;
    if (user_list_org_admins(db, org_code_name, 100, &admins, &count, &total) != 0) {
        return response_json_error(500, "Internal server error");  /* logged */
    }

    JsonBuf *jb = jsonbuf_new(4096);
    jsonbuf_appendf(jb, "{\"admins\":[");
    for (int i = 0; i < count; i++) {
        char id_hex[33];
        bytes_to_hex(admins[i].user_id, 16, id_hex, sizeof(id_hex));
        jsonbuf_appendf(jb, "%s{\"user_id\":\"%s\",\"username\":", i ? "," : "", id_hex);
        if (admins[i].username[0]) {
            jsonbuf_appendf(jb, "\"");
            jsonbuf_append_escaped(jb, admins[i].username);
            jsonbuf_appendf(jb, "\"");
        } else {
            jsonbuf_appendf(jb, "null");
        }
        jsonbuf_appendf(jb, ",\"is_active\":%s}", admins[i].is_active ? "true" : "false");
    }
    jsonbuf_appendf(jb, "],\"total\":%d}", total);
    free(admins);
    return jsonbuf_to_response(jb, 200);
}

/*
 * The account an operator's request is about: user_id or username, one of the two. By
 * username it's found whatever its state, since many of these requests are about an
 * account the operator has deactivated.
 *
 * Returns: NULL with out_user_id filled, or the error response
 */
static HttpResponse *read_account(db_handle_t *db, const char *body,
                                  unsigned char *out_user_id) {
    HttpResponse *bad = NULL;
    char *user_id_str = read_text_field(body, "user_id", &bad);
    char *username = bad ? NULL : read_text_field(body, "username", &bad);
    char validation_error[256];
    if (!bad && (user_id_str != NULL) == (username != NULL)) {
        bad = response_json_error(400, "user_id or username required, one of the two");
    } else if (!bad && user_id_str && hex_to_bytes(user_id_str, out_user_id, 16) != 0) {
        bad = response_json_error(400, "Invalid user_id format");
    } else if (!bad && username &&
               validate_username(username, validation_error, sizeof(validation_error)) != 0) {
        bad = response_json_error(400, validation_error);
    } else if (!bad && username) {
        int found = user_lookup_id_by_username(db, username, 0, out_user_id);
        if (found != 0) {
            bad = found > 0 ? response_json_error(404, "User not found")
                            : response_json_error(500, "Internal server error");  /* logged */
        }
    }
    free(user_id_str);
    free(username);
    return bad;
}

/*
 * Takes a user's admin of an organization away, at once: every org-admin check
 * reads the grant. The user is found whatever their account's state (read_account):
 * a deactivated account keeps its grants and has them again on reactivation, and
 * the operator deactivates first (the compromise steps, an eviction). Idempotent,
 * as granting is.
 */
HttpResponse *admin_remove_org_admin_handler(const HttpRequest *req) {
    if (!is_localhost(req)) {
        return response_json_error(403, "Admin endpoints are served only on the admin listener, from this host");
    }

    HttpResponse *ct_err = require_content_type(req, "application/json");
    if (ct_err) return ct_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    if (!req->body || req->body_length == 0) {
        return response_json_error(400, "Request body required");
    }

    HttpResponse *resp = NULL;
    char *org_code_name = read_text_field(req->body, "org_code_name", &resp);
    if (resp) goto cleanup;
    if (!org_code_name) {
        resp = response_json_error(400, "org_code_name required");
        goto cleanup;
    }
    char validation_error[256];
    if (validate_code_name(org_code_name, validation_error, sizeof(validation_error)) != 0) {
        resp = response_json_error(400, validation_error);
        goto cleanup;
    }

    unsigned char user_id[16];
    resp = read_account(db, req->body, user_id);
    if (resp) goto cleanup;

    int result = admin_remove_org_admin(db, user_id, org_code_name);
    if (result == 0) {
        char user_id_hex[33];
        bytes_to_hex(user_id, 16, user_id_hex, sizeof(user_id_hex));

        JsonBuf *jb = jsonbuf_new(2048);
        jsonbuf_appendf(jb, "{\"user_id\":\"%s\",\"message\":\"The user is not an admin of "
                        "organization '", user_id_hex);
        jsonbuf_append_escaped(jb, org_code_name);
        jsonbuf_appendf(jb, "'\"}");
        resp = jsonbuf_to_response(jb, 200);
    } else if (result == 1) {
        resp = response_json_error(404, "User not found");
    } else if (result == 2) {
        resp = response_json_error(404, "Organization not found");
    } else {
        resp = response_json_error(500, "Internal server error");  /* logged */
    }

cleanup:
    free(org_code_name);
    return resp;
}

/* ============================================================================
 * POST /api/admin/client-documents
 * ========================================================================== */

/* A query parameter, decoded into out: 0 there, 1 left out, -1 too long or badly encoded */
static int query_value(const HttpRequest *req, const char *name, char *out, size_t size) {
    char *encoded = req->query_string ? http_query_get_param(req->query_string, name) : NULL;
    if (!encoded) return 1;
    int rc = str_url_decode(out, size, encoded) < 0 ? -1 : 0;
    free(encoded);
    return rc;
}

/* A true or false query parameter: 0 read, 1 left out, -1 anything else */
static int query_bool(const HttpRequest *req, const char *name, int *out) {
    char value[8];
    int rc = query_value(req, name, value, sizeof(value));
    if (rc != 0) return rc;
    if (strcmp(value, "true") == 0) { *out = 1; return 0; }
    if (strcmp(value, "false") == 0) { *out = 0; return 0; }
    return -1;
}

/* Seconds in a query parameter: 0 read, 1 left out, -1 not a whole number from min up */
static int query_seconds(const HttpRequest *req, const char *name, int min, int *out) {
    char value[16];
    int rc = query_value(req, name, value, sizeof(value));
    if (rc != 0) return rc;
    char *end;
    errno = 0;
    long n = strtol(value, &end, 10);
    if (end == value || *end != '\0' || errno != 0 || n < min || n > INT_MAX) return -1;
    *out = (int)n;
    return 0;
}

/*
 * Register an MCP agent's client document for a resource server
 *
 * The body is the document as fetched from its URL, and url names that URL, so the whole
 * procedure is
 *   curl -s "$url" | ./auth-server --admin POST "/api/admin/client-documents?url=$url&..." -
 * The operator's alone: whoever registers a document vouches that the URL's publisher
 * wrote it, and a tenant who could would put another app's name over redirect URIs of
 * their own. auth-server never sees the fetch, so fetching from the URL itself is the
 * operator's part; url makes a slip visible, since a document from anywhere else names
 * another client_id.
 *
 * Query: url, resource_server_id and any_user (true or false) required; require_mfa,
 * access_token_ttl_seconds, refresh_token_ttl_seconds and maximum_session_seconds
 * optional, a registered client keeping its own where they're left out
 * (client_document_options_t).
 *
 * Response: 200 {"client_id","url","created","changed"}; 400 for a document or
 * parameter refused; 404 for a resource server that isn't there or isn't active; 409
 * for a URL that collides (client_document_register); 500 if the server failed
 */
HttpResponse *admin_register_client_document_handler(const HttpRequest *req) {
    if (!is_localhost(req)) {
        return response_json_error(403, "Admin endpoints are served only on the admin listener, from this host");
    }
    /* Only with the setting on, so a run that starts with it off and no agent registered
       knows none can appear (client_documents_decide) */
    if (!g_config->client_id_documents) {
        return response_json_error(409, "client_id_documents is off: turn it on to register agents");
    }

    HttpResponse *ct_err = require_content_type(req, "application/json");
    if (ct_err) return ct_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }
    if (!req->body || req->body_length == 0) {
        return response_json_error(400, "Request body required: the client's document");
    }

    char url[CLIENT_DOCUMENT_URL_MAX + 1];
    if (query_value(req, "url", url, sizeof(url)) != 0) {
        return response_json_error(400, "url is required: the URL the document was fetched from, "
                                        "which is its client_id");
    }

    char rs_hex[64];
    unsigned char rs_id[16];
    if (query_value(req, "resource_server_id", rs_hex, sizeof(rs_hex)) != 0 ||
        hex_to_bytes(rs_hex, rs_id, sizeof(rs_id)) != 0) {
        return response_json_error(400, "resource_server_id is required: the ID of the resource "
                                        "server the agent may sign in to");
    }

    client_document_options_t options = { 0 };
    if (query_bool(req, "any_user", &options.any_user) != 0) {
        return response_json_error(400, "any_user is required: true lets any user sign in "
                                        "through the agent, false only users linked to it");
    }
    /* Each setting is read, left out (NULL: a registered client keeps its own), or refused */
    int require_mfa, access_ttl, refresh_ttl, session_max;
    int rc_mfa = query_bool(req, "require_mfa", &require_mfa);
    int rc_access = query_seconds(req, "access_token_ttl_seconds", 0, &access_ttl);
    int rc_refresh = query_seconds(req, "refresh_token_ttl_seconds", -1, &refresh_ttl);
    int rc_session = query_seconds(req, "maximum_session_seconds", -1, &session_max);
    /* A session a second old is over a 0-second limit, and every agent sign-in stops at
       the consent page first, so with 0 none could finish. As for any client, then, the
       limit is 1 or more, or none (CLIENT_DURATIONS, admin_org_http.c) */
    if (rc_mfa < 0 || rc_access < 0 || rc_refresh < 0 || rc_session < 0 ||
        (rc_session == 0 && session_max == 0)) {
        return response_json_error(400, "require_mfa is true or false; access_token_ttl_seconds "
                                        "0 or more; refresh_token_ttl_seconds -1 (no limit) or "
                                        "more; maximum_session_seconds -1 (no limit), or 1 or more");
    }
    if (rc_access == 0 && access_ttl > g_config->max_access_token_ttl_seconds) {
        return response_json_error(400, "access_token_ttl_seconds is over max_access_token_ttl_seconds");
    }
    if (rc_mfa == 0) options.require_mfa = &require_mfa;
    if (rc_access == 0) options.access_token_ttl_seconds = &access_ttl;
    if (rc_refresh == 0) options.refresh_token_ttl_seconds = &refresh_ttl;
    if (rc_session == 0) options.maximum_session_seconds = &session_max;

    client_document_t doc;
    char err[256];
    if (client_document_read(req->body, &doc, err, sizeof(err)) != 0) {
        return response_json_error(400, err);
    }
    if (strcmp(doc.url, url) != 0) {
        client_document_free(&doc);
        return response_json_error(400, "The document's client_id is not url: fetch the document "
                                        "from its own URL");
    }

    unsigned char client_id[16];
    int created = 0, changed = 0;
    int rc = client_document_register(db, &doc, rs_id, &options, client_id, &created, &changed,
                                      err, sizeof(err));
    HttpResponse *resp;
    if (rc == 0) {
        char client_id_hex[33];
        bytes_to_hex(client_id, sizeof(client_id), client_id_hex, sizeof(client_id_hex));
        JsonBuf *jb = jsonbuf_new(1024);
        jsonbuf_appendf(jb, "{\"client_id\":\"%s\",\"url\":\"", client_id_hex);
        jsonbuf_append_escaped(jb, doc.url);
        jsonbuf_appendf(jb, "\",\"created\":%s,\"changed\":%s}",
                        created ? "true" : "false", changed ? "true" : "false");
        resp = jsonbuf_to_response(jb, 200);
    } else if (rc == 1) {
        resp = response_json_error(404, "Resource server not found, or not active");
    } else if (rc == 2) {
        resp = response_json_error(409, err);
    } else {
        resp = response_json_error(500, "Internal server error");  /* logged */
    }
    client_document_free(&doc);
    return resp;
}

/*
 * Withdraw an MCP agent's registration for a resource server: the operator stops vouching
 * for it, which a tenant can't undo (client_document_withdraw). Registering the document
 * again restores it.
 *
 * Query: url and resource_server_id, both required.
 *
 * Response: 200 {"client_id","url","grants_revoked","codes_voided"}; 400 for a parameter
 * missing; 404 if
 * the URL isn't registered for that resource server; 500 if the server failed
 */
HttpResponse *admin_withdraw_client_document_handler(const HttpRequest *req) {
    if (!is_localhost(req)) {
        return response_json_error(403, "Admin endpoints are served only on the admin listener, from this host");
    }
    if (!client_documents_live()) {
        return response_json_error(404, "No agent is registered on this server");
    }

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    char url[CLIENT_DOCUMENT_URL_MAX + 1];
    if (query_value(req, "url", url, sizeof(url)) != 0) {
        return response_json_error(400, "url is required: the agent's client ID, as registered");
    }
    char rs_hex[64];
    unsigned char rs_id[16];
    if (query_value(req, "resource_server_id", rs_hex, sizeof(rs_hex)) != 0 ||
        hex_to_bytes(rs_hex, rs_id, sizeof(rs_id)) != 0) {
        return response_json_error(400, "resource_server_id is required: the ID of the resource "
                                        "server it's registered for");
    }

    unsigned char client_id[16];
    int grants = 0, codes = 0;
    int rc = client_document_withdraw(db, url, rs_id, client_id, &grants, &codes);
    if (rc == 1) {
        return response_json_error(404, "That URL isn't registered for that resource server");
    }
    if (rc != 0) {
        return response_json_error(500, "Internal server error");  /* logged */
    }
    char client_id_hex[33];
    bytes_to_hex(client_id, sizeof(client_id), client_id_hex, sizeof(client_id_hex));
    JsonBuf *jb = jsonbuf_new(1024);
    jsonbuf_appendf(jb, "{\"client_id\":\"%s\",\"url\":\"", client_id_hex);
    jsonbuf_append_escaped(jb, url);
    jsonbuf_appendf(jb, "\",\"grants_revoked\":%d,\"codes_voided\":%d}", grants, codes);
    return jsonbuf_to_response(jb, 200);
}

/* ============================================================================
 * GET /api/admin/list-all-organizations
 * ========================================================================== */

HttpResponse *admin_list_all_organizations_handler(const HttpRequest *req) {

    /* Localhost validation */
    if (!is_localhost(req)) {
        return response_json_error(403, "Admin endpoints are served only on the admin listener, from this host");
    }

    /* Get database connection from pool */
    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    /* Parse query parameters */
    int limit = parse_query_int(req->query_string, "limit", 20, 1, 100);
    int offset = parse_query_int(req->query_string, "offset", 0, 0, 9999);

    /* Parse is_active filter (optional) */
    int is_active_filter;
    int *is_active_ptr = NULL;
    if (parse_query_bool(req->query_string, "is_active", &is_active_filter) == 0) {
        is_active_ptr = &is_active_filter;
    }

    /* Query all organizations (no user filter) */
    org_data_t *orgs = NULL;
    int count = 0;
    int total = 0;

    if (org_list_all_unscoped(db, limit, offset, is_active_ptr, &orgs, &count, &total) != 0) {
        return response_json_error(500, "Failed to list organizations");
    }

    /* Build JSON array response */
    JsonBuf *jb = jsonbuf_new(4096 + count * 512);
    jsonbuf_appendf(jb, "{\"organizations\":[");

    for (int i = 0; i < count; i++) {
        char org_id_hex[33];
        bytes_to_hex(orgs[i].id, 16, org_id_hex, sizeof(org_id_hex));

        jsonbuf_appendf(jb, "%s{\"id\":\"%s\",\"code_name\":\"",
                        i > 0 ? "," : "", org_id_hex);
        jsonbuf_append_escaped(jb, orgs[i].code_name);
        jsonbuf_appendf(jb, "\",\"display_name\":\"");
        jsonbuf_append_escaped(jb, orgs[i].display_name);
        jsonbuf_appendf(jb, "\",\"note\":\"");
        jsonbuf_append_escaped(jb, orgs[i].note);
        jsonbuf_appendf(jb, "\",\"is_active\":%s}",
                        orgs[i].is_active ? "true" : "false");
    }

    jsonbuf_appendf(jb, "],\"pagination\":{\"limit\":%d,\"offset\":%d,\"count\":%d,\"total\":%d}}",
                    limit, offset, count, total);

    free(orgs);

    return jsonbuf_to_response(jb, 200);
}

/* ============================================================================
 * POST /api/admin/organization-keys
 * ========================================================================== */

HttpResponse *admin_create_organization_key_handler(const HttpRequest *req) {
    /* The admin listener first: the public port refuses these with 403,
       whatever the request */
    if (!is_localhost(req)) {
        return response_json_error(403, "Admin endpoints are served only on the admin listener, from this host");
    }

    HttpResponse *ct_err = require_content_type(req, "application/json");
    if (ct_err) return ct_err;

    /* Get database connection from pool */
    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    /* Parse request body */
    if (!req->body || req->body_length == 0) {
        return response_json_error(400, "Request body required");
    }

    HttpResponse *resp = NULL, *bad = NULL;
    char *org_code_name = read_text_field(req->body, "organization_code_name", &bad);
    char *user_secret = read_text_field(req->body, "secret", &bad);
    char *note = read_text_field(req->body, "note", &bad);
    char generated_secret[64] = {0};
    if (bad) {
        resp = bad;
        goto cleanup;
    }

    /* Validate required fields */
    if (!org_code_name) {
        resp = response_json_error(400, "organization_code_name is required");
        goto cleanup;
    }

    /* Validate input formats */
    char validation_error[256];

    if (validate_note(note, validation_error, sizeof(validation_error)) != 0) {
        resp = response_json_error(400, validation_error);
        goto cleanup;
    }

    /* Dual-mode secret provisioning */
    const char *secret_to_use;
    int is_generated = 0;

    if (user_secret && strlen(user_secret) > 0) {
        /* User provided their own secret (BYOS), which machine_secret_pattern governs */
        if (validate_new_machine_secret(user_secret, validation_error, sizeof(validation_error)) != 0) {
            resp = response_json_error(400, validation_error);
            goto cleanup;
        }
        secret_to_use = user_secret;
    } else {
        /* Generate secure 32-byte base64url token */
        if (crypto_random_token(generated_secret, sizeof(generated_secret), 32) < 0) {
            resp = response_json_error(500, "Failed to generate secret");
            goto cleanup;
        }
        secret_to_use = generated_secret;
        is_generated = 1;
    }

    /* Create organization key */
    unsigned char key_id[16];
    int result = organization_key_create(db, org_code_name, secret_to_use, note, key_id);
    if (result != 0) {
        if (result == 1) {
            resp = response_json_error(404, "Organization not found or deactivated");
        } else if (result == -2) {
            char msg[128];
            snprintf(msg, sizeof(msg),
                     "Secret must be between %d and %d characters",
                     crypto_password_min_length(), PASSWORD_MAX_LENGTH);
            resp = response_json_error(400, msg);
        } else {
            resp = response_json_error(500, "Failed to create organization key");
        }
        goto cleanup;
    }

    /* Build response */
    char key_id_hex[33];
    bytes_to_hex(key_id, 16, key_id_hex, sizeof(key_id_hex));

    JsonBuf *jb = jsonbuf_new(2048);
    jsonbuf_appendf(jb, "{\"key_id\":\"%s\"", key_id_hex);

    /* Include secret only if generated (show once) */
    if (is_generated) {
        jsonbuf_appendf(jb, ",\"secret\":\"%s\",\"warning\":\"Save the secret now - it cannot be retrieved later!\"",
                        generated_secret);
    }

    if (note) {
        jsonbuf_appendf(jb, ",\"note\":\"");
        jsonbuf_append_escaped(jb, note);
        jsonbuf_appendf(jb, "\"");
    }

    jsonbuf_appendf(jb, "}");
    resp = jsonbuf_to_response(jb, 200);

cleanup:
    free(org_code_name);
    if (user_secret) OPENSSL_cleanse(user_secret, strlen(user_secret));
    free(user_secret);
    OPENSSL_cleanse(generated_secret, sizeof(generated_secret));
    free(note);
    return resp;
}

/* ============================================================================
 * GET /api/admin/organization-keys
 * ========================================================================== */

HttpResponse *admin_list_organization_keys_handler(const HttpRequest *req) {

    /* Get database connection first (needed for both auth methods) */
    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    /* Get organization_code_name from query string (optional for org key auth) */
    char *org_code_name_enc = NULL;
    char org_code_name_param_buf[128];
    char *org_code_name_param = NULL;
    if (req->query_string) {
        org_code_name_enc = http_query_get_param(req->query_string, "organization_code_name");
        if (org_code_name_enc) {
            if (str_url_decode(org_code_name_param_buf, sizeof(org_code_name_param_buf), org_code_name_enc) < 0) {
                free(org_code_name_enc);
                return response_json_error(400, "Invalid URL encoding in organization_code_name");
            }
            free(org_code_name_enc);
            org_code_name_param = org_code_name_param_buf;
        }
    }

    /* Dual authentication: localhost OR org key */
    int is_localhost_access = is_localhost(req);
    int is_org_key_access = 0;
    long long org_pin = 0;

    if (!is_localhost_access) {
        /* Try org key authentication */
        long long auth_key_pin;
        int key_rc = try_org_key_auth(req, "list_organization_keys", &org_pin, &auth_key_pin);
        if (key_rc == -2) {
            return response_json_error(500, "Internal server error");
        }
        if (key_rc == 0) {
            if (org_code_name_param) {
                /* Org code_name provided - verify it matches the key's org */
                long long requested_org_pin;
                int lookup = organization_get_pin_by_code_name(db, org_code_name_param, &requested_org_pin);
                if (lookup < 0) {
                    return response_json_error(500, "Internal server error");
                }
                if (lookup == 0 && org_pin == requested_org_pin) {
                    is_org_key_access = 1;
                }
            } else {
                /* No org code_name provided - key's org is implicit */
                is_org_key_access = 1;
            }
        }
    }

    if (!is_localhost_access && !is_org_key_access) {
        return response_json_error(403, "Forbidden - requires localhost or org key authentication");
    }

    /* For localhost: organization_code_name is required, resolve to pin */
    if (is_localhost_access) {
        if (!org_code_name_param) {
            return response_json_error(400, "organization_code_name query parameter required for localhost access");
        }
        int lookup = organization_get_pin_by_code_name(db, org_code_name_param, &org_pin);
        if (lookup < 0) {
            return response_json_error(500, "Internal server error");
        }
        if (lookup > 0) {
            return response_json_error(404, "Organization not found");
        }
    }

    /* Parse query parameters */
    int limit = parse_query_int(req->query_string, "limit", 20, 1, 100);
    int offset = parse_query_int(req->query_string, "offset", 0, 0, 9999);

    /* Parse is_active filter (optional) */
    int is_active_filter;
    int *is_active_ptr = NULL;
    if (parse_query_bool(req->query_string, "is_active", &is_active_filter) == 0) {
        is_active_ptr = &is_active_filter;
    }

    /* List organization keys */
    admin_organization_key_t *keys = NULL;
    int count = 0;
    int total = 0;

    if (admin_list_organization_keys(db, org_pin, limit, offset, is_active_ptr, &keys, &count, &total) != 0) {
        return response_json_error(500, "Failed to list organization keys");
    }

    /* Build JSON response */
    JsonBuf *jb = jsonbuf_new(4096 + count * 512);
    jsonbuf_appendf(jb, "{\"keys\":[");

    for (int i = 0; i < count; i++) {
        char key_id_hex[33];
        bytes_to_hex(keys[i].id, 16, key_id_hex, sizeof(key_id_hex));

        jsonbuf_appendf(jb, "%s{\"key_id\":\"%s\",\"is_active\":%s,\"generated_at\":\"%s\",\"note\":\"",
                        i > 0 ? "," : "",
                        key_id_hex,
                        keys[i].is_active ? "true" : "false",
                        keys[i].generated_at);
        jsonbuf_append_escaped(jb, keys[i].note);
        jsonbuf_appendf(jb, "\"}");
    }

    jsonbuf_appendf(jb, "],\"pagination\":{\"limit\":%d,\"offset\":%d,\"count\":%d,\"total\":%d}}",
                    limit, offset, count, total);

    free(keys);

    return jsonbuf_to_response(jb, 200);
}

/* ============================================================================
 * DELETE /api/admin/organization-keys
 * ========================================================================== */

HttpResponse *admin_revoke_organization_key_handler(const HttpRequest *req) {

    /* Get database connection first (needed for both auth methods) */
    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    /* Get key_id from query string */
    char *key_id_str = NULL;
    if (req->query_string) {
        key_id_str = http_query_get_param(req->query_string, "id");
    }

    if (!key_id_str) {
        return response_json_error(400, "id query parameter required");
    }

    /* Parse key_id from hex */
    unsigned char key_id[16];
    if (hex_to_bytes(key_id_str, key_id, 16) != 0) {
        free(key_id_str);
        return response_json_error(400, "Invalid key ID format");
    }
    free(key_id_str);

    /* Dual authentication: localhost OR org key */
    int is_localhost_access = is_localhost(req);
    int is_org_key_access = 0;

    if (!is_localhost_access) {
        /* Try org key authentication */
        long long auth_org_pin, auth_key_pin;
        int key_rc = try_org_key_auth(req, "revoke_organization_key", &auth_org_pin, &auth_key_pin);
        if (key_rc == -2) {
            return response_json_error(500, "Internal server error");
        }
        if (key_rc == 0) {
            /* Org key auth succeeded - verify it matches the key being revoked */
            long long key_org_pin;
            int lookup = organization_key_get_organization_pin(db, key_id, &key_org_pin);
            if (lookup < 0) {
                return response_json_error(500, "Internal server error");
            }
            if (lookup == 0 && auth_org_pin == key_org_pin) {
                is_org_key_access = 1;
                /* Note: Self-revocation is allowed (revoking the key you're using) */
            }
        }
    }

    if (!is_localhost_access && !is_org_key_access) {
        return response_json_error(403, "Forbidden - requires localhost or org key authentication");
    }

    /* Revoke key */
    int revoke_rc = admin_revoke_organization_key(db, key_id);
    if (revoke_rc == 1) {
        return response_json_error(404, "Organization key not found");
    }
    if (revoke_rc != 0) {
        return response_json_error(500, "Failed to revoke organization key");
    }

    return response_json_ok("{\"message\":\"Organization key revoked successfully\"}");
}

/* ============================================================================
 * POST /api/admin/users/activate
 * POST /api/admin/users/deactivate
 * POST /api/admin/users/reset-mfa
 * POST /api/admin/users/set-password
 * ========================================================================== */

/*
 * The part the server's user endpoints share: localhost only, and a JSON body
 * naming the user (read_account).
 *
 * Returns: NULL with *out_db and out_user_id filled, or the error response
 */
static HttpResponse *server_user_request(const HttpRequest *req, db_handle_t **out_db,
                                         unsigned char *out_user_id) {
    if (!is_localhost(req))
        return response_json_error(403, "Admin endpoints are served only on the admin listener, from this host");

    HttpResponse *ct_err = require_content_type(req, "application/json");
    if (ct_err) return ct_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection");
        return response_json_error(500, "Internal server error");
    }

    HttpResponse *bad = read_account(db, req->body ? req->body : "", out_user_id);
    if (bad) return bad;

    *out_db = db;
    return NULL;
}

static HttpResponse *set_user_active(const HttpRequest *req, int active) {
    db_handle_t *db = NULL;
    unsigned char user_id[16];
    HttpResponse *req_err = server_user_request(req, &db, user_id);
    if (req_err) return req_err;

    int rc = user_set_active(db, user_id, active);
    if (rc == 1) return response_json_error(404, "User not found");
    if (rc != 0) return response_json_error(500, "Internal error");

    return response_json_ok(active
        ? "{\"message\":\"User activated\"}"
        : "{\"message\":\"User deactivated\"}");
}

HttpResponse *server_activate_user_handler(const HttpRequest *req) {
    return set_user_active(req, 1);
}

HttpResponse *server_deactivate_user_handler(const HttpRequest *req) {
    return set_user_active(req, 0);
}

/* ============================================================================
 * POST /api/admin/organizations/activate
 * POST /api/admin/organizations/deactivate
 * ========================================================================== */

/*
 * The operator's switch on an organization: the is_active its own admins and keys
 * set too, so one that still has an admin or a key can switch it back. To evict a
 * tenant, take its admins away and revoke its keys first.
 */
static HttpResponse *set_organization_active(const HttpRequest *req, int active) {
    if (!is_localhost(req))
        return response_json_error(403, "Admin endpoints are served only on the admin listener, from this host");

    HttpResponse *ct_err = require_content_type(req, "application/json");
    if (ct_err) return ct_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection");
        return response_json_error(500, "Internal server error");
    }

    HttpResponse *bad = NULL;
    char *code_name = read_text_field(req->body ? req->body : "", "organization_code_name", &bad);
    if (bad) return bad;
    if (!code_name) return response_json_error(400, "organization_code_name required");

    char validation_error[256];
    if (validate_code_name(code_name, validation_error, sizeof(validation_error)) != 0) {
        free(code_name);
        return response_json_error(400, validation_error);
    }

    int rc = org_set_active(db, code_name, active);
    free(code_name);
    if (rc == 1) return response_json_error(404, "Organization not found");
    if (rc != 0) return response_json_error(500, "Internal error");

    return response_json_ok(active
        ? "{\"message\":\"Organization activated\"}"
        : "{\"message\":\"Organization deactivated\"}");
}

HttpResponse *server_activate_organization_handler(const HttpRequest *req) {
    return set_organization_active(req, 1);
}

HttpResponse *server_deactivate_organization_handler(const HttpRequest *req) {
    return set_organization_active(req, 0);
}

/*
 * Removes every MFA method and recovery code a user has and turns require off,
 * for someone who has lost them all. The next factor is enrolled with the
 * password alone, so whoever runs this confirms who is asking first.
 */
HttpResponse *server_reset_user_mfa_handler(const HttpRequest *req) {

    db_handle_t *db = NULL;
    unsigned char user_id[16];
    HttpResponse *req_err = server_user_request(req, &db, user_id);
    if (req_err) return req_err;

    int rc = mfa_reset_user(db, user_id);
    if (rc == 1) return response_json_error(404, "User not found");
    if (rc != 0) return response_json_error(500, "Internal error");

    return response_json_ok("{\"message\":\"MFA reset\"}");
}

/*
 * Sets a user's password, for an operator handing one over out of band: after
 * a compromise, or where there is no email to reset by. Works while the account
 * is deactivated and doesn't reactivate it; see user_set_password.
 */
HttpResponse *server_set_user_password_handler(const HttpRequest *req) {

    db_handle_t *db = NULL;
    unsigned char user_id[16];
    HttpResponse *req_err = server_user_request(req, &db, user_id);
    if (req_err) return req_err;

    HttpResponse *bad = NULL;
    char *password = read_text_field(req->body ? req->body : "", "password", &bad);
    if (bad) return bad;
    if (!password) return response_json_error(400, "password required");

    char validation_error[256];
    if (validate_new_password(password, validation_error, sizeof(validation_error)) != 0) {
        OPENSSL_cleanse(password, strlen(password));
        free(password);
        return response_json_error(400, validation_error);
    }

    int rc = user_set_password(db, user_id, password);
    OPENSSL_cleanse(password, strlen(password));
    free(password);

    if (rc == 1) return response_json_error(404, "User not found");
    if (rc == -2) {
        char msg[128];
        snprintf(msg, sizeof(msg),
                 "Password must be between %d and %d characters",
                 crypto_password_min_length(), PASSWORD_MAX_LENGTH);
        return response_json_error(400, msg);
    }
    if (rc != 0) return response_json_error(500, "Internal error");

    return response_json_ok("{\"message\":\"Password set\"}");
}

/* ============================================================================
 * GET /api/admin/users/emails
 * DELETE /api/admin/users/emails
 * ========================================================================== */

/*
 * Lists a user's addresses, with when each was added and verified. For an
 * operator recovering an account: an address someone added and verified while
 * they held it still takes password-reset and passwordless links, and the
 * dates show what's new.
 */
HttpResponse *server_list_user_emails_handler(const HttpRequest *req) {

    db_handle_t *db = NULL;
    unsigned char user_id[16];
    HttpResponse *req_err = server_user_request(req, &db, user_id);
    if (req_err) return req_err;

    user_identity_t user;
    int rc = user_get_by_id(db, user_id, &user);
    if (rc == 1) return response_json_error(404, "User not found");
    if (rc != 0) return response_json_error(500, "Internal error");

    user_email_t *emails = NULL;
    int count = 0, total = 0;
    if (user_get_emails(db, user.user_account_pin, 100, 0, &emails, &count, &total) != 0) {
        return response_json_error(500, "Internal error");
    }

    JsonBuf *jb = jsonbuf_new(512 + count * 512);
    jsonbuf_appendf(jb, "{\"emails\":[");
    for (int i = 0; i < count; i++) {
        jsonbuf_appendf(jb, "%s{\"address\":\"", i > 0 ? "," : "");
        jsonbuf_append_escaped(jb, emails[i].email_address);
        jsonbuf_appendf(jb, "\",\"is_verified\":%s,\"is_primary\":%s,\"added_at\":\"",
                        emails[i].is_verified ? "true" : "false",
                        emails[i].is_primary ? "true" : "false");
        jsonbuf_append_escaped(jb, emails[i].added_at);
        if (emails[i].verified_at[0]) {
            jsonbuf_appendf(jb, "\",\"verified_at\":\"");
            jsonbuf_append_escaped(jb, emails[i].verified_at);
            jsonbuf_appendf(jb, "\"}");
        } else {
            jsonbuf_appendf(jb, "\",\"verified_at\":null}");
        }
    }
    jsonbuf_appendf(jb, "],\"total\":%d}", total);

    free(emails);
    return jsonbuf_to_response(jb, 200);
}

/*
 * Removes an address from a user's account, with any verification or
 * invitation link outstanding for it. Works while the account is deactivated,
 * so the operator can remove what the user doesn't recognize before handing
 * the account back. An address the account doesn't have is a 404, so a typo
 * doesn't pass for a removal.
 */
HttpResponse *server_delete_user_email_handler(const HttpRequest *req) {

    db_handle_t *db = NULL;
    unsigned char user_id[16];
    HttpResponse *req_err = server_user_request(req, &db, user_id);
    if (req_err) return req_err;

    HttpResponse *bad = NULL;
    char *email = read_text_field(req->body ? req->body : "", "email", &bad);
    if (bad) return bad;
    if (!email) return response_json_error(400, "email required");

    user_identity_t user;
    int rc = user_get_by_id(db, user_id, &user);
    if (rc == 0) rc = user_delete_email(db, user.user_account_pin, email);
    else if (rc == 1) rc = 2;
    free(email);

    if (rc == 2) return response_json_error(404, "User not found");
    if (rc == 1) return response_json_error(404, "The user has no such address");
    if (rc != 0) return response_json_error(500, "Internal error");

    return response_json_ok("{\"message\":\"Email deleted\"}");
}
