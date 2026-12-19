/* Define POSIX features before including headers */
#define _POSIX_C_SOURCE 200809L

#include "handlers.h"
#include "handlers/admin.h"
#include "db/db.h"
#include "db/db_pool.h"
#include "db/queries/org.h"
#include "db/queries/resource_server.h"
#include "db/queries/client.h"
#include "db/queries/oauth.h"
#include "crypto/password.h"
#include "crypto/random.h"
#include "util/log.h"
#include "util/str.h"
#include "util/data.h"
#include "util/json.h"
#include "util/validation.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <openssl/crypto.h>

/* ============================================================================
 * Authentication Helpers (Dual Auth: Session Cookie OR Organization Key)
 * ========================================================================== */

/* Declared in handlers.h; the localhost org-key endpoints in admin_http.c use it
 * too. It lives here rather than in common.c so the response helpers there link
 * without the database layer, which the HTTP and router tests don't need. */
int try_org_key_auth(const HttpRequest *req, const char *operation,
                     long long *out_org_pin, long long *out_key_pin) {
    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection for org key auth");
        return -2;
    }

    const char *key_id_hex = http_request_get_header(req, "X-Org-Key-Id");
    const char *key_secret = http_request_get_header(req, "X-Org-Key-Secret");

    if (!key_id_hex || !key_secret) {
        return -1;
    }

    unsigned char key_id[16];
    if (hex_to_bytes(key_id_hex, key_id, 16) != 0) {
        log_info("Invalid X-Org-Key-Id format");
        return -1;
    }

    long long org_pin, key_pin;
    int verified = organization_key_verify(db, key_id, key_secret, &org_pin, &key_pin);
    if (verified < 0) {
        return -2;  /* logged */
    }
    if (verified != 0) {
        log_warn("Organization key verification failed");
        return -1;
    }

    log_key_usage(db, KEY_USAGE_ORGANIZATION, key_pin, operation,
                  http_request_get_client_ip(req, NULL),
                  http_request_get_user_agent(req));

    *out_org_pin = org_pin;
    *out_key_pin = key_pin;
    return 0;
}

/*
 * Authentication Context
 *
 * Represents the result of authentication, capturing both the method used
 * and the relevant identifiers for authorization.
 *
 * Fields:
 * - user_account_pin: Valid user PIN if auth_method == 0, or -1 if auth_method == 1
 * - organization_pin: Valid org PIN if auth_method == 1, or -1 if auth_method == 0
 * - organization_key_pin: Key PIN if auth_method == 1, or -1 if auth_method == 0
 * - auth_method: Source of truth - 0 = session cookie, 1 = organization key
 *
 * Security: organization_key_pin is re-checked at query time to ensure the key hasn't
 * been revoked between authentication and query execution.
 *
 * Note: Both PIN sentinels use -1 (impossible value, all PINs are positive).
 */
typedef struct {
    long long user_account_pin;
    long long organization_pin;
    long long organization_key_pin;
    int auth_method;
} auth_context_t;

/*
 * get_authenticated_user_pin - Extract user PIN from session cookie
 *
 * Internal helper used by get_auth_context() for the session cookie
 * leg of dual authentication (session OR org key).
 *
 * Returns: 0 on success with user_pin populated, -2 if the session is valid
 *          but still owes MFA, -3 if the check itself failed, -1 on any other
 *          failure
 */
static int get_authenticated_user_pin(const HttpRequest *req, long long *out_user_pin) {
    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection");
        return -3;
    }

    oauth_session_info_t session;
    int rc = session_authenticate(req, db, SESSION_MFA_IF_REQUIRED, &session);
    if (rc == 3) return -2;
    if (rc == 4) return -3;
    if (rc != 0) return -1;

    *out_user_pin = session.user_account_pin;
    return 0;
}

/*
 * get_auth_context - Get authentication context (session OR org key)
 *
 * Attempts authentication in this order:
 *   1. Session cookie authentication
 *   2. Organization key header authentication
 *
 * The auth_method field determines which authentication was successful.
 * Query layer functions receive user_account_pin (session) or -1 (org key).
 * The -1 sentinel signals to query layer: "use org-based auth, not user-based".
 *
 * A valid session that still owes MFA ends the attempt there: it is not retried
 * as org-key auth, so the caller can say what is missing.
 *
 * A check that failed doesn't end it: a good org key is still a real credential
 * when the session lookup couldn't run. Only when nothing authenticated does the
 * failed check decide the answer, since then nobody can say the request was wrong.
 *
 * Returns: 0 on success with ctx populated, -2 if the session owes MFA,
 *          -3 if nothing authenticated and either check failed, -1 if both
 *          methods refuse
 */
static int get_auth_context(const HttpRequest *req, const char *operation,
                            auth_context_t *ctx) {
    long long user_pin;

    /* Try session authentication first */
    int session_rc = get_authenticated_user_pin(req, &user_pin);
    if (session_rc == -2) {
        return -2;
    }
    if (session_rc == 0) {
        /* Session auth succeeded */
        ctx->user_account_pin = user_pin;
        ctx->organization_pin = -1;  /* Sentinel: not org key auth */
        ctx->organization_key_pin = -1;  /* Sentinel: not org key auth */
        ctx->auth_method = 0;  /* Session */
        return 0;
    }

    /* Try org key authentication */
    long long org_pin, key_pin;
    int key_rc = try_org_key_auth(req, operation, &org_pin, &key_pin);
    if (key_rc == 0) {
        /* Org key auth succeeded */
        ctx->user_account_pin = -1;  /* Sentinel: not session auth */
        ctx->organization_pin = org_pin;
        ctx->organization_key_pin = key_pin;
        ctx->auth_method = 1;  /* Org key */
        return 0;
    }

    return session_rc == -3 || key_rc == -2 ? -3 : -1;
}

/*
 * require_auth_context - get_auth_context, answered as a response on failure
 *
 * A session that owes MFA gets 403 "MFA verification required", the answer the
 * /api/user endpoints give, which the console turns into the MFA step. A check
 * that failed gets 500. Anything else gets 401.
 *
 * Returns: NULL on success with ctx populated, or the error response
 */
static HttpResponse *require_auth_context(const HttpRequest *req, const char *operation,
                                          auth_context_t *ctx) {
    int rc = get_auth_context(req, operation, ctx);
    if (rc == 0) {
        return NULL;
    }
    if (rc == -2) {
        return response_json_error(403, "MFA verification required");
    }
    if (rc == -3) {
        return response_json_error(500, "Internal server error");
    }
    return response_json_error(401, "Authentication required");
}

/* ============================================================================
 * Organizations Endpoints
 * ========================================================================== */

/*
 * GET /api/admin/organizations
 *
 * Handles both list and get-single operations:
 * - No 'id' param: List organizations where user is admin
 * - With 'id' param: Get single organization
 *
 * Query params (list mode):
 *   limit     - Max results (default 20, max 100)
 *   offset    - Skip N results (default 0)
 *   is_active - Filter by active status (optional)
 *
 * Query params (single mode):
 *   id - Organization UUID (hex)
 */
HttpResponse *admin_get_organizations_handler(const HttpRequest *req) {

    /* Dual authentication: session OR org key */
    auth_context_t ctx;
    HttpResponse *auth_err = require_auth_context(req, "get_organizations", &ctx);
    if (auth_err) return auth_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    /* Check if this is get-single or list operation */
    char *id_str = NULL;
    if (req->query_string) {
        id_str = http_query_get_param(req->query_string, "id");
    }

    if (id_str) {
        /* GET SINGLE MODE */
        unsigned char org_id[16];
        if (hex_to_bytes(id_str, org_id, 16) != 0) {
            free(id_str);
            return response_json_error(400, "Invalid organization ID format");
        }
        free(id_str);

        admin_organization_t org;
        int found = admin_get_organization(db, ctx.user_account_pin, ctx.organization_key_pin, org_id, &org);
        if (found > 0) return response_json_error(404, "Organization not found or access denied");
        if (found < 0) return response_json_error(500, "Internal server error");

        /* Build JSON response */
        char org_id_hex[33];
        bytes_to_hex(org.id, 16, org_id_hex, sizeof(org_id_hex));

        JsonBuf *jb = jsonbuf_new(2048);
        jsonbuf_appendf(jb, "{\"id\":\"%s\",\"code_name\":\"", org_id_hex);
        jsonbuf_append_escaped(jb, org.code_name);
        jsonbuf_appendf(jb, "\",\"display_name\":\"");
        jsonbuf_append_escaped(jb, org.display_name);
        jsonbuf_appendf(jb, "\",\"note\":\"");
        jsonbuf_append_escaped(jb, org.note);
        jsonbuf_appendf(jb, "\",\"is_active\":%s}", org.is_active ? "true" : "false");

        return jsonbuf_to_response(jb, 200);
    }

    /* LIST MODE */
    int limit = parse_query_int(req->query_string, "limit", 20, 1, 100);
    int offset = parse_query_int(req->query_string, "offset", 0, 0, 9999);

    /* Parse is_active filter (optional) */
    int is_active_filter;
    int *is_active_ptr = NULL;
    if (parse_query_bool(req->query_string, "is_active", &is_active_filter) == 0) {
        is_active_ptr = &is_active_filter;
    }

    /* Get organizations */
    admin_organization_t *orgs = NULL;
    int count = 0;
    int total = 0;
    if (admin_list_organizations(db, ctx.user_account_pin, ctx.organization_key_pin, limit, offset, is_active_ptr, &orgs, &count, &total) != 0) {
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

/*
 * PUT /api/admin/organizations
 *
 * Update organization properties.
 *
 * Query params:
 *   id - Organization UUID (hex, required)
 *
 * Body (all optional):
 *   display_name - New display name
 *   note         - New note
 *   is_active    - New active status (boolean)
 */
HttpResponse *admin_update_organization_handler(const HttpRequest *req) {
    HttpResponse *ct_err = require_content_type(req, "application/json");
    if (ct_err) return ct_err;

    /* Dual authentication: session OR org key */
    auth_context_t ctx;
    HttpResponse *auth_err = require_auth_context(req, "update_organization", &ctx);
    if (auth_err) return auth_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    /* Extract organization ID from query params */
    if (!req->query_string) {
        return response_json_error(400, "Organization ID required in query params");
    }

    char *id_str = http_query_get_param(req->query_string, "id");
    if (!id_str) {
        return response_json_error(400, "Organization ID required");
    }

    unsigned char org_id[16];
    if (hex_to_bytes(id_str, org_id, 16) != 0) {
        free(id_str);
        return response_json_error(400, "Invalid organization ID format");
    }
    free(id_str);

    /* Parse request body (all fields optional) */
    if (!req->body) {
        return response_json_error(400, "Request body required");
    }

    HttpResponse *resp = NULL, *bad = NULL;
    char *display_name = read_text_field(req->body, "display_name", &bad);
    char *note = read_text_field(req->body, "note", &bad);

    int is_active_val;
    int *is_active = NULL;
    if (read_bool_field(req->body, "is_active", &is_active_val, &bad)) {
        is_active = &is_active_val;
    }
    if (bad) {
        resp = bad;
        goto cleanup;
    }

    /* Validate input formats */
    char validation_error[256];

    if (display_name && validate_display_name(display_name, validation_error, sizeof(validation_error)) != 0) {
        resp = response_json_error(400, validation_error);
        goto cleanup;
    }

    if (validate_note(note, validation_error, sizeof(validation_error)) != 0) {
        resp = response_json_error(400, validation_error);
        goto cleanup;
    }

    /* At least one field must be provided */
    if (!display_name && !note && !is_active) {
        resp = response_json_error(400, "At least one field must be provided for update");
        goto cleanup;
    }

    /* Call update handler */
    int result = admin_update_organization(db, ctx.user_account_pin, ctx.organization_key_pin, org_id, display_name, note, is_active);

    if (result == 1) {
        resp = response_json_error(404, "Organization not found or access denied");
    } else if (result != 0) {
        resp = response_json_error(500, "Failed to update the organization");
    } else {
        resp = response_json_ok("{\"message\":\"Organization updated successfully\"}");
    }

cleanup:
    free(display_name);
    free(note);
    return resp;
}

/* ============================================================================
 * Resource Servers Endpoints
 * ========================================================================== */

/*
 * GET /api/admin/resource-servers
 *
 * Handles both list and get-single:
 * - With 'id' param: Get single resource server
 * - With 'organization_id' param: List resource servers in org
 *
 * Query params (list mode):
 *   organization_id - Organization UUID (hex, required)
 *   limit          - Max results (default 20, max 100)
 *   offset         - Skip N results (default 0)
 *   is_active      - Filter by active status (optional)
 *
 * Query params (single mode):
 *   id - Resource server UUID (hex)
 */
HttpResponse *admin_get_resource_servers_handler(const HttpRequest *req) {

    /* Dual authentication: session OR org key */
    auth_context_t ctx;
    HttpResponse *auth_err = require_auth_context(req, "get_resource_servers", &ctx);
    if (auth_err) return auth_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    /* Check for get-single mode */
    char *id_str = NULL;
    if (req->query_string) {
        id_str = http_query_get_param(req->query_string, "id");
    }

    if (id_str) {
        /* GET SINGLE MODE */
        unsigned char server_id[16];
        if (hex_to_bytes(id_str, server_id, 16) != 0) {
            free(id_str);
            return response_json_error(400, "Invalid resource server ID format");
        }
        free(id_str);

        admin_resource_server_t server;
        int found = admin_get_resource_server(db, ctx.user_account_pin, ctx.organization_key_pin, server_id, &server);
        if (found > 0) return response_json_error(404, "Resource server not found or access denied");
        if (found < 0) return response_json_error(500, "Internal server error");

        char server_id_hex[33];
        bytes_to_hex(server.id, 16, server_id_hex, sizeof(server_id_hex));

        JsonBuf *jb = jsonbuf_new(2048);
        jsonbuf_appendf(jb, "{\"id\":\"%s\",\"code_name\":\"", server_id_hex);
        jsonbuf_append_escaped(jb, server.code_name);
        jsonbuf_appendf(jb, "\",\"display_name\":\"");
        jsonbuf_append_escaped(jb, server.display_name);
        jsonbuf_appendf(jb, "\",\"address\":\"");
        jsonbuf_append_escaped(jb, server.address);
        jsonbuf_appendf(jb, "\",\"note\":\"");
        jsonbuf_append_escaped(jb, server.note);
        jsonbuf_appendf(jb, "\",\"is_active\":%s,\"allow_user_provisioning\":%s}",
            server.is_active ? "true" : "false",
            server.allow_user_provisioning ? "true" : "false");

        return jsonbuf_to_response(jb, 200);
    }

    /* LIST MODE - requires organization_id */
    if (!req->query_string) {
        return response_json_error(400, "organization_id required");
    }

    char *org_id_str = http_query_get_param(req->query_string, "organization_id");
    if (!org_id_str) {
        return response_json_error(400, "organization_id required");
    }

    unsigned char org_id[16];
    if (hex_to_bytes(org_id_str, org_id, 16) != 0) {
        free(org_id_str);
        return response_json_error(400, "Invalid organization_id format");
    }
    free(org_id_str);

    int limit = parse_query_int(req->query_string, "limit", 20, 1, 100);
    int offset = parse_query_int(req->query_string, "offset", 0, 0, 9999);

    int is_active_filter;
    int *is_active_ptr = NULL;
    if (parse_query_bool(req->query_string, "is_active", &is_active_filter) == 0) {
        is_active_ptr = &is_active_filter;
    }

    admin_resource_server_t *servers = NULL;
    int count = 0;
    int total = 0;
    if (admin_list_resource_servers(db, ctx.user_account_pin, ctx.organization_key_pin, org_id, limit, offset, is_active_ptr, &servers, &count, &total) != 0) {
        return response_json_error(500, "Failed to list resource servers");
    }

    JsonBuf *jb = jsonbuf_new(4096 + count * 512);
    jsonbuf_appendf(jb, "{\"resource_servers\":[");

    for (int i = 0; i < count; i++) {
        char server_id_hex[33];
        bytes_to_hex(servers[i].id, 16, server_id_hex, sizeof(server_id_hex));

        jsonbuf_appendf(jb, "%s{\"id\":\"%s\",\"code_name\":\"",
                        i > 0 ? "," : "", server_id_hex);
        jsonbuf_append_escaped(jb, servers[i].code_name);
        jsonbuf_appendf(jb, "\",\"display_name\":\"");
        jsonbuf_append_escaped(jb, servers[i].display_name);
        jsonbuf_appendf(jb, "\",\"address\":\"");
        jsonbuf_append_escaped(jb, servers[i].address);
        jsonbuf_appendf(jb, "\",\"note\":\"");
        jsonbuf_append_escaped(jb, servers[i].note);
        jsonbuf_appendf(jb, "\",\"is_active\":%s,\"allow_user_provisioning\":%s}",
                        servers[i].is_active ? "true" : "false",
                        servers[i].allow_user_provisioning ? "true" : "false");
    }

    jsonbuf_appendf(jb, "],\"pagination\":{\"limit\":%d,\"offset\":%d,\"count\":%d,\"total\":%d}}",
                    limit, offset, count, total);

    free(servers);
    return jsonbuf_to_response(jb, 200);
}

/*
 * POST /api/admin/resource-servers
 *
 * Create new resource server.
 *
 * Body:
 *   organization_id - Organization UUID (hex, required)
 *   code_name      - Unique code name (required)
 *   display_name   - Display name (required)
 *   address        - API base URL (required)
 *   note           - Description (optional)
 */
HttpResponse *admin_create_resource_server_handler(const HttpRequest *req) {
    HttpResponse *ct_err = require_content_type(req, "application/json");
    if (ct_err) return ct_err;

    auth_context_t ctx;
    HttpResponse *auth_err = require_auth_context(req, "create_resource_server", &ctx);
    if (auth_err) return auth_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    if (!req->body) {
        return response_json_error(400, "Request body required");
    }

    HttpResponse *resp = NULL, *bad = NULL;
    char *org_id_str = read_text_field(req->body, "organization_id", &bad);
    char *code_name = read_text_field(req->body, "code_name", &bad);
    char *display_name = read_text_field(req->body, "display_name", &bad);
    char *address = read_text_field(req->body, "address", &bad);
    char *note = read_text_field(req->body, "note", &bad);
    if (bad) {
        resp = bad;
        goto cleanup;
    }

    if (!org_id_str || !code_name || !*code_name || !display_name || !*display_name || !address || !*address) {
        resp = response_json_error(400, "organization_id, code_name, display_name, and address are required");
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

    if (validate_url_field(address, "Address", validation_error, sizeof(validation_error)) != 0) {
        resp = response_json_error(400, validation_error);
        goto cleanup;
    }

    if (validate_note(note, validation_error, sizeof(validation_error)) != 0) {
        resp = response_json_error(400, validation_error);
        goto cleanup;
    }

    unsigned char org_id[16];
    if (hex_to_bytes(org_id_str, org_id, 16) != 0) {
        resp = response_json_error(400, "Invalid organization_id format");
        goto cleanup;
    }

    unsigned char server_id[16];
    int result = admin_create_resource_server(db, ctx.user_account_pin, ctx.organization_key_pin,
                                               org_id, code_name, display_name, address, note, server_id);

    if (result == 1) {
        resp = response_json_error(409, "Another active resource server in this organization has this address");
    } else if (result == 2) {
        resp = response_json_error(409, "Another active resource server in this organization has this code name");
    } else if (result == 3) {
        resp = response_json_error(404, "Organization not found or access denied");
    } else if (result == 4) {
        resp = response_json_error(409, "The address is the URL of an MCP agent registered on this server");
    } else if (result != 0) {
        resp = response_json_error(500, "Resource server creation failed");
    } else {
        char server_id_hex[33];
        bytes_to_hex(server_id, 16, server_id_hex, sizeof(server_id_hex));

        JsonBuf *jb = jsonbuf_new(256);
        jsonbuf_appendf(jb, "{\"id\":\"%s\",\"message\":\"Resource server created successfully\"}", server_id_hex);
        resp = jsonbuf_to_response(jb, 200);
    }

cleanup:
    free(org_id_str);
    free(code_name);
    free(display_name);
    free(address);
    free(note);
    return resp;
}

/*
 * PUT /api/admin/resource-servers
 *
 * Update resource server.
 *
 * Query params:
 *   id - Resource server UUID (hex, required)
 *
 * Body (all optional):
 *   display_name - New display name
 *   address      - New address
 *   note         - New note
 *   is_active    - New active status
 */
HttpResponse *admin_update_resource_server_handler(const HttpRequest *req) {
    HttpResponse *ct_err = require_content_type(req, "application/json");
    if (ct_err) return ct_err;

    auth_context_t ctx;
    HttpResponse *auth_err = require_auth_context(req, "update_resource_server", &ctx);
    if (auth_err) return auth_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    if (!req->query_string) {
        return response_json_error(400, "Resource server ID required in query params");
    }

    char *id_str = http_query_get_param(req->query_string, "id");
    if (!id_str) {
        return response_json_error(400, "Resource server ID required");
    }

    unsigned char server_id[16];
    if (hex_to_bytes(id_str, server_id, 16) != 0) {
        free(id_str);
        return response_json_error(400, "Invalid resource server ID format");
    }
    free(id_str);

    if (!req->body) {
        return response_json_error(400, "Request body required");
    }

    HttpResponse *resp = NULL, *bad = NULL;
    char *display_name = read_text_field(req->body, "display_name", &bad);
    char *address = read_text_field(req->body, "address", &bad);
    char *note = read_text_field(req->body, "note", &bad);

    int is_active_val;
    int *is_active = NULL;
    if (read_bool_field(req->body, "is_active", &is_active_val, &bad)) {
        is_active = &is_active_val;
    }

    int allow_user_provisioning_val;
    int *allow_user_provisioning = NULL;
    if (read_bool_field(req->body, "allow_user_provisioning", &allow_user_provisioning_val, &bad)) {
        allow_user_provisioning = &allow_user_provisioning_val;
    }
    if (bad) {
        resp = bad;
        goto cleanup;
    }

    /* Validate input formats */
    char validation_error[256];

    if (display_name && validate_display_name(display_name, validation_error, sizeof(validation_error)) != 0) {
        resp = response_json_error(400, validation_error);
        goto cleanup;
    }

    if (address && validate_url_field(address, "Address", validation_error, sizeof(validation_error)) != 0) {
        resp = response_json_error(400, validation_error);
        goto cleanup;
    }

    if (validate_note(note, validation_error, sizeof(validation_error)) != 0) {
        resp = response_json_error(400, validation_error);
        goto cleanup;
    }

    if (!display_name && !address && !note && !is_active && !allow_user_provisioning) {
        resp = response_json_error(400, "At least one field must be provided for update");
        goto cleanup;
    }

    int result = admin_update_resource_server(db, ctx.user_account_pin, ctx.organization_key_pin, server_id, display_name, address, note, is_active, allow_user_provisioning);

    if (result == 1) {
        resp = response_json_error(409, "Another active resource server in this organization has this address");
    } else if (result == 2) {
        resp = response_json_error(409, "Another active resource server in this organization has this code name");
    } else if (result == 4) {
        resp = response_json_error(409, "The address is the URL of an MCP agent registered on this server");
    } else if (result == 5) {
        resp = response_json_error(409, "An MCP agent registered for this resource server is registered "
                                        "for another one at that address");
    } else if (result == 3) {
        resp = response_json_error(404, "Resource server not found or access denied");
    } else if (result != 0) {
        resp = response_json_error(500, "Failed to update the resource server");
    } else {
        resp = response_json_ok("{\"message\":\"Resource server updated successfully\"}");
    }

cleanup:
    free(display_name);
    free(address);
    free(note);
    return resp;
}

/* ============================================================================
 * Clients Endpoints
 * ========================================================================== */

/*
 * GET /api/admin/clients
 *
 * Query params (list): organization_id, limit, offset, is_active
 * Query params (single): id
 */
HttpResponse *admin_get_clients_handler(const HttpRequest *req) {

    auth_context_t ctx;
    HttpResponse *auth_err = require_auth_context(req, "get_clients", &ctx);
    if (auth_err) return auth_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    char *id_str = NULL;
    if (req->query_string) {
        id_str = http_query_get_param(req->query_string, "id");
    }

    if (id_str) {
        /* GET SINGLE */
        unsigned char client_id[16];
        if (hex_to_bytes(id_str, client_id, 16) != 0) {
            free(id_str);
            return response_json_error(400, "Invalid client ID format");
        }
        free(id_str);

        admin_client_t client;
        int found = admin_get_client(db, ctx.user_account_pin, ctx.organization_key_pin, client_id, &client);
        if (found > 0) return response_json_error(404, "Client not found or access denied");
        if (found < 0) return response_json_error(500, "Internal server error");

        char client_id_hex[33];
        bytes_to_hex(client.id, 16, client_id_hex, sizeof(client_id_hex));

        JsonBuf *jb = jsonbuf_new(2048);
        jsonbuf_appendf(jb, "{\"id\":\"%s\",\"code_name\":\"", client_id_hex);
        jsonbuf_append_escaped(jb, client.code_name);
        jsonbuf_appendf(jb, "\",\"display_name\":\"");
        jsonbuf_append_escaped(jb, client.display_name);
        jsonbuf_appendf(jb, "\",\"client_type\":\"");
        jsonbuf_append_escaped(jb, client.client_type);
        jsonbuf_appendf(jb, "\",\"grant_type\":\"");
        jsonbuf_append_escaped(jb, client.grant_type);
        jsonbuf_appendf(jb, "\",\"note\":\"");
        jsonbuf_append_escaped(jb, client.note);
        jsonbuf_appendf(jb, "\",\"require_mfa\":%s,\"access_token_ttl_seconds\":%d,"
                        "\"issue_refresh_tokens\":%s,\"refresh_token_ttl_seconds\":%d,"
                        "\"maximum_session_seconds\":%d,\"secret_rotation_seconds\":%d,"
                        "\"is_active\":%s}",
                        client.require_mfa ? "true" : "false", client.access_token_ttl_seconds,
                        client.issue_refresh_tokens ? "true" : "false", client.refresh_token_ttl_seconds,
                        client.maximum_session_seconds, client.secret_rotation_seconds,
                        client.is_active ? "true" : "false");

        return jsonbuf_to_response(jb, 200);
    }

    /* LIST MODE */
    if (!req->query_string) {
        return response_json_error(400, "organization_id required");
    }

    char *org_id_str = http_query_get_param(req->query_string, "organization_id");
    if (!org_id_str) {
        return response_json_error(400, "organization_id required");
    }

    unsigned char org_id[16];
    if (hex_to_bytes(org_id_str, org_id, 16) != 0) {
        free(org_id_str);
        return response_json_error(400, "Invalid organization_id format");
    }
    free(org_id_str);

    int limit = parse_query_int(req->query_string, "limit", 20, 1, 100);
    int offset = parse_query_int(req->query_string, "offset", 0, 0, 9999);

    int is_active_filter;
    int *is_active_ptr = NULL;
    if (parse_query_bool(req->query_string, "is_active", &is_active_filter) == 0) {
        is_active_ptr = &is_active_filter;
    }

    admin_client_t *clients = NULL;
    int count = 0;
    int total = 0;
    if (admin_list_clients(db, ctx.user_account_pin, ctx.organization_key_pin, org_id, limit, offset, is_active_ptr, &clients, &count, &total) != 0) {
        return response_json_error(500, "Failed to list clients");
    }

    JsonBuf *jb = jsonbuf_new(4096 + count * 512);
    jsonbuf_appendf(jb, "{\"clients\":[");

    for (int i = 0; i < count; i++) {
        char client_id_hex[33];
        bytes_to_hex(clients[i].id, 16, client_id_hex, sizeof(client_id_hex));

        jsonbuf_appendf(jb, "%s{\"id\":\"%s\",\"code_name\":\"",
                        i > 0 ? "," : "", client_id_hex);
        jsonbuf_append_escaped(jb, clients[i].code_name);
        jsonbuf_appendf(jb, "\",\"display_name\":\"");
        jsonbuf_append_escaped(jb, clients[i].display_name);
        jsonbuf_appendf(jb, "\",\"client_type\":\"");
        jsonbuf_append_escaped(jb, clients[i].client_type);
        jsonbuf_appendf(jb, "\",\"grant_type\":\"");
        jsonbuf_append_escaped(jb, clients[i].grant_type);
        jsonbuf_appendf(jb, "\",\"note\":\"");
        jsonbuf_append_escaped(jb, clients[i].note);
        jsonbuf_appendf(jb, "\",\"require_mfa\":%s,\"access_token_ttl_seconds\":%d,"
                        "\"issue_refresh_tokens\":%s,\"refresh_token_ttl_seconds\":%d,"
                        "\"maximum_session_seconds\":%d,\"secret_rotation_seconds\":%d,"
                        "\"is_active\":%s}",
                        clients[i].require_mfa ? "true" : "false", clients[i].access_token_ttl_seconds,
                        clients[i].issue_refresh_tokens ? "true" : "false", clients[i].refresh_token_ttl_seconds,
                        clients[i].maximum_session_seconds, clients[i].secret_rotation_seconds,
                        clients[i].is_active ? "true" : "false");
    }

    jsonbuf_appendf(jb, "],\"pagination\":{\"limit\":%d,\"offset\":%d,\"count\":%d,\"total\":%d}}",
                    limit, offset, count, total);

    free(clients);
    return jsonbuf_to_response(jb, 200);
}

/*
 * A client's durations, in seconds, and what each takes: from its lowest value
 * up, 0 counting as zero seconds like any other number; and -1, no limit (stored
 * as NULL), for all but the access token's. The session limit starts at 1: it's
 * checked at /authorize, where 0 would accept a session only in the second it
 * began, and send the rest straight back to sign in. Anything else is refused,
 * naming the field.
 */
static const struct {
    const char *field;
    int lowest;
    int no_limit;  /* takes -1 */
} CLIENT_DURATIONS[4] = {
    { "access_token_ttl_seconds",  0, 0 },
    { "refresh_token_ttl_seconds", 0, 1 },
    { "maximum_session_seconds",   1, 1 },
    { "secret_rotation_seconds",   0, 1 },
};

/* values: the durations in CLIENT_DURATIONS' order, NULL for one not sent.
   Returns the 400 to answer, or NULL if each is one its field takes. */
static HttpResponse *check_client_durations(const int *values[4]) {
    for (size_t i = 0; i < 4; i++) {
        if (!values[i] || *values[i] >= CLIENT_DURATIONS[i].lowest ||
            (CLIENT_DURATIONS[i].no_limit && *values[i] == -1)) {
            continue;
        }
        char message[128];
        if (CLIENT_DURATIONS[i].no_limit) {
            snprintf(message, sizeof(message), "%s must be -1 (no limit), or %d or more",
                     CLIENT_DURATIONS[i].field, CLIENT_DURATIONS[i].lowest);
        } else {
            snprintf(message, sizeof(message), "%s must be %d or more",
                     CLIENT_DURATIONS[i].field, CLIENT_DURATIONS[i].lowest);
        }
        return response_json_error(400, message);
    }
    return NULL;
}

/*
 * POST /api/admin/clients
 *
 * Body: organization_id, code_name, display_name, client_type, grant_type,
 *       note, require_mfa, access_token_ttl_seconds, issue_refresh_tokens,
 *       refresh_token_ttl_seconds, maximum_session_seconds, secret_rotation_seconds
 */
HttpResponse *admin_create_client_handler(const HttpRequest *req) {
    HttpResponse *ct_err = require_content_type(req, "application/json");
    if (ct_err) return ct_err;

    auth_context_t ctx;
    HttpResponse *auth_err = require_auth_context(req, "create_client", &ctx);
    if (auth_err) return auth_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    if (!req->body) {
        return response_json_error(400, "Request body required");
    }

    HttpResponse *resp = NULL, *bad = NULL;
    char *org_id_str = read_text_field(req->body, "organization_id", &bad);
    char *code_name = read_text_field(req->body, "code_name", &bad);
    char *display_name = read_text_field(req->body, "display_name", &bad);
    char *client_type = read_text_field(req->body, "client_type", &bad);
    char *grant_type = read_text_field(req->body, "grant_type", &bad);
    char *note = read_text_field(req->body, "note", &bad);

    /* The numbers and true/false fields. Left out, a true/false field is false and
       a duration is -1, no limit, but access_token_ttl_seconds is required (below) */
    int access_ttl = 0, require_mfa = 0, issue_refresh = 0;
    int refresh_ttl = -1, max_session = -1, secret_rotation = -1;
    int has_access_ttl = read_int_field(req->body, "access_token_ttl_seconds", &access_ttl, &bad);
    read_bool_field(req->body, "require_mfa", &require_mfa, &bad);
    read_bool_field(req->body, "issue_refresh_tokens", &issue_refresh, &bad);
    read_int_field(req->body, "refresh_token_ttl_seconds", &refresh_ttl, &bad);
    read_int_field(req->body, "maximum_session_seconds", &max_session, &bad);
    read_int_field(req->body, "secret_rotation_seconds", &secret_rotation, &bad);
    if (bad) {
        resp = bad;
        goto cleanup;
    }

    if (!org_id_str || !code_name || !*code_name || !display_name || !*display_name ||
        !client_type || !*client_type || !grant_type || !*grant_type || !has_access_ttl) {
        resp = response_json_error(400, "Missing required fields");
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

    /* The types and their pairs the schema's CHECKs allow, checked here so a
       wrong one answers 400 naming it, not the failed insert's 409 */
    if (strcmp(client_type, "public") != 0 && strcmp(client_type, "confidential") != 0) {
        resp = response_json_error(400, "client_type must be public or confidential");
        goto cleanup;
    }
    if (strcmp(grant_type, "authorization_code") != 0 &&
        strcmp(grant_type, "client_credentials") != 0) {
        resp = response_json_error(400,
                                   "grant_type must be authorization_code or client_credentials");
        goto cleanup;
    }
    if (strcmp(client_type, "public") == 0 && strcmp(grant_type, "authorization_code") != 0) {
        resp = response_json_error(400, "A public client's grant_type must be authorization_code");
        goto cleanup;
    }

    const int *durations[4] = { &access_ttl, &refresh_ttl, &max_session, &secret_rotation };
    resp = check_client_durations(durations);
    if (resp) goto cleanup;

    if (access_ttl > g_config->max_access_token_ttl_seconds) {
        snprintf(validation_error, sizeof(validation_error),
                 "access_token_ttl_seconds cannot exceed %d", g_config->max_access_token_ttl_seconds);
        resp = response_json_error(400, validation_error);
        goto cleanup;
    }

    unsigned char org_id[16], client_id[16];
    if (hex_to_bytes(org_id_str, org_id, 16) != 0) {
        resp = response_json_error(400, "Invalid organization_id format");
        goto cleanup;
    }

    int result = admin_create_client(db, ctx.user_account_pin, ctx.organization_key_pin,
                                      org_id, code_name, display_name,
                                     client_type, grant_type, note, require_mfa, access_ttl,
                                     issue_refresh, refresh_ttl, max_session, secret_rotation, client_id);

    if (result == 1) {
        resp = response_json_error(409, "Another active client in this organization has this code name");
    } else if (result == 2) {
        resp = response_json_error(404, "Organization not found or access denied");
    } else if (result != 0) {
        resp = response_json_error(500, "Client creation failed");
    } else {
        char client_id_hex[33];
        bytes_to_hex(client_id, 16, client_id_hex, sizeof(client_id_hex));

        JsonBuf *jb = jsonbuf_new(256);
        jsonbuf_appendf(jb, "{\"id\":\"%s\",\"message\":\"Client created successfully\"}", client_id_hex);
        resp = jsonbuf_to_response(jb, 200);
    }

cleanup:
    free(org_id_str);
    free(code_name);
    free(display_name);
    free(client_type);
    free(grant_type);
    free(note);
    return resp;
}

/*
 * PUT /api/admin/clients
 *
 * Query: id
 * Body (all optional): display_name, note, require_mfa, access_token_ttl_seconds,
 *       issue_refresh_tokens, refresh_token_ttl_seconds, maximum_session_seconds,
 *       secret_rotation_seconds, is_active
 */
HttpResponse *admin_update_client_handler(const HttpRequest *req) {
    HttpResponse *ct_err = require_content_type(req, "application/json");
    if (ct_err) return ct_err;

    auth_context_t ctx;
    HttpResponse *auth_err = require_auth_context(req, "update_client", &ctx);
    if (auth_err) return auth_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    if (!req->query_string) {
        return response_json_error(400, "Client ID required");
    }

    char *id_str = http_query_get_param(req->query_string, "id");
    if (!id_str) {
        return response_json_error(400, "Client ID required");
    }

    unsigned char client_id[16];
    if (hex_to_bytes(id_str, client_id, 16) != 0) {
        free(id_str);
        return response_json_error(400, "Invalid client ID format");
    }
    free(id_str);

    if (!req->body) {
        return response_json_error(400, "Request body required");
    }

    const char *body = req->body;
    HttpResponse *resp = NULL, *bad = NULL;
    char *display_name = read_text_field(body, "display_name", &bad);
    char *note = read_text_field(body, "note", &bad);

    int require_mfa_val, access_ttl_val, issue_refresh_val, refresh_ttl_val;
    int max_session_val, secret_rotation_val, is_active_val;
    int *require_mfa = NULL, *access_ttl = NULL, *issue_refresh = NULL;
    int *refresh_ttl = NULL, *max_session = NULL, *secret_rotation = NULL, *is_active = NULL;

    if (read_bool_field(body, "require_mfa", &require_mfa_val, &bad)) require_mfa = &require_mfa_val;
    if (read_int_field(body, "access_token_ttl_seconds", &access_ttl_val, &bad)) access_ttl = &access_ttl_val;
    if (read_bool_field(body, "issue_refresh_tokens", &issue_refresh_val, &bad)) issue_refresh = &issue_refresh_val;
    if (read_int_field(body, "refresh_token_ttl_seconds", &refresh_ttl_val, &bad)) refresh_ttl = &refresh_ttl_val;
    if (read_int_field(body, "maximum_session_seconds", &max_session_val, &bad)) max_session = &max_session_val;
    if (read_int_field(body, "secret_rotation_seconds", &secret_rotation_val, &bad)) secret_rotation = &secret_rotation_val;
    if (read_bool_field(body, "is_active", &is_active_val, &bad)) is_active = &is_active_val;
    if (bad) {
        resp = bad;
        goto cleanup;
    }

    /* Validate input formats */
    char validation_error[256];

    if (display_name && validate_display_name(display_name, validation_error, sizeof(validation_error)) != 0) {
        resp = response_json_error(400, validation_error);
        goto cleanup;
    }

    if (validate_note(note, validation_error, sizeof(validation_error)) != 0) {
        resp = response_json_error(400, validation_error);
        goto cleanup;
    }

    if (!display_name && !note && !require_mfa && !access_ttl && !issue_refresh &&
        !refresh_ttl && !max_session && !secret_rotation && !is_active) {
        resp = response_json_error(400, "At least one field must be provided");
        goto cleanup;
    }

    const int *durations[4] = { access_ttl, refresh_ttl, max_session, secret_rotation };
    resp = check_client_durations(durations);
    if (resp) goto cleanup;

    if (access_ttl && *access_ttl > g_config->max_access_token_ttl_seconds) {
        snprintf(validation_error, sizeof(validation_error),
                 "access_token_ttl_seconds cannot exceed %d", g_config->max_access_token_ttl_seconds);
        resp = response_json_error(400, validation_error);
        goto cleanup;
    }

    int result = admin_update_client(db, ctx.user_account_pin, ctx.organization_key_pin, client_id, display_name, note, require_mfa,
                                     access_ttl, issue_refresh, refresh_ttl, max_session,
                                     secret_rotation, is_active);

    if (result == 1) {
        resp = response_json_error(409, "Another active client in this organization has this code name");
    } else if (result == 3) {
        resp = response_json_error(409, "This client is registered from its document: the operator changes it by registering the document again");
    } else if (result == 2) {
        resp = response_json_error(404, "Client not found or access denied");
    } else if (result != 0) {
        resp = response_json_error(500, "Failed to update the client");
    } else {
        resp = response_json_ok("{\"message\":\"Client updated successfully\"}");
    }

cleanup:
    free(display_name);
    free(note);
    return resp;
}

/* ============================================================================
 * Client Redirect URIs Endpoints
 * ========================================================================== */

/*
 * GET /api/admin/client-redirect-uris
 * Query: client_id, limit, offset
 */
HttpResponse *admin_get_client_redirect_uris_handler(const HttpRequest *req) {

    auth_context_t ctx;
    HttpResponse *auth_err = require_auth_context(req, "get_redirect_uris", &ctx);
    if (auth_err) return auth_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    if (!req->query_string) {
        return response_json_error(400, "client_id required");
    }

    char *client_id_str = http_query_get_param(req->query_string, "client_id");
    if (!client_id_str) {
        return response_json_error(400, "client_id required");
    }

    unsigned char client_id[16];
    if (hex_to_bytes(client_id_str, client_id, 16) != 0) {
        free(client_id_str);
        return response_json_error(400, "Invalid client_id format");
    }
    free(client_id_str);

    int limit = parse_query_int(req->query_string, "limit", 20, 1, 100);
    int offset = parse_query_int(req->query_string, "offset", 0, 0, 9999);

    admin_client_redirect_uri_t *uris = NULL;
    int count = 0;
    int total = 0;
    if (admin_list_client_redirect_uris(db, ctx.user_account_pin, ctx.organization_key_pin, client_id, limit, offset, &uris, &count, &total) != 0) {
        return response_json_error(500, "Failed to list redirect URIs");
    }

    JsonBuf *jb = jsonbuf_new(4096 + count * 512);
    jsonbuf_appendf(jb, "{\"redirect_uris\":[");

    for (int i = 0; i < count; i++) {
        jsonbuf_appendf(jb, "%s{\"redirect_uri\":\"", i > 0 ? "," : "");
        jsonbuf_append_escaped(jb, uris[i].redirect_uri);
        jsonbuf_appendf(jb, "\",\"note\":\"");
        jsonbuf_append_escaped(jb, uris[i].note);
        jsonbuf_appendf(jb, "\"}");
    }

    jsonbuf_appendf(jb, "],\"pagination\":{\"limit\":%d,\"offset\":%d,\"count\":%d,\"total\":%d}}",
                    limit, offset, count, total);

    free(uris);
    return jsonbuf_to_response(jb, 200);
}

/*
 * POST /api/admin/client-redirect-uris
 * Body: client_id, redirect_uri, note
 */
HttpResponse *admin_create_client_redirect_uri_handler(const HttpRequest *req) {
    HttpResponse *ct_err = require_content_type(req, "application/json");
    if (ct_err) return ct_err;

    auth_context_t ctx;
    HttpResponse *auth_err = require_auth_context(req, "create_redirect_uri", &ctx);
    if (auth_err) return auth_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    if (!req->body) {
        return response_json_error(400, "Request body required");
    }

    HttpResponse *bad = NULL;
    char *client_id_str = read_text_field(req->body, "client_id", &bad);
    char *redirect_uri = read_text_field(req->body, "redirect_uri", &bad);
    char *note = read_text_field(req->body, "note", &bad);
    if (bad) {
        free(client_id_str); free(redirect_uri); free(note);
        return bad;
    }

    if (!client_id_str || !redirect_uri) {
        free(client_id_str); free(redirect_uri); free(note);
        return response_json_error(400, "client_id and redirect_uri required");
    }

    /* Validate input formats */
    char validation_error[256];

    if (validate_redirect_uri(redirect_uri, validation_error, sizeof(validation_error)) != 0) {
        free(client_id_str); free(redirect_uri); free(note);
        return response_json_error(400, validation_error);
    }

    if (validate_note(note, validation_error, sizeof(validation_error)) != 0) {
        free(client_id_str); free(redirect_uri); free(note);
        return response_json_error(400, validation_error);
    }

    unsigned char client_id[16];
    if (hex_to_bytes(client_id_str, client_id, 16) != 0) {
        free(client_id_str); free(redirect_uri); free(note);
        return response_json_error(400, "Invalid client_id format");
    }
    free(client_id_str);

    int result = admin_create_client_redirect_uri(db, ctx.user_account_pin, ctx.organization_key_pin, client_id, redirect_uri, note);

    free(redirect_uri); free(note);

    if (result == 1) {
        return response_json_error(404, "Client not found");
    }
    if (result == 3) {
        return response_json_error(409, "This client is registered from its document: the operator changes it by registering the document again");
    }
    if (result == 2) {
        /* A repeat succeeds, as a repeated client-resource-server link does, and
           says so: the note sent with it isn't saved */
        return response_json_ok("{\"message\":\"Redirect URI already registered; nothing changed\"}");
    }
    if (result != 0) {
        return response_json_error(500, "Failed to create redirect URI");
    }

    return response_json_ok("{\"message\":\"Redirect URI created successfully\"}");
}

/*
 * DELETE /api/admin/client-redirect-uris
 * Query: client_id, redirect_uri
 */
HttpResponse *admin_delete_client_redirect_uri_handler(const HttpRequest *req) {

    auth_context_t ctx;
    HttpResponse *auth_err = require_auth_context(req, "delete_redirect_uri", &ctx);
    if (auth_err) return auth_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    if (!req->query_string) {
        return response_json_error(400, "client_id and redirect_uri required");
    }

    char *client_id_str = http_query_get_param(req->query_string, "client_id");
    char *redirect_uri_enc = http_query_get_param(req->query_string, "redirect_uri");

    if (!client_id_str || !redirect_uri_enc) {
        free(client_id_str); free(redirect_uri_enc);
        return response_json_error(400, "client_id and redirect_uri required");
    }

    /* URL-decode redirect_uri */
    char *redirect_uri = malloc(strlen(redirect_uri_enc) + 1);
    if (!redirect_uri) {
        free(client_id_str); free(redirect_uri_enc);
        return response_json_error(500, "Internal server error");
    }
    if (str_url_decode(redirect_uri, strlen(redirect_uri_enc) + 1, redirect_uri_enc) < 0) {
        free(client_id_str); free(redirect_uri_enc); free(redirect_uri);
        return response_json_error(400, "Invalid URL encoding in redirect_uri");
    }
    free(redirect_uri_enc);

    unsigned char client_id[16];
    if (hex_to_bytes(client_id_str, client_id, 16) != 0) {
        free(client_id_str); free(redirect_uri);
        return response_json_error(400, "Invalid client_id format");
    }
    free(client_id_str);

    int result = admin_delete_client_redirect_uri(db, ctx.user_account_pin, ctx.organization_key_pin, client_id, redirect_uri);

    free(redirect_uri);

    if (result == 1) {
        return response_json_error(404, "Redirect URI not found");
    }
    if (result != 0) {
        return response_json_error(500, "Failed to delete redirect URI");
    }

    return response_json_ok("{\"message\":\"Redirect URI deleted successfully\"}");
}

/* ============================================================================
 * Client-Resource-Server Links Endpoints
 * ========================================================================== */

/*
 * GET /api/admin/client-resource-servers
 * Query: client_id, limit, offset
 */
HttpResponse *admin_get_client_resource_servers_handler(const HttpRequest *req) {

    auth_context_t ctx;
    HttpResponse *auth_err = require_auth_context(req, "get_client_resource_servers", &ctx);
    if (auth_err) return auth_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    if (!req->query_string) {
        return response_json_error(400, "client_id required");
    }

    char *client_id_str = http_query_get_param(req->query_string, "client_id");
    if (!client_id_str) {
        return response_json_error(400, "client_id required");
    }

    unsigned char client_id[16];
    if (hex_to_bytes(client_id_str, client_id, 16) != 0) {
        free(client_id_str);
        return response_json_error(400, "Invalid client_id format");
    }
    free(client_id_str);

    int limit = parse_query_int(req->query_string, "limit", 20, 1, 100);
    int offset = parse_query_int(req->query_string, "offset", 0, 0, 9999);

    admin_client_resource_server_t *links = NULL;
    int count = 0;
    int total = 0;
    if (admin_list_client_resource_servers(db, ctx.user_account_pin, ctx.organization_key_pin, client_id, limit, offset, &links, &count, &total) != 0) {
        return response_json_error(500, "Failed to list resource servers");
    }

    JsonBuf *jb = jsonbuf_new(4096 + count * 512);
    jsonbuf_appendf(jb, "{\"links\":[");

    for (int i = 0; i < count; i++) {
        char server_id_hex[33];
        bytes_to_hex(links[i].resource_server_id, 16, server_id_hex, sizeof(server_id_hex));

        jsonbuf_appendf(jb, "%s{\"resource_server_id\":\"%s\",\"resource_server_code_name\":\"",
                        i > 0 ? "," : "", server_id_hex);
        jsonbuf_append_escaped(jb, links[i].resource_server_code_name);
        jsonbuf_appendf(jb, "\",\"resource_server_display_name\":\"");
        jsonbuf_append_escaped(jb, links[i].resource_server_display_name);
        jsonbuf_appendf(jb, "\",\"resource_server_address\":\"");
        jsonbuf_append_escaped(jb, links[i].resource_server_address);
        jsonbuf_appendf(jb, "\"}");
    }

    jsonbuf_appendf(jb, "],\"pagination\":{\"limit\":%d,\"offset\":%d,\"count\":%d,\"total\":%d}}",
                    limit, offset, count, total);

    free(links);
    return jsonbuf_to_response(jb, 200);
}

/*
 * GET /api/admin/resource-server-clients
 * Query: resource_server_id, limit, offset
 */
HttpResponse *admin_get_resource_server_clients_handler(const HttpRequest *req) {

    auth_context_t ctx;
    HttpResponse *auth_err = require_auth_context(req, "get_resource_server_clients", &ctx);
    if (auth_err) return auth_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    if (!req->query_string) {
        return response_json_error(400, "resource_server_id required");
    }

    char *server_id_str = http_query_get_param(req->query_string, "resource_server_id");
    if (!server_id_str) {
        return response_json_error(400, "resource_server_id required");
    }

    unsigned char resource_server_id[16];
    if (hex_to_bytes(server_id_str, resource_server_id, 16) != 0) {
        free(server_id_str);
        return response_json_error(400, "Invalid resource_server_id format");
    }
    free(server_id_str);

    int limit = parse_query_int(req->query_string, "limit", 20, 1, 100);
    int offset = parse_query_int(req->query_string, "offset", 0, 0, 9999);

    admin_resource_server_client_t *links = NULL;
    int count = 0;
    int total = 0;
    if (admin_list_resource_server_clients(db, ctx.user_account_pin, ctx.organization_key_pin, resource_server_id, limit, offset, &links, &count, &total) != 0) {
        return response_json_error(500, "Failed to list clients");
    }

    JsonBuf *jb = jsonbuf_new(4096 + count * 512);
    jsonbuf_appendf(jb, "{\"links\":[");

    for (int i = 0; i < count; i++) {
        char client_id_hex[33];
        bytes_to_hex(links[i].client_id, 16, client_id_hex, sizeof(client_id_hex));

        jsonbuf_appendf(jb, "%s{\"client_id\":\"%s\",\"client_code_name\":\"",
                        i > 0 ? "," : "", client_id_hex);
        jsonbuf_append_escaped(jb, links[i].client_code_name);
        jsonbuf_appendf(jb, "\",\"client_display_name\":\"");
        jsonbuf_append_escaped(jb, links[i].client_display_name);
        jsonbuf_appendf(jb, "\"}");
    }

    jsonbuf_appendf(jb, "],\"pagination\":{\"limit\":%d,\"offset\":%d,\"count\":%d,\"total\":%d}}",
                    limit, offset, count, total);

    free(links);
    return jsonbuf_to_response(jb, 200);
}

/*
 * POST /api/admin/client-resource-servers
 * Body: client_id, resource_server_id
 */
HttpResponse *admin_create_client_resource_server_link_handler(const HttpRequest *req) {
    HttpResponse *ct_err = require_content_type(req, "application/json");
    if (ct_err) return ct_err;

    auth_context_t ctx;
    HttpResponse *auth_err = require_auth_context(req, "link_client_resource_server", &ctx);
    if (auth_err) return auth_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    if (!req->body) {
        return response_json_error(400, "Request body required");
    }

    HttpResponse *bad = NULL;
    char *client_id_str = read_text_field(req->body, "client_id", &bad);
    char *server_id_str = read_text_field(req->body, "resource_server_id", &bad);
    if (bad) {
        free(client_id_str); free(server_id_str);
        return bad;
    }

    if (!client_id_str || !server_id_str) {
        free(client_id_str); free(server_id_str);
        return response_json_error(400, "client_id and resource_server_id required");
    }

    unsigned char client_id[16], server_id[16];
    if (hex_to_bytes(client_id_str, client_id, 16) != 0 ||
        hex_to_bytes(server_id_str, server_id, 16) != 0) {
        free(client_id_str); free(server_id_str);
        return response_json_error(400, "Invalid ID format");
    }
    free(client_id_str); free(server_id_str);

    int result = admin_create_client_resource_server_link(db, ctx.user_account_pin, ctx.organization_key_pin, client_id, server_id);

    if (result == 1) {
        return response_json_error(404, "Client or resource server not found in the same organization");
    }
    if (result == 3) {
        return response_json_error(409, "This client is registered from its document: the operator changes it by registering the document again");
    }
    if (result != 0) {
        return response_json_error(500, "Failed to create link");
    }

    return response_json_ok("{\"message\":\"Link created successfully\"}");
}

/*
 * DELETE /api/admin/client-resource-servers
 * Query: client_id, resource_server_id
 */
HttpResponse *admin_delete_client_resource_server_link_handler(const HttpRequest *req) {

    auth_context_t ctx;
    HttpResponse *auth_err = require_auth_context(req, "unlink_client_resource_server", &ctx);
    if (auth_err) return auth_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    if (!req->query_string) {
        return response_json_error(400, "client_id and resource_server_id required");
    }

    char *client_id_str = http_query_get_param(req->query_string, "client_id");
    char *server_id_str = http_query_get_param(req->query_string, "resource_server_id");

    if (!client_id_str || !server_id_str) {
        free(client_id_str); free(server_id_str);
        return response_json_error(400, "client_id and resource_server_id required");
    }

    unsigned char client_id[16], server_id[16];
    if (hex_to_bytes(client_id_str, client_id, 16) != 0 ||
        hex_to_bytes(server_id_str, server_id, 16) != 0) {
        free(client_id_str); free(server_id_str);
        return response_json_error(400, "Invalid ID format");
    }
    free(client_id_str); free(server_id_str);

    int result = admin_delete_client_resource_server_link(db, ctx.user_account_pin, ctx.organization_key_pin, client_id, server_id);

    if (result == 1) {
        return response_json_error(404, "Link not found");
    }
    if (result == 3) {
        return response_json_error(409, "This client is registered from its document: the operator changes it by registering the document again");
    }
    if (result != 0) {
        return response_json_error(500, "Failed to delete link");
    }

    return response_json_ok("{\"message\":\"Link deleted successfully\"}");
}

/* ============================================================================
 * RESOURCE SERVER KEY OPERATIONS
 * ========================================================================== */

/*
 * POST /api/admin/resource-server-keys
 *
 * Create new resource server API key.
 *
 * Body:
 *   resource_server_id - Resource server UUID (hex, required)
 *   secret            - Secret (optional - if omitted, one is generated)
 *   note              - Description (optional)
 *
 * Response (generated secret):
 *   { "id": "uuid", "key_id": "uuid", "secret": "...", "message": "Save the secret now..." }
 *
 * Response (user-provided secret):
 *   { "id": "uuid", "key_id": "uuid", "message": "Key created successfully" }
 */
HttpResponse *admin_create_resource_server_key_handler(const HttpRequest *req) {
    HttpResponse *ct_err = require_content_type(req, "application/json");
    if (ct_err) return ct_err;

    auth_context_t ctx;
    HttpResponse *auth_err = require_auth_context(req, "create_resource_server_key", &ctx);
    if (auth_err) return auth_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    if (!req->body) {
        return response_json_error(400, "Request body required");
    }

    HttpResponse *bad = NULL;
    char *rs_id_str = read_text_field(req->body, "resource_server_id", &bad);
    char *note = read_text_field(req->body, "note", &bad);
    char *user_secret = read_text_field(req->body, "secret", &bad);
    if (bad) {
        free(rs_id_str); free(note);
        if (user_secret) OPENSSL_cleanse(user_secret, strlen(user_secret));
        free(user_secret);
        return bad;
    }

    /* Validate input formats */
    char validation_error[256];

    if (validate_note(note, validation_error, sizeof(validation_error)) != 0) {
        free(rs_id_str); free(note);
        if (user_secret) OPENSSL_cleanse(user_secret, strlen(user_secret));
        free(user_secret);
        return response_json_error(400, validation_error);
    }

    if (!rs_id_str) {
        free(note);
        if (user_secret) OPENSSL_cleanse(user_secret, strlen(user_secret));
        free(user_secret);
        return response_json_error(400, "resource_server_id required");
    }

    /* Determine mode: generate or use provided secret */
    char generated_secret[64];
    const char *secret_to_use;
    int is_generated = 0;

    if (user_secret && strlen(user_secret) > 0) {
        /* Bring-your-own mode, which machine_secret_pattern governs */
        if (validate_new_machine_secret(user_secret, validation_error, sizeof(validation_error)) != 0) {
            free(rs_id_str); free(note);
            OPENSSL_cleanse(user_secret, strlen(user_secret));
            free(user_secret);
            return response_json_error(400, validation_error);
        }
        secret_to_use = user_secret;
        is_generated = 0;
    } else {
        /* Generate mode */
        if (crypto_random_token(generated_secret, sizeof(generated_secret), 32) < 0) {
            free(rs_id_str); free(note);
            if (user_secret) OPENSSL_cleanse(user_secret, strlen(user_secret));
            free(user_secret);
            return response_json_error(500, "Failed to generate secret");
        }
        secret_to_use = generated_secret;
        is_generated = 1;
    }

    unsigned char rs_id[16], key_id[16];
    if (hex_to_bytes(rs_id_str, rs_id, 16) != 0) {
        free(rs_id_str); free(note);
        if (user_secret) OPENSSL_cleanse(user_secret, strlen(user_secret));
        free(user_secret);
        return response_json_error(400, "Invalid resource_server_id format");
    }
    free(rs_id_str);

    int result = admin_create_resource_server_key(db, ctx.user_account_pin, ctx.organization_key_pin,
                                                   rs_id, secret_to_use, note, key_id);

    free(note);
    if (user_secret) OPENSSL_cleanse(user_secret, strlen(user_secret));
    free(user_secret);

    if (result == -2) {
        OPENSSL_cleanse(generated_secret, sizeof(generated_secret));
        char msg[128];
        snprintf(msg, sizeof(msg),
                 "Secret must be between %d and %d characters",
                 crypto_password_min_length(), PASSWORD_MAX_LENGTH);
        return response_json_error(400, msg);
    }
    if (result == 1) {
        OPENSSL_cleanse(generated_secret, sizeof(generated_secret));
        return response_json_error(404, "Resource server not found");
    }
    if (result != 0) {
        OPENSSL_cleanse(generated_secret, sizeof(generated_secret));
        return response_json_error(500, "Key creation failed");
    }

    char key_id_hex[33];
    bytes_to_hex(key_id, 16, key_id_hex, sizeof(key_id_hex));

    JsonBuf *jb = jsonbuf_new(2048);
    jsonbuf_appendf(jb, "{\"id\":\"%s\",\"key_id\":\"%s\"", key_id_hex, key_id_hex);
    if (is_generated) {
        jsonbuf_appendf(jb, ",\"secret\":\"%s\",\"message\":\"Save the secret now - it cannot be retrieved later!\"",
                        generated_secret);
    } else {
        jsonbuf_appendf(jb, ",\"message\":\"Key created successfully\"");
    }
    jsonbuf_appendf(jb, "}");

    OPENSSL_cleanse(generated_secret, sizeof(generated_secret));
    return jsonbuf_to_response(jb, 200);
}

/*
 * GET /api/admin/resource-server-keys
 *
 * List resource server API keys.
 *
 * Query params:
 *   resource_server_id - Resource server UUID (hex, required)
 *   limit             - Max results (default 20, max 100)
 *   offset            - Skip N results (default 0)
 *   is_active         - Filter by active status (optional)
 */
HttpResponse *admin_get_resource_server_keys_handler(const HttpRequest *req) {

    auth_context_t ctx;
    HttpResponse *auth_err = require_auth_context(req, "get_resource_server_keys", &ctx);
    if (auth_err) return auth_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    if (!req->query_string) {
        return response_json_error(400, "resource_server_id required");
    }

    char *rs_id_str = http_query_get_param(req->query_string, "resource_server_id");
    if (!rs_id_str) {
        return response_json_error(400, "resource_server_id required");
    }

    unsigned char rs_id[16];
    if (hex_to_bytes(rs_id_str, rs_id, 16) != 0) {
        free(rs_id_str);
        return response_json_error(400, "Invalid resource_server_id format");
    }
    free(rs_id_str);

    int limit = parse_query_int(req->query_string, "limit", 20, 1, 100);
    int offset = parse_query_int(req->query_string, "offset", 0, 0, 9999);

    /* Parse is_active filter */
    int *filter_is_active = NULL;
    int is_active_val;
    if (parse_query_bool(req->query_string, "is_active", &is_active_val) == 0) {
        filter_is_active = &is_active_val;
    }

    admin_resource_server_key_t *keys = NULL;
    int count = 0;
    int total = 0;

    if (admin_list_resource_server_keys(db, ctx.user_account_pin, ctx.organization_key_pin,
                                         rs_id, limit, offset, filter_is_active, &keys, &count, &total) != 0) {
        return response_json_error(500, "Failed to list keys");
    }

    /* Build JSON array */
    JsonBuf *jb = jsonbuf_new(4096 + count * 512);
    jsonbuf_appendf(jb, "{\"keys\":[");

    for (int i = 0; i < count; i++) {
        char key_id_hex[33];
        bytes_to_hex(keys[i].id, 16, key_id_hex, sizeof(key_id_hex));

        jsonbuf_appendf(jb, "%s{\"id\":\"%s\",\"key_id\":\"%s\",\"is_active\":%s,\"generated_at\":\"",
                        i > 0 ? "," : "",
                        key_id_hex, key_id_hex,
                        keys[i].is_active ? "true" : "false");
        jsonbuf_append_escaped(jb, keys[i].generated_at);
        jsonbuf_appendf(jb, "\",\"note\":\"");
        jsonbuf_append_escaped(jb, keys[i].note);
        jsonbuf_appendf(jb, "\"}");
    }

    jsonbuf_appendf(jb, "],\"pagination\":{\"limit\":%d,\"offset\":%d,\"count\":%d,\"total\":%d}}",
                    limit, offset, count, total);

    free(keys);

    return jsonbuf_to_response(jb, 200);
}

/*
 * DELETE /api/admin/resource-server-keys
 *
 * Revoke (soft delete) resource server API key.
 *
 * Query params:
 *   id - Key UUID (hex, required)
 */
HttpResponse *admin_delete_resource_server_key_handler(const HttpRequest *req) {

    auth_context_t ctx;
    HttpResponse *auth_err = require_auth_context(req, "delete_resource_server_key", &ctx);
    if (auth_err) return auth_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    if (!req->query_string) {
        return response_json_error(400, "id required");
    }

    char *key_id_str = http_query_get_param(req->query_string, "id");
    if (!key_id_str) {
        return response_json_error(400, "id required");
    }

    unsigned char key_id[16];
    if (hex_to_bytes(key_id_str, key_id, 16) != 0) {
        free(key_id_str);
        return response_json_error(400, "Invalid key ID format");
    }
    free(key_id_str);

    int result = admin_revoke_resource_server_key(db, ctx.user_account_pin, ctx.organization_key_pin, key_id);

    if (result == 1) {
        return response_json_error(404, "Key not found or already revoked");
    }
    if (result != 0) {
        return response_json_error(500, "Failed to revoke key");
    }

    return response_json_ok("{\"message\":\"Key revoked successfully\"}");
}

/* ============================================================================
 * CLIENT KEY OPERATIONS
 * ========================================================================== */

/*
 * POST /api/admin/client-keys
 *
 * Create new client API key (confidential clients only).
 *
 * Body:
 *   client_id - Client UUID (hex, required, must be confidential)
 *   secret    - Secret (optional - if omitted, one is generated)
 *   note      - Description (optional)
 *
 * Response (generated secret):
 *   { "id": "uuid", "key_id": "uuid", "secret": "...", "message": "Save the secret now..." }
 *
 * Response (user-provided secret):
 *   { "id": "uuid", "key_id": "uuid", "message": "Key created successfully" }
 */
HttpResponse *admin_create_client_key_handler(const HttpRequest *req) {
    HttpResponse *ct_err = require_content_type(req, "application/json");
    if (ct_err) return ct_err;

    auth_context_t ctx;
    HttpResponse *auth_err = require_auth_context(req, "create_client_key", &ctx);
    if (auth_err) return auth_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    if (!req->body) {
        return response_json_error(400, "Request body required");
    }

    HttpResponse *resp = NULL, *bad = NULL;
    char *client_id_str = read_text_field(req->body, "client_id", &bad);
    char *note = read_text_field(req->body, "note", &bad);
    char *user_secret = read_text_field(req->body, "secret", &bad);
    char generated_secret[128] = {0};
    if (bad) {
        resp = bad;
        goto cleanup;
    }

    /* Validate input formats */
    char validation_error[256];

    if (validate_note(note, validation_error, sizeof(validation_error)) != 0) {
        resp = response_json_error(400, validation_error);
        goto cleanup;
    }

    if (!client_id_str) {
        resp = response_json_error(400, "client_id required");
        goto cleanup;
    }

    /* The key ID first: a generated secret begins with it */
    unsigned char client_id[16], key_id[16];
    if (crypto_random_bytes(key_id, sizeof(key_id)) != 0) {
        resp = response_json_error(500, "Failed to generate the key ID");
        goto cleanup;
    }
    char key_id_hex[33];
    bytes_to_hex(key_id, 16, key_id_hex, sizeof(key_id_hex));

    /* Determine mode: generate or use provided secret */
    const char *secret_to_use;
    int is_generated = 0;

    if (user_secret && strlen(user_secret) > 0) {
        /* Bring-your-own mode, which machine_secret_pattern governs */
        if (validate_new_machine_secret(user_secret, validation_error, sizeof(validation_error)) != 0) {
            resp = response_json_error(400, validation_error);
            goto cleanup;
        }
        secret_to_use = user_secret;
    } else {
        /* Generate mode: "<key id>.<random>", so the secret alone names its key, as
           client_secret_basic and client_secret_post need (they send no key ID). The
           whole string is the secret, so it works with client_key_id too. */
        char random_part[64];
        if (crypto_random_token(random_part, sizeof(random_part), 32) < 0 ||
            snprintf(generated_secret, sizeof(generated_secret), "%s.%s", key_id_hex,
                     random_part) >= (int)sizeof(generated_secret)) {
            OPENSSL_cleanse(random_part, sizeof(random_part));
            resp = response_json_error(500, "Failed to generate secret");
            goto cleanup;
        }
        OPENSSL_cleanse(random_part, sizeof(random_part));
        secret_to_use = generated_secret;
        is_generated = 1;
    }

    if (hex_to_bytes(client_id_str, client_id, 16) != 0) {
        resp = response_json_error(400, "Invalid client_id format");
        goto cleanup;
    }

    int result = admin_create_client_key(db, ctx.user_account_pin, ctx.organization_key_pin,
                                          client_id, key_id, secret_to_use, note);

    if (result == -2) {
        char msg[128];
        snprintf(msg, sizeof(msg),
                 "Secret must be between %d and %d characters",
                 crypto_password_min_length(), PASSWORD_MAX_LENGTH);
        resp = response_json_error(400, msg);
    } else if (result == 3) {
        resp = response_json_error(409, "This client is registered from its document: the operator changes it by registering the document again");
    } else if (result == 1) {
        resp = response_json_error(409, "Key creation failed: client not found, or not a confidential client");
    } else if (result != 0) {
        resp = response_json_error(500, "Key creation failed");
    } else {
        JsonBuf *jb = jsonbuf_new(2048);
        jsonbuf_appendf(jb, "{\"id\":\"%s\",\"key_id\":\"%s\"", key_id_hex, key_id_hex);
        if (is_generated) {
            jsonbuf_appendf(jb, ",\"secret\":\"%s\",\"message\":\"Save the secret now - it cannot be retrieved later!\"",
                            generated_secret);
        } else {
            jsonbuf_appendf(jb, ",\"message\":\"Key created successfully\"");
        }
        jsonbuf_appendf(jb, "}");
        resp = jsonbuf_to_response(jb, 200);
    }

cleanup:
    free(client_id_str);
    free(note);
    if (user_secret) OPENSSL_cleanse(user_secret, strlen(user_secret));
    free(user_secret);
    OPENSSL_cleanse(generated_secret, sizeof(generated_secret));
    return resp;
}

/*
 * GET /api/admin/client-keys
 *
 * List client API keys.
 *
 * Query params:
 *   client_id - Client UUID (hex, required)
 *   limit     - Max results (default 20, max 100)
 *   offset    - Skip N results (default 0)
 *   is_active - Filter by active status (optional)
 */
HttpResponse *admin_get_client_keys_handler(const HttpRequest *req) {

    auth_context_t ctx;
    HttpResponse *auth_err = require_auth_context(req, "get_client_keys", &ctx);
    if (auth_err) return auth_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    if (!req->query_string) {
        return response_json_error(400, "client_id required");
    }

    char *client_id_str = http_query_get_param(req->query_string, "client_id");
    if (!client_id_str) {
        return response_json_error(400, "client_id required");
    }

    unsigned char client_id[16];
    if (hex_to_bytes(client_id_str, client_id, 16) != 0) {
        free(client_id_str);
        return response_json_error(400, "Invalid client_id format");
    }
    free(client_id_str);

    int limit = parse_query_int(req->query_string, "limit", 20, 1, 100);
    int offset = parse_query_int(req->query_string, "offset", 0, 0, 9999);

    /* Parse is_active filter */
    int *filter_is_active = NULL;
    int is_active_val;
    if (parse_query_bool(req->query_string, "is_active", &is_active_val) == 0) {
        filter_is_active = &is_active_val;
    }

    admin_client_key_t *keys = NULL;
    int count = 0;
    int total = 0;

    if (admin_list_client_keys(db, ctx.user_account_pin, ctx.organization_key_pin,
                                client_id, limit, offset, filter_is_active, &keys, &count, &total) != 0) {
        return response_json_error(500, "Failed to list keys");
    }

    /* Build JSON array */
    JsonBuf *jb = jsonbuf_new(4096 + count * 512);
    jsonbuf_appendf(jb, "{\"keys\":[");

    for (int i = 0; i < count; i++) {
        char key_id_hex[33];
        bytes_to_hex(keys[i].id, 16, key_id_hex, sizeof(key_id_hex));

        jsonbuf_appendf(jb, "%s{\"id\":\"%s\",\"key_id\":\"%s\",\"is_active\":%s,\"generated_at\":\"",
                        i > 0 ? "," : "",
                        key_id_hex, key_id_hex,
                        keys[i].is_active ? "true" : "false");
        jsonbuf_append_escaped(jb, keys[i].generated_at);
        jsonbuf_appendf(jb, "\",\"note\":\"");
        jsonbuf_append_escaped(jb, keys[i].note);
        jsonbuf_appendf(jb, "\"}");
    }

    jsonbuf_appendf(jb, "],\"pagination\":{\"limit\":%d,\"offset\":%d,\"count\":%d,\"total\":%d}}",
                    limit, offset, count, total);

    free(keys);

    return jsonbuf_to_response(jb, 200);
}

/*
 * DELETE /api/admin/client-keys
 *
 * Revoke (soft delete) client API key.
 *
 * Query params:
 *   id - Key UUID (hex, required)
 */
HttpResponse *admin_delete_client_key_handler(const HttpRequest *req) {

    auth_context_t ctx;
    HttpResponse *auth_err = require_auth_context(req, "delete_client_key", &ctx);
    if (auth_err) return auth_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        return response_json_error(500, "Database connection unavailable");
    }

    if (!req->query_string) {
        return response_json_error(400, "id required");
    }

    char *key_id_str = http_query_get_param(req->query_string, "id");
    if (!key_id_str) {
        return response_json_error(400, "id required");
    }

    unsigned char key_id[16];
    if (hex_to_bytes(key_id_str, key_id, 16) != 0) {
        free(key_id_str);
        return response_json_error(400, "Invalid key ID format");
    }
    free(key_id_str);

    int result = admin_revoke_client_key(db, ctx.user_account_pin, ctx.organization_key_pin, key_id);

    if (result == 1) {
        return response_json_error(404, "Key not found or already revoked");
    }
    if (result != 0) {
        return response_json_error(500, "Failed to revoke key");
    }

    return response_json_ok("{\"message\":\"Key revoked successfully\"}");
}
