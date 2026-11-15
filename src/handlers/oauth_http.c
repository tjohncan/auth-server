/* Define POSIX features before including headers */
#define _POSIX_C_SOURCE 200809L

#include "handlers.h"
#include "handlers/oauth.h"
#include "db/db.h"
#include "db/db_pool.h"
#include "db/queries/oauth.h"
#include "db/queries/client.h"
#include "db/queries/resource_server.h"
#include "db/queries/user.h"
#include "db/queries/mfa.h"
#include "crypto/signing_keys.h"
#include "crypto/jwt.h"
#include "crypto/random.h"
#include "util/log.h"
#include "util/data.h"
#include "util/str.h"
#include "util/validation.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <pthread.h>
#include <openssl/crypto.h>
#include <openssl/pem.h>
#include <openssl/bn.h>
#include <openssl/evp.h>

/* Cleanse and free a heap-allocated sensitive string */
static void cleanse_free(char *s) {
    if (s) {
        OPENSSL_cleanse(s, strlen(s));
        free(s);
    }
}

/* RFC 6750 Section 3: Bearer token error response with WWW-Authenticate header.
 * error_code is NULL for missing auth, or "invalid_token" for bad/expired tokens. */
static HttpResponse *response_bearer_error(const char *error_code,
                                            const char *description) {
    HttpResponse *resp = response_json_error(401, description);
    if (resp) {
        if (error_code) {
            char www_auth[128];
            snprintf(www_auth, sizeof(www_auth),
                     "Bearer error=\"%s\"", error_code);
            http_response_set_header(resp, "WWW-Authenticate", www_auth);
        } else {
            http_response_set_header(resp, "WWW-Authenticate", "Bearer");
        }
    }
    return resp;
}

/* ============================================================================
 * JSON/Form Parsing Helpers
 * ========================================================================== */

/* Parse form-urlencoded parameter (application/x-www-form-urlencoded)
 * OAuth2-specific: automatically URL-decodes values.
 * Kept local since form parsing is only needed for /token endpoint. */
static char *form_get_param(const char *body, const char *key) {
    if (!body || !key) return NULL;

    char search[128];
    snprintf(search, sizeof(search), "%s=", key);
    size_t search_len = strlen(search);

    /* Find exact parameter name match (not substring of another param) */
    const char *p = body;
    const char *param = NULL;

    while ((p = strstr(p, search)) != NULL) {
        /* Verify we're at start of body or after '&' separator */
        if (p == body || *(p - 1) == '&') {
            param = p;
            break;
        }
        p += search_len;
    }

    if (!param) return NULL;

    const char *value_start = param + search_len;
    const char *value_end = strchr(value_start, '&');

    size_t len;
    if (value_end) {
        len = value_end - value_start;
    } else {
        len = strlen(value_start);
    }

    char *value_encoded = malloc(len + 1);
    if (!value_encoded) return NULL;

    memcpy(value_encoded, value_start, len);
    value_encoded[len] = '\0';

    /* URL decode using safe utility function */
    char *value = malloc(len + 1);  /* Decoded is always <= original */
    if (!value) {
        OPENSSL_cleanse(value_encoded, len);
        free(value_encoded);
        return NULL;
    }

    if (str_url_decode(value, len + 1, value_encoded) < 0) {
        OPENSSL_cleanse(value_encoded, len);
        free(value_encoded);
        free(value);
        return NULL;
    }

    OPENSSL_cleanse(value_encoded, len);
    free(value_encoded);
    return value;
}

/*
 * Authenticate the client at the token endpoint (RFC 6749 Section 6).
 *
 * Confidential clients must present client_key_id + client_secret on every token
 * call — the refresh token alone must not suffice, because at a confidential
 * client the token store and the client secret live in separate places. Public
 * clients hold no secret and pass straight through: PKCE plus refresh-token
 * rotation are their protection.
 *
 * Shared by every grant that needs it, so the authorization_code and
 * refresh_token paths cannot drift apart.
 *
 * Allocates nothing. The caller still owns the credential strings it parsed out
 * of the form body and must free them on both success and failure.
 *
 * out_client may be NULL if the caller only needs the yes/no answer; when non-NULL
 * it receives the looked-up client (callers that need client.pin, e.g. /revoke).
 *
 * Returns NULL on success, or an error response for the caller to return.
 */
static HttpResponse *authenticate_token_client(db_handle_t *db,
                                                const HttpRequest *req,
                                                const unsigned char *client_id,
                                                const char *client_key_id_str,
                                                const char *client_secret,
                                                const char *operation,
                                                oauth_client_info_t *out_client) {
    /* Zero first: out_client is only meaningful when this returns NULL. A caller that
     * ignored the error and read it anyway would otherwise get uninitialized stack. */
    if (out_client) memset(out_client, 0, sizeof(*out_client));

    oauth_client_info_t client;
    int lookup = oauth_client_lookup(db, client_id, &client);
    if (lookup == -2) {
        /* The database failed — do not blame the caller for it. Telling a client with a
         * perfectly good client_id "Client not found" over a transient DB fault would send
         * it off to debug a request that was never wrong. */
        log_error("Database error looking up client during token-endpoint authentication");
        return response_json_error(500, "Internal server error");
    }
    if (lookup != 0) {
        log_info("Unknown client at %s", operation);
        return response_oauth_error(400, "invalid_client", "Client not found");
    }

    if (out_client) *out_client = client;

    if (strcmp(client.client_type, "confidential") != 0) {
        return NULL;  /* Public client — PKCE + rotation are its protection */
    }

    /* RFC 6749 Section 5.2: absent or unusable client authentication is
     * invalid_client, not invalid_request — the request is well-formed, it is the
     * client that failed to authenticate. */
    if (!client_key_id_str || !client_secret) {
        log_info("Confidential client without a key at %s", operation);
        return response_oauth_error(401, "invalid_client",
            "client_key_id and client_secret required for confidential clients");
    }

    unsigned char client_key_id[16];
    if (hex_to_bytes(client_key_id_str, client_key_id, 16) != 0) {
        log_info("Malformed client_key_id at %s", operation);
        return response_oauth_error(401, "invalid_client", "Invalid client_key_id format");
    }

    long long client_pin, key_pin;
    int authenticated = oauth_client_authenticate(db, client_id, client_key_id, client_secret,
                                                  &client_pin, &key_pin);
    if (authenticated < 0) {
        return response_json_error(500, "Internal server error");  /* logged */
    }
    if (authenticated != 1) {
        log_warn("Client key refused at %s", operation);
        return response_oauth_error(401, "invalid_client", "Client authentication failed");
    }

    log_key_usage(db, KEY_USAGE_CLIENT, key_pin, operation,
                  http_request_get_client_ip(req, NULL),
                  http_request_get_user_agent(req));
    return NULL;
}

/* ============================================================================
 * Token Endpoint
 * ========================================================================== */

/*
 * A grant's answer when the code, token or secret isn't what's wrong: the server
 * failed, or the request asks for something the credential doesn't cover. invalid_grant
 * would have the client discard a code or token that still holds, as RFC 6749 clients do,
 * and invalid_client report a good secret as wrong. Each comes after the credential checked
 * out (PKCE passed, the rotation done and rolled back, the key verified), so it tells nothing
 * to one who doesn't hold it.
 *
 * Returns: the response, or NULL if the credential is what was refused
 */
static HttpResponse *grant_not_credential(int rc) {
    switch (rc) {
        case -2: return response_json_error(500, "Internal server error");
        /* RFC 8707 Section 2 */
        case -3: return response_oauth_error(400, "invalid_target",
                     "Name a resource server this client is linked to");
        case -4: return response_oauth_error(400, "invalid_scope", "Scope beyond the grant");
        case -5: return response_oauth_error(400, "unauthorized_client",
                     "This client can't use this grant type");
        default: return NULL;
    }
}

/*
 * POST /token
 *
 * OAuth2 token endpoint (RFC 6749 Section 3.2)
 * Supports grant types: authorization_code, refresh_token, client_credentials
 *
 * Request (authorization_code):
 *   Content-Type: application/x-www-form-urlencoded
 *   grant_type=authorization_code&code=<code>&redirect_uri=<uri>&client_id=<id>&code_verifier=<verifier>
 *
 * Request (refresh_token):
 *   Content-Type: application/x-www-form-urlencoded
 *   grant_type=refresh_token&refresh_token=<token>&client_id=<id>&scope=<scope>
 *
 * Response (success):
 *   200 OK
 *   {"access_token":"...","token_type":"Bearer","expires_in":3600,"refresh_token":"...","scope":"..."}
 *
 * Response (error):
 *   400 Bad Request / 401 Unauthorized
 *   {"error":"invalid_grant","error_description":"..."}
 */
HttpResponse *token_handler(const HttpRequest *req) {
    HttpResponse *ct_err = require_content_type(req, "application/x-www-form-urlencoded");
    if (ct_err) return ct_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection");
        return response_json_error(500, "Internal server error");
    }

    const char *body = req->body;
    if (!body) {
        return response_oauth_error(400, "invalid_request", "Request body required");
    }

    /* Parse grant_type */
    char *grant_type = form_get_param(body, "grant_type");
    if (!grant_type) {
        return response_oauth_error(400, "invalid_request", "grant_type parameter is required");
    }

    /* Parse client_id */
    char *client_id_str = form_get_param(body, "client_id");
    if (!client_id_str) {
        free(grant_type);
        return response_oauth_error(400, "invalid_request", "client_id parameter is required");
    }

    /* Decode client_id from hex */
    unsigned char client_id[16];
    if (hex_to_bytes(client_id_str, client_id, sizeof(client_id)) != 0) {
        free(grant_type);
        free(client_id_str);
        return response_oauth_error(400, "invalid_request", "Invalid client_id format");
    }
    free(client_id_str);

    HttpResponse *resp = NULL;

    if (strcmp(grant_type, "authorization_code") == 0) {
        /* Authorization code grant */
        char *code = form_get_param(body, "code");
        char *redirect_uri = form_get_param(body, "redirect_uri");
        char *code_verifier = form_get_param(body, "code_verifier");
        char *resource = form_get_param(body, "resource");  /* RFC 8707 */
        char *client_key_id_str = form_get_param(body, "client_key_id");
        char *client_secret = form_get_param(body, "client_secret");

        if (!code || !redirect_uri) {
            free(grant_type);
            cleanse_free(code);
            free(redirect_uri);
            cleanse_free(code_verifier);
            free(resource);
            free(client_key_id_str);
            cleanse_free(client_secret);
            return response_oauth_error(400, "invalid_request",
                                         "code and redirect_uri required for authorization_code grant");
        }

        /* Authenticate the client before consuming the auth code */
        HttpResponse *auth_err = authenticate_token_client(db, req, client_id,
                                                            client_key_id_str, client_secret,
                                                            "authorization_code", NULL);
        if (auth_err) {
            free(grant_type);
            cleanse_free(code);
            free(redirect_uri);
            cleanse_free(code_verifier);
            free(resource);
            free(client_key_id_str);
            cleanse_free(client_secret);
            return auth_err;
        }

        free(client_key_id_str);
        cleanse_free(client_secret);

        oauth_token_response_t token_resp;
        int rc = oauth_exchange_authorization_code(db, client_id, code, redirect_uri,
                                                    code_verifier, resource, &token_resp);

        cleanse_free(code);
        free(redirect_uri);
        cleanse_free(code_verifier);
        free(resource);

        if (rc != 0) {
            /* rc == 1: replay attack detected (token chain revoked automatically)
             * rc == -1: invalid, expired, or malformed authorization code
             * Same response for both — prevents distinguishing replay from invalid */
            free(grant_type);
            HttpResponse *other = grant_not_credential(rc);
            return other ? other : response_oauth_error(400, "invalid_grant", "Invalid authorization code");
        }

        /* Build JSON response */
        JsonBuf *jb = jsonbuf_new(2048);
        jsonbuf_appendf(jb, "{\"access_token\":\"%s\",\"token_type\":\"%s\",\"expires_in\":%d",
            token_resp.access_token, token_resp.token_type, token_resp.expires_in);

        if (token_resp.refresh_token) {
            jsonbuf_appendf(jb, ",\"refresh_token\":\"%s\"", token_resp.refresh_token);
        }

        if (token_resp.scope) {
            jsonbuf_appendf(jb, ",\"scope\":\"");
            jsonbuf_append_escaped(jb, token_resp.scope);
            jsonbuf_appendf(jb, "\"");
        }

        jsonbuf_appendf(jb, "}");

        resp = jsonbuf_to_response(jb, 200);
        oauth_token_response_free(&token_resp);

    } else if (strcmp(grant_type, "refresh_token") == 0) {
        /* Refresh token grant */
        char *refresh_token = form_get_param(body, "refresh_token");
        char *scope = form_get_param(body, "scope");
        char *resource = form_get_param(body, "resource");  /* RFC 8707 */
        char *client_key_id_str = form_get_param(body, "client_key_id");
        char *client_secret = form_get_param(body, "client_secret");

        if (!refresh_token) {
            free(grant_type);
            free(scope);
            free(resource);
            free(client_key_id_str);
            cleanse_free(client_secret);
            return response_oauth_error(400, "invalid_request",
                                         "refresh_token parameter is required");
        }

        char scope_err[256];
        if (scope && validate_scope(scope, scope_err, sizeof(scope_err)) != 0) {
            free(grant_type);
            cleanse_free(refresh_token);
            free(scope);
            free(resource);
            free(client_key_id_str);
            cleanse_free(client_secret);
            return response_oauth_error(400, "invalid_scope", scope_err);
        }

        /* Authenticate the client before rotating the refresh token */
        HttpResponse *auth_err = authenticate_token_client(db, req, client_id,
                                                            client_key_id_str, client_secret,
                                                            "refresh_token", NULL);
        if (auth_err) {
            free(grant_type);
            cleanse_free(refresh_token);
            free(scope);
            free(resource);
            free(client_key_id_str);
            cleanse_free(client_secret);
            return auth_err;
        }

        free(client_key_id_str);
        cleanse_free(client_secret);

        oauth_token_response_t token_resp;
        int rc = oauth_refresh_access_token(db, client_id, refresh_token, scope, resource, &token_resp);

        cleanse_free(refresh_token);
        free(scope);
        free(resource);

        if (rc != 0) {
            /* rc == 1: replay attack detected (token chain revoked automatically)
             * rc == -1: invalid, expired, or malformed refresh token
             * Same response for both — prevents distinguishing replay from invalid */
            free(grant_type);
            HttpResponse *other = grant_not_credential(rc);
            return other ? other : response_oauth_error(400, "invalid_grant", "Invalid refresh token");
        }

        /* Build JSON response */
        JsonBuf *jb = jsonbuf_new(2048);
        jsonbuf_appendf(jb, "{\"access_token\":\"%s\",\"token_type\":\"%s\",\"expires_in\":%d",
            token_resp.access_token, token_resp.token_type, token_resp.expires_in);

        if (token_resp.refresh_token) {
            jsonbuf_appendf(jb, ",\"refresh_token\":\"%s\"", token_resp.refresh_token);
        }

        if (token_resp.scope) {
            jsonbuf_appendf(jb, ",\"scope\":\"");
            jsonbuf_append_escaped(jb, token_resp.scope);
            jsonbuf_appendf(jb, "\"");
        }

        jsonbuf_appendf(jb, "}");

        resp = jsonbuf_to_response(jb, 200);
        oauth_token_response_free(&token_resp);

    } else if (strcmp(grant_type, "client_credentials") == 0) {
        /* Client credentials grant (RFC 6749 Section 4.4) */
        char *client_key_id_str = form_get_param(body, "client_key_id");
        char *client_secret = form_get_param(body, "client_secret");
        char *scope = form_get_param(body, "scope");
        char *resource = form_get_param(body, "resource");  /* RFC 8707 */

        if (!client_key_id_str || !client_secret) {
            free(grant_type);
            free(client_key_id_str);
            if (client_secret) OPENSSL_cleanse(client_secret, strlen(client_secret));
            free(client_secret);
            free(scope);
            free(resource);
            /* invalid_client, matching authenticate_token_client() — absent credentials
             * are a failure to authenticate, not a malformed request (RFC 6749 §5.2).
             * All three grants must answer the same way to the same mistake. */
            return response_oauth_error(401, "invalid_client",
                                         "client_key_id and client_secret required for client_credentials grant");
        }

        char scope_err[256];
        if (scope && validate_scope(scope, scope_err, sizeof(scope_err)) != 0) {
            free(grant_type);
            free(client_key_id_str);
            OPENSSL_cleanse(client_secret, strlen(client_secret));
            free(client_secret);
            free(scope);
            free(resource);
            return response_oauth_error(400, "invalid_scope", scope_err);
        }

        /* Parse client_key_id UUID */
        unsigned char client_key_id[16];
        if (hex_to_bytes(client_key_id_str, client_key_id, 16) != 0) {
            free(grant_type);
            free(client_key_id_str);
            OPENSSL_cleanse(client_secret, strlen(client_secret));
            free(client_secret);
            free(scope);
            free(resource);
            return response_oauth_error(401, "invalid_client", "Invalid client_key_id format");
        }
        free(client_key_id_str);

        /* Get source IP and user agent for audit logging */
        const char *source_ip = http_request_get_client_ip(req, NULL);
        const char *user_agent = http_request_get_user_agent(req);

        oauth_token_response_t token_resp;
        int rc = oauth_client_credentials(db, client_id, client_key_id, client_secret,
                                           scope, resource, source_ip, user_agent,
                                           &token_resp);

        OPENSSL_cleanse(client_secret, strlen(client_secret));
        free(client_secret);
        free(scope);
        free(resource);

        if (rc != 0) {
            free(grant_type);
            HttpResponse *other = grant_not_credential(rc);
            return other ? other : response_oauth_error(401, "invalid_client", "Client authentication failed");
        }

        /* Build JSON response */
        JsonBuf *jb = jsonbuf_new(2048);
        jsonbuf_appendf(jb, "{\"access_token\":\"%s\",\"token_type\":\"%s\",\"expires_in\":%d",
            token_resp.access_token, token_resp.token_type, token_resp.expires_in);

        if (token_resp.scope) {
            jsonbuf_appendf(jb, ",\"scope\":\"");
            jsonbuf_append_escaped(jb, token_resp.scope);
            jsonbuf_appendf(jb, "\"");
        }

        jsonbuf_appendf(jb, "}");

        resp = jsonbuf_to_response(jb, 200);
        oauth_token_response_free(&token_resp);

    } else {
        free(grant_type);
        return response_oauth_error(400, "unsupported_grant_type",
                                     "Supported grant types: authorization_code, refresh_token, client_credentials");
    }

    free(grant_type);
    return resp;
}

/* ============================================================================
 * The issuer
 * ========================================================================== */

/*
 * The issuer as an authorization response's iss parameter carries it (RFC 9207),
 * and the metadata document that names it (RFC 8414). Both follow from
 * public_base_url alone, so they're built once, on first use, and every worker
 * shares them.
 */
static pthread_once_t g_issuer_once = PTHREAD_ONCE_INIT;
static char g_issuer_param[3 * PUBLIC_BASE_URL_MAX + 1];
static JsonBuf *g_metadata;

static void build_issuer_strings(void) {
    const char *base = g_config->public_base_url;

    /* 3 bytes for each of public_base_url's, so the encoding can't run out of room */
    if (str_url_encode(g_issuer_param, sizeof(g_issuer_param), base) < 0) {
        log_error("The issuer did not fit its URL-encoding buffer");
        g_issuer_param[0] = '\0';
    }

    /* Only what a standards-following client can use. The confidential clients'
       client_key_id and client_secret have no registered method name, so the secret
       methods and client_credentials aren't listed. token_endpoint_auth_methods_supported
       and revocation_endpoint_auth_methods_supported are, because left out each means
       client_secret_basic (RFC 8414 Section 2). Introspection's methods are left out,
       which means "determined by other means": its credentials are a resource server's. */
    static const char *const endpoints[][2] = {
        { "authorization_endpoint", "/authorize" },
        { "token_endpoint", "/token" },
        { "jwks_uri", "/.well-known/jwks.json" },
        { "revocation_endpoint", "/revoke" },
        { "introspection_endpoint", "/introspect" },
    };
    JsonBuf *jb = jsonbuf_new(2048);
    if (!jb) {
        log_error("Failed to allocate the authorization server metadata");
        return;
    }
    jsonbuf_appendf(jb, "{\"issuer\":\"");
    jsonbuf_append_escaped(jb, base);
    jsonbuf_appendf(jb, "\"");
    for (size_t i = 0; i < sizeof(endpoints) / sizeof(endpoints[0]); i++) {
        jsonbuf_appendf(jb, ",\"%s\":\"", endpoints[i][0]);
        jsonbuf_append_escaped(jb, base);
        jsonbuf_appendf(jb, "%s\"", endpoints[i][1]);
    }
    jsonbuf_appendf(jb,
        ",\"response_types_supported\":[\"code\"]"
        ",\"response_modes_supported\":[\"query\"]"
        ",\"grant_types_supported\":[\"authorization_code\",\"refresh_token\"]"
        ",\"code_challenge_methods_supported\":[\"S256\"]"
        ",\"token_endpoint_auth_methods_supported\":[\"none\"]"
        ",\"revocation_endpoint_auth_methods_supported\":[\"none\"]"
        ",\"authorization_response_iss_parameter_supported\":true}");
    if (jb->error) {
        jsonbuf_free(jb);
        log_error("Failed to build the authorization server metadata");
        return;
    }
    g_metadata = jb;
}

/* The issuer, URL-encoded for an iss parameter; NULL if it couldn't be built (logged) */
static const char *issuer_param(void) {
    pthread_once(&g_issuer_once, build_issuer_strings);
    return g_issuer_param[0] ? g_issuer_param : NULL;
}

/* ============================================================================
 * Authorization Endpoint
 * ========================================================================== */

/*
 * Build OAuth2 error redirect URI (RFC 6749 Section 4.1.2.1)
 *
 * Creates redirect URI with error query parameters.
 *
 * Parameters:
 *   redirect_uri - Base redirect URI
 *   error - OAuth2 error code
 *   description - Human-readable error description
 *   state - State parameter (optional, can be NULL)
 *   out_location - Output buffer for redirect URI
 *   location_len - Size of output buffer
 *
 * Returns: 0 on success, -1 on error
 */
static int build_error_redirect(const char *redirect_uri,
                                  const char *error,
                                  const char *description,
                                  const char *state,
                                  char *out_location,
                                  size_t location_len) {
    if (!redirect_uri || !error || !out_location) {
        return -1;
    }

    /* URL-encode all query parameters per RFC 3986.
     *
     * encoded_state is sized so the ENCODING can never silently truncate: percent-
     * encoding expands up to 3x, and state reaches us from a 512-byte decode buffer
     * (see the /authorize handler), so 3 * 512 + 1 is the smallest size that always
     * holds it. Any less, and a long state of mostly-reserved characters loses its tail
     * here, and the client reports a CSRF state mismatch for what is really a length
     * problem. Whether the ASSEMBLED location fits is a separate question, and one
     * str_appendf answers explicitly below rather than by truncating. */
    char encoded_error[128];
    char encoded_desc[768];
    char encoded_state[1537];

    if (str_url_encode(encoded_error, sizeof(encoded_error), error) < 0) {
        return -1;
    }
    if (description &&
        str_url_encode(encoded_desc, sizeof(encoded_desc), description) < 0) {
        return -1;
    }
    if (state && str_url_encode(encoded_state, sizeof(encoded_state), state) < 0) {
        return -1;
    }

    size_t offset = 0;
    if (str_appendf(out_location, location_len, &offset, "%s", redirect_uri) != 0) {
        return -1;
    }

    /* Check if redirect_uri already has query params */
    char separator = strchr(out_location, '?') ? '&' : '?';

    if (str_appendf(out_location, location_len, &offset,
                    "%cerror=%s", separator, encoded_error) != 0) {
        return -1;
    }

    if (description &&
        str_appendf(out_location, location_len, &offset,
                    "&error_description=%s", encoded_desc) != 0) {
        return -1;
    }

    if (state &&
        str_appendf(out_location, location_len, &offset,
                    "&state=%s", encoded_state) != 0) {
        return -1;
    }

    /* RFC 9207: an error response names its issuer too, so a client that talks to
       several authorization servers can tell whose error it is */
    const char *iss = issuer_param();
    if (!iss || str_appendf(out_location, location_len, &offset, "&iss=%s", iss) != 0) {
        return -1;
    }

    return 0;
}

/* What RFC 6749 Section 4.1.2.1's server_error says, where a 500 couldn't reach the
 * client through the browser */
#define SERVER_ERROR_DESCRIPTION "The server failed; try again"

/* An error redirect to a redirect_uri already trusted (RFC 6749 Section 4.1.2.1) */
static HttpResponse *authorize_error_redirect(const char *redirect_uri, const char *error,
                                              const char *description, const char *state) {
    char location[4096];  /* matches the success path in authorize_handler; a maximal state
                           * encodes to 1533 bytes and would not fit 2048 */
    if (build_error_redirect(redirect_uri, error, description, state,
                             location, sizeof(location)) != 0) {
        return response_json_error(500, "Internal server error");
    }

    HttpResponse *resp = http_response_new(302);
    if (!resp) {
        return response_json_error(500, "Internal server error");
    }

    http_response_set_header(resp, "Location", location);
    http_response_set_body_str(resp, "");
    return resp;
}

/* ============================================================================
 * Authorization Endpoint
 * ========================================================================== */

/*
 * GET /authorize
 *
 * OAuth2 authorization endpoint (RFC 6749 Section 3.1)
 * Initiates authorization code flow.
 *
 * Request:
 *   GET /authorize?response_type=code&client_id=<uuid>&redirect_uri=<uri>&scope=<scope>&state=<state>&code_challenge=<challenge>&code_challenge_method=S256
 *   Cookie: __Host-session=<token>
 *
 * Response (success):
 *   302 Found
 *   Location: <redirect_uri>?code=<authorization_code>&state=<state>&iss=<issuer>
 *
 * Response (not authenticated):
 *   302 Found
 *   Location: /login?return=<current_url>
 *
 * Response (error, once redirect_uri is trusted):
 *   302 Found
 *   Location: <redirect_uri>?error=<code>&error_description=<text>&state=<state>&iss=<issuer>
 *
 * Response (error, before that):
 *   400 Bad Request, or 500 if the server failed
 *   {"error":"..."}
 */
HttpResponse *authorize_handler(const HttpRequest *req) {

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection");
        return response_json_error(500, "Internal server error");
    }

    const char *query_string = req->query_string;
    if (!query_string) {
        return response_json_error(400, "Query parameters required");
    }

    /* Parse required parameters (encoded) */
    char *response_type_enc = http_query_get_param(query_string, "response_type");
    char *client_id_enc = http_query_get_param(query_string, "client_id");
    char *redirect_uri_enc = http_query_get_param(query_string, "redirect_uri");
    char *state_enc = http_query_get_param(query_string, "state");

    /* Per RFC 6749: If redirect_uri is missing or invalid, return error directly (don't redirect) */
    if (!response_type_enc || !client_id_enc || !redirect_uri_enc) {
        free(response_type_enc);
        free(client_id_enc);
        free(redirect_uri_enc);
        free(state_enc);
        return response_json_error(400, "response_type, client_id, and redirect_uri required");
    }

    /* URL decode required parameters */
    char response_type[64];
    char client_id_str[128];
    char redirect_uri[512];
    char state[512];

    if (str_url_decode(response_type, sizeof(response_type), response_type_enc) < 0 ||
        str_url_decode(client_id_str, sizeof(client_id_str), client_id_enc) < 0 ||
        str_url_decode(redirect_uri, sizeof(redirect_uri), redirect_uri_enc) < 0) {
        free(response_type_enc);
        free(client_id_enc);
        free(redirect_uri_enc);
        free(state_enc);
        return response_json_error(400, "Invalid URL encoding in parameters");
    }

    if (state_enc) {
        if (str_url_decode(state, sizeof(state), state_enc) < 0) {
            free(response_type_enc);
            free(client_id_enc);
            free(redirect_uri_enc);
            free(state_enc);
            return response_json_error(400, "Invalid URL encoding in state parameter");
        }
    } else {
        state[0] = '\0';
    }

    free(response_type_enc);
    free(client_id_enc);
    free(redirect_uri_enc);
    free(state_enc);

    /* Validate response_type early (before we trust redirect_uri) */
    if (strcmp(response_type, "code") != 0) {
        return response_json_error(400, "Only response_type=code is supported");
    }

    /* Parse client_id UUID (before we trust redirect_uri) */
    unsigned char client_id[16];
    if (hex_to_bytes(client_id_str, client_id, 16) != 0) {
        return response_json_error(400, "Invalid client_id format");
    }

    /* Parse optional parameters (encoded) */
    char *scope_enc = http_query_get_param(query_string, "scope");
    char *code_challenge_enc = http_query_get_param(query_string, "code_challenge");
    char *code_challenge_method_enc = http_query_get_param(query_string, "code_challenge_method");

    /* URL decode optional parameters */
    char scope[256];
    char code_challenge[128];
    char code_challenge_method[16];

    if (scope_enc) {
        if (str_url_decode(scope, sizeof(scope), scope_enc) < 0) {
            free(scope_enc);
            free(code_challenge_enc);
            free(code_challenge_method_enc);
            return response_json_error(400, "Invalid URL encoding in scope parameter");
        }
        free(scope_enc);

        char scope_err[256];
        if (validate_scope(scope, scope_err, sizeof(scope_err)) != 0) {
            free(code_challenge_enc);
            free(code_challenge_method_enc);
            return response_json_error(400, scope_err);
        }
    } else {
        scope[0] = '\0';
    }

    if (code_challenge_enc) {
        if (str_url_decode(code_challenge, sizeof(code_challenge), code_challenge_enc) < 0) {
            free(code_challenge_enc);
            free(code_challenge_method_enc);
            return response_json_error(400, "Invalid URL encoding in code_challenge parameter");
        }
        free(code_challenge_enc);
    } else {
        code_challenge[0] = '\0';
    }

    if (code_challenge_method_enc) {
        if (str_url_decode(code_challenge_method, sizeof(code_challenge_method), code_challenge_method_enc) < 0) {
            free(code_challenge_method_enc);
            return response_json_error(400, "Invalid URL encoding in code_challenge_method parameter");
        }
        free(code_challenge_method_enc);
    } else {
        code_challenge_method[0] = '\0';
    }

    /* Parse session cookie */
    const char *cookie_header = http_request_get_header(req, "Cookie");
    char *session_token = NULL;
    if (cookie_header) {
        session_token = http_cookie_get_value(cookie_header, SESSION_COOKIE_NAME);
    }

    /* Call business logic (this validates redirect_uri is registered) */
    oauth_authorize_response_t auth_response;
    int rc = oauth_authorize(db, client_id,
                             redirect_uri[0] ? redirect_uri : NULL,
                             scope[0] ? scope : NULL,
                             code_challenge[0] ? code_challenge : NULL,
                             code_challenge_method[0] ? code_challenge_method : NULL,
                             state[0] ? state : NULL,
                             session_token,
                             &auth_response);

    cleanse_free(session_token);

    /* After this point, redirect_uri is validated - use OAuth2 error redirects */

    if (rc == -2) {
        /* Not authenticated - redirect to login page */
        char current_url[2048];
        char encoded_url[4096];
        char login_location[4112];  /* encoded_url + "/login?return=" prefix */

        /* Build current request URL (path + query string) */
        snprintf(current_url, sizeof(current_url), "%s%s%s",
                 req->path,
                 req->query_string ? "?" : "",
                 req->query_string ? req->query_string : "");

        /* URL-encode the return parameter */
        if (str_url_encode(encoded_url, sizeof(encoded_url), current_url) < 0) {
            log_error("Failed to URL-encode return parameter");
            return response_json_error(500, "Internal server error");
        }

        /* Build login redirect with return parameter */
        snprintf(login_location, sizeof(login_location),
                 "/login?return=%s", encoded_url);

        HttpResponse *resp = http_response_new(302);
        if (!resp) {
            return response_json_error(500, "Internal server error");
        }

        http_response_set_header(resp, "Location", login_location);
        http_response_set_body_str(resp, "");
        log_info("Authentication required, redirecting to login");
        return resp;
    }

    if (rc == -3) {
        /* MFA required - check if user has enrolled MFA methods */
        int mfa_count = 0;
        if (mfa_method_count_confirmed(db, auth_response.user_account_pin, &mfa_count) != 0) {
            return authorize_error_redirect(redirect_uri, "server_error", SERVER_ERROR_DESCRIPTION,
                                            state[0] ? state : NULL);
        }

        if (mfa_count > 0) {
            /* User has MFA methods - redirect to login page MFA challenge */
            char current_url[2048];
            char encoded_url[4096];
            char login_location[4128];  /* encoded_url + "/login?mfa_step=1&return=" prefix */

            snprintf(current_url, sizeof(current_url), "%s%s%s",
                     req->path,
                     req->query_string ? "?" : "",
                     req->query_string ? req->query_string : "");

            if (str_url_encode(encoded_url, sizeof(encoded_url), current_url) < 0) {
                log_error("Failed to URL-encode return parameter");
                return response_json_error(500, "Internal server error");
            }

            snprintf(login_location, sizeof(login_location),
                     "/login?mfa_step=1&return=%s", encoded_url);

            HttpResponse *resp = http_response_new(302);
            if (!resp) {
                return response_json_error(500, "Internal server error");
            }

            http_response_set_header(resp, "Location", login_location);
            http_response_set_body_str(resp, "");
            log_info("MFA required, redirecting to MFA challenge");
            return resp;
        }

        /* No MFA methods enrolled - redirect with access_denied */
        return authorize_error_redirect(redirect_uri, "access_denied",
                                        "MFA required but no methods enrolled",
                                        state[0] ? state : NULL);
    }

    if (rc == -4) {
        /* Client not found or redirect_uri not registered — do NOT redirect
         * (RFC 6749 Section 4.1.2.1: must not redirect to unverified URI) */
        return response_json_error(400, "Invalid client_id or redirect_uri");
    }

    if (rc == -6) {
        /* The server failed, and redirect_uri isn't trusted yet: as above, no redirect */
        return response_json_error(500, "Internal server error");
    }

    if (rc == -7) {
        return authorize_error_redirect(redirect_uri, "server_error", SERVER_ERROR_DESCRIPTION,
                                        state[0] ? state : NULL);
    }

    if (rc == -5) {
        /* User not linked to this client — redirect with access_denied
         * (redirect_uri is already validated, post-trust error per RFC 6749 §4.1.2.1) */
        return authorize_error_redirect(redirect_uri, "access_denied",
                                        "User is not authorized for this client",
                                        state[0] ? state : NULL);
    }

    if (rc != 0) {
        /* Validation error - redirect with invalid_request */
        return authorize_error_redirect(redirect_uri, "invalid_request",
                                        "Invalid authorization request",
                                        state[0] ? state : NULL);
    }

    /* Build redirect URI with code and state (URL-encoded).
     *
     * str_url_encode() terminates its buffer even when it returns -1, so dropping that
     * return does not read garbage — it hands the client a *truncated* authorization
     * code, which /token can never redeem. Fail loudly here instead. */
    char encoded_code[2048];
    char encoded_state[1537];  /* 3 * the 512-byte state buffer; see build_error_redirect */
    encoded_state[0] = '\0';

    if (str_url_encode(encoded_code, sizeof(encoded_code), auth_response.code) < 0 ||
        (auth_response.state &&
         str_url_encode(encoded_state, sizeof(encoded_state), auth_response.state) < 0)) {
        oauth_authorize_response_free(&auth_response);
        OPENSSL_cleanse(encoded_code, sizeof(encoded_code));
        log_error("Authorization code or state did not fit its URL-encoding buffer");
        return response_json_error(500, "Internal server error");
    }

    /* Appends are ORed and checked once rather than after each call: str_appendf
     * leaves offset untouched on failure, so a later append cannot compound an
     * earlier one, and the buffer holds only whole fragments either way. */
    char location[4096];
    location[0] = '\0';
    size_t offset = 0;
    int build_rc = 0;

    build_rc |= str_appendf(location, sizeof(location), &offset, "%s", redirect_uri);

    /* Check if redirect_uri already has query params */
    char separator = strchr(location, '?') ? '&' : '?';

    build_rc |= str_appendf(location, sizeof(location), &offset,
                            "%ccode=%s", separator, encoded_code);

    if (auth_response.state) {
        build_rc |= str_appendf(location, sizeof(location), &offset,
                                "&state=%s", encoded_state);
    }

    /* RFC 9207: the issuer, which the metadata promises on every response */
    const char *iss = issuer_param();
    build_rc |= iss ? str_appendf(location, sizeof(location), &offset, "&iss=%s", iss) : -1;

    oauth_authorize_response_free(&auth_response);

    if (build_rc != 0) {
        /* location holds a partial redirect that still contains the code */
        OPENSSL_cleanse(encoded_code, sizeof(encoded_code));
        OPENSSL_cleanse(location, sizeof(location));
        log_error("Authorization redirect exceeded its %zu-byte buffer", sizeof(location));
        return response_json_error(500, "Internal server error");
    }

    /* Create 302 redirect response */
    HttpResponse *resp = http_response_new(302);
    if (!resp) {
        OPENSSL_cleanse(encoded_code, sizeof(encoded_code));
        OPENSSL_cleanse(location, sizeof(location));
        log_error("Failed to create HTTP response");
        return response_json_error(500, "Internal server error");
    }

    http_response_set_header(resp, "Location", location);
    http_response_set_body_str(resp, "");

    OPENSSL_cleanse(encoded_code, sizeof(encoded_code));
    OPENSSL_cleanse(location, sizeof(location));

    log_info("Authorization successful, redirecting to client");
    return resp;
}

/* ============================================================================
 * JWKS Endpoint
 * ========================================================================== */

/* Stringify macro for embedding numeric constants in string literals */
#define XSTRINGIFY(x) #x
#define STRINGIFY(x) XSTRINGIFY(x)

/* Thread-local JWKS response cache (one per worker, no locks needed) */
static __thread char jwks_cache[4096];
static __thread time_t jwks_cache_time = 0;

/*
 * Extract EC public key coordinates from PEM format to JWK (x, y)
 *
 * Returns: 0 on success, -1 on error
 */
static int ec_public_key_to_jwk(const char *pem_public_key,
                                 char *out_x_b64, size_t x_b64_len,
                                 char *out_y_b64, size_t y_b64_len) {
    if (!pem_public_key || !out_x_b64 || !out_y_b64) {
        return -1;
    }

    /* Parse PEM public key */
    BIO *bio = BIO_new_mem_buf(pem_public_key, -1);
    if (!bio) {
        log_error("Failed to create BIO for PEM parsing");
        return -1;
    }

    EVP_PKEY *pkey = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
    BIO_free(bio);

    if (!pkey) {
        log_error("Failed to parse PEM public key");
        return -1;
    }

    /* Extract x and y coordinates directly (OpenSSL 3.0+ API) */
    BIGNUM *x = NULL;
    BIGNUM *y = NULL;

    if (!EVP_PKEY_get_bn_param(pkey, "qx", &x) ||
        !EVP_PKEY_get_bn_param(pkey, "qy", &y)) {
        BN_free(x);
        BN_free(y);
        EVP_PKEY_free(pkey);
        log_error("Failed to extract EC public key coordinates");
        return -1;
    }

    /* Convert to bytes (32 bytes for P-256) */
    unsigned char x_bytes[32];
    unsigned char y_bytes[32];

    int x_len = BN_bn2binpad(x, x_bytes, 32);
    int y_len = BN_bn2binpad(y, y_bytes, 32);

    BN_free(x);
    BN_free(y);
    EVP_PKEY_free(pkey);

    if (x_len != 32 || y_len != 32) {
        log_error("Invalid coordinate length: x=%d, y=%d", x_len, y_len);
        return -1;
    }

    /* Base64url encode coordinates */
    size_t x_encoded = crypto_base64url_encode(x_bytes, 32, out_x_b64, x_b64_len);
    size_t y_encoded = crypto_base64url_encode(y_bytes, 32, out_y_b64, y_b64_len);

    if (x_encoded == 0 || y_encoded == 0) {
        log_error("Failed to base64url encode coordinates");
        return -1;
    }

    return 0;
}

/*
 * GET /.well-known/jwks.json
 *
 * JSON Web Key Set endpoint (RFC 7517)
 * Returns public keys for verifying OAuth2 access tokens (ES256).
 *
 * Response:
 *   200 OK
 *   Cache-Control: max-age=1800
 *   {
 *     "keys": [
 *       {
 *         "kty": "EC",
 *         "use": "sig",
 *         "crv": "P-256",
 *         "kid": "1234567890",
 *         "x": "base64url...",
 *         "y": "base64url...",
 *         "alg": "ES256"
 *       }
 *     ]
 *   }
 */
HttpResponse *jwks_handler(const HttpRequest *req) {
    (void)req;

    /* Serve from thread-local cache if fresh */
    time_t now = time(NULL);
    if (jwks_cache_time > 0 && (now - jwks_cache_time) < JWKS_CACHE_TTL_SECONDS) {
        HttpResponse *resp = http_response_new(200);
        if (!resp) {
            return response_json_error(500, "Internal server error");
        }
        http_response_set(resp, CONTENT_TYPE_JSON, jwks_cache);
        http_response_set_header(resp, "Cache-Control", "max-age=" STRINGIFY(JWKS_CACHE_CONTROL_SECONDS) ", public");
        return resp;
    }

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection");
        return response_json_error(500, "Internal server error");
    }

    /* Get access token signing keys */
    signing_key_t *key = NULL;
    if (signing_key_get_or_rotate(db, SIGNING_KEY_ACCESS_TOKEN, &key) != 0) {
        log_error("Failed to get access token signing key");
        return response_json_error(500, "Internal server error");
    }

    /* Extract current public key coordinates */
    char current_x[64];  /* 32 bytes -> ~43 chars base64url */
    char current_y[64];

    if (ec_public_key_to_jwk(key->current_public_key,
                              current_x, sizeof(current_x),
                              current_y, sizeof(current_y)) != 0) {
        signing_key_free(key);
        log_error("Failed to convert current public key to JWK");
        return response_json_error(500, "Internal server error");
    }

    /* Build kid (key ID) from timestamp — the same helper the token header uses,
       so the two can never name the same key differently */
    char current_kid[SIGNING_KEY_KID_MAX];
    if (signing_key_format_kid(key->current_generated_at,
                               current_kid, sizeof(current_kid)) != 0) {
        signing_key_free(key);
        log_error("Failed to format current key id");
        return response_json_error(500, "Internal server error");
    }

    /* Start building JWKS JSON */
    char jwks[4096];
    size_t offset = 0;
    if (str_appendf(jwks, sizeof(jwks), &offset,
        "{\"keys\":[{\"kty\":\"EC\",\"use\":\"sig\",\"crv\":\"P-256\","
        "\"kid\":\"%s\",\"x\":\"%s\",\"y\":\"%s\",\"alg\":\"ES256\"}",
        current_kid, current_x, current_y) != 0) {
        signing_key_free(key);
        log_error("JWKS buffer too small for the current key");
        return response_json_error(500, "Internal server error");
    }

    /* Add prior key if present */
    if (key->prior_public_key) {
        char prior_x[64];
        char prior_y[64];

        if (ec_public_key_to_jwk(key->prior_public_key,
                                  prior_x, sizeof(prior_x),
                                  prior_y, sizeof(prior_y)) == 0) {
            char prior_kid[SIGNING_KEY_KID_MAX];

            /* On truncation str_appendf leaves offset and the buffer untouched, so
             * this degrades to the same outcome as the conversion failure below:
             * a valid JWKS carrying the current key only. Formatting the kid can
             * only fail the same way, so it joins the same guard. */
            if (signing_key_format_kid(key->prior_generated_at,
                                       prior_kid, sizeof(prior_kid)) != 0 ||
                str_appendf(jwks, sizeof(jwks), &offset,
                ",{\"kty\":\"EC\",\"use\":\"sig\",\"crv\":\"P-256\","
                "\"kid\":\"%s\",\"x\":\"%s\",\"y\":\"%s\",\"alg\":\"ES256\"}",
                prior_kid, prior_x, prior_y) != 0) {
                log_warn("JWKS buffer too small for prior key, omitting from JWKS");
            }
        } else {
            log_warn("Failed to convert prior public key to JWK, omitting from JWKS");
        }
    }

    if (str_appendf(jwks, sizeof(jwks), &offset, "]}") != 0) {
        signing_key_free(key);
        log_error("JWKS buffer too small to close the document");
        return response_json_error(500, "Internal server error");
    }

    signing_key_free(key);

    /* Update thread-local cache. Bounded by the destination rather than by offset:
     * the old memcpy(jwks_cache, jwks, offset + 1) trusted an accumulated snprintf
     * return, so a single truncating append would have over-read jwks AND overflowed
     * this 4096-byte thread-local. str_copy clamps to the destination and always
     * terminates, so the bound holds no matter what the two buffer sizes become. */
    str_copy(jwks_cache, sizeof(jwks_cache), jwks);
    jwks_cache_time = now;

    /* Create response with cache headers */
    HttpResponse *resp = http_response_new(200);
    if (!resp) {
        log_error("Failed to create HTTP response");
        return response_json_error(500, "Internal server error");
    }

    http_response_set(resp, CONTENT_TYPE_JSON, jwks);
    http_response_set_header(resp, "Cache-Control", "max-age=" STRINGIFY(JWKS_CACHE_CONTROL_SECONDS) ", public");

    log_info("JWKS request served successfully");
    return resp;
}

/* ============================================================================
 * Authorization Server Metadata (RFC 8414)
 * ========================================================================== */

/* How long a client may keep the document: it changes only with the configuration */
#define METADATA_CACHE_CONTROL_SECONDS 3600

/*
 * GET /.well-known/oauth-authorization-server
 *
 * What a client needs to find this server's endpoints and see what it supports,
 * built once from public_base_url (see build_issuer_strings). MCP clients find it
 * from the issuer and refuse to go on without code_challenge_methods_supported.
 *
 * Response:
 *   200 OK
 *   Cache-Control: max-age=3600, public
 *   {"issuer":"https://auth.example.com","authorization_endpoint":"...", ...}
 */
HttpResponse *authorization_server_metadata_handler(const HttpRequest *req) {
    (void)req;

    pthread_once(&g_issuer_once, build_issuer_strings);
    if (!g_metadata) {
        return response_json_error(500, "Internal server error");  /* logged */
    }

    HttpResponse *resp = http_response_new(200);
    if (!resp) {
        return response_json_error(500, "Internal server error");
    }
    http_response_set(resp, CONTENT_TYPE_JSON, g_metadata->buf);
    http_response_set_header(resp, "Cache-Control",
                             "max-age=" STRINGIFY(METADATA_CACHE_CONTROL_SECONDS) ", public");
    return resp;
}

/* ============================================================================
 * Token Revocation Endpoint
 * ========================================================================== */

/*
 * POST /revoke
 *
 * OAuth2 token revocation endpoint (RFC 7009)
 * Revokes access or refresh tokens owned by the authenticated client.
 *
 * Request:
 *   Content-Type: application/x-www-form-urlencoded
 *   Body: token=<token>&token_type_hint=<hint>&client_id=<uuid>&client_key_id=<uuid>&client_secret=<secret>
 *
 * Response:
 *   200 OK, even if token is invalid or already revoked
 *   Per RFC 7009: prevents information disclosure to unauthorized parties
 *   503 if the revocation couldn't be completed (the token may still be live)
 */
HttpResponse *revoke_handler(const HttpRequest *req) {
    HttpResponse *ct_err = require_content_type(req, "application/x-www-form-urlencoded");
    if (ct_err) return ct_err;

    /* Get database connection */
    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to acquire database connection");
        return response_json_error(503, "Service unavailable");
    }

    const char *body = req->body ? req->body : "";

    /* Parse required parameters. Credentials are required only for confidential
     * clients — a public client holds no secret, so demanding one here would leave it
     * permanently unable to revoke its own tokens (RFC 7009 Section 2.1 expects a
     * public client to identify itself with client_id alone). */
    char *token = form_get_param(body, "token");
    char *client_id_str = form_get_param(body, "client_id");
    char *client_key_id_str = form_get_param(body, "client_key_id");
    char *client_secret = form_get_param(body, "client_secret");

    /* Parse optional parameter */
    char *token_type_hint = form_get_param(body, "token_type_hint");

    if (!token || !client_id_str) {
        cleanse_free(token);
        free(client_id_str);
        free(client_key_id_str);
        cleanse_free(client_secret);
        free(token_type_hint);
        return response_oauth_error(400, "invalid_request",
                                     "token and client_id required");
    }

    /* Parse client_id UUID */
    unsigned char client_id[16];
    if (hex_to_bytes(client_id_str, client_id, 16) != 0) {
        cleanse_free(token);
        free(client_id_str);
        free(client_key_id_str);
        cleanse_free(client_secret);
        free(token_type_hint);
        return response_oauth_error(400, "invalid_request", "Invalid client_id format");
    }
    free(client_id_str);

    /* Authenticate: enforced for confidential clients, waved through for public ones.
     *
     * A public client_id is not a secret, so this endpoint is effectively open — but
     * that grants an attacker nothing. Revocation requires the exact token string, the
     * query is scoped to the named client, and tokens are 256-bit CSPRNG output. An
     * attacker who could supply a valid token could simply use it; destroying it would
     * be self-harm. Guessing is infeasible. The residual concern is that this is an
     * unauthenticated write path, which the edge rate-limits (see deployment/nginx/). */
    oauth_client_info_t client;
    HttpResponse *auth_err = authenticate_token_client(db, req, client_id,
                                                        client_key_id_str, client_secret,
                                                        "revoke", &client);
    free(client_key_id_str);
    cleanse_free(client_secret);

    if (auth_err) {
        /* Report client authentication failures. RFC 7009 Section 2.2 requires 200 for an
         * invalid *token* — the client can do nothing about that and the goal (the token
         * is not usable) already holds. It does NOT extend that silence to the *client*:
         * Section 2.2.1 defers to RFC 6749 Section 5.2, i.e. invalid_client.
         *
         * Swallowing this into a 200 would tell a confidential client that forgot its
         * secret "revoked!" while its token stayed alive — a silent failure at exactly the
         * moment a user believes they have logged out.
         *
         * Authentication that couldn't run is the failure below, not this one: the token
         * may still exist, and the client may retry. */
        cleanse_free(token);
        free(token_type_hint);
        if (auth_err->status_code >= 500) {
            http_response_free(auth_err);
            return response_json_error(503, "Service unavailable");
        }
        return auth_err;
    }

    /* Revoke the token */
    int revoke_result = oauth_handler_revoke_token(db, token, token_type_hint, client.pin);

    cleanse_free(token);
    free(token_type_hint);

    /* A revocation that didn't complete is no 200: the client would take the logout
     * as done. RFC 7009 Section 2.2.1 has 503 for this, and the client must then
     * assume the token still exists and may retry. */
    if (revoke_result != 0) {
        log_error("Error during token revocation");
        return response_json_error(503, "Service unavailable");
    }

    /* RFC 7009: The authorization server responds with HTTP status code 200
     * if the token has been revoked successfully or if the client submitted
     * an invalid token. */
    return response_json_ok("{}");
}

/* ============================================================================
 * Token Introspection Endpoint
 * ========================================================================== */

/*
 * POST /introspect
 *
 * OAuth2 token introspection endpoint (RFC 7662)
 * Resource servers use this to validate access tokens.
 *
 * Request:
 *   Content-Type: application/x-www-form-urlencoded
 *   Body: token=<token>&resource_server_id=<uuid>&resource_server_key_id=<uuid>&resource_server_secret=<secret>
 *
 * Response (active token):
 *   {
 *     "active": true,
 *     "scope": "read write",
 *     "client_id": "ab12cd...",  // client UUID hex
 *     "token_type": "Bearer",
 *     "exp": 1234567890,
 *     "iat": 1234567890,
 *     "sub": "abc123...", // user UUID hex (omitted for client_credentials)
 *     "aud": "def456..."  // resource server UUID hex
 *   }
 *
 * Response (inactive token):
 *   {"active": false}
 */
HttpResponse *introspect_handler(const HttpRequest *req) {
    HttpResponse *ct_err = require_content_type(req, "application/x-www-form-urlencoded");
    if (ct_err) return ct_err;

    /* Get database connection */
    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to acquire database connection");
        return response_json_error(503, "Service unavailable");
    }

    const char *body = req->body ? req->body : "";

    /* Parse required parameters */
    char *token = form_get_param(body, "token");
    char *resource_server_id_str = form_get_param(body, "resource_server_id");
    char *resource_server_key_id_str = form_get_param(body, "resource_server_key_id");
    char *resource_server_secret = form_get_param(body, "resource_server_secret");

    /* Parse optional parameter */
    char *token_type_hint = form_get_param(body, "token_type_hint");

    if (!token || !resource_server_id_str || !resource_server_key_id_str || !resource_server_secret) {
        cleanse_free(token);
        free(resource_server_id_str);
        free(resource_server_key_id_str);
        if (resource_server_secret) OPENSSL_cleanse(resource_server_secret, strlen(resource_server_secret));
        free(resource_server_secret);
        free(token_type_hint);
        return response_oauth_error(400, "invalid_request",
                                     "token, resource_server_id, resource_server_key_id, and resource_server_secret required");
    }

    /* Parse resource_server_id UUID */
    unsigned char resource_server_id[16];
    if (hex_to_bytes(resource_server_id_str, resource_server_id, 16) != 0) {
        cleanse_free(token);
        free(resource_server_id_str);
        free(resource_server_key_id_str);
        OPENSSL_cleanse(resource_server_secret, strlen(resource_server_secret));
        free(resource_server_secret);
        free(token_type_hint);
        return response_oauth_error(400, "invalid_request", "Invalid resource_server_id format");
    }
    free(resource_server_id_str);

    /* Parse resource_server_key_id UUID */
    unsigned char resource_server_key_id[16];
    if (hex_to_bytes(resource_server_key_id_str, resource_server_key_id, 16) != 0) {
        cleanse_free(token);
        free(resource_server_key_id_str);
        OPENSSL_cleanse(resource_server_secret, strlen(resource_server_secret));
        free(resource_server_secret);
        free(token_type_hint);
        return response_oauth_error(400, "invalid_request", "Invalid resource_server_key_id format");
    }
    free(resource_server_key_id_str);

    /* Authenticate resource server */
    long long resource_server_pin;
    long long rs_key_pin = 0;
    int auth_result = oauth_handler_resource_server_authenticate(db, resource_server_id,
                                                                  resource_server_key_id,
                                                                  resource_server_secret,
                                                                  &resource_server_pin,
                                                                  &rs_key_pin);

    OPENSSL_cleanse(resource_server_secret, strlen(resource_server_secret));
    free(resource_server_secret);

    if (auth_result < 0) {
        /* The server failed: {"active": false} would have the resource server
           turn away a token that may be live */
        cleanse_free(token);
        free(token_type_hint);
        return response_json_error(500, "Internal server error");  /* logged */
    }
    if (auth_result != 1) {
        cleanse_free(token);
        free(token_type_hint);
        log_warn("Resource server authentication failed for introspect request");
        /* Return inactive per RFC 7662 (don't leak auth failures) */
        return response_json_ok("{\"active\":false}");
    }

    log_key_usage(db, KEY_USAGE_RESOURCE_SERVER, rs_key_pin, "introspect",
                  http_request_get_client_ip(req, NULL),
                  http_request_get_user_agent(req));

    /* Introspect the token */
    int active;
    char *scope = NULL;
    unsigned char client_id[16] = {0};
    unsigned char user_id[16] = {0};
    unsigned char token_resource_server_id[16] = {0};
    long long expires_at = 0;
    long long issued_at = 0;

    int introspect_result = oauth_handler_introspect_token(db, token, token_type_hint,
                                                            resource_server_pin,
                                                            &active, &scope,
                                                            client_id, user_id,
                                                            token_resource_server_id,
                                                            &expires_at, &issued_at);

    cleanse_free(token);
    free(token_type_hint);

    /* A check that failed says nothing about the token, so it isn't "inactive" */
    if (introspect_result != 0) {
        free(scope);
        log_error("Error during token introspection");
        return response_json_error(500, "Internal server error");
    }

    /* Build JSON response */
    if (!active) {
        free(scope);
        return response_json_ok("{\"active\":false}");
    }

    /* Format UUIDs as hex strings */
    char client_id_hex[33];
    char aud_hex[33];
    bytes_to_hex(client_id, 16, client_id_hex, sizeof(client_id_hex));
    bytes_to_hex(token_resource_server_id, 16, aud_hex, sizeof(aud_hex));

    JsonBuf *jb = jsonbuf_new(2048);
    jsonbuf_appendf(jb, "{\"active\":true,\"token_type\":\"Bearer\",\"client_id\":\"%s\",\"aud\":\"%s\"",
        client_id_hex, aud_hex);

    if (scope) {
        jsonbuf_appendf(jb, ",\"scope\":\"");
        jsonbuf_append_escaped(jb, scope);
        jsonbuf_appendf(jb, "\"");
    }

    /* Check if user_id is non-zero (present for authorization_code, absent for client_credentials) */
    static const unsigned char zero_id[16] = {0};
    if (memcmp(user_id, zero_id, 16) != 0) {
        char user_id_hex[33];
        bytes_to_hex(user_id, 16, user_id_hex, sizeof(user_id_hex));
        jsonbuf_appendf(jb, ",\"sub\":\"%s\"", user_id_hex);
    }

    if (expires_at > 0) {
        jsonbuf_appendf(jb, ",\"exp\":%lld", expires_at);
    }

    if (issued_at > 0) {
        jsonbuf_appendf(jb, ",\"iat\":%lld", issued_at);
    }

    jsonbuf_appendf(jb, "}");

    free(scope);

    return jsonbuf_to_response(jb, 200);
}

/* ============================================================================
 * UserInfo Endpoint (OIDC Core Section 5.3)
 * ========================================================================== */

/*
 * GET /userinfo
 *
 * Returns claims about the authenticated user. Requires Bearer token
 * (ES256 JWT access token) in Authorization header.
 *
 * Request:
 *   Authorization: Bearer <access_token>
 *
 * Response (success):
 *   200 OK
 *   {
 *     "sub": "ab12cd34...",
 *     "preferred_username": "alice",
 *     "email": "alice@example.com",
 *     "email_verified": true,
 *     "server_time": 1739800000
 *   }
 *
 * Response (error):
 *   401 Unauthorized (missing/invalid/expired token)
 */
HttpResponse *userinfo_handler(const HttpRequest *req) {

    /* Extract Bearer token from Authorization header */
    const char *auth_header = http_request_get_header(req, "Authorization");
    if (!auth_header || strncmp(auth_header, "Bearer ", 7) != 0) {
        return response_bearer_error(NULL, "Bearer token required");
    }
    const char *token = auth_header + 7;
    if (*token == '\0') {
        return response_bearer_error(NULL, "Bearer token required");
    }

    /* Get signing keys for JWT verification */
    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection for userinfo");
        return response_json_error(500, "Internal server error");
    }

    signing_key_t *key = NULL;
    if (signing_key_get_or_rotate(db, SIGNING_KEY_ACCESS_TOKEN, &key) != 0) {
        log_error("Failed to get signing key for userinfo");
        return response_json_error(500, "Internal server error");
    }

    /* Verify and decode the JWT */
    jwt_claims_t claims;
    if (jwt_decode_es256(token, key->current_public_key,
                         key->prior_public_key, &claims) != 0) {
        signing_key_free(key);
        return response_bearer_error("invalid_token", "Invalid or expired token");
    }
    signing_key_free(key);

    /* Signature and exp are now verified, but a self-contained JWT cannot carry
     * revocation state — consult the token record so /revoke and replay-chain
     * revocation are honored here as they are at /introspect.
     *
     * Distinguish "token is dead" from "we could not tell": a transient database
     * error must not answer 401, or a well-behaved client would discard a
     * perfectly good token and force the user to log in again over a DB hiccup. */
    int token_active = oauth_access_token_is_active(db, token);
    if (token_active < 0) {
        log_error("Failed to check access token state for userinfo");
        return response_json_error(500, "Internal server error");
    }
    if (token_active == 0) {
        return response_bearer_error("invalid_token", "Invalid or expired token");
    }

    /* Extract user UUID from sub claim */
    if (claims.sub[0] == '\0') {
        return response_bearer_error("invalid_token", "Token has no subject");
    }

    unsigned char user_id[16];
    if (hex_to_bytes(claims.sub, user_id, 16) != 0) {
        return response_bearer_error("invalid_token", "Invalid subject in token");
    }

    /* Look up user profile */
    user_userinfo_t info;
    int found = user_get_userinfo_by_id(db, user_id, &info);
    if (found < 0) {
        return response_json_error(500, "Internal server error");  /* logged */
    }
    if (found != 0) {
        return response_bearer_error("invalid_token", "User not found");
    }

    /* Build JSON response */
    JsonBuf *jb = jsonbuf_new(2048);
    jsonbuf_appendf(jb, "{\"sub\":\"%s\"", claims.sub);

    if (info.username[0] != '\0') {
        jsonbuf_appendf(jb, ",\"preferred_username\":\"");
        jsonbuf_append_escaped(jb, info.username);
        jsonbuf_appendf(jb, "\"");
    }

#ifdef EMAIL_SUPPORT
    if (info.email[0] != '\0') {
        jsonbuf_appendf(jb, ",\"email\":\"");
        jsonbuf_append_escaped(jb, info.email);
        jsonbuf_appendf(jb, "\",\"email_verified\":%s",
            info.email_verified ? "true" : "false");
    }
#endif

    jsonbuf_appendf(jb, ",\"server_time\":%lld}", (long long)time(NULL));

    return jsonbuf_to_response(jb, 200);
}
