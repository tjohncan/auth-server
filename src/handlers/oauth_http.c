/* Define POSIX features before including headers */
#define _POSIX_C_SOURCE 200809L

#include "handlers.h"
#include "handlers/oauth.h"
#include "db/db.h"
#include "db/db_pool.h"
#include "db/queries/oauth.h"
#include "db/queries/client.h"
#include "db/queries/client_document.h"
#include "handlers/client_document.h"
#include "db/queries/resource_server.h"
#include "db/queries/user.h"
#include "db/queries/mfa.h"
#include "crypto/signing_keys.h"
#include "crypto/jwt.h"
#include "crypto/random.h"
#include "crypto/hmac.h"
#include "crypto/sha256.h"
#include "util/template.h"
#include "util/log.h"
#include "util/data.h"
#include "util/str.h"
#include "util/validation.h"
#include <string.h>
#include <strings.h>
#include <stdio.h>
#include <stdlib.h>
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

/* A form-urlencoded parameter, URL-decoded (application/x-www-form-urlencoded): NULL if it
 * isn't there, "" if it was sent without a value.
 * Kept local: only the OAuth endpoints use it. */
static char *form_value(const char *body, const char *key) {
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

/* As form_value, with one sent without a value NULL too, as if it were left out (RFC 6749
 * Section 3.2) */
static char *form_get_param(const char *body, const char *key) {
    char *value = form_value(body, key);
    if (value && !value[0]) {
        free(value);
        return NULL;
    }
    return value;
}

/* What a client that has to authenticate hears when it doesn't, at /token and /revoke */
#define NO_CLIENT_CREDENTIALS "Client authentication required: HTTP Basic, or client_secret in " \
                              "the form, where a secret the client chose also needs client_key_id"

/* Whether the client sent its credentials by HTTP Basic */
static int sent_basic(const HttpRequest *req) {
    const char *auth = http_request_get_header(req, "Authorization");
    return auth && strncasecmp(auth, "Basic ", 6) == 0;
}

/*
 * invalid_client for a client that didn't authenticate at /token or /revoke: 401, with a
 * challenge if it tried by HTTP Basic, as RFC 6749 Section 5.2 requires. Not if it sent
 * the form: a page on this origin may have (the token sandbox does), and there a browser
 * answers the challenge with a sign-in dialog of its own, and sends what's typed into it
 * with every later request to this origin.
 */
static HttpResponse *client_unauthenticated(const HttpRequest *req, const char *description) {
    HttpResponse *resp = response_oauth_error(401, "invalid_client", description);
    if (resp && sent_basic(req)) {
        http_response_set_header(resp, "WWW-Authenticate", "Basic realm=\"auth\"");
    }
    return resp;
}

/* No such client, at /token or /revoke: 400, or 401 if it sent Basic (Section 5.2) */
static HttpResponse *client_not_found(const HttpRequest *req) {
    if (sent_basic(req)) return client_unauthenticated(req, "Client not found");
    return response_oauth_error(400, "invalid_client", "Client not found");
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
                                                int by_url,
                                                const char *code_url,
                                                const char *client_key_id_str,
                                                const char *client_secret,
                                                const char *operation,
                                                oauth_client_info_t *out_client) {
    /* Zero first: out_client is only meaningful when this returns NULL. A caller that
     * ignored the error and read it anyway would otherwise get uninitialized stack. */
    if (out_client) memset(out_client, 0, sizeof(*out_client));

    /* code_url: a URL client's code exchange, whose client the code names unchecked
       (url_client_at_token). The client's document URL comes from the same lookup, and
       must be the URL presented; the exchange then checks the code in full. The lookup
       also says whether the document still lists a redirect URI. A withdrawn registration
       lists none, so its code is refused, even one a sign-in in flight inserted after the
       withdrawal spent the others.

       by_url 0, with agents registered (client_documents_live): an agent's client UUID is
       refused for a grant, setting on or off. An agent exchanges and refreshes by its URL,
       the path that checks its registration still stands; the UUID path checks nothing
       about it. /revoke takes either, since revoking only takes access away. The document
       URL comes from the client lookup the request makes anyway, so a server that never
       registered an agent pays nothing. */
    int uuid_refused = !by_url && strcmp(operation, "revoke") != 0 && client_documents_live();
    oauth_client_info_t client;
    char registered[CLIENT_DOCUMENT_URL_MAX + 1];
    int listed = 0;
    int lookup = code_url || uuid_refused
        ? oauth_client_lookup_with_url(db, client_id, &client, registered, sizeof(registered),
                                       &listed)
        : oauth_client_lookup(db, client_id, &client);
    if (lookup == 0 && code_url && strcmp(registered, code_url) != 0) {
        log_warn("A code presented with a URL client_id that isn't its client's");
        return response_oauth_error(400, "invalid_grant", "Invalid authorization code");
    }
    if (lookup == 0 && code_url && !listed) {
        log_info("A code of a withdrawn registration's");
        return response_oauth_error(400, "invalid_grant", "Invalid authorization code");
    }
    if (lookup == 0 && uuid_refused && registered[0]) {
        log_info("An agent's client UUID at %s: an agent uses its URL", operation);
        return client_not_found(req);
    }
    if (lookup == -2) {
        /* The database failed — do not blame the caller for it. Telling a client with a
         * perfectly good client_id "Client not found" over a transient DB fault would send
         * it off to debug a request that was never wrong. */
        log_error("Database error looking up client during token-endpoint authentication");
        return response_json_error(500, "Internal server error");
    }
    if (lookup != 0) {
        log_info("Unknown client at %s", operation);
        return client_not_found(req);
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
        return client_unauthenticated(req,
            NO_CLIENT_CREDENTIALS);
    }

    unsigned char client_key_id[16];
    if (hex_to_bytes(client_key_id_str, client_key_id, 16) != 0) {
        log_info("Malformed client_key_id at %s", operation);
        return client_unauthenticated(req, "Invalid client_key_id format");
    }

    long long key_pin;
    int authenticated = oauth_client_authenticate(db, client_id, client_key_id, client_secret,
                                                  NULL, &key_pin);
    if (authenticated < 0) {
        return response_json_error(500, "Internal server error");  /* logged */
    }
    if (authenticated != 1) {
        log_warn("Client key refused at %s", operation);
        return client_unauthenticated(req, "Client authentication failed");
    }

    log_key_usage(db, KEY_USAGE_CLIENT, key_pin, operation,
                  http_request_get_client_ip(req),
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
 * The client's credentials in a /token or /revoke request, by whichever method it used
 * (RFC 6749 Section 2.3.1). HTTP Basic is client_secret_basic, each part URL-decoded
 * first. The form's client_id and client_secret are client_secret_post, with
 * client_key_id where the client sends one. A secret of "<32 hex>.<rest>", as generated,
 * names its own key, so neither method needs client_key_id. A client uses one method per
 * request (Section 2.3).
 *
 * Sets what's there, for the caller to free. Returns NULL, or the response to give.
 */
static HttpResponse *client_credentials(const HttpRequest *req, const char *body,
                                        char **out_client_id, char **out_key_id,
                                        char **out_secret) {
    *out_client_id = form_get_param(body, "client_id");
    *out_key_id = form_get_param(body, "client_key_id");
    *out_secret = form_get_param(body, "client_secret");

    const char *auth = http_request_get_header(req, "Authorization");
    if (auth && strncasecmp(auth, "Basic ", 6) == 0) {
        HttpResponse *refused = NULL;
        const char *b64 = auth + 6;
        while (*b64 == ' ') b64++;
        size_t len = strlen(b64);
        char url64[1024];
        unsigned char raw[768];
        int raw_len = -1;
        if (*out_secret) {
            refused = response_oauth_error(400, "invalid_request",
                                           "One client authentication method per request");
        } else if (len > 0 && len < sizeof(url64)) {
            /* Base64 as base64url: the same bits, '+' and '/' spelled '-' and '_' */
            size_t n = 0;
            for (size_t i = 0; i < len && b64[i] != '='; i++) {
                char ch = b64[i];
                url64[n++] = ch == '+' ? '-' : ch == '/' ? '_' : ch;
            }
            url64[n] = '\0';
            raw_len = crypto_base64url_decode(url64, n, raw, sizeof(raw) - 1);
        }
        /* A NUL among the decoded bytes would end the ID or the secret early, so a request
           could name a client by a prefix of what it sent */
        char *colon = raw_len > 0 && !memchr(raw, '\0', (size_t)raw_len)
                    ? memchr(raw, ':', (size_t)raw_len) : NULL;
        if (!refused && colon) {
            raw[raw_len] = '\0';
            *colon = '\0';
            size_t id_size = strlen((char *)raw) + 1, secret_size = strlen(colon + 1) + 1;
            char *id = malloc(id_size), *secret = malloc(secret_size);
            if (id && secret && str_url_decode(id, id_size, (char *)raw) >= 0 &&
                str_url_decode(secret, secret_size, colon + 1) >= 0) {
                if (*out_client_id && strcmp(*out_client_id, id) != 0) {
                    refused = response_oauth_error(400, "invalid_request",
                                                   "client_id differs from the Basic credentials'");
                } else {
                    free(*out_client_id);
                    *out_client_id = id;
                    *out_secret = secret;
                    id = secret = NULL;
                }
            } else {
                refused = client_unauthenticated(req, "Malformed Basic credentials");
            }
            free(id);
            /* By its size: a failed decode can leave it partly written, or not written */
            if (secret) {
                OPENSSL_cleanse(secret, secret_size);
                free(secret);
            }
        } else if (!refused) {
            refused = client_unauthenticated(req, "Malformed Basic credentials");
        }
        OPENSSL_cleanse(raw, sizeof(raw));
        OPENSSL_cleanse(url64, sizeof(url64));
        if (refused) {
            free(*out_client_id);
            free(*out_key_id);
            cleanse_free(*out_secret);
            *out_client_id = *out_key_id = *out_secret = NULL;
            return refused;
        }
    }

    /* A generated secret begins with its key's ID */
    const char *secret = *out_secret;
    if (!*out_key_id && secret && strlen(secret) > 33 && secret[32] == '.' &&
        strspn(secret, "0123456789abcdefABCDEF") == 32) {
        *out_key_id = malloc(33);
        if (*out_key_id) snprintf(*out_key_id, 33, "%.32s", secret);
    }
    return NULL;
}

/*
 * A client_id that is a URL, at /token or /revoke. The credential presented already names
 * the client row, so there's no lookup by URL: the client is the one the code's claims or
 * the token's row names, and the URL must be that client's document's. The setting must
 * be on, except that revoking takes a URL whenever agents are registered: revoking only
 * takes access away. A URL client sends no client authentication (CIMD: one whose auth
 * method is none and sends any is refused with invalid_client).
 *
 * Returns: NULL to go on, or the response to give
 */
static HttpResponse *url_client_refused(const HttpRequest *req, const char *body,
                                        const char *url, int revoking) {
    /* Longer than any registered URL can be: no client */
    int allowed = revoking ? client_documents_live() : g_config->client_id_documents;
    if (!allowed || strlen(url) > CLIENT_DOCUMENT_URL_MAX) {
        return client_not_found(req);
    }
    /* Any client authentication: a secret, a key ID, an Authorization header, or an
       assertion (RFC 7523, as private_key_jwt sends it) */
    char *secret = form_get_param(body, "client_secret");
    char *key_id = form_get_param(body, "client_key_id");
    char *assertion = form_get_param(body, "client_assertion");
    char *assertion_type = form_get_param(body, "client_assertion_type");
    int authenticates = secret || key_id || assertion || assertion_type ||
                        http_request_get_header(req, "Authorization");
    cleanse_free(secret);
    free(key_id);
    cleanse_free(assertion);
    free(assertion_type);
    if (authenticates) {
        log_info("A URL client sent client authentication");
        return client_unauthenticated(req,
                                    "A client identified by its URL sends no client authentication");
    }
    return NULL;
}

/* The URL client a token belongs to, its URL checked: 0 with out_client_id set, 1 if it's
   no document client's token, another URL's, or, for a refresh, a withdrawn registration's
   (logged), -1 if the lookup failed. A refresh token can outlive a withdrawal: a sign-in
   in flight can make one after the withdrawal revoked the rest. */
static int url_client_by_token(db_handle_t *db, const char *token, int refresh_only,
                               const char *url, unsigned char *out_client_id) {
    char hash[SHA256_HEX_LENGTH];
    char registered[CLIENT_DOCUMENT_URL_MAX + 1];
    if (crypto_sha256_hex(token, strlen(token), hash, sizeof(hash)) != 0) {
        log_error("Failed to hash a URL client's token");
        return -1;
    }
    int listed = 0;
    int rc = client_document_by_token(db, hash, refresh_only, out_client_id, registered,
                                      sizeof(registered), &listed);
    if (rc != 0) return rc;
    if (strcmp(registered, url) != 0) {
        log_warn("A token presented with a URL client_id that isn't its client's");
        return 1;
    }
    if (!listed) {
        log_info("A refresh token of a withdrawn registration's");
        return 1;
    }
    return 0;
}

/* At /token: the client a URL client_id stands for, through the grant's credential */
static HttpResponse *url_client_at_token(db_handle_t *db, const HttpRequest *req, const char *body,
                                         const char *grant_type, const char *url,
                                         unsigned char *out_client_id) {
    HttpResponse *refused = url_client_refused(req, body, url, 0);
    if (refused) return refused;

    if (strcmp(grant_type, "authorization_code") == 0) {
        char *code = form_get_param(body, "code");
        if (!code) {
            return response_oauth_error(400, "invalid_request",
                                        "code and redirect_uri required for authorization_code grant");
        }
        /* The client the code names, read without its signature: it only picks the row
           whose document URL authenticate_token_client compares with this one, in the
           client lookup the request makes anyway. The exchange then checks the code in
           full, its signature and that its client is this one, so a forged payload gains
           nothing, and no key or HMAC is spent here. */
        int peeked = jwt_peek_auth_request_client_id(code, out_client_id);
        cleanse_free(code);
        if (peeked != 0) return response_oauth_error(400, "invalid_grant", "Invalid authorization code");
        return NULL;
    }
    if (strcmp(grant_type, "refresh_token") == 0) {
        char *token = form_get_param(body, "refresh_token");
        if (!token) return response_oauth_error(400, "invalid_request", "refresh_token parameter is required");
        int rc = url_client_by_token(db, token, 1, url, out_client_id);
        cleanse_free(token);
        if (rc < 0) return response_json_error(500, "Internal server error");  /* logged */
        return rc == 0 ? NULL : response_oauth_error(400, "invalid_grant", "Invalid refresh token");
    }
    return response_oauth_error(400, "unauthorized_client",
                                "A client identified by its URL uses authorization_code and "
                                "refresh_token only");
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

    /* The client's credentials, by whichever method it used */
    char *client_id_str = NULL, *auth_key_id = NULL, *auth_secret = NULL;
    HttpResponse *cred_err = client_credentials(req, body, &client_id_str, &auth_key_id, &auth_secret);
    if (cred_err) {
        free(grant_type);
        return cred_err;
    }
    if (!client_id_str) {
        free(grant_type);
        free(auth_key_id);
        cleanse_free(auth_secret);
        return response_oauth_error(400, "invalid_request", "client_id parameter is required");
    }

    /* Decode client_id from hex, or find the client a URL stands for, through the grant's
       credential. The prefix decides, so the hex path costs nothing more. */
    unsigned char client_id[16];
    char code_url[CLIENT_DOCUMENT_URL_MAX + 1] = "";
    int by_url = strncmp(client_id_str, "https://", 8) == 0;
    if (by_url) {
        HttpResponse *url_err = url_client_at_token(db, req, body, grant_type, client_id_str, client_id);
        /* A code's URL is compared in the client lookup authenticate_token_client makes */
        if (!url_err && strcmp(grant_type, "authorization_code") == 0) {
            str_copy(code_url, sizeof(code_url), client_id_str);
        }
        free(client_id_str);
        if (url_err) {
            free(grant_type);
            free(auth_key_id);
            cleanse_free(auth_secret);
            return url_err;
        }
    } else if (hex_to_bytes(client_id_str, client_id, sizeof(client_id)) != 0) {
        free(grant_type);
        free(client_id_str);
        free(auth_key_id);
        cleanse_free(auth_secret);
        return response_oauth_error(400, "invalid_request", "Invalid client_id format");
    } else {
        free(client_id_str);
    }

    HttpResponse *resp = NULL;

    if (strcmp(grant_type, "authorization_code") == 0) {
        /* Authorization code grant */
        char *code = form_get_param(body, "code");
        char *redirect_uri = form_get_param(body, "redirect_uri");
        char *code_verifier = form_get_param(body, "code_verifier");
        char *resource = form_get_param(body, "resource");  /* RFC 8707 */
        char *client_key_id_str = auth_key_id;
        char *client_secret = auth_secret;
        auth_key_id = auth_secret = NULL;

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

        /* Authenticate the client before consuming the auth code. The exchange takes the
           client this reads. */
        oauth_client_info_t client;
        HttpResponse *auth_err = authenticate_token_client(db, req, client_id, by_url,
                                                            code_url[0] ? code_url : NULL,
                                                            client_key_id_str, client_secret,
                                                            "authorization_code", &client);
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
        int rc = oauth_exchange_authorization_code(db, &client, code, redirect_uri,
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
        char *client_key_id_str = auth_key_id;
        char *client_secret = auth_secret;
        auth_key_id = auth_secret = NULL;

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

        /* Authenticate the client before rotating the refresh token. The refresh takes
           the client this reads. */
        oauth_client_info_t client;
        HttpResponse *auth_err = authenticate_token_client(db, req, client_id, by_url, NULL,
                                                            client_key_id_str, client_secret,
                                                            "refresh_token", &client);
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
        int rc = oauth_refresh_access_token(db, &client, refresh_token, scope, resource, &token_resp);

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
        char *client_key_id_str = auth_key_id;
        char *client_secret = auth_secret;
        auth_key_id = auth_secret = NULL;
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
            return client_unauthenticated(req,
                                         NO_CLIENT_CREDENTIALS);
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
            return client_unauthenticated(req, "Invalid client_key_id format");
        }
        free(client_key_id_str);

        /* Get source IP and user agent for audit logging */
        const char *source_ip = http_request_get_client_ip(req);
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
            return other ? other : client_unauthenticated(req, "Client authentication failed");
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
        free(auth_key_id);
        cleanse_free(auth_secret);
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
 * public_base_url alone, so oauth_metadata_init builds them once, at start, and
 * every worker shares them.
 */
static char g_issuer_param[3 * PUBLIC_BASE_URL_MAX + 1];
static JsonBuf *g_metadata;

int oauth_metadata_init(void) {
    const char *base = g_config->public_base_url;

    /* 3 bytes for each of public_base_url's, so the encoding can't run out of room */
    if (str_url_encode(g_issuer_param, sizeof(g_issuer_param), base) < 0) {
        log_error("The issuer did not fit its URL-encoding buffer");
        g_issuer_param[0] = '\0';
        return -1;
    }

    /* Only what a standards-following client can use. A confidential client's secret
       works by client_secret_basic and client_secret_post, a generated one naming its own
       key (client_credentials); client_key_id is this server's own addition, which needs
       no name here. Introspection's methods are left out, which means "determined by
       other means": its credentials are a resource server's. */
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
        return -1;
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
        ",\"grant_types_supported\":[\"authorization_code\",\"refresh_token\",\"client_credentials\"]"
        ",\"code_challenge_methods_supported\":[\"S256\"]"
        ",\"token_endpoint_auth_methods_supported\":[\"none\",\"client_secret_basic\",\"client_secret_post\"]"
        ",\"revocation_endpoint_auth_methods_supported\":[\"none\",\"client_secret_basic\",\"client_secret_post\"]"
        ",\"authorization_response_iss_parameter_supported\":true");
    /* MCP clients send their document's URL as client_id only where this is advertised.
       Here a URL signs in only once the operator has registered it; one that isn't gets a
       page saying so (authorize_handler). */
    if (g_config->client_id_documents) {
        jsonbuf_appendf(jb, ",\"client_id_metadata_document_supported\":true");
    }
    jsonbuf_appendf(jb, "}");
    if (jb->error) {
        jsonbuf_free(jb);
        log_error("Failed to build the authorization server metadata");
        return -1;
    }
    jsonbuf_free(g_metadata);
    g_metadata = jb;
    return 0;
}

/* The issuer, URL-encoded for an iss parameter; NULL before oauth_metadata_init */
static const char *issuer_param(void) {
    return g_issuer_param[0] ? g_issuer_param : NULL;
}

/* ============================================================================
 * Authorization Endpoint
 * ========================================================================== */

/* A state comes back whole up to 1023 bytes. RFC 6749 sets no limit, and web frameworks seal
 * data of their own into it, the address to return to included. Percent-encoding takes at
 * most three bytes for one. */
#define STATE_SIZE 1024
#define ENCODED_STATE_SIZE (3 * (STATE_SIZE - 1) + 1)

/* The longest redirect: redirect_uri (511 bytes), a code (JWT_MAX_TOKEN_LENGTH), the state
 * and the issuer, encoded. nginx's proxy_buffer_size must hold it with the other headers. */
#define REDIRECT_SIZE 6144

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
     * encoded_state always holds the encoding of a state the handler took. Any less, and
     * a long state of mostly-reserved characters loses its tail here, and the client
     * reports a CSRF state mismatch for what is really a length problem. Whether the
     * ASSEMBLED location fits is a separate question, and one str_appendf answers
     * explicitly below rather than by truncating. */
    char encoded_error[128];
    char encoded_desc[768];
    char encoded_state[ENCODED_STATE_SIZE];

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
    char location[REDIRECT_SIZE];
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
 * Clients named by their document's URL, and their consent
 * ========================================================================== */

/* A page from templates/, with values the caller has escaped already; NULL (logged) if it
   can't be made, which the caller answers as it may */
static HttpResponse *html_page(int status, const char *name, const char **keys,
                               const char **vals, int n) {
    char *html = template_render_pairs(name, keys, vals, n);
    HttpResponse *resp = html ? http_response_new(status) : NULL;
    if (!resp) {
        free(html);
        log_error("Failed to render %s", name);
        return NULL;
    }
    http_response_set_header(resp, "Content-Type", CONTENT_TYPE_HTML);
    http_response_set_header(resp, "Cache-Control", "no-store");
    http_response_set_body_owned(resp, html, strlen(html));
    return resp;
}

/* text, HTML-escaped into out (an attribute's value too); "" if it doesn't fit */
static const char *escaped(const char *text, char *out, size_t size) {
    if (str_html_escape(out, size, text) == 0) out[0] = '\0';
    return out;
}

/* Where a resource server is, by its address: the host, and the port if it has one, as a
   browser reads them. An address is text its organization chose, so one with no "://" is read
   from its start, a host ends at '\\' as it does at '/', and what stands before an '@' is a
   user's name, which could be another host's. */
static void address_host(const char *address, char *out, size_t size) {
    const char *host = strstr(address, "://");
    host = host ? host + 3 : address;
    const char *end = host + strcspn(host, "/\\?#");
    for (const char *c = host; c < end; c++) {
        if (*c == '@') host = c + 1;
    }
    snprintf(out, size, "%.*s", (int)(end - host), host);
}

/* The scopes a request names, as a consent page lists them: one to a line, each in a box of
   its own, escaped. They're whatever the link says, and any is taken, so run together in the
   page's own voice they could tell the user to press Allow. The parameter's 250 characters
   fit whatever they are. */
#define SCOPE_LIST_SIZE 4608
static const char *scope_list(const char *scope, char *out, size_t size) {
    size_t at = 0;
    for (const char *s = scope ? scope : ""; *(s += strspn(s, " ")); s += strcspn(s, " ")) {
        char one[256], html[1536];
        snprintf(one, sizeof(one), "%.*s", (int)strcspn(s, " "), s);
        str_appendf(out, size, &at, "<li><code>%s</code></li>", escaped(one, html, sizeof(html)));
    }
    return at ? out : "<li>none named</li>";
}

/* The signed-in account as its user knows it: the username, or an address where it has none.
   0, or -1 if the lookup failed (logged). For a consent page alone: one query, or two. */
static int account_name(db_handle_t *db, long long user_account_pin, char *out, size_t size) {
    user_profile_t profile;
    if (user_get_profile(db, user_account_pin, &profile) != 0) return -1;
    str_copy(out, size, profile.username);
    if (out[0]) return 0;
    user_email_t *emails = NULL;
    int count = 0;
    if (user_get_emails(db, user_account_pin, 1, 0, &emails, &count, NULL) != 0) return -1;
    str_copy(out, size, count > 0 ? emails[0].email_address : "an account with no name");
    free(emails);
    return 0;
}

/* The host of an https URL, read plainly: after "https://", up to the first '/', '?' or
   '#', and before a port. Registration refused '@', '%' and '\' in it, so this is the
   host a browser goes to. An IPv6 literal keeps its brackets. */
static void https_host(const char *url, char *out, size_t size) {
    const char *host = url + 8;
    size_t len = strcspn(host, "/?#");
    const char *close = host[0] == '[' ? memchr(host, ']', len) : NULL;
    const char *colon = memchr(close ? close : host, ':', len - (size_t)((close ? close : host) - host));
    if (colon) len = (size_t)(colon - host);
    snprintf(out, size, "%.*s", (int)len, host);
}

/*
 * The consent token a page's Allow or Deny link carries: "<verdict>.<time>.<mac>", the
 * MAC an HMAC-SHA256, under the auth-request key, over the session cookie, the time,
 * the verdict and the raw query the user saw, byte for byte. So it's good for this
 * browser's session, this request and ten minutes only, and nothing is re-encoded before
 * it's checked.
 */
#define CONSENT_TTL_SECONDS 600

static int consent_mac(const char *secret_b64, const char *session_token, long long when,
                       const char *verdict, const char *query, size_t query_len,
                       unsigned char mac[HMAC_SHA256_LENGTH]) {
    unsigned char secret[256];
    int secret_len = crypto_base64url_decode(secret_b64, strlen(secret_b64), secret, sizeof(secret));
    if (secret_len <= 0) {
        OPENSSL_cleanse(secret, sizeof(secret));
        return -1;
    }
    /* "consent" first, so no MAC here can pass for a code's, whose input never holds a
       newline */
    size_t head_size = strlen(session_token) + 64;
    char *data = malloc(head_size + query_len + 1);
    int rc = -1;
    if (data) {
        int n = snprintf(data, head_size, "consent\n%s\n%lld\n%s\n", session_token, when, verdict);
        if (n > 0 && (size_t)n < head_size) {
            memcpy(data + n, query, query_len);
            rc = crypto_hmac_sha256(secret, (size_t)secret_len, (const unsigned char *)data,
                                    (size_t)n + query_len, mac, HMAC_SHA256_LENGTH) == 0 ? 0 : -1;
        }
        OPENSSL_cleanse(data, head_size + query_len);
        free(data);
    }
    OPENSSL_cleanse(secret, sizeof(secret));
    return rc;
}

/* A link's token, under the current key. Returns 0, or -1. */
static int consent_token(const signing_key_t *key, const char *session_token, const char *verdict,
                         const char *query, size_t query_len, char *out, size_t size) {
    long long now = (long long)time(NULL);
    unsigned char mac[HMAC_SHA256_LENGTH];
    char mac_b64[64];
    if (consent_mac(key->current_secret, session_token, now, verdict, query, query_len, mac) != 0 ||
        crypto_base64url_encode(mac, sizeof(mac), mac_b64, sizeof(mac_b64)) == 0) {
        return -1;
    }
    int n = snprintf(out, size, "%s.%lld.%s", verdict, now, mac_b64);
    return n > 0 && (size_t)n < size ? 0 : -1;
}

/*
 * The consent parameter of a raw query: 1 with the value and where it starts (the query
 * before "&consent=" is what its token covers), 0 if there's none, -1 if it isn't the
 * last parameter or comes more than once. http_query_get_param reads the first match,
 * so one before the last would be the one checked, and one after it unsigned.
 */
static int consent_param(const char *query, size_t *out_before, const char **out_value) {
    int seen = 0;
    for (const char *p = query; *p; ) {
        size_t len = strcspn(p, "&");
        if ((len >= 8 && strncmp(p, "consent=", 8) == 0) || (len == 7 && strncmp(p, "consent", 7) == 0)) {
            if (seen++ || p[len] != '\0' || p == query) return -1;
            *out_before = (size_t)(p - query) - 1;
            *out_value = p + (len >= 8 ? 8 : 7);
        }
        p += len;
        if (*p == '&') p++;
    }
    return seen;
}

/*
 * Whether a consent token is good: 1 allowed, -1 declined, 0 refused (malformed, out of
 * date, or another session's or request's), -2 if it couldn't be checked. The auth
 * request key is fetched into *key, only once the token's form checks out; the caller
 * frees it, and hands it to oauth_authorize, so a consent costs one fetch.
 */
static int consent_check(db_handle_t *db, signing_key_t **key, const char *value,
                         const char *session_token, const char *query, size_t query_len) {
    if (!session_token || strlen(value) >= 128) return 0;

    /* "<verdict>.<time>.<mac>", each with one spelling: the verdict allow or deny; the time
       1 to 18 digits with no sign or leading zero, read by hand, so it can't overflow; the
       MAC base64url, checked canonical below */
    const char *dot = strchr(value, '.');
    size_t verdict_len = dot ? (size_t)(dot - value) : 0;
    char verdict[8];
    if (verdict_len == 0 || verdict_len >= sizeof(verdict)) return 0;
    memcpy(verdict, value, verdict_len);
    verdict[verdict_len] = '\0';
    if (strcmp(verdict, "allow") != 0 && strcmp(verdict, "deny") != 0) return 0;
    const char *digits = dot + 1;
    size_t ndigits = strspn(digits, "0123456789");
    if (ndigits == 0 || ndigits > 18 || digits[0] == '0' || digits[ndigits] != '.') return 0;
    long long when = 0;
    for (size_t i = 0; i < ndigits; i++) when = when * 10 + (digits[i] - '0');
    const char *mac_b64 = digits + ndigits + 1;
    size_t mac_len = strlen(mac_b64);
    if (mac_len == 0 || mac_len >= 64 ||
        strspn(mac_b64, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") != mac_len) {
        return 0;
    }

    /* The token's time is never subtracted: now is a current Unix time and when has at
       most 18 digits, so neither side can overflow */
    long long now = (long long)time(NULL);
    if (when > now + 60 || when < now - CONSENT_TTL_SECONDS) return 0;

    /* One spelling only: base64url's last character carries bits a decoder drops, so
       another spelling of the same MAC would decode alike */
    unsigned char given[HMAC_SHA256_LENGTH];
    char canonical[64];
    if (crypto_base64url_decode(mac_b64, strlen(mac_b64), given, sizeof(given)) != (int)sizeof(given) ||
        crypto_base64url_encode(given, sizeof(given), canonical, sizeof(canonical)) == 0 ||
        strcmp(canonical, mac_b64) != 0) {
        return 0;
    }
    if (!*key && signing_key_get_or_rotate(db, SIGNING_KEY_AUTH_REQUEST, key) != 0) {
        log_error("Failed to get the auth request key to check a consent");
        return -2;
    }
    const char *secrets[] = { (*key)->current_secret, (*key)->prior_secret };
    int good = 0;
    for (int i = 0; i < 2 && !good; i++) {
        unsigned char mac[HMAC_SHA256_LENGTH];
        good = secrets[i] && consent_mac(secrets[i], session_token, when, verdict, query, query_len, mac) == 0 &&
               crypto_hmac_compare(mac, given, sizeof(mac));
    }
    if (!good) {
        log_warn("A consent token didn't check out for this session and request");
        return 0;
    }
    return strcmp(verdict, "allow") == 0 ? 1 : -1;
}

/* Whether this request follows a link on a page of this server's, as the browser says in
   its Fetch Metadata: a navigation from this origin, and no prefetch. Sec-Fetch-User, which
   tells a click from a script's navigation, has to say a click where there is one. Safari
   sends none, and nor does any browser on an iPhone or iPad, all built on WebKit (its bug
   247697), so a request without it passes: the only scripts on this origin are this
   server's own, and the consent's token is what ties it to this session and request. */
static int user_clicked(const HttpRequest *req) {
    const char *site = http_request_get_header(req, "Sec-Fetch-Site");
    const char *mode = http_request_get_header(req, "Sec-Fetch-Mode");
    const char *dest = http_request_get_header(req, "Sec-Fetch-Dest");
    const char *user = http_request_get_header(req, "Sec-Fetch-User");
    return site && strcmp(site, "same-origin") == 0 && mode && strcmp(mode, "navigate") == 0 &&
           dest && strcmp(dest, "document") == 0 && (!user || strcmp(user, "?1") == 0) &&
           !http_request_get_header(req, "Sec-Purpose") && !http_request_get_header(req, "Purpose");
}

/* The page a URL client's request gets when it names no registration: never a redirect,
   since nothing vouches for the redirect URI (CIMD: the server SHOULD tell the user). The
   page is on this server's origin and anyone can link to it, so it repeats nothing a link
   chose but the client ID's host, and that only when it's a plain host name: letters,
   digits, dots and hyphens, which can't make a sentence. */
static HttpResponse *unregistered_page(const char *url) {
    char host[256], from[320] = "";
    https_host(url, host, sizeof(host));
    if (host[0] && strspn(host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                                "0123456789.-") == strlen(host)) {
        snprintf(from, sizeof(from), " from <strong>%s</strong>", host);
    }
    const char *keys[] = { "CLIENT_HOST" };
    const char *vals[] = { from };
    HttpResponse *page = html_page(400, "pages/authorize-unregistered.html", keys, vals, 1);
    return page ? page : response_json_error(500, "Internal server error");
}

/* The consent page. For a document client: the client ID's host first, as the operator
   registered it; the resource server's name, which its organization writes, and beside it
   the host of its address, which the request had to match; the document's own name for the
   app, labeled as such; where the code goes, and a warning when that's a program on this
   computer, which nothing can identify; and the scopes. For a public client named by its ID
   whose loopback redirect URI matched only on another port (no signin): its display name,
   that warning, and the scopes. Both name the account that's signed in, whose session may be
   days old, or the last person's on a shared computer. Allow and Deny are links back to this request, each with its token.
   NULL (logged) if the server failed: the redirect URI is trusted by now, so the caller
   answers there with server_error, which an agent waiting on it hears. */
static HttpResponse *consent_page(db_handle_t *db, const char *client_url,
                                  const client_document_signin_t *signin, const char *resource,
                                  const char *app_name, long long user_account_pin,
                                  const char *redirect_uri, const char *scope,
                                  const char *session_token, const char *query) {
    char account[256], account_html[1536], scopes[SCOPE_LIST_SIZE];
    if (account_name(db, user_account_pin, account, sizeof(account)) != 0) {
        log_error("Failed to read the account's name for a consent page");
        return NULL;
    }
    signing_key_t *key = NULL;
    if (signing_key_get_or_rotate(db, SIGNING_KEY_AUTH_REQUEST, &key) != 0) {
        log_error("Failed to get the auth request key for a consent page");
        return NULL;
    }
    size_t query_len = strlen(query);
    char allow[160], deny[160];
    int tokens = consent_token(key, session_token, "allow", query, query_len, allow, sizeof(allow)) |
                 consent_token(key, session_token, "deny", query, query_len, deny, sizeof(deny));
    signing_key_free(key);
    if (tokens != 0) {
        log_error("Failed to make a consent page's tokens");
        return NULL;
    }

    char *allow_href = NULL, *deny_href = NULL;
    size_t href_size = query_len + sizeof(allow) + 32;
    allow_href = malloc(href_size);
    deny_href = malloc(href_size);
    char *allow_html = malloc(href_size * 6), *deny_html = malloc(href_size * 6);
    HttpResponse *resp = NULL;
    if (!allow_href || !deny_href || !allow_html || !deny_html) {
        log_error("Failed to allocate a consent page's links");
        goto done;
    }
    snprintf(allow_href, href_size, "/authorize?%s&consent=%s", query, allow);
    snprintf(deny_href, href_size, "/authorize?%s&consent=%s", query, deny);

    if (!signin) {
        char app_html[6144];
        escaped(app_name ? app_name : "", app_html, sizeof(app_html));
        const char *app_keys[] = { "CLIENT_NAME", "ACCOUNT", "SCOPES", "ALLOW_HREF", "DENY_HREF" };
        const char *app_vals[] = { app_html, escaped(account, account_html, sizeof(account_html)),
                                   scope_list(scope, scopes, sizeof(scopes)),
                                   escaped(allow_href, allow_html, href_size * 6),
                                   escaped(deny_href, deny_html, href_size * 6) };
        if (!allow_html[0] || !deny_html[0]) {
            log_error("A consent page's links didn't fit");
            goto done;
        }
        resp = html_page(200, "pages/authorize-consent-app.html", app_keys, app_vals, 5);
        goto done;
    }

    char host[256], host_html[1024], name_html[1536], resource_html[1536];
    char at[256], at_html[1536], where_html[3200], redirect_host[256], redirect_html[2048];
    https_host(client_url, host, sizeof(host));
    escaped(host, host_html, sizeof(host_html));
    escaped(signin->client_name, name_html, sizeof(name_html));
    address_host(resource, at, sizeof(at));
    snprintf(where_html, sizeof(where_html), "<strong>%s</strong> (<code>%s</code>)",
             escaped(signin->resource_name, resource_html, sizeof(resource_html)),
             escaped(at, at_html, sizeof(at_html)));
    int elsewhere = 0;
    if (strncmp(redirect_uri, "https://", 8) == 0) {
        https_host(redirect_uri, redirect_host, sizeof(redirect_host));
        elsewhere = !host_is_this_computer(redirect_host);
    }
    if (elsewhere) {
        char where[1024];
        snprintf(redirect_html, sizeof(redirect_html), "The sign-in finishes at <strong>%s</strong>.",
                 escaped(redirect_host, where, sizeof(where)));
    } else {
        /* Loopback over http or https, or a reverse-domain scheme: an app on this device,
           any app */
        snprintf(redirect_html, sizeof(redirect_html),
                 "The sign-in finishes in <strong>a program on this computer</strong>. Nothing can "
                 "prove which program that is: allow only if you just started signing in with "
                 "%s yourself.", host_html);
    }

    const char *keys[] = { "CLIENT_HOST", "CLIENT_NAME", "RESOURCE", "ACCOUNT", "SCOPES",
                           "REDIRECT", "ALLOW_HREF", "DENY_HREF" };
    const char *vals[] = { host_html, name_html, where_html,
                           escaped(account, account_html, sizeof(account_html)),
                           scope_list(scope, scopes, sizeof(scopes)), redirect_html,
                           escaped(allow_href, allow_html, href_size * 6),
                           escaped(deny_href, deny_html, href_size * 6) };
    if (!allow_html[0] || !deny_html[0]) {
        log_error("A consent page's links didn't fit");
        goto done;
    }
    resp = html_page(200, "pages/authorize-consent.html", keys, vals, 8);

done:
    free(allow_href);
    free(deny_href);
    free(allow_html);
    free(deny_html);
    return resp;
}

/* ============================================================================
 * Authorization Endpoint
 * ========================================================================== */

/*
 * A query parameter, decoded into out. Returns 1, or 0 if it isn't there, or -1 if it's
 * longer than out holds: the only way a decode fails here, since the router refuses a
 * query that doesn't decode to text. out is "" unless it returns 1. One sent without a
 * value is as if it were left out (RFC 6749 Section 3.1).
 */
static int query_param(const char *query, const char *name, char *out, size_t size) {
    char *encoded = http_query_get_param(query, name);
    out[0] = '\0';
    if (!encoded || !encoded[0]) {
        free(encoded);
        return 0;
    }
    int fits = str_url_decode(out, size, encoded) >= 0;
    free(encoded);
    if (!fits) out[0] = '\0';
    return fits ? 1 : -1;
}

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
 * Response (error, once redirect_uri is trusted and the user signed in):
 *   302 Found
 *   Location: <redirect_uri>?error=<code>&error_description=<text>&state=<state>&iss=<issuer>
 *
 * Response (error, before that, or a request too long to come back to after signing in):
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

    /* client_id is hex, or an https URL of at most 255 bytes (CIMD). Without it and a
       redirect_uri registered for it there's nowhere to send the user back to, so what's
       wrong with either is answered here, never by a redirect (RFC 6749 Section 4.1.2.1) */
    char client_id_str[256];
    char redirect_uri[512];
    int client_given = query_param(query_string, "client_id", client_id_str, sizeof(client_id_str));
    int uri_given = query_param(query_string, "redirect_uri", redirect_uri, sizeof(redirect_uri));
    if (client_given == 0 || uri_given == 0) {
        return response_json_error(400, "client_id and redirect_uri required");
    }
    if (client_given < 0 || uri_given < 0) {
        return response_json_error(400, "Invalid client_id or redirect_uri");
    }

    /* What's wrong with the rest is the app's to hear, which may be a program waiting on a
       port, so it's kept until oauth_authorize says the user may be sent there. A
       code_challenge or method too long is left out: neither is S256's, whose refusal is
       oauth_authorize's own. */
    const char *error = NULL, *wrong = NULL;
    char response_type[64];
    char state[STATE_SIZE];
    char scope[256];
    char scope_err[256];
    char code_challenge[128];
    char code_challenge_method[16];

    int scope_given = query_param(query_string, "scope", scope, sizeof(scope));
    if (scope_given < 0) {
        error = "invalid_scope";
        wrong = "Scope cannot exceed 250 characters";
    } else if (scope_given && validate_scope(scope, scope_err, sizeof(scope_err)) != 0) {
        error = "invalid_scope";
        wrong = scope_err;
    }
    if (query_param(query_string, "state", state, sizeof(state)) < 0) {
        error = "invalid_request";
        wrong = "state cannot exceed 1023 bytes";
    }
    int type_given = query_param(query_string, "response_type", response_type, sizeof(response_type));
    if (type_given == 0) {
        error = "invalid_request";
        wrong = "response_type is required";
    } else if (strcmp(response_type, "code") != 0) {
        error = "unsupported_response_type";
        wrong = "Only response_type=code is supported";
    }
    query_param(query_string, "code_challenge", code_challenge, sizeof(code_challenge));
    query_param(query_string, "code_challenge_method", code_challenge_method,
                sizeof(code_challenge_method));

    /* Parse client_id (before we trust redirect_uri): a UUID, or, with client_id_documents
       on, the URL of an MCP agent's document, which names a client the operator registered
       for the resource server the request names. Hex IDs can't start "https://", so the
       prefix decides, and the hex path costs nothing more. */
    unsigned char client_id[16];
    int url_client = strncmp(client_id_str, "https://", 8) == 0;
    client_document_signin_t signin;
    memset(&signin, 0, sizeof(signin));
    long long document_pin = 0;
    char resource[2048];
    if (url_client) {
        if (!g_config->client_id_documents) {
            return response_json_error(400, "Invalid client_id or redirect_uri");
        }
        if (query_param(query_string, "resource", resource, sizeof(resource)) != 1) {
            return response_json_error(400, "A client_id that is a URL needs resource: the address "
                                            "of the server it signs in to");
        }
        int found = client_document_resolve(db, client_id_str, resource, &signin);
        if (found == 1) {
            log_info("A URL client the operator hasn't registered for this resource");
            return unregistered_page(client_id_str);
        }
        if (found != 0) return response_json_error(500, "Internal server error");  /* logged */
        memcpy(client_id, signin.client_id, 16);
        document_pin = signin.document_pin;
    } else if (hex_to_bytes(client_id_str, client_id, 16) != 0) {
        return response_json_error(400, "Invalid client_id format");
    }

    /* Parse session cookie */
    const char *cookie_header = http_request_get_header(req, "Cookie");
    char *session_token = NULL;
    if (cookie_header) {
        session_token = http_cookie_get_value(cookie_header, SESSION_COOKIE_NAME);
    }

    /* Consent comes back as this request again, with consent= last, whatever the client:
       a document client's, or a public client's on a loopback port it didn't register.
       Its token covers the query before it, which is also what a sign-in returns to: a
       consent made before a sign-in it interrupted is asked again after. A request with
       no consent parameter goes on as before. */
    int consent = 0;
    size_t query_len = strlen(query_string);
    signing_key_t *auth_key = NULL;  /* a consent check's, reused by oauth_authorize */
    {
        size_t before = 0;
        const char *value = NULL;
        int has = consent_param(query_string, &before, &value);
        if (has < 0) {
            cleanse_free(session_token);
            return response_json_error(400, "consent must be the last parameter, and come once");
        }
        if (has > 0) {
            if (!user_clicked(req)) {
                cleanse_free(session_token);
                return response_json_error(400, "Consent needs a click in a current browser");
            }
            consent = consent_check(db, &auth_key, value, session_token, query_string, before);
            if (consent == -2) {
                cleanse_free(session_token);
                return response_json_error(500, "Internal server error");  /* logged */
            }
            if (consent == 0) {
                signing_key_free(auth_key);
                cleanse_free(session_token);
                return response_json_error(400, "This consent link is out of date or isn't this "
                                                "browser's: start signing in again");
            }
            query_len = before;
        }
    }

    /* Call business logic (this validates redirect_uri is registered) */
    oauth_authorize_response_t auth_response;
    int rc = oauth_authorize(db, client_id,
                             redirect_uri[0] ? redirect_uri : NULL,
                             scope[0] ? scope : NULL,
                             code_challenge[0] ? code_challenge : NULL,
                             code_challenge_method[0] ? code_challenge_method : NULL,
                             state[0] ? state : NULL,
                             wrong,
                             session_token,
                             document_pin, consent, auth_key,
                             &auth_response);
    signing_key_free(auth_key);

    /* After this point, redirect_uri is validated - use OAuth2 error redirects */

    if (rc == -8) {
        /* The user hasn't answered yet */
        HttpResponse *page = consent_page(db, client_id_str, url_client ? &signin : NULL,
                                          url_client ? resource : NULL,
                                          auth_response.client_name,
                                          auth_response.user_account_pin, redirect_uri, scope,
                                          session_token, query_string);
        cleanse_free(session_token);
        return page ? page : authorize_error_redirect(redirect_uri, "server_error",
                                                      SERVER_ERROR_DESCRIPTION,
                                                      state[0] ? state : NULL);
    }
    cleanse_free(session_token);

    if (rc == -9) {
        return authorize_error_redirect(redirect_uri, "access_denied", "The user declined",
                                        state[0] ? state : NULL);
    }

    /* Where a sign-in returns to: this request, without a consent it carried, encoded for
       the login page's return parameter. A request too long to return to is refused, never
       cut short, and too long is either its own length or its encoded one: encoding the
       query again triples each '%', '&' and '=', so a request that fits the first can
       still overflow the second. It's refused here, not at redirect_uri, where a query
       padded on purpose would send anyone without their having signed in. */
    char current_url[2048], encoded_url[4096];
    if (rc == -2 || rc == -3) {
        int n = snprintf(current_url, sizeof(current_url), "%s?%.*s", req->path,
                         (int)query_len, query_string);
        if (n < 0 || (size_t)n >= sizeof(current_url) ||
            str_url_encode(encoded_url, sizeof(encoded_url), current_url) < 0) {
            return response_json_error(400, "The request is too long to sign in with");
        }
    }

    if (rc == -2) {
        /* Not authenticated - redirect to login page */
        char login_location[4112];  /* encoded_url + "/login?return=" prefix */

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
            char login_location[4128];  /* encoded_url + "/login?mfa_step=1&return=" prefix */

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
         * (RFC 6749 Section 4.1.2.1: must not redirect to unverified URI). A URL client's
         * user came by a browser link, so it gets the page an unregistered one does: its
         * document doesn't list the redirect URI, or lists none since the operator
         * withdrew it. */
        if (url_client) return unregistered_page(client_id_str);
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

    if (rc == -10) {
        return authorize_error_redirect(redirect_uri, "unauthorized_client",
                                        "This client can't use this grant type",
                                        state[0] ? state : NULL);
    }

    if (rc != 0) {
        /* The request's fault: what was found here, or its PKCE parameters */
        return authorize_error_redirect(redirect_uri, error ? error : "invalid_request",
                                        wrong ? wrong : "Invalid authorization request",
                                        state[0] ? state : NULL);
    }

    /* Build redirect URI with code and state (URL-encoded).
     *
     * str_url_encode() terminates its buffer even when it returns -1, so dropping that
     * return does not read garbage — it hands the client a *truncated* authorization
     * code, which /token can never redeem. Fail loudly here instead. */
    char encoded_code[2048];
    char encoded_state[ENCODED_STATE_SIZE];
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
    char location[REDIRECT_SIZE];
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

    /* Update thread-local cache. Bounded by the destination rather than by offset, a sum of
     * what the appends returned: str_copy clamps to the destination and always terminates,
     * so the bound holds no matter what the two buffer sizes become. */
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
 * built once from public_base_url, at start (oauth_metadata_init). MCP clients find it
 * from the issuer and refuse to go on without code_challenge_methods_supported.
 *
 * Response:
 *   200 OK
 *   Cache-Control: max-age=3600, public
 *   {"issuer":"https://auth.example.com","authorization_endpoint":"...", ...}
 */
HttpResponse *authorization_server_metadata_handler(const HttpRequest *req) {
    (void)req;

    if (!g_metadata) {
        log_error("The authorization server metadata wasn't built at start");
        return response_json_error(500, "Internal server error");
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
    char *client_id_str = NULL, *client_key_id_str = NULL, *client_secret = NULL;
    HttpResponse *cred_err = client_credentials(req, body, &client_id_str, &client_key_id_str,
                                                &client_secret);
    if (cred_err) return cred_err;
    char *token = form_value(body, "token");  /* an empty one is a token nobody has */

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

    /* Parse client_id UUID, or find the client a URL stands for through the token: a
       token that isn't that URL's client's is answered as any token that isn't the
       client's, with 200 and nothing revoked (RFC 7009 Section 2.2) */
    unsigned char client_id[16];
    int by_url = strncmp(client_id_str, "https://", 8) == 0;
    if (by_url) {
        HttpResponse *url_err = url_client_refused(req, body, client_id_str, 1);
        int rc = url_err ? 0 : url_client_by_token(db, token, 0, client_id_str, client_id);
        free(client_id_str);
        if (url_err || rc != 0) {
            cleanse_free(token);
            free(client_key_id_str);
            cleanse_free(client_secret);
            free(token_type_hint);
            if (url_err) return url_err;
            return rc < 0 ? response_json_error(503, "Service unavailable") : response_json_ok("{}");
        }
    } else if (hex_to_bytes(client_id_str, client_id, 16) != 0) {
        cleanse_free(token);
        free(client_id_str);
        free(client_key_id_str);
        cleanse_free(client_secret);
        free(token_type_hint);
        return response_oauth_error(400, "invalid_request", "Invalid client_id format");
    } else {
        free(client_id_str);
    }

    /* Authenticate: enforced for confidential clients, waved through for public ones.
     *
     * A public client_id is not a secret, so this endpoint is effectively open — but
     * that grants an attacker nothing. Revocation requires the exact token string, the
     * query is scoped to the named client, and tokens are 256-bit CSPRNG output. An
     * attacker who could supply a valid token could simply use it; destroying it would
     * be self-harm. Guessing is infeasible. The residual concern is that this is an
     * unauthenticated write path, which the edge rate-limits (see deployment/nginx/). */
    oauth_client_info_t client;
    HttpResponse *auth_err = authenticate_token_client(db, req, client_id, by_url, NULL,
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
 *
 * Response (the resource server's own credentials don't authenticate):
 *   401 {"error": "invalid_client", ...}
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

    /* Parse required parameters. An empty token is one that isn't active: a resource server
       passes on what it was sent, and an error would be about its own request. */
    char *token = form_value(body, "token");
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
        /* RFC 7662 section 2.3: a protected resource whose credentials are invalid
           gets a 401, shaped as RFC 6749 section 5.2's. "active": false would hide
           nothing, since the same credentials get a 401 at the /api/rs endpoints,
           and would make a resource server with a broken key turn away every user,
           with nothing pointing at the key. */
        return response_oauth_error(401, "invalid_client", "Resource server authentication failed");
    }

    log_key_usage(db, KEY_USAGE_RESOURCE_SERVER, rs_key_pin, "introspect",
                  http_request_get_client_ip(req),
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
    /* The scheme has no case (RFC 9110 Section 11.1) */
    if (!auth_header || strncasecmp(auth_header, "Bearer ", 7) != 0) {
        return response_bearer_error(NULL, "Bearer token required");
    }
    const char *token = auth_header + 7;
    if (*token == '\0') {
        return response_bearer_error(NULL, "Bearer token required");
    }

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection for userinfo");
        return response_json_error(500, "Internal server error");
    }

    /* One lookup says whether the token is live, as at /introspect, and whose it is. Its
     * signature isn't checked, because there's nothing left for that to say: the row is
     * found by the SHA-256 of the whole token, signature included, and only issuing one
     * makes a row. A token that's found is one this server signed, unchanged, and any other
     * isn't found. The signature is for resource servers, which have no row to look at.
     *
     * Distinguish "token is dead" from "we could not tell": a transient database
     * error must not answer 401, or a well-behaved client would discard a
     * perfectly good token and force the user to log in again over a DB hiccup. */
    user_userinfo_t info;
    int live = oauth_access_token_user(db, token, &info);
    if (live < 0) {
        return response_json_error(500, "Internal server error");  /* logged */
    }
    if (live == 0) {
        return response_bearer_error("invalid_token", "Invalid or expired token");
    }
    static const unsigned char no_user[16] = {0};
    if (memcmp(info.user_id, no_user, 16) == 0) {
        return response_bearer_error("invalid_token", "Token has no user");
    }

    /* Build JSON response */
    char sub[33];
    bytes_to_hex(info.user_id, 16, sub, sizeof(sub));
    JsonBuf *jb = jsonbuf_new(2048);
    jsonbuf_appendf(jb, "{\"sub\":\"%s\"", sub);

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
