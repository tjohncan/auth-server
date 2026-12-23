/* Define POSIX features before including headers */
#define _POSIX_C_SOURCE 200809L

#include "handlers.h"
#include "handlers/oauth.h"
#include "db/queries/oauth.h"
#include "db/queries/client.h"
#include "db/queries/client_document.h"
#include "db/db_sql.h"
#include "crypto/random.h"
#include "crypto/hmac.h"
#include "crypto/signing_keys.h"
#include "crypto/jwt.h"
#include "util/log.h"
#include "util/str.h"
#include "util/data.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>

/* Cleanse and free a heap-allocated sensitive string */
static void cleanse_free(char *s) {
    if (s) {
        OPENSSL_cleanse(s, strlen(s));
        free(s);
    }
}

/* Token sizes (before base64url encoding) */
#define ACCESS_TOKEN_BYTES 32   /* 256 bits */
#define REFRESH_TOKEN_BYTES 32  /* 256 bits */

/* Authorization code TTL (per OAuth2 spec: short-lived, 60-90 seconds) */
#define AUTHORIZATION_CODE_TTL_SECONDS 60

void oauth_token_response_free(oauth_token_response_t *resp) {
    if (!resp) return;
    cleanse_free(resp->access_token);
    cleanse_free(resp->refresh_token);
    free(resp->scope);
    memset(resp, 0, sizeof(*resp));
}

/*
 * Validate PKCE code verifier against code challenge (S256 only)
 *
 * Per RFC 7636: code_challenge = BASE64URL(SHA256(ASCII(code_verifier)))
 *
 * Returns: 1 if valid, 0 if invalid
 */
static int validate_pkce(const char *code_verifier,
                          const char *code_challenge,
                          const char *code_challenge_method) {
    if (!code_verifier || !code_challenge || !code_challenge_method) {
        return 0;
    }

    if (strcmp(code_challenge_method, "S256") != 0) {
        log_error("Unsupported PKCE method: %s (only S256 is accepted)", code_challenge_method);
        return 0;
    }

    /* RFC 7636 4.1: 43 to 128 unreserved characters, which is what makes the challenge
       hard to invert. The challenge travels in the front channel, so a client sending a
       short or guessable verifier is refused here, as /authorize refuses a challenge that
       isn't S256's, rather than left open without knowing it. */
    size_t verifier_len = strlen(code_verifier);
    if (verifier_len < 43 || verifier_len > 128 ||
        strspn(code_verifier, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                              "0123456789-._~") != verifier_len) {
        log_info("PKCE code_verifier isn't 43 to 128 unreserved characters (RFC 7636)");
        return 0;
    }

    /* S256: BASE64URL(SHA256(code_verifier)) must match code_challenge */

    /* Compute SHA256 hash of code_verifier */
    unsigned char hash[32];  /* SHA256 produces 32 bytes */
    unsigned int hash_len = 0;

    if (EVP_Digest(code_verifier, strlen(code_verifier),
                   hash, &hash_len, EVP_sha256(), NULL) != 1) {
        log_error("SHA256 hash failed for PKCE S256");
        return 0;
    }

    if (hash_len != 32) {
        log_error("Unexpected SHA256 hash length: %u", hash_len);
        return 0;
    }

    /* Base64url encode the hash */
    char encoded_hash[64];  /* 32 bytes -> 43 chars + null */
    size_t encoded_len = crypto_base64url_encode(hash, hash_len,
                                                  encoded_hash, sizeof(encoded_hash));

    if (encoded_len == 0) {
        log_error("Base64url encoding failed for PKCE S256");
        return 0;
    }

    /* Constant-time compare (not critical here; consistent with other crypto checks) */
    size_t challenge_len = strlen(code_challenge);
    if (encoded_len != challenge_len) return 0;
    return CRYPTO_memcmp(encoded_hash, code_challenge, encoded_len) == 0 ? 1 : 0;
}

/*
 * Validate that requested scopes are a subset of allowed scopes
 *
 * OAuth2 scopes are space-delimited (e.g., "read write").
 * Used for scope downscoping in refresh token flow (RFC 6749 Section 6).
 *
 * Returns: 0 if valid subset, -1 if any requested scope not in allowed
 */
static int validate_scope_subset(const char *requested, const char *allowed) {
    if (!requested || !allowed) return -1;

    /* Empty requested scope means "use all original scopes" */
    if (requested[0] == '\0') return 0;

    /* Split both into arrays */
    int requested_count = 0, allowed_count = 0;
    char **requested_scopes = str_split(requested, ' ', &requested_count);
    char **allowed_scopes = str_split(allowed, ' ', &allowed_count);

    if (!requested_scopes || !allowed_scopes) {
        if (requested_scopes) {
            for (int i = 0; i < requested_count; i++) free(requested_scopes[i]);
            free(requested_scopes);
        }
        if (allowed_scopes) {
            for (int i = 0; i < allowed_count; i++) free(allowed_scopes[i]);
            free(allowed_scopes);
        }
        return -1;
    }

    /* Check each requested scope exists in allowed */
    int result = 0;
    for (int i = 0; i < requested_count; i++) {
        int found = 0;
        for (int j = 0; j < allowed_count; j++) {
            if (strcmp(requested_scopes[i], allowed_scopes[j]) == 0) {
                found = 1;
                break;
            }
        }
        if (!found) {
            log_info("Requested scope '%s' not in allowed scopes '%s'",
                     requested_scopes[i], allowed);
            result = -1;
            break;
        }
    }

    /* Cleanup */
    for (int i = 0; i < requested_count; i++) free(requested_scopes[i]);
    free(requested_scopes);
    for (int i = 0; i < allowed_count; i++) free(allowed_scopes[i]);
    free(allowed_scopes);

    return result;
}

void oauth_authorize_response_free(oauth_authorize_response_t *resp) {
    if (!resp) return;
    cleanse_free(resp->code);
    free(resp->state);
    memset(resp, 0, sizeof(*resp));
}

int oauth_authorize(db_handle_t *db,
                    const unsigned char *client_id,
                    const char *redirect_uri,
                    const char *scope,
                    const char *code_challenge,
                    const char *code_challenge_method,
                    const char *state,
                    const char *session_token,
                    long long document_pin,
                    int consent,
                    const signing_key_t *auth_key,
                    oauth_authorize_response_t *out_response) {
    if (!db || !client_id || !out_response) {
        log_error("Invalid arguments to oauth_authorize");
        return -6;
    }

    memset(out_response, 0, sizeof(*out_response));

    /* Step 1: Look up client */
    oauth_client_info_t client;
    int lookup = oauth_client_lookup(db, client_id, &client);
    if (lookup == -2) return -6;  /* logged */
    if (lookup != 0) {
        log_info("Client not found or inactive");
        return -4;  /* Pre-trust: do NOT redirect to unverified URI */
    }

    /* Step 2: Validate redirect_uri is registered for client (an empty one never is),
       a loopback one on any port. A document client's are its document's, and it has
       none in client_redirect_uri, so its UUID can't sign in without its consent. */
    int uri_valid = !redirect_uri ? 0
        : document_pin > 0 ? client_document_redirect_uri_allowed(db, document_pin, redirect_uri)
        : oauth_redirect_uri_allowed(db, client.pin, redirect_uri);
    if (uri_valid < 0) return -6;  /* logged */
    if (uri_valid != 1 && uri_valid != 2) {
        log_info("Redirect URI not registered for client");
        return -4;  /* Pre-trust: do NOT redirect to unverified URI */
    }

    /* Who asks the user (step 8b): a document client, every time; and a public client
       whose loopback redirect URI reaches a port it didn't register: another port, or
       port 80 for a URI registered without one. Any program on the computer can listen
       on that port and redeem the code with its own PKCE, so the user says whether this
       sign-in is theirs (RFC 8252 Section 8.6). A port registered exactly is asked
       nothing, and a confidential client's code needs its secret. */
    int ask_user = document_pin > 0 ||
                   (uri_valid == 2 && strcmp(client.client_type, "public") == 0);

    /* Step 3: Validate session */
    if (!session_token) {
        log_info("Session token required");
        return -2;  /* Not authenticated */
    }

    oauth_session_info_t session;
    int session_rc = oauth_session_get_by_token(db, session_token, &session);
    if (session_rc < 0) return -7;  /* logged */
    if (session_rc != 0) {
        log_info("Session not found or expired");
        return -2;  /* Not authenticated */
    }

    /* Step 4: Check authentication complete */
    if (!session.authentication_complete) {
        log_info("Session authentication not complete");
        return -2;  /* Not authenticated */
    }

    /* Step 5: Check MFA */
    if ((client.require_mfa || session.user_requires_mfa) && !session.mfa_completed) {
        log_info("MFA required but not completed");
        out_response->user_account_pin = session.user_account_pin;
        return -3;  /* MFA required */
    }

    /* Step 6: Check maximum session duration for this client (-1, stored as NULL,
     * is no limit) */
    if (client.maximum_session_seconds >= 0) {
        time_t session_age = time(NULL) - session.started_at;
        if (session_age > client.maximum_session_seconds) {
            log_info("Session too old for client %s: age=%ld, max=%d",
                     client.code_name, (long)session_age, client.maximum_session_seconds);
            return -2;  /* Not authenticated — forces re-login */
        }
    }

    /* Step 7: Verify user is linked to this client (skipped for universal clients) */
    if (!client.is_universal) {
        int link_rc = oauth_client_user_check(db, client.pin, session.user_account_pin);
        if (link_rc < 0) {
            log_error("Failed to check client_user link");
            return -7;
        }
        if (link_rc == 0) {
            char denied_client_id_hex[33], denied_user_id_hex[33];
            bytes_to_hex(client.id, sizeof(client.id),
                         denied_client_id_hex, sizeof(denied_client_id_hex));
            bytes_to_hex(session.user_account_id, sizeof(session.user_account_id),
                         denied_user_id_hex, sizeof(denied_user_id_hex));
            log_info("User not linked to client: client_id=%s, user_id=%s",
                     denied_client_id_hex, denied_user_id_hex);
            return -5;  /* Access denied */
        }
    }

    /* Step 8: Validate PKCE (OAuth 2.1 — required for all authorization_code clients) */
    if (!code_challenge || code_challenge[0] == '\0') {
        log_info("PKCE code_challenge required");
        return -1;
    }
    if (!code_challenge_method || code_challenge_method[0] == '\0') {
        log_info("PKCE code_challenge_method required");
        return -1;
    }
    if (strcmp(code_challenge_method, "S256") != 0) {
        log_info("Only S256 PKCE method is supported, got: %s", code_challenge_method);
        return -1;
    }
    /* An S256 challenge is a SHA-256 in base64url: 43 of A-Z a-z 0-9 - _ (RFC 7636
       4.2). Any other can never be met, so it's refused here, not stored with a code
       no verifier redeems (or, ill-formed text, refused by PostgreSQL as it's stored) */
    if (strlen(code_challenge) != 43 ||
        strspn(code_challenge, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                               "0123456789-_") != 43) {
        log_info("PKCE code_challenge isn't an S256 challenge (43 base64url characters)");
        return -1;
    }

    /* Step 8b: Ask the user first (see step 2). For a document client, the operator
       vouched for the URL; either way, the user says whether this sign-in is theirs. The
       handler renders the page, and checks the answer it links back with. A client named
       by its ID is named on the page by its display name. */
    if (ask_user && consent == 0) {
        if (document_pin == 0 &&
            oauth_client_display_name(db, client.pin, out_response->client_name,
                                      sizeof(out_response->client_name)) != 0) {
            log_error("Failed to read the client's name for the consent page");
            return -7;
        }
        return -8;
    }
    if (ask_user && consent < 0) {
        log_info("The user declined the sign-in");
        return -9;
    }

    /* Step 9: Get signing key for auth request JWTs: the caller's, when its consent check
       fetched it already (not freed here), else fetched here */
    signing_key_t *owned_key = NULL;
    const signing_key_t *auth_signing_key = auth_key;
    if (!auth_signing_key) {
        if (signing_key_get_or_rotate(db, SIGNING_KEY_AUTH_REQUEST, &owned_key) != 0) {
            log_error("Failed to get auth request signing key");
            return -7;
        }
        auth_signing_key = owned_key;
    }

    /* Step 10: Build JWT claims */
    auth_request_claims_t claims = {0};
    memcpy(claims.client_id, client_id, 16);
    memcpy(claims.user_account_id, session.user_account_id, 16);

    str_copy(claims.redirect_uri, sizeof(claims.redirect_uri), redirect_uri);
    if (scope) {
        str_copy(claims.scope, sizeof(claims.scope), scope);
    }

    if (code_challenge) {
        str_copy(claims.code_challenge, sizeof(claims.code_challenge), code_challenge);
    }
    if (code_challenge_method) {
        str_copy(claims.code_challenge_method, sizeof(claims.code_challenge_method), code_challenge_method);
    }

    claims.iat = time(NULL);
    claims.exp = claims.iat + AUTHORIZATION_CODE_TTL_SECONDS;

    /* Generate random nonce (16 bytes = 32 hex chars) */
    unsigned char nonce_bytes[16];
    if (crypto_random_bytes(nonce_bytes, sizeof(nonce_bytes)) != 0) {
        signing_key_free(owned_key);
        log_error("Failed to generate nonce");
        return -7;
    }

    /* Convert nonce to hex string */
    for (size_t i = 0; i < sizeof(nonce_bytes) && i * 2 < sizeof(claims.nonce) - 1; i++) {
        snprintf(claims.nonce + i * 2, sizeof(claims.nonce) - i * 2, "%02x", nonce_bytes[i]);
    }

    /* Step 11: Decode base64url secret to raw bytes */
    unsigned char secret_bytes[256];
    int secret_len = crypto_base64url_decode(
        auth_signing_key->current_secret,
        strlen(auth_signing_key->current_secret),
        secret_bytes,
        sizeof(secret_bytes)
    );

    if (secret_len <= 0) {
        OPENSSL_cleanse(secret_bytes, sizeof(secret_bytes));
        signing_key_free(owned_key);
        log_error("Failed to decode signing secret");
        return -7;
    }

    signing_key_free(owned_key);

    /* Step 12: Encode JWT authorization code */
    char *code_jwt = malloc(JWT_MAX_TOKEN_LENGTH);
    if (!code_jwt) {
        OPENSSL_cleanse(secret_bytes, sizeof(secret_bytes));
        log_error("Failed to allocate memory for JWT");
        return -7;
    }

    if (jwt_encode_auth_request(&claims,
                                 secret_bytes,
                                 secret_len,
                                 code_jwt, JWT_MAX_TOKEN_LENGTH) != 0) {
        OPENSSL_cleanse(secret_bytes, sizeof(secret_bytes));
        OPENSSL_cleanse(code_jwt, JWT_MAX_TOKEN_LENGTH); free(code_jwt);
        log_error("Failed to encode authorization code JWT");
        return -7;
    }

    /* Secret no longer needed */
    OPENSSL_cleanse(secret_bytes, sizeof(secret_bytes));

    /* Step 13: Create DB record (for replay detection) */
    unsigned char auth_code_id[16];
    if (oauth_auth_code_create(db, client.pin, client.id,
                                session.user_account_pin, session.user_account_id,
                                code_jwt,
                                code_challenge ? code_challenge : "",
                                code_challenge_method ? code_challenge_method : "",
                                AUTHORIZATION_CODE_TTL_SECONDS,
                                auth_code_id) != 0) {
        OPENSSL_cleanse(code_jwt, JWT_MAX_TOKEN_LENGTH); free(code_jwt);
        log_error("Failed to create authorization code record");
        return -7;
    }

    /* Step 14: Prepare response */
    out_response->code = code_jwt;

    if (state) {
        out_response->state = str_dup(state);
        if (!out_response->state) {
            OPENSSL_cleanse(code_jwt, JWT_MAX_TOKEN_LENGTH); free(code_jwt);
            out_response->code = NULL;
            log_error("Failed to duplicate state");
            return -7;
        }
    }

    char client_id_hex[33];
    char user_id_hex[33];
    bytes_to_hex(client.id, sizeof(client.id), client_id_hex, sizeof(client_id_hex));
    bytes_to_hex(session.user_account_id, sizeof(session.user_account_id), user_id_hex, sizeof(user_id_hex));
    log_info("Authorization code created for client_id=%s, user_id=%s",
             client_id_hex, user_id_hex);

    return 0;
}

/*
 * Sign and store the access token a grant ends in, and put it in the response.
 *
 * The grant passes in what it decided: the user the token acts for (NULL and 0
 * for client_credentials, whose subject is the client, RFC 9068 Section 2.2),
 * the code or refresh token it descends from (so a replay of that revokes it),
 * and its scope. What must be the same for every grant is settled here: the
 * issuer, and the lifetime. That is the client's TTL capped by
 * max_access_token_ttl_seconds, applied at issuance rather than only when a
 * client is saved, so a client saved while the cap was higher is covered too.
 * The JWT's exp, the row's expiry and expires_in are all that one number.
 *
 * Fills out_response's access_token, expires_in and token_type. The caller keeps
 * the signing key and the transaction.
 *
 * Returns: 0, or -2: every failure here is the server's
 */
static int issue_access_token(db_handle_t *db, const signing_key_t *signing_key,
                              const oauth_client_info_t *client,
                              long long resource_server_pin,
                              const unsigned char *resource_server_id,
                              const unsigned char *user_account_id,
                              long long user_account_pin,
                              const unsigned char *authorization_code_id,
                              const unsigned char *refresh_token_id,
                              const char *scope,
                              oauth_token_response_t *out_response) {
    int ttl = client->access_token_ttl_seconds;
    int cap = g_config->max_access_token_ttl_seconds;
    if (cap > 0 && ttl > cap) ttl = cap;

    /* Claims carry UUIDs, not internal PINs */
    char sub_hex[33], aud_hex[33], client_id_hex[33];
    bytes_to_hex(user_account_id ? user_account_id : client->id, 16, sub_hex, sizeof(sub_hex));
    bytes_to_hex(resource_server_id, 16, aud_hex, sizeof(aud_hex));
    bytes_to_hex(client->id, 16, client_id_hex, sizeof(client_id_hex));

    jwt_claims_t claims = {0};
    str_copy(claims.iss, sizeof(claims.iss), g_config->public_base_url);
    str_copy(claims.sub, sizeof(claims.sub), sub_hex);
    str_copy(claims.aud, sizeof(claims.aud), aud_hex);
    str_copy(claims.client_id, sizeof(claims.client_id), client_id_hex);
    str_copy(claims.scope, sizeof(claims.scope), scope);
    claims.iat = time(NULL);
    claims.exp = claims.iat + ttl;

    char *access_token = malloc(JWT_MAX_TOKEN_LENGTH);
    if (!access_token) {
        log_error("Failed to allocate access token");
        return -2;
    }

    const char *active_private = signing_key_active_private(signing_key);
    char kid[SIGNING_KEY_KID_MAX];
    if (signing_key_active_kid(signing_key, active_private, kid, sizeof(kid)) != 0 ||
        jwt_encode_es256(&claims, active_private, kid,
                         access_token, JWT_MAX_TOKEN_LENGTH) != 0) {
        OPENSSL_cleanse(access_token, JWT_MAX_TOKEN_LENGTH); free(access_token);
        log_error("Failed to generate ES256 JWT access token");
        return -2;
    }

    unsigned char access_token_id[16];
    if (oauth_token_create_access(db, resource_server_pin, client->pin, user_account_pin,
                                   authorization_code_id, refresh_token_id,
                                   access_token, scope, ttl, access_token_id) != 0) {
        OPENSSL_cleanse(access_token, JWT_MAX_TOKEN_LENGTH); free(access_token);
        log_error("Failed to create access token");
        return -2;
    }

    out_response->access_token = access_token;
    out_response->expires_in = ttl;
    out_response->token_type = "Bearer";
    return 0;
}

int oauth_exchange_authorization_code(db_handle_t *db,
                                       const oauth_client_info_t *client_row,
                                       const char *code,
                                       const char *redirect_uri,
                                       const char *code_verifier,
                                       const char *resource,
                                       oauth_token_response_t *out_response) {
    if (!db || !client_row || !code || !redirect_uri || !out_response) {
        log_error("Invalid arguments to oauth_exchange_authorization_code");
        return -2;
    }

    memset(out_response, 0, sizeof(*out_response));

    /* Step 1: The client, as the caller's authentication read it: active, in an active
       organization. Reading it again would be the same row, one more query. */
    oauth_client_info_t client = *client_row;

    /* Step 1b: Validate grant type */
    if (strcmp(client.grant_type, "authorization_code") != 0) {
        log_info("Client not configured for authorization_code grant");
        return -5;
    }

    /* Step 2: Decode and verify authorization code JWT (stateless) */
    signing_key_t *auth_signing_key = NULL;
    if (signing_key_get_or_rotate(db, SIGNING_KEY_AUTH_REQUEST, &auth_signing_key) != 0) {
        log_error("Failed to get auth request signing key");
        return -2;
    }

    auth_request_claims_t auth_claims;
    if (jwt_decode_auth_request(code,
                                 auth_signing_key->current_secret,
                                 auth_signing_key->prior_secret,
                                 &auth_claims) != 0) {
        signing_key_free(auth_signing_key);
        log_info("Failed to decode or verify authorization code JWT");
        return -1;
    }

    signing_key_free(auth_signing_key);

    /* Step 3: Validate client_id matches */
    if (memcmp(auth_claims.client_id, client.id, 16) != 0) {
        log_warn("Client ID mismatch in authorization code");
        return -1;
    }

    /* Step 4: Validate redirect_uri matches */
    if (strcmp(redirect_uri, auth_claims.redirect_uri) != 0) {
        log_info("Redirect URI mismatch");
        return -1;
    }

    /* Step 5: Validate PKCE (required for all authorization_code clients) */
    if (auth_claims.code_challenge[0] == '\0') {
        /* The code's signature checked out, so the server made it this way */
        log_error("PKCE code_challenge missing from authorization code");
        return -2;
    }
    if (!code_verifier) {
        log_info("PKCE code_verifier required but not provided");
        return -1;
    }
    if (!validate_pkce(code_verifier, auth_claims.code_challenge,
                       auth_claims.code_challenge_method)) {
        log_warn("PKCE validation failed");
        return -1;
    }

    /* Step 6: Look up user_account_pin from user_account_id (UUID) for DB operations */
    long long user_account_pin = 0;
    const char *user_lookup_sql =
        "SELECT pin FROM " TBL_USER_ACCOUNT " "
        "WHERE id = " P"1 AND is_active = " BOOL_TRUE " "
        "LIMIT 1";

    db_stmt_t *user_stmt = NULL;
    if (db_prepare(db, &user_stmt, user_lookup_sql) != 0) {
        log_error("Failed to prepare user lookup statement");
        return -2;
    }

    db_bind_blob(user_stmt, 1, auth_claims.user_account_id, 16);

    int user_rc = db_step(user_stmt);
    if (user_rc == DB_ROW) {
        user_account_pin = db_column_int64(user_stmt, 0);
        db_finalize(user_stmt);
    } else {
        db_finalize(user_stmt);
        if (user_rc != DB_DONE) {
            log_error("Failed to look up the code's user account");
            return -2;
        }
        log_info("User account not found or inactive");
        return -1;
    }

    /* Step 7: Get signing key for access token (before transaction) */
    signing_key_t *signing_key = NULL;
    if (signing_key_get_or_rotate(db, SIGNING_KEY_ACCESS_TOKEN, &signing_key) != 0) {
        log_error("Failed to get access token signing key");
        return -2;
    }

    /* Begin transaction for token creation */
    if (db_execute_trusted(db, BEGIN_WRITE) != 0) {
        signing_key_free(signing_key);
        log_error("Failed to begin transaction");
        return -2;
    }

    /* Step 8: Consume authorization code from DB (atomic, replay detection) */
    /* The DB record was created at /authorize time with is_exchanged=FALSE */
    /* This atomically updates to is_exchanged=TRUE and returns the record data */
    oauth_auth_code_data_t db_code_data;
    int consume_rc = oauth_auth_code_consume(db, code, &db_code_data);

    if (consume_rc == 1) {
        /* Replay attack detected - code already exchanged */
        signing_key_free(signing_key);
        db_execute_trusted(db, "ROLLBACK");

        /* Revoke all tokens derived from this authorization code */
        int refresh_revoked = 0, access_revoked = 0;
        if (oauth_revoke_token_chain(db, db_code_data.id, 1,
                                      &refresh_revoked, &access_revoked) == 0) {
            log_warn("Authorization code replay: revoked %d refresh, %d access tokens",
                     refresh_revoked, access_revoked);
        } else {
            /* Answered as a fault, not a refusal: a client told its code is no good
               drops it, and nothing would try the revocation again while the tokens
               live. Told to try again, it brings the replay back, to be caught here */
            log_error("Failed to revoke token chain after authorization code replay");
            return -2;
        }

        return 1;
    }

    if (consume_rc != 0) {
        signing_key_free(signing_key);
        db_execute_trusted(db, "ROLLBACK");
        if (consume_rc == 2) {
            log_info("Authorization code not found or expired");
            return -1;
        }
        log_error("Failed to consume authorization code from DB");
        return -2;
    }

    /* Step 9: Validate JWT claims match DB record (integrity check) */
    if (db_code_data.client_pin != client.pin) {
        signing_key_free(signing_key);
        db_execute_trusted(db, "ROLLBACK");
        log_error("Client PIN mismatch between JWT and DB record");
        return -2;
    }

    if (db_code_data.user_account_pin != user_account_pin) {
        signing_key_free(signing_key);
        db_execute_trusted(db, "ROLLBACK");
        log_error("User account PIN mismatch between JWT and DB record");
        return -2;
    }

    /* Step 9b: Verify user is still linked to this client (skipped for universal
     * clients). /authorize checked when it issued the code, but an unlink in the
     * code's lifetime revokes what the pair holds, and a grant made after it
     * mustn't follow; refresh checks the same at every use. */
    if (!client.is_universal) {
        int link_rc = oauth_client_user_check(db, client.pin, user_account_pin);
        if (link_rc < 0) {
            signing_key_free(signing_key);
            db_execute_trusted(db, "ROLLBACK");
            log_error("Failed to check client_user link");
            return -2;
        }
        if (link_rc == 0) {
            signing_key_free(signing_key);
            db_execute_trusted(db, "ROLLBACK");
            log_info("User not linked to client: client=%s, user_pin=%lld",
                     client.code_name, user_account_pin);
            return -1;
        }
    }

    /* Use JWT claims for token creation (cryptographically verified) */

    /* Step 10: Resolve resource server (RFC 8707) */
    long long resource_server_pin;
    unsigned char resource_server_id[16];
    int resolved = oauth_resolve_resource_server(db, client.pin, resource,
                                                 &resource_server_pin, resource_server_id);
    if (resolved != 0) {
        signing_key_free(signing_key);
        db_execute_trusted(db, "ROLLBACK");
        if (resolved < 0) return -2;  /* logged */
        log_info("Failed to resolve resource server");
        return -3;
    }

    /* Step 11: Issue the access token, descended from the code */
    int issue_rc = issue_access_token(db, signing_key, &client,
                                      resource_server_pin, resource_server_id,
                                      auth_claims.user_account_id, user_account_pin,
                                      db_code_data.id, NULL,
                                      auth_claims.scope, out_response);
    signing_key_free(signing_key);
    if (issue_rc != 0) {
        db_execute_trusted(db, "ROLLBACK");
        return -2;
    }

    /* Step 12: Create refresh token (if configured) */
    char *refresh_token = NULL;
    if (client.issue_refresh_tokens) {
        size_t refresh_token_size = crypto_token_encoded_size(REFRESH_TOKEN_BYTES);
        refresh_token = malloc(refresh_token_size);
        if (!refresh_token) {
            oauth_token_response_free(out_response);
            db_execute_trusted(db, "ROLLBACK");
            log_error("Failed to allocate refresh token");
            return -2;
        }

        if (crypto_random_token(refresh_token, refresh_token_size, REFRESH_TOKEN_BYTES) <= 0) {
            oauth_token_response_free(out_response);
            cleanse_free(refresh_token);
            db_execute_trusted(db, "ROLLBACK");
            log_error("Failed to generate refresh token");
            return -2;
        }

        unsigned char refresh_token_id[16];
        if (oauth_token_create_refresh(db, client.pin, db_code_data.user_account_pin,
                                        db_code_data.id, refresh_token, auth_claims.scope,
                                        client.refresh_token_ttl_seconds,
                                        refresh_token_id) != 0) {
            oauth_token_response_free(out_response);
            cleanse_free(refresh_token);
            db_execute_trusted(db, "ROLLBACK");
            log_error("Failed to create refresh token");
            return -2;
        }
    }

    /* Commit transaction */
    if (db_execute_trusted(db, "COMMIT") != 0) {
        oauth_token_response_free(out_response);
        cleanse_free(refresh_token);
        db_execute_trusted(db, "ROLLBACK");
        log_error("Failed to commit transaction");
        return -2;
    }

    /* Build the rest of the response */
    out_response->refresh_token = refresh_token;  /* May be NULL */

    if (auth_claims.scope[0] != '\0') {
        out_response->scope = str_dup(auth_claims.scope);
    } else {
        out_response->scope = NULL;
    }

    char client_id_hex[33], user_id_hex[33];
    bytes_to_hex(client.id, 16, client_id_hex, sizeof(client_id_hex));
    bytes_to_hex(auth_claims.user_account_id, 16, user_id_hex, sizeof(user_id_hex));
    log_info("Exchanged authorization code for client_id=%s, user_id=%s",
             client_id_hex, user_id_hex);
    return 0;
}

int oauth_refresh_access_token(db_handle_t *db,
                                const oauth_client_info_t *client_row,
                                const char *refresh_token,
                                const char *scope,
                                const char *resource,
                                oauth_token_response_t *out_response) {
    if (!db || !client_row || !refresh_token || !out_response) {
        log_error("Invalid arguments to oauth_refresh_access_token");
        return -2;
    }

    memset(out_response, 0, sizeof(*out_response));

    /* Step 1: The client, as the caller's authentication read it (see
       oauth_exchange_authorization_code) */
    oauth_client_info_t client = *client_row;

    /* Check client issues refresh tokens */
    if (!client.issue_refresh_tokens) {
        log_info("Client not configured to issue refresh tokens");
        return -1;
    }

    /* Step 2: Get signing key for access token (before transaction) */
    signing_key_t *signing_key = NULL;
    if (signing_key_get_or_rotate(db, SIGNING_KEY_ACCESS_TOKEN, &signing_key) != 0) {
        log_error("Failed to get access token signing key");
        return -2;
    }

    /* Step 3: Begin transaction */
    if (db_execute_trusted(db, BEGIN_WRITE) != 0) {
        signing_key_free(signing_key);
        log_error("Failed to begin transaction");
        return -2;
    }

    /* Step 4: Generate new refresh token */
    size_t new_refresh_token_size = crypto_token_encoded_size(REFRESH_TOKEN_BYTES);
    char *new_refresh_token = malloc(new_refresh_token_size);
    if (!new_refresh_token) {
        signing_key_free(signing_key);
        db_execute_trusted(db, "ROLLBACK");
        log_error("Failed to allocate new refresh token");
        return -2;
    }

    if (crypto_random_token(new_refresh_token, new_refresh_token_size, REFRESH_TOKEN_BYTES) <= 0) {
        cleanse_free(new_refresh_token);
        signing_key_free(signing_key);
        db_execute_trusted(db, "ROLLBACK");
        log_error("Failed to generate new refresh token");
        return -2;
    }

    /* Step 5: Rotate refresh token (atomic) */
    oauth_refresh_token_data_t token_data;
    unsigned char new_refresh_token_id[16];
    int rotate_rc = oauth_token_rotate_refresh(db, refresh_token, new_refresh_token,
                                                client.refresh_token_ttl_seconds,
                                                &token_data, new_refresh_token_id);

    if (rotate_rc == 1) {
        cleanse_free(new_refresh_token);
        signing_key_free(signing_key);
        db_execute_trusted(db, "ROLLBACK");

        /* Another client's exchanged token is refused as at Step 6, and its grant
           left alone: only the client it was issued to can replay it. Otherwise a
           rotated token from a confidential client's logs or backups, sent under any
           public client's ID with no secret, would end that client's grant. */
        if (token_data.client_pin != client.pin) {
            log_warn("Client PIN mismatch in an exchanged refresh token");
            return -1;
        }

        /* Replay attack detected: revoke all tokens in the rotation chain */
        int refresh_revoked = 0, access_revoked = 0;
        if (oauth_revoke_token_chain(db, token_data.origin_id, 0,
                                      &refresh_revoked, &access_revoked) == 0) {
            log_warn("Refresh token replay: revoked %d refresh, %d access tokens",
                     refresh_revoked, access_revoked);
        } else {
            /* Answered as a fault, as for a code (oauth_exchange_authorization_code) */
            log_error("Failed to revoke token chain after refresh token replay");
            return -2;
        }

        return 1;
    }

    if (rotate_rc != 0) {
        cleanse_free(new_refresh_token);
        signing_key_free(signing_key);
        db_execute_trusted(db, "ROLLBACK");
        if (rotate_rc == 2) {
            /* Not found, expired, or revoked */
            log_info("Failed to rotate refresh token");
            return -1;
        }
        return -2;  /* logged */
    }

    /* Step 6: Validate client matches */
    if (token_data.client_pin != client.pin) {
        cleanse_free(new_refresh_token);
        signing_key_free(signing_key);
        db_execute_trusted(db, "ROLLBACK");
        log_warn("Client PIN mismatch in refresh token");
        return -1;
    }

    /* Step 6b: Verify user is linked to this client (skipped for universal clients) */
    if (!client.is_universal) {
        int link_rc = oauth_client_user_check(db, client.pin, token_data.user_account_pin);
        if (link_rc < 0) {
            cleanse_free(new_refresh_token);
            signing_key_free(signing_key);
            db_execute_trusted(db, "ROLLBACK");
            log_error("Failed to check client_user link");
            return -2;
        }
        if (link_rc == 0) {
            cleanse_free(new_refresh_token);
            signing_key_free(signing_key);
            db_execute_trusted(db, "ROLLBACK");
            log_info("User not linked to client: client=%s, user_pin=%lld",
                     client.code_name, token_data.user_account_pin);
            return -1;
        }
    }

    /* Step 7: Validate scope (if requested, must be subset of original) */
    const char *final_scope = token_data.scopes;
    if (scope && scope[0] != '\0') {
        if (validate_scope_subset(scope, token_data.scopes) != 0) {
            cleanse_free(new_refresh_token);
            signing_key_free(signing_key);
            db_execute_trusted(db, "ROLLBACK");
            log_info("Requested scope exceeds original grant");
            return -4;
        }
        final_scope = scope;  /* Use downscoped request */
        log_debug("Downscoped from '%s' to '%s'", token_data.scopes, scope);
    }

    /* Step 8: Resolve resource server (RFC 8707) */
    long long resource_server_pin;
    unsigned char resource_server_id[16];
    int resolved = oauth_resolve_resource_server(db, client.pin, resource,
                                                 &resource_server_pin, resource_server_id);
    if (resolved != 0) {
        cleanse_free(new_refresh_token);
        signing_key_free(signing_key);
        db_execute_trusted(db, "ROLLBACK");
        if (resolved < 0) return -2;  /* logged */
        log_info("Failed to resolve resource server");
        return -3;
    }

    /* Step 8b: Look up user UUID and verify still active */
    unsigned char user_account_id[16];
    const char *user_lookup_sql =
        "SELECT id FROM " TBL_USER_ACCOUNT " "
        "WHERE pin = " P"1 AND is_active = " BOOL_TRUE " "
        "LIMIT 1";

    db_stmt_t *user_stmt = NULL;
    if (db_prepare(db, &user_stmt, user_lookup_sql) != 0) {
        cleanse_free(new_refresh_token);
        signing_key_free(signing_key);
        db_execute_trusted(db, "ROLLBACK");
        log_error("Failed to prepare user lookup statement");
        return -2;
    }

    db_bind_int64(user_stmt, 1, token_data.user_account_pin);

    int user_rc = db_step(user_stmt);
    if (user_rc == DB_ROW) {
        const unsigned char *id_blob = db_column_blob(user_stmt, 0);
        int id_blob_len = db_column_bytes(user_stmt, 0);
        if (id_blob_len != 16) {
            log_error("Invalid user account ID length: %d", id_blob_len);
            db_finalize(user_stmt);
            cleanse_free(new_refresh_token);
            signing_key_free(signing_key);
            db_execute_trusted(db, "ROLLBACK");
            return -2;
        }
        memcpy(user_account_id, id_blob, 16);
        db_finalize(user_stmt);
    } else {
        db_finalize(user_stmt);
        cleanse_free(new_refresh_token);
        signing_key_free(signing_key);
        db_execute_trusted(db, "ROLLBACK");
        if (user_rc != DB_DONE) {
            log_error("Failed to look up the refresh token's user account");
            return -2;
        }
        log_info("User account not found or inactive");
        return -1;
    }

    /* Step 9: Issue the access token, descended from the new refresh token */
    int issue_rc = issue_access_token(db, signing_key, &client,
                                      resource_server_pin, resource_server_id,
                                      user_account_id, token_data.user_account_pin,
                                      NULL, new_refresh_token_id,
                                      final_scope, out_response);
    signing_key_free(signing_key);
    if (issue_rc != 0) {
        cleanse_free(new_refresh_token);
        db_execute_trusted(db, "ROLLBACK");
        return -2;
    }

    /* Commit transaction */
    if (db_execute_trusted(db, "COMMIT") != 0) {
        oauth_token_response_free(out_response);
        cleanse_free(new_refresh_token);
        db_execute_trusted(db, "ROLLBACK");
        log_error("Failed to commit transaction");
        return -2;
    }

    /* Build the rest of the response */
    out_response->refresh_token = new_refresh_token;

    if (final_scope && final_scope[0] != '\0') {
        out_response->scope = str_dup(final_scope);
    } else {
        out_response->scope = NULL;
    }

    char client_id_hex[33];
    bytes_to_hex(client.id, 16, client_id_hex, sizeof(client_id_hex));
    log_info("Refreshed access token for client_id=%s, generation=%d",
             client_id_hex, token_data.generation + 1);
    return 0;
}

int oauth_client_credentials(db_handle_t *db,
                              const unsigned char *client_id,
                              const unsigned char *client_key_id,
                              const char *client_secret,
                              const char *scope,
                              const char *resource,
                              const char *source_ip,
                              const char *user_agent,
                              oauth_token_response_t *out_response) {
    if (!db || !client_id || !client_key_id || !client_secret || !out_response) {
        log_error("Invalid arguments to oauth_client_credentials");
        return -2;
    }

    memset(out_response, 0, sizeof(*out_response));

    /* Step 1: Authenticate client */
    long long client_pin;
    long long key_pin = 0;
    int auth_result = oauth_client_authenticate(db, client_id, client_key_id,
                                                 client_secret, &client_pin, &key_pin);

    if (auth_result != 1) {
        if (auth_result < 0) return -2;  /* logged */
        log_warn("Client authentication failed");
        return -1;
    }

    log_key_usage(db, KEY_USAGE_CLIENT, key_pin, "client_credentials",
                  source_ip, user_agent);

    /* Step 2: Look up client to validate grant type */
    oauth_client_info_t client;
    if (oauth_client_lookup(db, client_id, &client) != 0) {
        log_error("Client not found after successful authentication");
        return -2;
    }

    /* Validate grant type is client_credentials */
    if (strcmp(client.grant_type, "client_credentials") != 0) {
        log_info("Client not configured for client_credentials grant");
        return -5;
    }

    /* Validate client type is confidential */
    if (strcmp(client.client_type, "confidential") != 0) {
        log_info("Client credentials grant requires confidential client");
        return -5;
    }

    /* Step 3: Resolve resource server */
    long long resource_server_pin;
    unsigned char resource_server_id[16];
    int resolved = oauth_resolve_resource_server(db, client.pin, resource,
                                                 &resource_server_pin, resource_server_id);
    if (resolved != 0) {
        if (resolved < 0) return -2;  /* logged */
        log_info("Failed to resolve resource server");
        return -3;
    }

    /* Step 4: Get signing key for access token JWT */
    signing_key_t *signing_key = NULL;
    if (signing_key_get_or_rotate(db, SIGNING_KEY_ACCESS_TOKEN, &signing_key) != 0) {
        log_error("Failed to get access token signing key");
        return -2;
    }

    /* Step 5: Issue the access token. No user, so its subject is the client
     * (RFC 9068 Section 2.2), and no code or refresh token it descends from. */
    int issue_rc = issue_access_token(db, signing_key, &client,
                                      resource_server_pin, resource_server_id,
                                      NULL, 0,
                                      NULL, NULL,
                                      scope ? scope : "", out_response);
    signing_key_free(signing_key);
    if (issue_rc != 0) {
        return -2;
    }

    /* Step 6: Build the rest of the response */
    if (scope && scope[0] != '\0') {
        out_response->scope = str_dup(scope);
    } else {
        out_response->scope = NULL;
    }

    /* Client credentials grant does not issue refresh tokens */
    out_response->refresh_token = NULL;

    char client_id_hex[33];
    bytes_to_hex(client.id, 16, client_id_hex, sizeof(client_id_hex));
    log_info("Issued access token for client_credentials grant: client_id=%s", client_id_hex);
    return 0;
}

/* ============================================================================
 * Handler wrappers for authentication, revocation, and introspection
 * ========================================================================== */

int oauth_handler_resource_server_authenticate(db_handle_t *db,
                                                const unsigned char *resource_server_id,
                                                const unsigned char *resource_server_key_id,
                                                const char *secret,
                                                long long *out_pin,
                                                long long *out_key_pin) {
    if (!db || !resource_server_id || !resource_server_key_id || !secret || !out_pin) {
        log_error("Invalid arguments to oauth_handler_resource_server_authenticate");
        return -1;
    }

    return oauth_resource_server_authenticate(db, resource_server_id, resource_server_key_id,
                                               secret, out_pin, out_key_pin);
}

int oauth_handler_revoke_token(db_handle_t *db,
                                const char *token,
                                const char *token_type_hint,
                                long long client_pin) {
    if (!db || !token) {
        log_error("Invalid arguments to oauth_handler_revoke_token");
        return -1;
    }

    /* Call query layer */
    return oauth_revoke_token(db, token, token_type_hint, client_pin);
}

int oauth_handler_introspect_token(db_handle_t *db,
                                    const char *token,
                                    const char *token_type_hint,
                                    long long resource_server_pin,
                                    int *out_active,
                                    char **out_scope,
                                    unsigned char *out_client_id,
                                    unsigned char *out_user_id,
                                    unsigned char *out_resource_server_id,
                                    long long *out_expires_at,
                                    long long *out_issued_at) {
    if (!db || !token || !out_active) {
        log_error("Invalid arguments to oauth_handler_introspect_token");
        return -1;
    }

    /* Call query layer */
    return oauth_introspect_token(db, token, token_type_hint, resource_server_pin,
                                   out_active, out_scope, out_client_id,
                                   out_user_id, out_resource_server_id,
                                   out_expires_at, out_issued_at);
}
