#include "db/queries/oauth.h"
#include "db/db_sql.h"
#include "crypto/random.h"
#include "crypto/sha256.h"
#include "crypto/password.h"
#include "crypto/encrypt.h"
#include "db/queries/secret.h"
#include "util/log.h"
#include "util/data.h"
#include "util/str.h"
#include "util/validation.h"
#include <openssl/crypto.h>
#include <string.h>
#include <stdio.h>

/* A signing key's stamp (signing_key_read_stamp) */
#define KEY_STAMP(table) \
    "(SELECT current_generated_at FROM " table " WHERE singleton = " BOOL_TRUE "), " \
    "(SELECT prior_generated_at FROM " table " WHERE singleton = " BOOL_TRUE ")"

/* What an oauth_client_info_t holds, for read_client; first in its SELECT */
#define CLIENT_LOOKUP_COLUMNS \
    "SELECT C.id, C.pin, C.organization_pin, C.code_name, C.client_type, C.grant_type, " \
    "C.require_mfa, C.access_token_ttl_seconds, C.issue_refresh_tokens, " \
    "C.refresh_token_ttl_seconds, C.maximum_session_seconds, C.secret_rotation_seconds, " \
    "C.is_universal, " KEY_STAMP(TBL_AUTH_REQUEST_SIGNING) ", " KEY_STAMP(TBL_ACCESS_TOKEN_SIGNING)
#define CLIENT_LOOKUP_COLUMN_COUNT 17
#define CLIENT_LOOKUP_WHERE \
    "WHERE C.id = " P"1 " \
    "AND C.is_active = " BOOL_TRUE " " \
    "AND O.is_active = " BOOL_TRUE " " \
    "LIMIT 1"

/* The client a row of CLIENT_LOOKUP_COLUMNS holds: 0, or -1 (logged) */
static int read_client(db_stmt_t *stmt, oauth_client_info_t *out_client) {
    const unsigned char *id_blob = db_column_blob(stmt, 0);
    int blob_len = db_column_bytes(stmt, 0);
    if (blob_len != 16) {
        log_error("Invalid client ID length: %d", blob_len);
        return -1;
    }
    memcpy(out_client->id, id_blob, 16);

    out_client->pin = db_column_int64(stmt, 1);
    out_client->organization_pin = db_column_int64(stmt, 2);

    const char *code_name = (const char *)db_column_text(stmt, 3);
    const char *client_type = (const char *)db_column_text(stmt, 4);
    const char *grant_type = (const char *)db_column_text(stmt, 5);
    if (!code_name || !client_type || !grant_type) {
        log_error("NULL fields in client record");
        return -1;
    }
    str_copy(out_client->code_name, sizeof(out_client->code_name), code_name);
    str_copy(out_client->client_type, sizeof(out_client->client_type), client_type);
    str_copy(out_client->grant_type, sizeof(out_client->grant_type), grant_type);

    out_client->require_mfa = db_column_int(stmt, 6);
    out_client->access_token_ttl_seconds = db_column_int(stmt, 7);
    out_client->issue_refresh_tokens = db_column_int(stmt, 8);

    /* NULL is no limit */
    int *limits[] = { &out_client->refresh_token_ttl_seconds, &out_client->maximum_session_seconds,
                      &out_client->secret_rotation_seconds };
    for (int i = 0; i < 3; i++) {
        *limits[i] = db_column_type(stmt, 9 + i) == DB_NULL ? -1 : db_column_int(stmt, 9 + i);
    }

    out_client->is_universal = db_column_int(stmt, 12);
    signing_key_read_stamp(stmt, 13, &out_client->key_stamps[SIGNING_KEY_AUTH_REQUEST]);
    signing_key_read_stamp(stmt, 15, &out_client->key_stamps[SIGNING_KEY_ACCESS_TOKEN]);
    return 0;
}

/* oauth_client_lookup, and with out_url its document's URL from the same row ("" for a
   client with no document), so a URL client's lookup is one query, as a hex client's is.
   out_listed then says whether the document still lists a redirect URI; a client with no
   document skips that probe. The hex path's query is unchanged. */
static int client_lookup(db_handle_t *db, const unsigned char *client_id,
                         oauth_client_info_t *out_client, char *out_url, size_t url_size,
                         int *out_listed) {
    if (!db || !client_id || !out_client) {
        log_error("Invalid arguments to oauth_client_lookup");
        return -2;
    }

    const char *sql = out_url
        ? CLIENT_LOOKUP_COLUMNS ", D.url, "
          "CASE WHEN D.pin IS NULL THEN 0 "
          "WHEN EXISTS (SELECT 1 FROM " TBL_CLIENT_DOCUMENT_REDIRECT_URI " R "
          "WHERE R.client_document_pin = D.pin) THEN 1 ELSE 0 END "
          "FROM " TBL_CLIENT " C "
          "JOIN " TBL_ORGANIZATION " O ON O.pin = C.organization_pin "
          "LEFT JOIN " TBL_CLIENT_DOCUMENT " D ON D.client_pin = C.pin "
          CLIENT_LOOKUP_WHERE
        : CLIENT_LOOKUP_COLUMNS " "
          "FROM " TBL_CLIENT " C "
          "JOIN " TBL_ORGANIZATION " O ON O.pin = C.organization_pin "
          CLIENT_LOOKUP_WHERE;

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare oauth_client_lookup statement");
        return -2;
    }

    db_bind_blob(stmt, 1, client_id, 16);

    int rc = db_step(stmt);

    if (rc == DB_ROW) {
        if (read_client(stmt, out_client) != 0) {
            db_finalize(stmt);
            return -2;
        }

        if (out_url) {
            const char *url = (const char *)db_column_text(stmt, CLIENT_LOOKUP_COLUMN_COUNT);
            str_copy(out_url, url_size, url ? url : "");
            if (out_listed) *out_listed = db_column_int(stmt, CLIENT_LOOKUP_COLUMN_COUNT + 1);
        }

        db_finalize(stmt);
        return 0;
    } else if (rc == DB_DONE) {
        db_finalize(stmt);
        log_debug("Client not found by ID");
        return -1;  /* Not found — the caller's request is wrong */
    } else {
        log_error("Error looking up client by ID");
        db_finalize(stmt);
        return -2;  /* Database failure — nothing is wrong with the caller's request */
    }
}

int oauth_client_lookup(db_handle_t *db, const unsigned char *client_id,
                        oauth_client_info_t *out_client) {
    return client_lookup(db, client_id, out_client, NULL, 0, NULL);
}

int oauth_client_lookup_with_url(db_handle_t *db, const unsigned char *client_id,
                                 oauth_client_info_t *out_client, char *out_url, size_t url_size,
                                 int *out_listed) {
    if (!out_url || url_size == 0) return -2;
    if (out_listed) *out_listed = 0;
    return client_lookup(db, client_id, out_client, out_url, url_size, out_listed);
}

/* Whether a loopback redirect URI matches one of the client's on any port
   (redirect_uri_loopback_match): 1 yes, 0 no, -1 if the query failed */
static int loopback_redirect_registered(db_handle_t *db, long long client_pin,
                                        const char *redirect_uri) {
    const char *sql =
        "SELECT redirect_uri FROM " TBL_CLIENT_REDIRECT_URI " "
        "WHERE client_pin = " P"1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare the loopback redirect URI lookup");
        return -1;
    }

    db_bind_int64(stmt, 1, client_pin);

    int rc;
    while ((rc = db_step(stmt)) == DB_ROW) {
        const char *registered = (const char *)db_column_text(stmt, 0);
        if (registered && redirect_uri_loopback_match(redirect_uri, registered)) {
            db_finalize(stmt);
            return 1;
        }
    }
    db_finalize(stmt);

    if (rc != DB_DONE) {
        log_error("Error reading a client's redirect URIs");
        return -1;
    }
    return 0;
}

int oauth_redirect_uri_validate(db_handle_t *db, long long client_pin,
                                 const char *redirect_uri) {
    if (!db || !redirect_uri) {
        log_error("Invalid arguments to oauth_redirect_uri_validate");
        return -1;
    }

    const char *sql =
        "SELECT 1 FROM " TBL_CLIENT_REDIRECT_URI " "
        "WHERE client_pin = " P"1 AND redirect_uri = " P"2 "
        "LIMIT 1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare oauth_redirect_uri_validate statement");
        return -1;
    }

    db_bind_int64(stmt, 1, client_pin);
    db_bind_text(stmt, 2, redirect_uri, -1);

    int rc = db_step(stmt);
    db_finalize(stmt);

    if (rc == DB_ROW) {
        return 1;  /* Valid (registered) */
    } else if (rc == DB_DONE) {
        return 0;  /* Not registered */
    } else {
        log_error("Error validating redirect URI");
        return -1;
    }
}

int oauth_redirect_uri_allowed(db_handle_t *db, long long client_pin,
                               const char *redirect_uri) {
    /* An http URI to this computer registered without a port vouches for no port, port 80
       included: its exact match answers 2 as another port's does. That's any spelling a
       browser reads as this computer (LOCALHOST, app.localhost, 127.1), not only the three
       the any-port match takes. One registered with a port vouches for that port. */
    int registered = oauth_redirect_uri_validate(db, client_pin, redirect_uri);
    if (registered == 1) return redirect_uri_portless_on_this_computer(redirect_uri) ? 2 : 1;
    if (registered != 0) return registered;

    /* RFC 8252 Section 7.3: a native client listens on a port the system picks when
       it runs, so a loopback redirect URI matches one registered with any port, or
       none. Only a request the exact match refused gets this far, so the second query
       costs nothing that succeeds without it. It answers 2, not 1: any program on the
       computer could be listening there, and the caller asks the user (Section 8.6). */
    if (!redirect_uri_is_loopback(redirect_uri)) {
        return 0;
    }
    int loopback = loopback_redirect_registered(db, client_pin, redirect_uri);
    return loopback == 1 ? 2 : loopback;
}

int oauth_client_display_name(db_handle_t *db, long long client_pin,
                              char *out, size_t out_size) {
    if (!db || !out || out_size == 0) {
        log_error("Invalid arguments to oauth_client_display_name");
        return -1;
    }
    out[0] = '\0';

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, "SELECT display_name FROM " TBL_CLIENT " WHERE pin = " P"1") != 0) {
        log_error("Failed to prepare oauth_client_display_name statement");
        return -1;
    }
    db_bind_int64(stmt, 1, client_pin);
    int rc = db_step(stmt);
    if (rc == DB_ROW) {
        const char *name = (const char *)db_column_text(stmt, 0);
        snprintf(out, out_size, "%s", name ? name : "");
        db_finalize(stmt);
        return 0;
    }
    db_finalize(stmt);
    if (rc == DB_DONE) return 1;
    log_error("Error reading a client's display name");
    return -1;
}

int oauth_client_user_check(db_handle_t *db, long long client_pin,
                             long long user_account_pin) {
    if (!db) {
        log_error("Invalid arguments to oauth_client_user_check");
        return -1;
    }

    const char *sql =
        "SELECT 1 FROM " TBL_CLIENT_USER " "
        "WHERE client_pin = " P"1 AND user_account_pin = " P"2 "
        "LIMIT 1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare oauth_client_user_check statement");
        return -1;
    }

    db_bind_int64(stmt, 1, client_pin);
    db_bind_int64(stmt, 2, user_account_pin);

    int rc = db_step(stmt);
    db_finalize(stmt);

    if (rc == DB_ROW) {
        return 1;  /* Linked */
    } else if (rc == DB_DONE) {
        return 0;  /* Not linked */
    } else {
        log_error("Error checking client_user link");
        return -1;
    }
}

int oauth_session_create(db_handle_t *db, long long user_account_pin,
                         const unsigned char *user_account_id,
                         const char *session_token,
                         const char *authentication_method,
                         const char *source_ip, const char *user_agent,
                         int ttl_seconds,
                         unsigned char *out_id) {
    if (!db || !user_account_id || !session_token || !authentication_method || !out_id) {
        log_error("Invalid arguments to oauth_session_create");
        return -1;
    }

    /* Generate UUID for session */
    unsigned char id[16];
    if (crypto_random_bytes(id, sizeof(id)) != 0) {
        log_error("Failed to generate UUID for session");
        return -1;
    }

    const char *sql =
        "INSERT INTO " TBL_BROWSER " "
        "(id, user_account_pin, session_token, started_at, authenticated_at, "
        "authentication_complete, authentication_method, mfa_completed, "
        "source_ip, user_agent, expected_expiry, is_closed) "
        "VALUES ("
        P"1, " P"2, " P"3, " NOW ", " NOW ", "
        BOOL_TRUE ", " P"4, " BOOL_FALSE ", "
        P"5, " P"6, " INTERVAL_SECONDS(P"7") ", " BOOL_FALSE
        ") "
        "RETURNING id";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare oauth_session_create statement");
        return -1;
    }

    /* Hash session token for storage */
    char token_hash[SHA256_HEX_LENGTH];
    if (crypto_sha256_hex(session_token, strlen(session_token),
                          token_hash, sizeof(token_hash)) != 0) {
        log_error("Failed to hash session token");
        db_finalize(stmt);
        return -1;
    }

    /* Bind parameters */
    db_bind_blob(stmt, 1, id, sizeof(id));
    db_bind_int64(stmt, 2, user_account_pin);
    db_bind_text(stmt, 3, token_hash, -1);
    db_bind_text(stmt, 4, authentication_method, -1);

    db_bind_text_or_null(stmt, 5, source_ip);

    if (user_agent != NULL) {
        int ua_len = (int)strlen(user_agent);
        if (ua_len > 512) ua_len = 512;
        db_bind_text(stmt, 6, user_agent, ua_len);
    } else {
        db_bind_null(stmt, 6);
    }

    db_bind_int(stmt, 7, ttl_seconds);

    /* Execute and get returned id */
    int rc = db_step(stmt);

    if (rc == DB_ROW) {
        /* Verify returned ID is a valid UUID */
        const void *returned_id = db_column_blob(stmt, 0);
        int blob_len = db_column_bytes(stmt, 0);

        if (!returned_id || blob_len != 16) {
            log_error("Invalid session ID length returned: %d", blob_len);
            db_finalize(stmt);
            return -1;
        }

        /* Copy UUID to output */
        memcpy(out_id, id, 16);

        db_finalize(stmt);
        char user_id_hex[33];
        bytes_to_hex(user_account_id, 16, user_id_hex, sizeof(user_id_hex));
        log_info("Created browser session for user_id=%s, method=%s",
                 user_id_hex, authentication_method);
        return 0;
    } else {
        char user_id_hex[33];
        bytes_to_hex(user_account_id, 16, user_id_hex, sizeof(user_id_hex));
        log_error("Failed to create browser session for user_id=%s",
                  user_id_hex);
        db_finalize(stmt);
        return -1;
    }
}

int oauth_session_get_by_token(db_handle_t *db, const char *session_token,
                                oauth_session_info_t *out_session) {
    if (!db || !session_token || !out_session) {
        log_error("Invalid arguments to oauth_session_get_by_token");
        return -1;
    }

    const char *sql =
        "SELECT B.id AS session_id, B.user_account_pin, U.id AS user_id, "
        "B.authentication_complete, B.mfa_completed, U.require_mfa, "
        UNIX_TS("B.started_at") ", U.has_mfa "
        "FROM " TBL_BROWSER " B "
        "JOIN " TBL_USER_ACCOUNT " U ON U.pin = B.user_account_pin "
        "WHERE B.session_token = " P"1 "
        "AND B.is_closed = " BOOL_FALSE " "
        "AND B.expected_expiry > " NOW " "
        "AND U.is_active = " BOOL_TRUE " "
        "LIMIT 1";

    /* Hash session token for lookup */
    char token_hash[SHA256_HEX_LENGTH];
    if (crypto_sha256_hex(session_token, strlen(session_token),
                          token_hash, sizeof(token_hash)) != 0) {
        log_error("Failed to hash session token");
        return -1;
    }

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare oauth_session_get_by_token statement");
        return -1;
    }

    db_bind_text(stmt, 1, token_hash, -1);

    int rc = db_step(stmt);

    if (rc == DB_ROW) {
        /* Extract browser session id (blob) */
        const unsigned char *session_id_blob = db_column_blob(stmt, 0);
        int session_blob_len = db_column_bytes(stmt, 0);
        if (session_blob_len != 16) {
            log_error("Invalid session ID length: %d", session_blob_len);
            db_finalize(stmt);
            return -1;
        }
        memcpy(out_session->id, session_id_blob, 16);

        /* Extract user_account_pin (for internal DB operations) */
        out_session->user_account_pin = db_column_int64(stmt, 1);

        /* Extract user_account id (blob, for external JWTs) */
        const unsigned char *user_id_blob = db_column_blob(stmt, 2);
        int user_blob_len = db_column_bytes(stmt, 2);
        if (user_blob_len != 16) {
            log_error("Invalid user account ID length: %d", user_blob_len);
            db_finalize(stmt);
            return -1;
        }
        memcpy(out_session->user_account_id, user_id_blob, 16);

        /* Extract boolean fields */
        out_session->authentication_complete = db_column_int(stmt, 3);
        out_session->mfa_completed = db_column_int(stmt, 4);
        out_session->user_requires_mfa = db_column_int(stmt, 5);
        out_session->started_at = (time_t)db_column_int64(stmt, 6);
        out_session->user_has_mfa = db_column_int(stmt, 7);

        db_finalize(stmt);
        return 0;
    } else if (rc == DB_DONE) {
        db_finalize(stmt);
        log_debug("Session not found or expired for token");
        return 1;
    } else {
        log_error("Error looking up session by token");
        db_finalize(stmt);
        return -1;
    }
}

int oauth_session_close(db_handle_t *db, const char *session_token) {
    if (!db || !session_token) {
        log_error("Invalid arguments to oauth_session_close");
        return -1;
    }

    /* Hash session token for lookup */
    char token_hash[SHA256_HEX_LENGTH];
    if (crypto_sha256_hex(session_token, strlen(session_token),
                          token_hash, sizeof(token_hash)) != 0) {
        log_error("Failed to hash session token");
        return -1;
    }

    const char *sql =
        "UPDATE " TBL_BROWSER " "
        "SET is_closed = " BOOL_TRUE ", "
        "closed_at = " NOW ", "
        "updated_at = " NOW " "
        "WHERE session_token = " P"1 "
        "AND is_closed = " BOOL_FALSE " "
        "RETURNING id";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare oauth_session_close statement");
        return -1;
    }

    db_bind_text(stmt, 1, token_hash, -1);

    int rc = db_step(stmt);

    if (rc == DB_ROW) {
        db_finalize(stmt);
        log_info("Closed browser session for token");
        return 0;
    } else if (rc == DB_DONE) {
        db_finalize(stmt);
        log_debug("Session not found or already closed");
        return 1;
    } else {
        log_error("Error closing session");
        db_finalize(stmt);
        return -1;
    }
}

int oauth_session_set_mfa_completed(db_handle_t *db, const unsigned char *session_id) {
    if (!db || !session_id) {
        log_error("Invalid arguments to oauth_session_set_mfa_completed");
        return -1;
    }

    const char *sql =
        "UPDATE " TBL_BROWSER " "
        "SET mfa_completed = " BOOL_TRUE ", "
        "mfa_completed_at = " NOW ", "
        "updated_at = " NOW " "
        "WHERE id = " P"1 "
        "AND is_closed = " BOOL_FALSE " "
        "AND mfa_completed = " BOOL_FALSE " "
        "RETURNING id";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare oauth_session_set_mfa_completed statement");
        return -1;
    }

    db_bind_blob(stmt, 1, session_id, 16);

    int rc = db_step(stmt);

    if (rc == DB_ROW) {
        db_finalize(stmt);
        log_info("MFA completed for session");
        return 0;
    } else if (rc == DB_DONE) {
        db_finalize(stmt);
        log_debug("Session not found or already MFA-completed");
        return 0;
    } else {
        log_error("Error setting MFA completed on session");
        db_finalize(stmt);
        return -1;
    }
}

int oauth_auth_code_create(db_handle_t *db, long long client_pin,
                            const unsigned char *client_id,
                            long long user_account_pin,
                            const unsigned char *user_account_id,
                            const char *code,
                            const char *code_challenge,
                            const char *code_challenge_method,
                            int ttl_seconds,
                            unsigned char *out_id) {
    if (!db || !client_id || !user_account_id || !code || !out_id) {
        log_error("Invalid arguments to oauth_auth_code_create");
        return -1;
    }

    /* Generate UUID for authorization code */
    unsigned char id[16];
    if (crypto_random_bytes(id, sizeof(id)) != 0) {
        log_error("Failed to generate UUID for authorization code");
        return -1;
    }

    const char *sql =
        "INSERT INTO " TBL_AUTHORIZATION_CODE " "
        "(id, client_pin, user_account_pin, code, "
        "code_challenge, code_challenge_method, issued_at, expected_expiry, is_exchanged) "
        "VALUES ("
        P"1, " P"2, " P"3, " P"4, " P"5, " P"6, "
        NOW ", " INTERVAL_SECONDS(P"7") ", " BOOL_FALSE
        ") "
        "RETURNING id";

    /* Hash authorization code for storage */
    char code_hash[SHA256_HEX_LENGTH];
    if (crypto_sha256_hex(code, strlen(code),
                          code_hash, sizeof(code_hash)) != 0) {
        log_error("Failed to hash authorization code");
        return -1;
    }

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare oauth_auth_code_create statement");
        return -1;
    }

    /* Bind parameters */
    db_bind_blob(stmt, 1, id, sizeof(id));
    db_bind_int64(stmt, 2, client_pin);
    db_bind_int64(stmt, 3, user_account_pin);
    db_bind_text(stmt, 4, code_hash, -1);

    db_bind_text_or_null(stmt, 5, code_challenge);

    db_bind_text_or_null(stmt, 6, code_challenge_method);

    db_bind_int(stmt, 7, ttl_seconds);

    /* Execute and get returned id */
    int rc = db_step(stmt);

    if (rc == DB_ROW) {
        /* Copy UUID to output */
        memcpy(out_id, id, 16);

        db_finalize(stmt);
        return 0;
    } else {
        char client_id_hex[33];
        bytes_to_hex(client_id, 16, client_id_hex, sizeof(client_id_hex));
        log_error("Failed to create authorization code for client_id=%s",
                  client_id_hex);
        db_finalize(stmt);
        return -1;
    }
}

int oauth_auth_code_consume(db_handle_t *db, const char *code,
                             oauth_auth_code_data_t *out_data) {
    if (!db || !code || !out_data) {
        log_error("Invalid arguments to oauth_auth_code_consume");
        return -1;
    }

    /* Hash authorization code for lookup */
    char code_hash[SHA256_HEX_LENGTH];
    if (crypto_sha256_hex(code, strlen(code),
                          code_hash, sizeof(code_hash)) != 0) {
        log_error("Failed to hash authorization code");
        return -1;
    }

    const char *sql =
        "UPDATE " TBL_AUTHORIZATION_CODE " "
        "SET is_exchanged = " BOOL_TRUE ", "
        "exchanged_at = " NOW ", "
        "updated_at = " NOW " "
        "WHERE code = " P"1 "
        "AND is_exchanged = " BOOL_FALSE " "
        "AND expected_expiry > " NOW " "
        "RETURNING id, client_pin, user_account_pin";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare oauth_auth_code_consume statement");
        return -1;
    }

    db_bind_text(stmt, 1, code_hash, -1);

    int rc = db_step(stmt);

    if (rc == DB_ROW) {
        /* Extract id (blob) */
        const unsigned char *id_blob = db_column_blob(stmt, 0);
        int blob_len = db_column_bytes(stmt, 0);
        if (blob_len != 16) {
            log_error("Invalid authorization code ID length: %d", blob_len);
            db_finalize(stmt);
            return -1;
        }
        memcpy(out_data->id, id_blob, 16);

        /* Extract scalar fields */
        out_data->client_pin = db_column_int64(stmt, 1);
        out_data->user_account_pin = db_column_int64(stmt, 2);

        db_finalize(stmt);
        log_info("Consumed authorization code");
        return 0;
    } else if (rc == DB_DONE) {
        /* No rows updated - check if already exchanged (replay attack) */
        db_finalize(stmt);

        const char *check_sql =
            "SELECT id FROM " TBL_AUTHORIZATION_CODE " "
            "WHERE code = " P"1 AND is_exchanged = " BOOL_TRUE " "
            "LIMIT 1";

        db_stmt_t *check_stmt = NULL;
        if (db_prepare(db, &check_stmt, check_sql) != 0) {
            log_error("Failed to prepare replay check statement");
            return -1;
        }

        db_bind_text(check_stmt, 1, code_hash, -1);
        int check_rc = db_step(check_stmt);

        if (check_rc == DB_ROW) {
            /* Extract authorization code ID for chain revocation */
            const unsigned char *id_blob = db_column_blob(check_stmt, 0);
            int blob_len = db_column_bytes(check_stmt, 0);
            if (blob_len == 16) {
                memcpy(out_data->id, id_blob, 16);
            }
            db_finalize(check_stmt);
            log_warn("Authorization code replay attack detected");
            return 1;  /* Already exchanged - replay attack */
        } else if (check_rc == DB_DONE) {
            db_finalize(check_stmt);
            log_debug("Authorization code not found or expired");
            return 2;  /* Not found or expired */
        } else {
            db_finalize(check_stmt);
            log_error("Error checking authorization code for replay");
            return -1;
        }
    } else {
        log_error("Error consuming authorization code");
        db_finalize(stmt);
        return -1;
    }
}

int oauth_token_create_access(db_handle_t *db, long long resource_server_pin,
                               long long client_pin, long long user_account_pin,
                               const unsigned char *authorization_code_id,
                               const unsigned char *refresh_token_id,
                               const char *token, const char *scopes,
                               int ttl_seconds,
                               unsigned char *out_id) {
    if (!db || !token || !out_id) {
        log_error("Invalid arguments to oauth_token_create_access");
        return -1;
    }

    /* Generate UUID for access token */
    unsigned char id[16];
    if (crypto_random_bytes(id, sizeof(id)) != 0) {
        log_error("Failed to generate UUID for access token");
        return -1;
    }

    const char *sql =
        "INSERT INTO " TBL_ACCESS_TOKEN " "
        "(id, resource_server_pin, client_pin, user_account_pin, "
        "authorization_code_id, refresh_token_id, token, scopes, "
        "issued_at, expected_expiry, is_revoked) "
        "VALUES ("
        P"1, " P"2, " P"3, " P"4, " P"5, " P"6, " P"7, " P"8, "
        NOW ", " INTERVAL_SECONDS(P"9") ", " BOOL_FALSE
        ") "
        "RETURNING id";

    /* Hash access token for storage */
    char token_hash[SHA256_HEX_LENGTH];
    if (crypto_sha256_hex(token, strlen(token),
                          token_hash, sizeof(token_hash)) != 0) {
        log_error("Failed to hash access token");
        return -1;
    }

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare oauth_token_create_access statement");
        return -1;
    }

    /* Bind parameters */
    db_bind_blob(stmt, 1, id, sizeof(id));
    db_bind_int64(stmt, 2, resource_server_pin);
    db_bind_int64(stmt, 3, client_pin);

    /* Bind user_account_pin (NULL if 0, for client_credentials grant) */
    if (user_account_pin > 0) {
        db_bind_int64(stmt, 4, user_account_pin);
    } else {
        db_bind_null(stmt, 4);
    }

    /* Bind authorization_code_id (NULL for refresh/client_credentials) */
    if (authorization_code_id != NULL) {
        db_bind_blob(stmt, 5, authorization_code_id, 16);
    } else {
        db_bind_null(stmt, 5);
    }

    /* Bind refresh_token_id (NULL for auth_code/client_credentials) */
    if (refresh_token_id != NULL) {
        db_bind_blob(stmt, 6, refresh_token_id, 16);
    } else {
        db_bind_null(stmt, 6);
    }

    db_bind_text(stmt, 7, token_hash, -1);

    /* Bind scopes (optional) */
    db_bind_text_or_null(stmt, 8, scopes);

    db_bind_int(stmt, 9, ttl_seconds);

    /* Execute and get returned id */
    int rc = db_step(stmt);

    if (rc == DB_ROW) {
        /* Copy UUID to output */
        memcpy(out_id, id, 16);

        db_finalize(stmt);
        /* Entity details logged at handler level - skipping here for performance */
        log_info("Created access token (ttl=%d)", ttl_seconds);
        return 0;
    } else {
        log_error("Failed to create access token");
        db_finalize(stmt);
        return -1;
    }
}

int oauth_token_create_refresh(db_handle_t *db, long long client_pin,
                                long long user_account_pin,
                                const unsigned char *authorization_code_id,
                                const char *token, const char *scopes,
                                int ttl_seconds,
                                unsigned char *out_id) {
    if (!db || !authorization_code_id || !token || !out_id) {
        log_error("Invalid arguments to oauth_token_create_refresh");
        return -1;
    }

    /* Generate UUID for refresh token */
    unsigned char id[16];
    if (crypto_random_bytes(id, sizeof(id)) != 0) {
        log_error("Failed to generate UUID for refresh token");
        return -1;
    }

    const char *sql =
        "INSERT INTO " TBL_REFRESH_TOKEN " "
        "(id, client_pin, user_account_pin, authorization_code_id, "
        "origin_refresh_token_id, generation, token, scopes, issued_at, "
        "expected_expiry, is_exchanged, is_revoked) "
        "VALUES ("
        P"1, " P"2, " P"3, " P"4, NULL, 1, " P"5, " P"6, " NOW ", "
        "CASE WHEN " P"7 = -1 THEN NULL ELSE " INTERVAL_SECONDS(P"7") " END, "
        BOOL_FALSE ", " BOOL_FALSE
        ") "
        "RETURNING id";

    /* Hash refresh token for storage */
    char token_hash[SHA256_HEX_LENGTH];
    if (crypto_sha256_hex(token, strlen(token),
                          token_hash, sizeof(token_hash)) != 0) {
        log_error("Failed to hash refresh token");
        return -1;
    }

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare oauth_token_create_refresh statement");
        return -1;
    }

    /* Bind parameters */
    db_bind_blob(stmt, 1, id, sizeof(id));
    db_bind_int64(stmt, 2, client_pin);
    db_bind_int64(stmt, 3, user_account_pin);
    db_bind_blob(stmt, 4, authorization_code_id, 16);
    db_bind_text(stmt, 5, token_hash, -1);

    /* Bind scopes (optional) */
    db_bind_text_or_null(stmt, 6, scopes);

    db_bind_int(stmt, 7, ttl_seconds);

    /* Execute and get returned id */
    int rc = db_step(stmt);

    if (rc == DB_ROW) {
        /* Copy UUID to output */
        memcpy(out_id, id, 16);

        db_finalize(stmt);
        /* Entity details logged at handler level - skipping here for performance */
        log_info("Created refresh token (generation 1)");
        return 0;
    } else {
        log_error("Failed to create refresh token");
        db_finalize(stmt);
        return -1;
    }
}

int oauth_token_rotate_refresh(db_handle_t *db, const char *old_token,
                                const char *new_token, int ttl_seconds,
                                oauth_refresh_token_data_t *out_data,
                                unsigned char *out_new_id) {
    if (!db || !old_token || !new_token || !out_data || !out_new_id) {
        log_error("Invalid arguments to oauth_token_rotate_refresh");
        return -1;
    }

    /* Hash both tokens upfront */
    char old_hash[SHA256_HEX_LENGTH];
    if (crypto_sha256_hex(old_token, strlen(old_token),
                          old_hash, sizeof(old_hash)) != 0) {
        log_error("Failed to hash old refresh token");
        return -1;
    }

    char new_hash[SHA256_HEX_LENGTH];
    if (crypto_sha256_hex(new_token, strlen(new_token),
                          new_hash, sizeof(new_hash)) != 0) {
        log_error("Failed to hash new refresh token");
        return -1;
    }

    /* Step 1: Consume old refresh token, unless its grant's first token is revoked:
     * a revocation that ran while the refresh making this token was in flight
     * misses it on PostgreSQL (revoke_grant) */
    const char *update_sql =
        "UPDATE " TBL_REFRESH_TOKEN " "
        "SET is_exchanged = " BOOL_TRUE ", "
        "exchanged_at = " NOW ", "
        "updated_at = " NOW " "
        "WHERE token = " P"1 "
        "AND is_exchanged = " BOOL_FALSE " "
        "AND is_revoked = " BOOL_FALSE " "
        "AND (expected_expiry IS NULL OR expected_expiry > " NOW ") "
        "AND NOT EXISTS (SELECT 1 FROM " TBL_REFRESH_TOKEN " AS gen1 "
        "                WHERE gen1.id = " TBL_REFRESH_TOKEN ".origin_refresh_token_id "
        "                AND gen1.is_revoked = " BOOL_TRUE ") "
        "RETURNING id, origin_refresh_token_id, client_pin, user_account_pin, "
        "authorization_code_id, generation, scopes";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, update_sql) != 0) {
        log_error("Failed to prepare oauth_token_rotate_refresh UPDATE statement");
        return -1;
    }

    db_bind_text(stmt, 1, old_hash, -1);

    int rc = db_step(stmt);

    if (rc == DB_ROW) {
        /* Extract old token data */
        const unsigned char *id_blob = db_column_blob(stmt, 0);
        int blob_len = db_column_bytes(stmt, 0);
        if (blob_len != 16) {
            log_error("Invalid refresh token ID length: %d", blob_len);
            db_finalize(stmt);
            return -1;
        }
        memcpy(out_data->id, id_blob, 16);

        /* Extract origin_refresh_token_id (NULL for generation 1) */
        if (db_column_type(stmt, 1) == DB_NULL) {
            /* Generation 1: origin is self */
            memcpy(out_data->origin_id, out_data->id, 16);
        } else {
            const unsigned char *origin_blob = db_column_blob(stmt, 1);
            int origin_len = db_column_bytes(stmt, 1);
            if (origin_len != 16) {
                log_error("Invalid origin refresh token ID length: %d", origin_len);
                db_finalize(stmt);
                return -1;
            }
            memcpy(out_data->origin_id, origin_blob, 16);
        }

        out_data->client_pin = db_column_int64(stmt, 2);
        out_data->user_account_pin = db_column_int64(stmt, 3);

        /* authorization_code_id: set on generation-1 tokens, NULL on rotated tokens */
        if (db_column_type(stmt, 4) != DB_NULL) {
            const unsigned char *auth_code_blob = db_column_blob(stmt, 4);
            int auth_code_len = db_column_bytes(stmt, 4);
            if (auth_code_len != 16) {
                log_error("Invalid authorization code ID length: %d", auth_code_len);
                db_finalize(stmt);
                return -1;
            }
            memcpy(out_data->authorization_code_id, auth_code_blob, 16);
        } else {
            memset(out_data->authorization_code_id, 0, 16);
        }

        out_data->generation = db_column_int(stmt, 5);

        /* Extract scopes (optional) */
        const char *scopes = (const char *)db_column_text(stmt, 6);
        if (scopes) {
            str_copy(out_data->scopes, sizeof(out_data->scopes), scopes);
        } else {
            out_data->scopes[0] = '\0';
        }

        db_finalize(stmt);

        /* Step 2: Create new refresh token */
        unsigned char new_id[16];
        if (crypto_random_bytes(new_id, sizeof(new_id)) != 0) {
            log_error("Failed to generate UUID for new refresh token");
            return -1;
        }

        const char *insert_sql =
            "INSERT INTO " TBL_REFRESH_TOKEN " "
            "(id, client_pin, user_account_pin, authorization_code_id, "
            "origin_refresh_token_id, generation, token, scopes, issued_at, "
            "expected_expiry, is_exchanged, is_revoked) "
            "VALUES ("
            P"1, " P"2, " P"3, " P"4, " P"5, " P"6, " P"7, " P"8, " NOW ", "
            "CASE WHEN " P"9 = -1 THEN NULL ELSE " INTERVAL_SECONDS(P"9") " END, "
            BOOL_FALSE ", " BOOL_FALSE
            ") "
            "RETURNING id";

        db_stmt_t *insert_stmt = NULL;
        if (db_prepare(db, &insert_stmt, insert_sql) != 0) {
            log_error("Failed to prepare oauth_token_rotate_refresh INSERT statement");
            return -1;
        }

        db_bind_blob(insert_stmt, 1, new_id, sizeof(new_id));
        db_bind_int64(insert_stmt, 2, out_data->client_pin);
        db_bind_int64(insert_stmt, 3, out_data->user_account_pin);
        db_bind_null(insert_stmt, 4);  /* authorization_code_id only on initial token from auth code exchange */
        db_bind_blob(insert_stmt, 5, out_data->origin_id, 16);
        db_bind_int(insert_stmt, 6, out_data->generation + 1);
        db_bind_text(insert_stmt, 7, new_hash, -1);

        if (out_data->scopes[0] != '\0') {
            db_bind_text(insert_stmt, 8, out_data->scopes, -1);
        } else {
            db_bind_null(insert_stmt, 8);
        }

        db_bind_int(insert_stmt, 9, ttl_seconds);

        int insert_rc = db_step(insert_stmt);

        if (insert_rc == DB_ROW) {
            memcpy(out_new_id, new_id, 16);
            db_finalize(insert_stmt);
            /* Entity details logged at handler level - skipping here for performance */
            log_info("Rotated refresh token: generation %d -> %d",
                     out_data->generation, out_data->generation + 1);
            return 0;
        } else {
            log_error("Failed to insert new refresh token during rotation");
            db_finalize(insert_stmt);
            return -1;
        }
    } else if (rc == DB_DONE) {
        /* No rows updated - check if already exchanged (replay attack) */
        db_finalize(stmt);

        const char *check_sql =
            "SELECT coalesce(origin_refresh_token_id, id) as origin_refresh_token_id, client_pin "
            "FROM " TBL_REFRESH_TOKEN " "
            "WHERE token = " P"1 AND is_exchanged = " BOOL_TRUE " "
            "LIMIT 1";

        db_stmt_t *check_stmt = NULL;
        if (db_prepare(db, &check_stmt, check_sql) != 0) {
            log_error("Failed to prepare refresh token replay check statement");
            return -1;
        }

        db_bind_text(check_stmt, 1, old_hash, -1);
        int check_rc = db_step(check_stmt);

        if (check_rc == DB_ROW) {
            /* Extract origin_refresh_token_id for chain revocation */
            if (db_column_type(check_stmt, 0) != DB_NULL) {
                const unsigned char *origin_blob = db_column_blob(check_stmt, 0);
                int blob_len = db_column_bytes(check_stmt, 0);
                if (blob_len == 16) {
                    memcpy(out_data->origin_id, origin_blob, 16);
                }
            }
            out_data->client_pin = db_column_int64(check_stmt, 1);
            db_finalize(check_stmt);
            log_warn("Refresh token replay attack detected");
            return 1;  /* Already exchanged - replay attack */
        } else if (check_rc == DB_DONE) {
            db_finalize(check_stmt);
            log_debug("Refresh token not found, expired, or revoked");
            return 2;  /* Not found, expired, or revoked */
        } else {
            db_finalize(check_stmt);
            log_error("Error checking refresh token for replay");
            return -1;
        }
    } else {
        log_error("Error rotating refresh token");
        db_finalize(stmt);
        return -1;
    }
}

int oauth_client_authenticate(db_handle_t *db,
                               const unsigned char *client_id,
                               const unsigned char *client_key_id,
                               const char *secret,
                               oauth_client_info_t *out_client,
                               long long *out_key_pin) {
    if (!db || !client_id || !client_key_id || !secret || !out_key_pin) {
        log_error("Invalid arguments to oauth_client_authenticate");
        return -1;
    }

    const char *sql =
        CLIENT_LOOKUP_COLUMNS ", CK.pin, CK.salt, CK.hash_iterations, CK.secret_hash, "
        UNIX_TS("CK.generated_at") " "
        "FROM " TBL_CLIENT_KEY " CK "
        "JOIN " TBL_CLIENT " C ON C.pin = CK.client_pin "
        "JOIN " TBL_ORGANIZATION " O ON O.pin = C.organization_pin "
        "WHERE C.id = " P"1 "
        "AND CK.id = " P"2 "
        "AND C.is_active = " BOOL_TRUE " "
        "AND O.is_active = " BOOL_TRUE " "
        "AND CK.is_active = " BOOL_TRUE " "
        "LIMIT 1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare oauth_client_authenticate statement");
        return -1;
    }

    db_bind_blob(stmt, 1, client_id, 16);
    db_bind_blob(stmt, 2, client_key_id, 16);

    int rc = db_step(stmt);

    if (rc != DB_ROW) {
        db_finalize(stmt);
        if (rc != DB_DONE) {
            log_error("Error looking up client key");
            return -1;
        }
        log_debug("Client key not found or inactive");
        /* As long as a wrong secret takes, so key ids aren't told apart by time */
        crypto_password_verify_dummy(SECRET_MACHINE, secret, strlen(secret));
        return 0;  /* Not found = invalid credentials */
    }

    oauth_client_info_t client;
    if (read_client(stmt, &client) != 0) {
        db_finalize(stmt);
        return -1;
    }
    enum { KEY = CLIENT_LOOKUP_COLUMN_COUNT };
    long long client_key_pin = db_column_int64(stmt, KEY);
    const char *salt_ptr = (const char *)db_column_text(stmt, KEY + 1);
    int iterations = db_column_int(stmt, KEY + 2);
    const char *hash_ptr = (const char *)db_column_text(stmt, KEY + 3);
    time_t key_generated_at = (time_t)db_column_int64(stmt, KEY + 4);

    /* Defensive check - these fields are NOT NULL in schema, but verify anyway */
    if (!salt_ptr || !hash_ptr) {
        log_error("NULL salt or hash in client_key record (should be impossible)");
        db_finalize(stmt);
        return -1;
    }

    /* Copy salt and hash before finalize — column pointers are invalid after */
    char salt[256], hash[256];
    snprintf(salt, sizeof(salt), "%s", salt_ptr);
    snprintf(hash, sizeof(hash), "%s", hash_ptr);

    db_finalize(stmt);

    /* Verify secret against hash */
    int rehash = 0;
    int valid = crypto_password_verify(SECRET_MACHINE, secret, strlen(secret),
                                        salt, iterations, hash, &rehash);
    if (valid == 1 && rehash) {
        /* Hashed under another method or iteration count than the configured ones */
        secret_rehash(db, TBL_CLIENT_KEY, client_key_pin, SECRET_MACHINE, secret, hash);
    }
    OPENSSL_cleanse(salt, sizeof(salt));
    OPENSSL_cleanse(hash, sizeof(hash));

    if (valid < 0) {
        return -1;  /* A stored hash that can't be checked (logged) */
    }
    if (valid != 1) {
        char client_id_hex[33];
        bytes_to_hex(client_id, 16, client_id_hex, sizeof(client_id_hex));
        log_warn("Invalid client secret for client_id=%s", client_id_hex);
        return 0;
    }

    /* Check key rotation expiry (-1, stored as NULL, is no limit) */
    if (client.secret_rotation_seconds >= 0) {
        time_t key_age = time(NULL) - key_generated_at;
        if (key_age > client.secret_rotation_seconds) {
            char client_id_hex[33];
            bytes_to_hex(client_id, 16, client_id_hex, sizeof(client_id_hex));
            log_warn("Client key expired by rotation policy for client_id=%s: age=%ld, max=%d",
                     client_id_hex, (long)key_age, client.secret_rotation_seconds);
            return 0;
        }
    }

    if (out_client) *out_client = client;
    *out_key_pin = client_key_pin;
    char client_id_hex[33];
    bytes_to_hex(client_id, 16, client_id_hex, sizeof(client_id_hex));
    log_info("Client authenticated successfully: client_id=%s", client_id_hex);
    return 1;
}

/*
 * The pin of the resource server a token of client P1's is for, as a subquery (RFC 8707):
 * the one with the address asked for, or, with none asked for, the only one it's linked
 * to. Client, organization and resource server active, client and resource server linked.
 */
#define LINKED_RESOURCE_SERVERS \
    "FROM " TBL_RESOURCE_SERVER " RS1 " \
    "JOIN " TBL_CLIENT_RESOURCE_SERVER " CRS1 ON CRS1.resource_server_pin = RS1.pin " \
    "JOIN " TBL_CLIENT " C1 ON C1.pin = CRS1.client_pin " \
    "JOIN " TBL_ORGANIZATION " O1 ON O1.pin = C1.organization_pin " \
    "WHERE C1.pin = " P"1 AND C1.is_active = " BOOL_TRUE " " \
    "AND RS1.is_active = " BOOL_TRUE " AND O1.is_active = " BOOL_TRUE " "
#define RESOURCE_SERVER_AT(address) \
    "(SELECT RS1.pin " LINKED_RESOURCE_SERVERS "AND RS1.address = " address " LIMIT 1)"
#define RESOURCE_SERVER_ONLY \
    "(SELECT MIN(RS1.pin) " LINKED_RESOURCE_SERVERS "HAVING COUNT(*) = 1)"

int oauth_resolve_resource_server(db_handle_t *db, long long client_pin,
                                    const char *resource_address,
                                    long long *out_resource_server_pin,
                                    unsigned char *out_resource_server_id) {
    if (!db || !out_resource_server_pin || !out_resource_server_id) {
        log_error("Invalid arguments to oauth_resolve_resource_server");
        return -1;
    }

    const char *sql = resource_address
        ? "SELECT RS.pin, RS.id FROM " TBL_RESOURCE_SERVER " RS "
          "WHERE RS.pin = " RESOURCE_SERVER_AT(P"2")
        : "SELECT RS.pin, RS.id FROM " TBL_RESOURCE_SERVER " RS "
          "WHERE RS.pin = " RESOURCE_SERVER_ONLY;

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare the resource server lookup");
        return -1;
    }

    db_bind_int64(stmt, 1, client_pin);
    if (resource_address) db_bind_text(stmt, 2, resource_address, -1);

    int rc = db_step(stmt);
    if (rc == DB_ROW) {
        *out_resource_server_pin = db_column_int64(stmt, 0);
        const unsigned char *id_blob = db_column_blob(stmt, 1);
        if (!id_blob || db_column_bytes(stmt, 1) != 16) {
            log_error("Invalid resource server ID");
            db_finalize(stmt);
            return -1;
        }
        memcpy(out_resource_server_id, id_blob, 16);
        db_finalize(stmt);
        return 0;
    }
    db_finalize(stmt);
    if (rc != DB_DONE) {
        log_error("Error looking up the resource server");
        return -1;
    }
    log_info(resource_address
             ? "Resource server not found, inactive, or client not linked"
             : "Client has no single linked active resource server");
    return 1;
}

int oauth_grant_parties(db_handle_t *db, long long client_pin, long long user_account_pin,
                        const char *resource_address, oauth_grant_parties_t *out) {
    if (!db || !out) {
        log_error("Invalid arguments to oauth_grant_parties");
        return -1;
    }
    memset(out, 0, sizeof(*out));

    /* One row, whichever of them are there: NULLs for a user who isn't active and for no
     * resource server */
#define GRANT_PARTIES(resource_server) \
    "SELECT UA.id, " \
    "CASE WHEN EXISTS (SELECT 1 FROM " TBL_CLIENT_USER " CU " \
    "WHERE CU.client_pin = " P"1 AND CU.user_account_pin = " P"2) THEN 1 ELSE 0 END, " \
    "RS.pin, RS.id " \
    "FROM (SELECT 1 AS one) X " \
    "LEFT JOIN " TBL_USER_ACCOUNT " UA ON UA.pin = " P"2 AND UA.is_active = " BOOL_TRUE " " \
    "LEFT JOIN " TBL_RESOURCE_SERVER " RS ON RS.pin = " resource_server
    const char *sql = resource_address ? GRANT_PARTIES(RESOURCE_SERVER_AT(P"3"))
                                       : GRANT_PARTIES(RESOURCE_SERVER_ONLY);
#undef GRANT_PARTIES

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare the lookup of a grant's user and resource server");
        return -1;
    }

    db_bind_int64(stmt, 1, client_pin);
    db_bind_int64(stmt, 2, user_account_pin);
    if (resource_address) db_bind_text(stmt, 3, resource_address, -1);

    if (db_step(stmt) != DB_ROW) {
        log_error("Error looking up a grant's user and resource server");
        db_finalize(stmt);
        return -1;
    }

    unsigned char *const ids[2] = { out->user_account_id, out->resource_server_id };
    int *const there[2] = { &out->user_active, &out->resource_server_found };
    static const int columns[2] = { 0, 3 };
    for (int i = 0; i < 2; i++) {
        if (db_column_type(stmt, columns[i]) == DB_NULL) continue;
        const void *blob = db_column_blob(stmt, columns[i]);
        if (!blob || db_column_bytes(stmt, columns[i]) != 16) {
            log_error("Invalid %s ID for a grant", i ? "resource server" : "user account");
            db_finalize(stmt);
            return -1;
        }
        memcpy(ids[i], blob, 16);
        *there[i] = 1;
    }
    out->user_linked = db_column_int(stmt, 1);
    out->resource_server_pin = db_column_int64(stmt, 2);
    db_finalize(stmt);
    return 0;
}

#undef LINKED_RESOURCE_SERVERS
#undef RESOURCE_SERVER_AT
#undef RESOURCE_SERVER_ONLY

int oauth_resource_server_authenticate(db_handle_t *db,
                                        const unsigned char *resource_server_id,
                                        const unsigned char *resource_server_key_id,
                                        const char *secret,
                                        long long *out_pin,
                                        long long *out_key_pin) {
    if (!db || !resource_server_id || !resource_server_key_id || !secret || !out_pin || !out_key_pin) {
        log_error("Invalid arguments to oauth_resource_server_authenticate");
        return -1;
    }

    const char *sql =
        "SELECT RSK.pin, RSK.salt, RSK.hash_iterations, RSK.secret_hash, RS.pin "
        "FROM " TBL_RESOURCE_SERVER_KEY " RSK "
        "JOIN " TBL_RESOURCE_SERVER " RS ON RS.pin = RSK.resource_server_pin "
        "JOIN " TBL_ORGANIZATION " O ON O.pin = RS.organization_pin "
        "WHERE RS.id = " P"1 "
        "AND RSK.id = " P"2 "
        "AND RS.is_active = " BOOL_TRUE " "
        "AND O.is_active = " BOOL_TRUE " "
        "AND RSK.is_active = " BOOL_TRUE " "
        "LIMIT 1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare oauth_resource_server_authenticate statement");
        return -1;
    }

    db_bind_blob(stmt, 1, resource_server_id, 16);
    db_bind_blob(stmt, 2, resource_server_key_id, 16);

    int rc = db_step(stmt);

    if (rc != DB_ROW) {
        db_finalize(stmt);
        if (rc != DB_DONE) {
            log_error("Error looking up resource server key");
            return -1;
        }
        log_debug("Resource server key not found or inactive");
        /* As long as a wrong secret takes, so key ids aren't told apart by time */
        crypto_password_verify_dummy(SECRET_MACHINE, secret, strlen(secret));
        return 0;  /* Not found = invalid credentials */
    }

    long long resource_server_key_pin = db_column_int64(stmt, 0);
    const char *salt_ptr = (const char *)db_column_text(stmt, 1);
    int iterations = db_column_int(stmt, 2);
    const char *hash_ptr = (const char *)db_column_text(stmt, 3);
    long long resource_server_pin = db_column_int64(stmt, 4);

    /* Defensive check - these fields are NOT NULL in schema, but verify anyway */
    if (!salt_ptr || !hash_ptr) {
        log_error("NULL salt or hash in resource_server_key record (should be impossible)");
        db_finalize(stmt);
        return -1;
    }

    /* Copy salt and hash before finalize — column pointers are invalid after */
    char salt[256], hash[256];
    snprintf(salt, sizeof(salt), "%s", salt_ptr);
    snprintf(hash, sizeof(hash), "%s", hash_ptr);

    db_finalize(stmt);

    /* Verify secret against hash */
    int rehash = 0;
    int valid = crypto_password_verify(SECRET_MACHINE, secret, strlen(secret),
                                        salt, iterations, hash, &rehash);
    if (valid == 1 && rehash) {
        /* Hashed under another method or iteration count than the configured ones */
        secret_rehash(db, TBL_RESOURCE_SERVER_KEY, resource_server_key_pin, SECRET_MACHINE, secret, hash);
    }
    OPENSSL_cleanse(salt, sizeof(salt));
    OPENSSL_cleanse(hash, sizeof(hash));

    if (valid < 0) {
        return -1;  /* A stored hash that can't be checked (logged) */
    }
    if (valid != 1) {
        char resource_server_id_hex[33];
        bytes_to_hex(resource_server_id, 16, resource_server_id_hex, sizeof(resource_server_id_hex));
        log_warn("Invalid resource server secret for resource_server_id=%s", resource_server_id_hex);
        return 0;
    }

    *out_pin = resource_server_pin;
    *out_key_pin = resource_server_key_pin;
    char resource_server_id_hex[33];
    bytes_to_hex(resource_server_id, 16, resource_server_id_hex, sizeof(resource_server_id_hex));
    log_info("Resource server authenticated successfully: resource_server_id=%s", resource_server_id_hex);
    return 1;
}

/*
 * When an access token is live. Shared by introspection and /userinfo's
 * oauth_access_token_user, so the two can't drift apart.
 *
 * Everything that withdraws a token is read here, at use time:
 * - Deactivating a client, its organization or a resource server revokes
 *   nothing, so each flag is read. A deactivated organization's or resource
 *   server's credentials can't authenticate to introspect, but this doesn't lean
 *   on that: oauth_access_token_user has no caller to authenticate.
 * - Deactivating a user, unlinking a user from a client, and unlinking a client
 *   from a resource server do revoke (user_set_active, rs_client_user_unlink,
 *   client_resource_server_delete), and the account and both links are read too:
 *   a token issued while one of those was running escapes its sweep. The
 *   revoking is what stops a reactivation or a new link from bringing old tokens
 *   back.
 * - Revoking a grant revokes its tokens (revoke_grant), and for a token a
 *   refresh made, the grant's first refresh token is read too. On PostgreSQL a
 *   refresh in flight while the grant is revoked makes a refresh token and an
 *   access token the revocation can't see. The code exchange makes its access
 *   token together with that first refresh token, which a revocation starts
 *   from, so a revocation never misses that one.
 * A client_credentials token (NULL user) has no account or user link to read,
 * and a universal client's users need no link, as at sign-in.
 */
#define ACCESS_TOKEN_LIVE_FROM \
    "FROM " TBL_ACCESS_TOKEN " at " \
    "INNER JOIN " TBL_CLIENT " c ON c.pin = at.client_pin " \
    "INNER JOIN " TBL_ORGANIZATION " o ON o.pin = c.organization_pin " \
    "INNER JOIN " TBL_RESOURCE_SERVER " rs ON rs.pin = at.resource_server_pin " \
    "LEFT JOIN " TBL_USER_ACCOUNT " ua ON ua.pin = at.user_account_pin "

#define ACCESS_TOKEN_LIVE_WHERE \
    "at.is_revoked = " BOOL_FALSE " " \
    "AND c.is_active = " BOOL_TRUE " " \
    "AND o.is_active = " BOOL_TRUE " " \
    "AND rs.is_active = " BOOL_TRUE " " \
    "AND (at.user_account_pin IS NULL OR ua.is_active = " BOOL_TRUE ") " \
    "AND EXISTS (SELECT 1 FROM " TBL_CLIENT_RESOURCE_SERVER " crs " \
    "            WHERE crs.client_pin = at.client_pin " \
    "            AND crs.resource_server_pin = at.resource_server_pin) " \
    "AND (at.user_account_pin IS NULL OR c.is_universal = " BOOL_TRUE " " \
    "     OR EXISTS (SELECT 1 FROM " TBL_CLIENT_USER " cu " \
    "                WHERE cu.client_pin = at.client_pin " \
    "                AND cu.user_account_pin = at.user_account_pin)) " \
    "AND NOT EXISTS (SELECT 1 FROM " TBL_REFRESH_TOKEN " rt " \
    "                INNER JOIN " TBL_REFRESH_TOKEN " gen1 " \
    "                ON gen1.id = rt.origin_refresh_token_id " \
    "                WHERE rt.id = at.refresh_token_id " \
    "                AND gen1.is_revoked = " BOOL_TRUE ") " \
    "AND (at.expected_expiry IS NULL OR at.expected_expiry > " NOW ") "

int oauth_introspect_token(db_handle_t *db,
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
    (void)token_type_hint;  /* Optional hint per RFC 7662, not used */

    if (!db || !token || !out_active) {
        log_error("Invalid arguments to oauth_introspect_token");
        return -1;
    }

    /* Initialize outputs to inactive state */
    *out_active = 0;
    if (out_scope) *out_scope = NULL;
    if (out_client_id) memset(out_client_id, 0, 16);
    if (out_user_id) memset(out_user_id, 0, 16);
    if (out_resource_server_id) memset(out_resource_server_id, 0, 16);
    if (out_expires_at) *out_expires_at = 0;
    if (out_issued_at) *out_issued_at = 0;

    /* Hash access token for lookup */
    char token_hash[SHA256_HEX_LENGTH];
    if (crypto_sha256_hex(token, strlen(token),
                          token_hash, sizeof(token_hash)) != 0) {
        log_error("Failed to hash token for introspection");
        return -1;
    }

    /* Introspection is primarily for access tokens (resource servers validate them)
     * Refresh tokens are client-facing, not typically introspected by resource servers
     *
     * JOIN to return external UUIDs instead of internal PINs (PINs must never be
     * exposed via API - they are internal database identifiers) */

    const char *sql =
        "SELECT at.scopes, c.id, ua.id, rs.id, "
        UNIX_TS("at.expected_expiry") ", " UNIX_TS("at.issued_at") " "
        ACCESS_TOKEN_LIVE_FROM
        "WHERE at.token = " P"1 "
        "AND at.resource_server_pin = " P"2 "
        "AND " ACCESS_TOKEN_LIVE_WHERE
        "LIMIT 1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare oauth_introspect_token statement");
        return -1;
    }

    db_bind_text(stmt, 1, token_hash, -1);
    db_bind_int64(stmt, 2, resource_server_pin);

    int rc = db_step(stmt);

    if (rc == DB_DONE) {
        db_finalize(stmt);
        /* Token not found, expired, revoked, or wrong resource server */
        log_debug("Token introspection: token not active");
        return 0;  /* Not an error, just inactive token */
    }
    if (rc != DB_ROW) {
        log_error("Token introspection: the token query failed");
        db_finalize(stmt);
        return -1;
    }

    /* Every id that is present must be exactly 16 bytes before the token is
     * called active. Skipping a malformed one would leave the caller's zeroed
     * buffer, and a zero user id is how a client_credentials token looks -- so
     * a user token would introspect as active with no sub. Refuse instead.
     * (The user id may be SQL NULL for client_credentials; that is not malformed.) */
    for (int col = 1; col <= 3; col++) {
        if (db_column_type(stmt, col) == DB_NULL) {
            continue;
        }
        const void *blob = db_column_blob(stmt, col);
        if (!blob || db_column_bytes(stmt, col) != 16) {
            log_error("Token introspection: malformed id in column %d", col);
            db_finalize(stmt);
            return -1;
        }
    }

    /* Token is active - extract details */
    *out_active = 1;

    /* Extract scope (may be NULL) */
    if (out_scope) {
        const char *scopes = db_column_text(stmt, 0);
        if (scopes && db_column_type(stmt, 0) != DB_NULL) {
            *out_scope = str_dup(scopes);
        }
    }

    /* Extract UUIDs (16-byte blobs; lengths validated above). The checks stay at
     * each copy so none of them depends on code above it. */
    if (out_client_id) {
        const void *blob = db_column_blob(stmt, 1);
        if (blob && db_column_bytes(stmt, 1) == 16) memcpy(out_client_id, blob, 16);
    }

    if (out_user_id) {
        /* May be NULL for client_credentials tokens (LEFT JOIN) */
        if (db_column_type(stmt, 2) != DB_NULL) {
            const void *blob = db_column_blob(stmt, 2);
            if (blob && db_column_bytes(stmt, 2) == 16) memcpy(out_user_id, blob, 16);
        }
    }

    if (out_resource_server_id) {
        const void *blob = db_column_blob(stmt, 3);
        if (blob && db_column_bytes(stmt, 3) == 16) memcpy(out_resource_server_id, blob, 16);
    }

    if (out_expires_at) {
        /* Unix timestamp from UNIX_TS() */
        if (db_column_type(stmt, 4) != DB_NULL) {
            *out_expires_at = db_column_int64(stmt, 4);
        }
    }

    if (out_issued_at) {
        /* Unix timestamp from UNIX_TS() */
        if (db_column_type(stmt, 5) != DB_NULL) {
            *out_issued_at = db_column_int64(stmt, 5);
        }
    }

    db_finalize(stmt);

    log_info("Token introspection: token is active");
    return 0;
}

int oauth_access_token_user(db_handle_t *db, const char *token, user_userinfo_t *out) {
    if (!db || !token) {
        log_error("Invalid arguments to oauth_access_token_user");
        return -1;
    }
    if (out) memset(out, 0, sizeof(*out));

    /* Hash access token for lookup */
    char token_hash[SHA256_HEX_LENGTH];
    if (crypto_sha256_hex(token, strlen(token),
                          token_hash, sizeof(token_hash)) != 0) {
        log_error("Failed to hash token for its user");
        return -1;
    }

    /* The predicate oauth_introspect_token() applies, without its resource server; and
       the account's primary address, once it's verified. An unverified one is whatever
       the account holder typed, someone else's included, and an app reading the email
       claim without email_verified would take it for theirs. A verified address is a fact
       the server vouches for, so that's all it releases. */
    const char *sql =
        "SELECT ua.id, ua.username, E.email_address, E.is_verified "
        ACCESS_TOKEN_LIVE_FROM
        "LEFT JOIN " TBL_USER_EMAIL " E "
        "ON E.user_account_pin = ua.pin AND E.is_primary = " BOOL_TRUE " "
        "AND E.is_verified = " BOOL_TRUE " "
        "WHERE at.token = " P"1 "
        "AND " ACCESS_TOKEN_LIVE_WHERE
        "LIMIT 1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare oauth_access_token_user statement");
        return -1;
    }

    db_bind_text(stmt, 1, token_hash, -1);

    int rc = db_step(stmt);
    if (rc != DB_ROW) {
        db_finalize(stmt);
        if (rc == DB_DONE) {
            log_debug("Access token not active (revoked, expired, or unknown)");
            return 0;
        }
        log_error("Error looking up an access token's user");
        return -1;
    }

    int result = 1;
    if (out && db_column_type(stmt, 0) != DB_NULL) {
        const void *id = db_column_blob(stmt, 0);
        if (id && db_column_bytes(stmt, 0) == 16) {
            memcpy(out->user_id, id, 16);
        } else {
            log_error("Invalid user account ID for an access token");
            result = -1;
        }
        const char *username = db_column_text(stmt, 1);  /* NULL: none set */
        const char *email = db_column_text(stmt, 2);
        if ((username && decrypt_field(username, out->username, sizeof(out->username)) != 0) ||
            (email && decrypt_field(email, out->email, sizeof(out->email)) != 0)) {
            log_error("Failed to decrypt an access token's user");
            result = -1;
        }
        out->email_verified = db_column_int(stmt, 3);
    }
    db_finalize(stmt);
    return result;
}

#undef ACCESS_TOKEN_LIVE_FROM
#undef ACCESS_TOKEN_LIVE_WHERE

/*
 * Revoke a grant: every refresh token of the rotation chain that starts at
 * origin (the generation-1 token, which every later generation points back
 * to), and every access token issued under it.
 *
 * Access tokens hang off the chain two ways. One minted by a rotation carries
 * refresh_token_id = the refresh token issued with it. The one minted by the
 * code exchange carries refresh_token_id = NULL and authorization_code_id = the
 * code, which only the generation-1 refresh token also carries. So a grant
 * revoked from its newest refresh token still reaches the exchange's access
 * token and each earlier rotation's.
 *
 * Either argument may be NULL. A replayed code passes its own id, since a
 * client that issues no refresh tokens leaves the code's access token with no
 * chain to be found by. A chain found from a refresh token passes no code, and
 * its generation-1 token supplies it.
 *
 * On PostgreSQL, each statement reads only what was committed when it began. So
 * while a refresh of the grant is in flight, these statements wait on the token
 * being exchanged and revoke it, but miss the refresh token and access token
 * the refresh is making. Those are refused at use instead, because the grant's
 * first token is revoked: by the rotation's UPDATE and by ACCESS_TOKEN_LIVE_WHERE.
 *
 * Runs in the caller's transaction. Returns 0, or -1 on error.
 */
static int revoke_grant(db_handle_t *db, const unsigned char *origin,
                        const unsigned char *code_id,
                        int *out_refresh_revoked, int *out_access_revoked) {
    /* The code's token, the rotations', and the exchange's, each found by an index of its
     * own. As one WHERE with an OR of subqueries, PostgreSQL read the whole table. */
    const char *access_sql =
        "UPDATE " TBL_ACCESS_TOKEN " "
        "SET is_revoked = " BOOL_TRUE ", "
        "revoked_at = " NOW ", "
        "updated_at = " NOW " "
        "WHERE id IN ("
            "SELECT at1.id FROM " TBL_ACCESS_TOKEN " at1 "
            "WHERE at1.authorization_code_id = " P"2 "
            "UNION ALL "
            "SELECT at2.id FROM " TBL_REFRESH_TOKEN " rt2 "
            "JOIN " TBL_ACCESS_TOKEN " at2 ON at2.refresh_token_id = rt2.id "
            "WHERE rt2.id = " P"1 OR rt2.origin_refresh_token_id = " P"1 "
            "UNION ALL "
            "SELECT at3.id FROM " TBL_REFRESH_TOKEN " rt3 "
            "JOIN " TBL_ACCESS_TOKEN " at3 ON at3.authorization_code_id = rt3.authorization_code_id "
            "WHERE rt3.id = " P"1"
        ") AND is_revoked = " BOOL_FALSE " "
        "RETURNING id";

    const char *refresh_sql =
        "UPDATE " TBL_REFRESH_TOKEN " "
        "SET is_revoked = " BOOL_TRUE ", "
        "revoked_at = " NOW ", "
        "updated_at = " NOW " "
        "WHERE (id = " P"1" " OR origin_refresh_token_id = " P"1" ") "
        "AND is_revoked = " BOOL_FALSE " "
        "RETURNING id";

    const char *steps[] = { access_sql, refresh_sql };
    int *counts[] = { out_access_revoked, out_refresh_revoked };

    for (int i = 0; i < 2; i++) {
        db_stmt_t *stmt = NULL;
        if (db_prepare(db, &stmt, steps[i]) != 0) {
            log_error("Failed to prepare a grant's revocation");
            return -1;
        }

        if (origin) {
            db_bind_blob(stmt, 1, origin, 16);
        } else {
            db_bind_null(stmt, 1);
        }
        if (i == 0) {
            if (code_id) {
                db_bind_blob(stmt, 2, code_id, 16);
            } else {
                db_bind_null(stmt, 2);
            }
        }

        int n = 0, rc;
        while ((rc = db_step(stmt)) == DB_ROW) {
            n++;
        }
        db_finalize(stmt);

        if (rc != DB_DONE) {
            log_error("Failed to revoke a grant's tokens");
            return -1;
        }
        *counts[i] = n;
    }

    return 0;
}

/*
 * Revoke a refresh token's whole grant, for POST /revoke.
 *
 * RFC 7009 Section 2.1: revoking a refresh token SHOULD also invalidate the access
 * tokens issued from it. Without this, logging out is theatre — the refresh token dies
 * while the access token someone lifted out of storage keeps working until it expires.
 * That means all of them: a client that has refreshed holds the code exchange's and each
 * rotation's, any of them still in date. Only the newest refresh token works, but one
 * presented from earlier in the chain revokes the newest too, since it's the same grant.
 *
 * Returns: 1 if it is this client's refresh token, 0 if not, -1 on error.
 */
static int revoke_refresh_and_its_access_tokens(db_handle_t *db,
                                                 const char *token_hash,
                                                 long long client_pin) {
    if (db_execute_trusted(db, BEGIN_WRITE) != 0) {
        log_error("Failed to begin refresh token revocation");
        return -1;
    }

    /* Generation 1 has no origin: it is its own */
    const char *origin_sql =
        "SELECT coalesce(origin_refresh_token_id, id) FROM " TBL_REFRESH_TOKEN " "
        "WHERE token = " P"1 "
        "AND client_pin = " P"2";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, origin_sql) != 0) {
        log_error("Failed to prepare refresh token revocation");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    db_bind_text(stmt, 1, token_hash, -1);
    db_bind_int64(stmt, 2, client_pin);

    int rc = db_step(stmt);
    if (rc != DB_ROW) {
        db_finalize(stmt);
        db_execute_trusted(db, "ROLLBACK");
        if (rc == DB_DONE) return 0;  /* Not this client's refresh token */
        log_error("Error looking up the refresh token to revoke");
        return -1;
    }

    unsigned char origin[16];
    const unsigned char *origin_blob = db_column_blob(stmt, 0);
    if (!origin_blob || db_column_bytes(stmt, 0) != 16) {
        db_finalize(stmt);
        db_execute_trusted(db, "ROLLBACK");
        log_error("Invalid refresh token chain origin during revocation");
        return -1;
    }
    memcpy(origin, origin_blob, 16);
    db_finalize(stmt);

    int refresh_revoked = 0, access_revoked = 0;
    if (revoke_grant(db, origin, NULL, &refresh_revoked, &access_revoked) != 0 ||
        db_execute_trusted(db, "COMMIT") != 0) {
        db_execute_trusted(db, "ROLLBACK");
        log_error("Failed to revoke a refresh token's grant");
        return -1;
    }

    log_info("Revoked a refresh token's grant: %d refresh, %d access token(s)",
             refresh_revoked, access_revoked);
    return 1;
}

int oauth_revoke_token(db_handle_t *db,
                       const char *token,
                       const char *token_type_hint,
                       long long client_pin) {
    if (!db || !token) {
        log_error("Invalid arguments to oauth_revoke_token");
        return -1;
    }

    /* Hash token once for all revocation queries */
    char token_hash[SHA256_HEX_LENGTH];
    if (crypto_sha256_hex(token, strlen(token),
                          token_hash, sizeof(token_hash)) != 0) {
        log_error("Failed to hash token for revocation");
        return -1;
    }

    int revoked = 0;

    /* Determine search order based on hint */
    int try_refresh_first = 1;
    if (token_type_hint && strcmp(token_type_hint, "access_token") == 0) {
        try_refresh_first = 0;
    }

    /* Try revoking as refresh token (cascades to its whole grant) */
    if (try_refresh_first) {
        int refresh_rc = revoke_refresh_and_its_access_tokens(db, token_hash, client_pin);
        if (refresh_rc != 0) return refresh_rc == 1 ? 0 : -1;
    }

    /* Try revoking as access token */
    const char *access_sql =
        "UPDATE " TBL_ACCESS_TOKEN " "
        "SET is_revoked = " BOOL_TRUE ", "
        "revoked_at = " NOW ", "
        "updated_at = " NOW " "
        "WHERE token = " P"1 "
        "AND client_pin = " P"2 "
        "AND is_revoked = " BOOL_FALSE " "
        "RETURNING id";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, access_sql) != 0) {
        log_error("Failed to prepare access token revocation");
        return -1;
    }

    db_bind_text(stmt, 1, token_hash, -1);
    db_bind_int64(stmt, 2, client_pin);

    int rc = db_step(stmt);
    db_finalize(stmt);

    if (rc == DB_ROW) {
        revoked = 1;
    } else if (rc != DB_DONE) {
        log_error("Error revoking access token");
        return -1;
    }

    if (revoked) {
        log_info("Revoked access token");
        return 0;
    }

    /* If hint was access_token and we didn't find it, try refresh token as fallback */
    if (!try_refresh_first) {
        int refresh_rc = revoke_refresh_and_its_access_tokens(db, token_hash, client_pin);
        if (refresh_rc != 0) return refresh_rc == 1 ? 0 : -1;
    }

    /* Per RFC 7009: return success even if token not found (prevents enumeration) */
    log_debug("Token not found or already revoked");
    return 0;
}

/* Revoke every grant of a client's, one user's (user_account_pin > 0) or every user's
   (-1), inside the caller's transaction: revoke_grant on each distinct origin. Returns
   how many grants, or -1 (the caller rolls back). */
static int revoke_client_grants_in(db_handle_t *db, long long user_account_pin,
                                   long long client_pin) {
    /* Each grant once: generation 1 has no origin, so it is its own */
    const char *one_user_sql =
        "SELECT DISTINCT coalesce(origin_refresh_token_id, id) FROM " TBL_REFRESH_TOKEN " "
        "WHERE user_account_pin = " P"1 AND client_pin = " P"2 AND is_revoked = " BOOL_FALSE;
    const char *every_user_sql =
        "SELECT DISTINCT coalesce(origin_refresh_token_id, id) FROM " TBL_REFRESH_TOKEN " "
        "WHERE client_pin = " P"1 AND is_revoked = " BOOL_FALSE;
    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, user_account_pin > 0 ? one_user_sql : every_user_sql) != 0) {
        log_error("Failed to prepare the lookup of a client's grants");
        return -1;
    }
    if (user_account_pin > 0) {
        db_bind_int64(stmt, 1, user_account_pin);
        db_bind_int64(stmt, 2, client_pin);
    } else {
        db_bind_int64(stmt, 1, client_pin);
    }

    unsigned char (*origins)[16] = NULL;
    int count = 0, capacity = 0, rc;
    while ((rc = db_step(stmt)) == DB_ROW) {
        if (db_column_bytes(stmt, 0) != 16) {
            rc = -1;
            break;
        }
        if (count == capacity) {
            int grown = capacity ? capacity * 2 : 8;
            void *more = realloc(origins, (size_t)grown * sizeof(*origins));
            if (!more) {
                rc = -1;
                break;
            }
            origins = more;
            capacity = grown;
        }
        memcpy(origins[count++], db_column_blob(stmt, 0), 16);
    }
    db_finalize(stmt);
    if (rc != DB_DONE) {
        free(origins);
        log_error("Error reading a client's grants");
        return -1;
    }

    int refresh_revoked = 0, access_revoked = 0;
    for (int i = 0; i < count; i++) {
        int r = 0, a = 0;
        if (revoke_grant(db, origins[i], NULL, &r, &a) != 0) {
            free(origins);
            return -1;  /* logged */
        }
        refresh_revoked += r;
        access_revoked += a;
    }
    free(origins);
    log_info("Revoked %d grant(s) of a client's%s: %d refresh, %d access token(s)", count,
             user_account_pin > 0 ? ", one user's" : ", every user's", refresh_revoked, access_revoked);
    return count;
}

/* Run an UPDATE ... RETURNING bound to one client's pin, and to one user's (user_account_pin
   > 0) as its second parameter. Returns how many rows it changed, or -1 (logged) */
static int update_client_rows(db_handle_t *db, const char *sql, long long client_pin,
                              long long user_account_pin, const char *what) {
    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare the statement to %s", what);
        return -1;
    }
    db_bind_int64(stmt, 1, client_pin);
    if (user_account_pin > 0) db_bind_int64(stmt, 2, user_account_pin);
    int count = 0, rc;
    while ((rc = db_step(stmt)) == DB_ROW) count++;
    db_finalize(stmt);
    if (rc != DB_DONE) {
        log_error("Failed to %s", what);
        return -1;
    }
    return count;
}

int oauth_revoke_user_client_grants(db_handle_t *db, long long user_account_pin,
                                    long long client_pin) {
    if (db_execute_trusted(db, BEGIN_WRITE) != 0) {
        log_error("Failed to begin revoking a user's grants for a client");
        return -1;
    }

    /* What withdrawal does for every user (oauth_revoke_client_credentials_in), narrowed
       to this one: the codes first, so an exchange under way is waited for or refused;
       then the grants refresh tokens reach; then a live access token no refresh token
       reached, from a sign-in that issued none: a grant of its own */
    const char *codes_sql =
        "UPDATE " TBL_AUTHORIZATION_CODE " "
        "SET is_exchanged = " BOOL_TRUE ", exchanged_at = " NOW ", updated_at = " NOW " "
        "WHERE client_pin = " P"1 AND user_account_pin = " P"2 AND is_exchanged = " BOOL_FALSE " "
        "AND expected_expiry > " NOW " "
        "RETURNING id";
    const char *access_sql =
        "UPDATE " TBL_ACCESS_TOKEN " "
        "SET is_revoked = " BOOL_TRUE ", revoked_at = " NOW ", updated_at = " NOW " "
        "WHERE client_pin = " P"1 AND user_account_pin = " P"2 AND is_revoked = " BOOL_FALSE " "
        "AND expected_expiry > " NOW " "
        "RETURNING id";
    int codes = update_client_rows(db, codes_sql, client_pin, user_account_pin,
                                   "spend a user's codes for a client");
    int grants = codes < 0 ? -1 : revoke_client_grants_in(db, user_account_pin, client_pin);
    int alone = grants < 0 ? -1 : update_client_rows(db, access_sql, client_pin, user_account_pin,
                                                     "revoke a user's access tokens for a client");
    if (alone < 0) {
        db_execute_trusted(db, "ROLLBACK");
        return -1;  /* logged */
    }
    if (db_execute_trusted(db, "COMMIT") != 0) {
        db_execute_trusted(db, "ROLLBACK");
        log_error("Failed to commit revoking a user's grants for a client");
        return -1;
    }
    return grants + alone;
}

int oauth_revoke_client_credentials_in(db_handle_t *db, long long client_pin,
                                       int *out_grants, int *out_codes) {
    *out_grants = 0;
    *out_codes = 0;

    /* The codes first. An exchange under way holds its code's row until it commits, so on
       PostgreSQL this waits for it, and the statements below see the tokens it made; one
       that comes later finds its code spent and is refused as a replay. Only the last
       minute's codes are unexpired, which the expiry index finds. */
    const char *codes_sql =
        "UPDATE " TBL_AUTHORIZATION_CODE " "
        "SET is_exchanged = " BOOL_TRUE ", exchanged_at = " NOW ", updated_at = " NOW " "
        "WHERE client_pin = " P"1 AND is_exchanged = " BOOL_FALSE " "
        "AND expected_expiry > " NOW " "
        "RETURNING id";
    int codes = update_client_rows(db, codes_sql, client_pin, -1, "spend a client's codes");
    if (codes < 0) return -1;

    int grants = revoke_client_grants_in(db, -1, client_pin);
    if (grants < 0) return -1;

    /* A live access token no refresh token reached came from a sign-in that issued none:
       a grant of its own */
    const char *access_sql =
        "UPDATE " TBL_ACCESS_TOKEN " "
        "SET is_revoked = " BOOL_TRUE ", revoked_at = " NOW ", updated_at = " NOW " "
        "WHERE client_pin = " P"1 AND is_revoked = " BOOL_FALSE " "
        "AND expected_expiry > " NOW " "
        "RETURNING id";
    int alone = update_client_rows(db, access_sql, client_pin, -1, "revoke a client's access tokens");
    if (alone < 0) return -1;

    *out_grants = grants + alone;
    *out_codes = codes;
    log_info("Revoked a client's credentials: %d grant(s), %d of them access tokens alone, "
             "and %d unexchanged code(s)", grants + alone, alone, codes);
    return 0;
}

int oauth_revoke_token_chain(db_handle_t *db,
                              const unsigned char *origin_id,
                              int is_authorization_code,
                              int *out_refresh_revoked,
                              int *out_access_revoked) {
    if (!db || !origin_id) {
        log_error("Invalid arguments to oauth_revoke_token_chain");
        return -1;
    }

    int refresh_count = 0;
    int access_count = 0;

    /* Begin transaction for atomicity */
    if (db_execute_trusted(db, BEGIN_WRITE) != 0) {
        log_error("Failed to begin transaction for token chain revocation");
        return -1;
    }

    /* Resolve chain origin: the gen-1 refresh token ID that anchors the chain.
     * Gen 1 has origin_refresh_token_id = NULL in DB, gen 2+ point back to gen 1.
     * For auth code replay, look up gen-1 by authorization_code_id first: a
     * client that issues no refresh tokens has none, and then the code's own
     * access token is the whole grant. */
    unsigned char chain_origin[16];
    const unsigned char *origin = chain_origin;
    const unsigned char *code_id = NULL;

    if (is_authorization_code) {
        code_id = origin_id;

        const char *lookup_sql =
            "SELECT id FROM " TBL_REFRESH_TOKEN " "
            "WHERE authorization_code_id = " P"1 "
            "LIMIT 1";

        db_stmt_t *lookup_stmt = NULL;
        if (db_prepare(db, &lookup_stmt, lookup_sql) != 0) {
            db_execute_trusted(db, "ROLLBACK");
            log_error("Failed to prepare chain origin lookup");
            return -1;
        }

        db_bind_blob(lookup_stmt, 1, origin_id, 16);

        int rc = db_step(lookup_stmt);
        if (rc == DB_ROW) {
            const unsigned char *id_blob = db_column_blob(lookup_stmt, 0);
            int blob_len = db_column_bytes(lookup_stmt, 0);
            if (!id_blob || blob_len != 16) {
                db_finalize(lookup_stmt);
                db_execute_trusted(db, "ROLLBACK");
                log_error("Invalid refresh token ID length in chain lookup");
                return -1;
            }
            memcpy(chain_origin, id_blob, 16);
        } else if (rc == DB_DONE) {
            origin = NULL;
        } else {
            db_finalize(lookup_stmt);
            db_execute_trusted(db, "ROLLBACK");
            log_error("Error in chain origin lookup");
            return -1;
        }
        db_finalize(lookup_stmt);
    } else {
        /* origin_id is already the gen-1 refresh token ID */
        memcpy(chain_origin, origin_id, 16);
    }

    if (revoke_grant(db, origin, code_id, &refresh_count, &access_count) != 0) {
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    if (refresh_count == 0 && access_count == 0) {
        db_execute_trusted(db, "ROLLBACK");
        log_debug("No tokens found to revoke for chain");
        if (out_refresh_revoked) *out_refresh_revoked = 0;
        if (out_access_revoked) *out_access_revoked = 0;
        return 0;
    }

    /* Commit transaction */
    if (db_execute_trusted(db, "COMMIT") != 0) {
        db_execute_trusted(db, "ROLLBACK");
        log_error("Failed to commit token chain revocation");
        return -1;
    }

    log_warn("Revoked token chain: %d refresh tokens, %d access tokens",
             refresh_count, access_count);

    if (out_refresh_revoked) *out_refresh_revoked = refresh_count;
    if (out_access_revoked) *out_access_revoked = access_count;

    return 0;
}

void log_key_usage(db_handle_t *db, key_usage_type_t type, long long key_pin,
                   const char *operation, const char *source_ip,
                   const char *user_agent) {
    const char *table;
    const char *pin_col;

    switch (type) {
    case KEY_USAGE_CLIENT:
        table = TBL_CLIENT_KEY_USAGE;
        pin_col = "client_key_pin";
        break;
    case KEY_USAGE_RESOURCE_SERVER:
        table = TBL_RESOURCE_SERVER_KEY_USAGE;
        pin_col = "resource_server_key_pin";
        break;
    case KEY_USAGE_ORGANIZATION:
        table = TBL_ORGANIZATION_KEY_USAGE;
        pin_col = "organization_key_pin";
        break;
    default:
        log_warn("log_key_usage: unknown type %d", type);
        return;
    }

    /* On PostgreSQL this row's commit doesn't wait for the disk. It's all that /introspect
     * writes, once a call, and waiting took most of the call's time. set_config's last
     * argument makes it this one statement's: whatever commits next on the connection
     * waits. So never run this inside a caller's transaction, whose commit wouldn't.
     *
     * If the database's host crashes, the rows of the last 0.6 s can be lost (three times
     * wal_writer_delay), except those another commit has come after, which took them to disk
     * with it. SQLite commits everything on such terms (synchronous = NORMAL, db_connect). */
#ifdef DB_BACKEND_POSTGRESQL
    static const char *const no_wait = " RETURNING set_config('synchronous_commit', 'off', true)";
#else
    static const char *const no_wait = "";
#endif

    /* Build SQL dynamically since table/column differ per type */
    char sql[384];
    int n = snprintf(sql, sizeof(sql),
        "INSERT INTO %s (%s, authenticated_at, source_ip, user_agent, operation) "
        "VALUES (" P"1, " NOW ", " P"2, " P"3, " P"4)%s",
        table, pin_col, no_wait);

    if (n < 0 || (size_t)n >= sizeof(sql)) {
        log_warn("log_key_usage: SQL buffer too small");
        return;
    }

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_warn("log_key_usage: failed to prepare statement");
        return;
    }

    db_bind_int64(stmt, 1, key_pin);

    db_bind_text_or_null(stmt, 2, source_ip);

    if (user_agent) {
        int ua_len = (int)strlen(user_agent);
        if (ua_len > 512) ua_len = 512;
        db_bind_text(stmt, 3, user_agent, ua_len);
    } else {
        db_bind_null(stmt, 3);
    }

    db_bind_text_or_null(stmt, 4, operation);

    int rc = db_step(stmt);
    if (rc != DB_ROW && rc != DB_DONE)
        log_warn("log_key_usage: INSERT failed for %s", table);

    db_finalize(stmt);
}
