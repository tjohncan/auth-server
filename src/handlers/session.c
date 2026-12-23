#include "handlers/session.h"
#include "db/queries/user.h"
#include "db/queries/oauth.h"
#include "crypto/random.h"
#include "util/log.h"
#include "util/data.h"
#include <openssl/crypto.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* Session token size: 32 bytes (256 bits) */
#define SESSION_TOKEN_BYTES 32

int session_authenticate_and_create(db_handle_t *db,
                                     const char *username,
                                     const char *password,
                                     const char *source_ip,
                                     const char *user_agent,
                                     int session_ttl_seconds,
                                     char **out_session_token,
                                     long long *out_user_pin,
                                     int *out_require_mfa) {
    /* username may be an email address (routed by @ detection below) */
    if (!db || !username || !password || !out_session_token || !out_user_pin || !out_require_mfa) {
        log_error("Invalid arguments to session_authenticate_and_create");
        return -2;
    }

    /* Step 1: Verify password and get user PIN and ID */
    long long user_pin = 0;
    unsigned char user_id[16];
    int valid;

    /* No username has an '@', so one means an address, in every build. Only a
       verified address signs in, and only a link that reached the mailbox verifies
       one, so on a server that can't email, an address finds an account only if it
       was verified while the server could; its accounts sign in by username */
    if (strchr(username, '@'))
        valid = user_verify_password_by_email(db, username, password, &user_pin, user_id,
                                              out_require_mfa);
    else
        valid = user_verify_password(db, username, password, &user_pin, user_id, out_require_mfa);

    if (valid != 1) {
        if (valid == 0) {
            log_warn("Authentication failed (invalid credentials)");
            return -1;
        }
        log_error("Error verifying password");
        return -2;
    }

    /* Convert user_id to hex for logging */
    char user_id_hex[33];
    bytes_to_hex(user_id, 16, user_id_hex, sizeof(user_id_hex));

    /* Step 2: Generate session token */
    size_t token_buf_size = crypto_token_encoded_size(SESSION_TOKEN_BYTES);
    char *session_token = malloc(token_buf_size);
    if (!session_token) {
        log_error("Failed to allocate memory for session token");
        return -2;
    }

    int token_len = crypto_random_token(session_token, token_buf_size, SESSION_TOKEN_BYTES);
    if (token_len <= 0) {
        log_error("Failed to generate session token");
        OPENSSL_cleanse(session_token, token_buf_size);
        free(session_token);
        return -2;
    }

    /* Step 3: Create session in database */
    unsigned char session_id[16];
    int rc = oauth_session_create(db, user_pin, user_id, session_token,
                                  "password",  /* authentication_method */
                                  source_ip, user_agent,
                                  session_ttl_seconds,
                                  session_id);

    if (rc != 0) {
        log_error("Failed to create session for user_id=%s", user_id_hex);
        OPENSSL_cleanse(session_token, token_buf_size);
        free(session_token);
        return -2;
    }

    /* Success */
    *out_session_token = session_token;  /* Caller must free */
    *out_user_pin = user_pin;

    log_info("Created session for user_id=%s", user_id_hex);
    return 0;
}
