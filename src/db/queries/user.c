#define _POSIX_C_SOURCE 200809L

#include "db/queries/user.h"
#include "db/queries/oauth.h"
#include "db/db_sql.h"
#include "crypto/random.h"
#include "crypto/password.h"
#include "db/queries/secret.h"
#include "crypto/encrypt.h"
#include "crypto/hmac.h"
#include "crypto/sha256.h"
#include "util/log.h"
#include "util/data.h"
#include "util/str.h"
#include "util/validation.h"
#include <openssl/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Token size: 32 random bytes = 43 chars base64url + null */
#define VERIFICATION_TOKEN_BYTES 32
#define VERIFICATION_TOKEN_BUF_SIZE 44

int user_username_exists(db_handle_t *db, const char *username) {
    if (!db || !username) {
        log_error("Invalid arguments to user_username_exists");
        return -1;
    }

    /* Compute HMAC hash for lookup */
    char lower_buf[256];
    str_to_lower(lower_buf, sizeof(lower_buf), username);
    char hash_hex[HMAC_SHA256_HEX_LENGTH];
    if (hash_field(lower_buf, hash_hex, sizeof(hash_hex)) != 0) {
        log_error("Failed to hash username for existence check");
        return -1;
    }

    /* Every account, active or not, as the unique index counts them (user.h) */
    const char *sql =
        "SELECT 1 FROM " TBL_USER_ACCOUNT " "
        "WHERE username_hash = " P"1 "
        "LIMIT 1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare user_username_exists statement");
        return -1;
    }

    db_bind_text(stmt, 1, hash_hex, -1);

    int rc = db_step(stmt);
    db_finalize(stmt);

    if (rc == DB_ROW) {
        return 1;  /* Exists */
    } else if (rc == DB_DONE) {
        return 0;  /* Does not exist */
    } else {
        log_error("Error checking username existence");
        return -1;
    }
}

int user_email_exists(db_handle_t *db, const char *email, long long user_account_pin) {
    if (!db || !email) {
        log_error("Invalid arguments to user_email_exists");
        return -1;
    }

    /* Compute HMAC hash for lookup */
    char lower_buf[256];
    str_to_lower(lower_buf, sizeof(lower_buf), email);
    char hash_hex[HMAC_SHA256_HEX_LENGTH];
    if (hash_field(lower_buf, hash_hex, sizeof(hash_hex)) != 0) {
        log_error("Failed to hash email for existence check");
        return -1;
    }

    const char *sql =
        "SELECT 1 FROM " TBL_USER_EMAIL " "
        "WHERE user_account_pin = " P"1 AND email_hash = " P"2 "
        "UNION ALL "
        "SELECT 1 FROM " TBL_USER_EMAIL " "
        "WHERE email_hash = " P"3 AND is_verified = " BOOL_TRUE " "
        "LIMIT 1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare user_email_exists statement");
        return -1;
    }

    db_bind_int64(stmt, 1, user_account_pin);
    db_bind_text(stmt, 2, hash_hex, -1);
    db_bind_text(stmt, 3, hash_hex, -1);

    int rc = db_step(stmt);
    db_finalize(stmt);

    if (rc == DB_ROW) {
        return 1;  /* Taken */
    } else if (rc == DB_DONE) {
        return 0;  /* Available */
    } else {
        log_error("Error checking email existence");
        return -1;
    }
}

int user_id_exists(db_handle_t *db, const unsigned char *user_id, int active_only) {
    if (!db || !user_id) {
        log_error("Invalid arguments to user_id_exists");
        return -1;
    }

    const char *sql = active_only
        ? "SELECT 1 FROM " TBL_USER_ACCOUNT " "
          "WHERE id = " P"1 AND is_active = " BOOL_TRUE " "
          "LIMIT 1"
        : "SELECT 1 FROM " TBL_USER_ACCOUNT " WHERE id = " P"1 LIMIT 1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare user_id_exists statement");
        return -1;
    }

    db_bind_blob(stmt, 1, user_id, 16);

    int rc = db_step(stmt);
    db_finalize(stmt);

    if (rc == DB_ROW) {
        return 1;  /* Exists */
    } else if (rc == DB_DONE) {
        return 0;  /* Does not exist */
    } else {
        log_error("Error checking user ID existence");
        return -1;
    }
}

int user_lookup_id_by_username(db_handle_t *db, const char *username, int active_only,
                                unsigned char *out_user_id) {
    if (!db || !username || !out_user_id) {
        log_error("Invalid arguments to user_lookup_id_by_username");
        return -1;
    }

    /* Compute HMAC hash for lookup */
    char lower_buf[256];
    str_to_lower(lower_buf, sizeof(lower_buf), username);
    char hash_hex[HMAC_SHA256_HEX_LENGTH];
    if (hash_field(lower_buf, hash_hex, sizeof(hash_hex)) != 0) {
        log_error("Failed to hash username for lookup");
        return -1;
    }

    const char *sql = active_only
        ? "SELECT id FROM " TBL_USER_ACCOUNT " "
          "WHERE username_hash = " P"1 AND is_active = " BOOL_TRUE " "
          "LIMIT 1"
        : "SELECT id FROM " TBL_USER_ACCOUNT " WHERE username_hash = " P"1 LIMIT 1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare user_lookup_id_by_username statement");
        return -1;
    }

    db_bind_text(stmt, 1, hash_hex, -1);

    int rc = db_step(stmt);

    if (rc == DB_ROW) {
        const unsigned char *id_blob = db_column_blob(stmt, 0);
        int blob_len = db_column_bytes(stmt, 0);

        if (blob_len != 16) {
            log_error("Invalid user ID length: %d", blob_len);
            db_finalize(stmt);
            return -1;
        }

        memcpy(out_user_id, id_blob, 16);
        db_finalize(stmt);
        return 0;
    } else if (rc == DB_DONE) {
        db_finalize(stmt);
        log_debug("User not found by username");
        return 1;
    } else {
        log_error("Error looking up user by username");
        db_finalize(stmt);
        return -1;
    }
}

int user_create(db_handle_t *db, const char *username,
                const char *email, const char *password,
                unsigned char *out_user_id) {
    if (!db || !password || !out_user_id) {
        log_error("Invalid arguments to user_create");
        return -1;
    }

    /* At least one of username or email must be provided */
    if (!username && !email) {
        log_error("Must provide either username or email");
        return -1;
    }

    /* Generate UUID for user */
    unsigned char id[16];
    if (crypto_random_bytes(id, sizeof(id)) != 0) {
        log_error("Failed to generate UUID for user");
        return -1;
    }

    /* Hash password */
    char salt[PASSWORD_SALT_HEX_MAX_LENGTH];
    int iterations;
    char hash[PASSWORD_HASH_MAX_LENGTH];

    int hash_rc = crypto_password_hash(SECRET_USER, password, strlen(password),
                            salt, sizeof(salt),
                            &iterations,
                            hash, sizeof(hash));
    if (hash_rc != 0) {
        OPENSSL_cleanse(salt, sizeof(salt));
        if (hash_rc == -2) {
            log_info("Password refused: its length is out of range");
            return -2;
        }
        log_error("Failed to hash password");
        return -1;
    }

    /* Encrypt username and compute hash */
    char encrypted_username[512];
    char username_hash[HMAC_SHA256_HEX_LENGTH];
    if (username) {
        if (encrypt_field(username, encrypted_username, sizeof(encrypted_username)) != 0) {
            log_error("Failed to encrypt username");
            OPENSSL_cleanse(salt, sizeof(salt));
            OPENSSL_cleanse(hash, sizeof(hash));
            return -1;
        }
        char lower_buf[256];
        str_to_lower(lower_buf, sizeof(lower_buf), username);
        if (hash_field(lower_buf, username_hash, sizeof(username_hash)) != 0) {
            log_error("Failed to hash username");
            OPENSSL_cleanse(salt, sizeof(salt));
            OPENSSL_cleanse(hash, sizeof(hash));
            return -1;
        }
    }

    /* Encrypt email and compute hash */
    char encrypted_email[512];
    char email_hash[HMAC_SHA256_HEX_LENGTH];
    if (email) {
        if (encrypt_field(email, encrypted_email, sizeof(encrypted_email)) != 0) {
            log_error("Failed to encrypt email");
            OPENSSL_cleanse(salt, sizeof(salt));
            OPENSSL_cleanse(hash, sizeof(hash));
            return -1;
        }
        char lower_buf[256];
        str_to_lower(lower_buf, sizeof(lower_buf), email);
        if (hash_field(lower_buf, email_hash, sizeof(email_hash)) != 0) {
            log_error("Failed to hash email");
            OPENSSL_cleanse(salt, sizeof(salt));
            OPENSSL_cleanse(hash, sizeof(hash));
            return -1;
        }
    }

    /* Begin transaction if email provided (multi-table insert) */
    if (email) {
        if (db_execute_trusted(db, BEGIN_WRITE) != 0) {
            log_error("Failed to begin transaction");
            OPENSSL_cleanse(salt, sizeof(salt));
            OPENSSL_cleanse(hash, sizeof(hash));
            return -1;
        }
    }

    /* Insert user_account with RETURNING clause */
    const char *sql =
        "INSERT INTO " TBL_USER_ACCOUNT " "
        "(id, username, username_hash, salt, hash_iterations, secret_hash) "
        "VALUES (" P"1, " P"2, " P"3, " P"4, " P"5, " P"6) "
        "RETURNING pin";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare user_create statement");
        if (email) db_execute_trusted(db, "ROLLBACK");
        OPENSSL_cleanse(salt, sizeof(salt));
        OPENSSL_cleanse(hash, sizeof(hash));
        return -1;
    }

    db_bind_blob(stmt, 1, id, sizeof(id));

    if (username) {
        db_bind_text(stmt, 2, encrypted_username, -1);
        db_bind_text(stmt, 3, username_hash, -1);
    } else {
        db_bind_null(stmt, 2);
        db_bind_null(stmt, 3);
    }

    db_bind_text(stmt, 4, salt, -1);
    db_bind_int(stmt, 5, iterations);
    db_bind_text(stmt, 6, hash, -1);

    int rc = db_step(stmt);

    if (rc != DB_ROW) {
        log_error("Failed to insert user_account");
        db_finalize(stmt);
        if (email) db_execute_trusted(db, "ROLLBACK");
        OPENSSL_cleanse(salt, sizeof(salt));
        OPENSSL_cleanse(hash, sizeof(hash));
        return -1;
    }

    long long user_pin = db_column_int64(stmt, 0);
    db_finalize(stmt);

    OPENSSL_cleanse(salt, sizeof(salt));
    OPENSSL_cleanse(hash, sizeof(hash));

    /* Insert user_email if provided */
    if (email) {
        const char *email_sql =
            "INSERT INTO " TBL_USER_EMAIL " "
            "(user_account_pin, email_address, email_hash, is_primary) "
            "VALUES (" P"1, " P"2, " P"3, " BOOL_TRUE ")";

        db_stmt_t *email_stmt = NULL;
        if (db_prepare(db, &email_stmt, email_sql) != 0) {
            log_error("Failed to prepare user_email insert");
            db_execute_trusted(db, "ROLLBACK");
            return -1;
        }

        db_bind_int64(email_stmt, 1, user_pin);
        db_bind_text(email_stmt, 2, encrypted_email, -1);
        db_bind_text(email_stmt, 3, email_hash, -1);

        rc = db_step(email_stmt);
        db_finalize(email_stmt);

        if (rc != DB_DONE) {
            log_error("Failed to insert user_email");
            db_execute_trusted(db, "ROLLBACK");
            return -1;
        }

        /* Commit transaction */
        if (db_execute_trusted(db, "COMMIT") != 0) {
            log_error("Failed to commit transaction");
            db_execute_trusted(db, "ROLLBACK");
            return -1;
        }
    }

    /* Copy UUID to output */
    memcpy(out_user_id, id, 16);

    /* Log UUID only (username/email are PII) */
    char id_hex[33];
    bytes_to_hex(id, sizeof(id), id_hex, sizeof(id_hex));
    log_info("Created user: id=%s", id_hex);
    return 0;
}

int user_verify_password(db_handle_t *db, const char *username,
                         const char *password, long long *out_pin,
                         unsigned char *out_id, int *out_require_mfa) {
    if (!db || !username || !password) {
        log_error("Invalid arguments to user_verify_password");
        return -1;
    }

    /* Compute HMAC hash for lookup */
    char lower_buf[256];
    str_to_lower(lower_buf, sizeof(lower_buf), username);
    char hash_hex[HMAC_SHA256_HEX_LENGTH];
    if (hash_field(lower_buf, hash_hex, sizeof(hash_hex)) != 0) {
        log_error("Failed to hash username for password verification");
        return -1;
    }

    const char *sql =
        "SELECT pin, id, salt, hash_iterations, secret_hash, require_mfa FROM " TBL_USER_ACCOUNT " "
        "WHERE username_hash = " P"1 AND is_active = " BOOL_TRUE " "
        "AND secret_hash IS NOT NULL "
        "LIMIT 1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare user_verify_password statement");
        return -1;
    }

    db_bind_text(stmt, 1, hash_hex, -1);

    int rc = db_step(stmt);

    if (rc != DB_ROW) {
        db_finalize(stmt);
        if (rc != DB_DONE) {
            log_error("Failed to look up user for password verification");
            return -1;
        }
        /* Perform dummy verification to equalize timing (prevents user enumeration) */
        crypto_password_verify_dummy(SECRET_USER, password, strlen(password));
        return 0;  /* User not found = invalid password */
    }

    long long pin = db_column_int64(stmt, 0);
    const unsigned char *id = db_column_blob(stmt, 1);
    int id_len = db_column_bytes(stmt, 1);
    const char *salt_ptr = (const char *)db_column_text(stmt, 2);
    int iterations = db_column_int(stmt, 3);
    const char *hash_ptr = (const char *)db_column_text(stmt, 4);
    int require_mfa = db_column_int(stmt, 5);

    if (!id || id_len != 16 || !salt_ptr || !hash_ptr) {
        log_error("NULL or malformed fields in user_account");
        db_finalize(stmt);
        return -1;
    }

    /* Copy column data before finalize — pointers are invalid after */
    unsigned char user_id[16];
    memcpy(user_id, id, 16);
    char salt[256], hash[256];
    snprintf(salt, sizeof(salt), "%s", salt_ptr);
    snprintf(hash, sizeof(hash), "%s", hash_ptr);

    db_finalize(stmt);

    /* Verify password using crypto module */
    int rehash = 0;
    int valid = crypto_password_verify(SECRET_USER, password, strlen(password),
                                       salt, iterations, hash, &rehash);
    if (valid == 1 && rehash) {
        /* Hashed under another method or iteration count than the configured ones */
        secret_rehash(db, TBL_USER_ACCOUNT, pin, SECRET_USER, password, hash);
    }
    OPENSSL_cleanse(salt, sizeof(salt));
    OPENSSL_cleanse(hash, sizeof(hash));

    /* If password valid, return what was requested */
    if (valid == 1) {
        if (out_pin != NULL) {
            *out_pin = pin;
        }
        if (out_id != NULL) {
            memcpy(out_id, user_id, 16);
        }
        if (out_require_mfa != NULL) {
            *out_require_mfa = require_mfa;
        }
    }

    return valid;  /* 1 if valid, 0 if invalid, -1 on error */
}

int user_verify_password_by_email(db_handle_t *db, const char *email,
                                   const char *password, long long *out_pin,
                                   unsigned char *out_id, int *out_require_mfa) {
    if (!db || !email || !password) {
        log_error("Invalid arguments to user_verify_password_by_email");
        return -1;
    }

    /* Compute HMAC hash for lookup */
    char lower_buf[256];
    str_to_lower(lower_buf, sizeof(lower_buf), email);
    char hash_hex[HMAC_SHA256_HEX_LENGTH];
    if (hash_field(lower_buf, hash_hex, sizeof(hash_hex)) != 0) {
        log_error("Failed to hash email for password verification");
        return -1;
    }

    const char *sql =
        "SELECT ua.pin, ua.id, ua.salt, ua.hash_iterations, ua.secret_hash, ua.require_mfa "
        "FROM " TBL_USER_EMAIL " ue "
        "JOIN " TBL_USER_ACCOUNT " ua ON ua.pin = ue.user_account_pin "
        "WHERE ue.email_hash = " P"1 AND ue.is_verified = " BOOL_TRUE " "
        "AND ua.is_active = " BOOL_TRUE " "
        "AND ua.secret_hash IS NOT NULL "
        "LIMIT 1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare user_verify_password_by_email statement");
        return -1;
    }

    db_bind_text(stmt, 1, hash_hex, -1);

    int rc = db_step(stmt);

    if (rc != DB_ROW) {
        db_finalize(stmt);
        if (rc != DB_DONE) {
            log_error("Failed to look up user by email for password verification");
            return -1;
        }
        /* Dummy verification to equalize timing */
        crypto_password_verify_dummy(SECRET_USER, password, strlen(password));
        return 0;
    }

    long long pin = db_column_int64(stmt, 0);
    const unsigned char *id = db_column_blob(stmt, 1);
    int id_len = db_column_bytes(stmt, 1);
    const char *salt_ptr = (const char *)db_column_text(stmt, 2);
    int iterations = db_column_int(stmt, 3);
    const char *hash_ptr = (const char *)db_column_text(stmt, 4);
    int require_mfa = db_column_int(stmt, 5);

    if (!id || id_len != 16 || !salt_ptr || !hash_ptr) {
        log_error("NULL or malformed fields in user_account (email login)");
        db_finalize(stmt);
        return -1;
    }

    /* Copy column data before finalize */
    unsigned char user_id[16];
    memcpy(user_id, id, 16);
    char salt[256], hash[256];
    snprintf(salt, sizeof(salt), "%s", salt_ptr);
    snprintf(hash, sizeof(hash), "%s", hash_ptr);

    db_finalize(stmt);

    int rehash = 0;
    int valid = crypto_password_verify(SECRET_USER, password, strlen(password),
                                       salt, iterations, hash, &rehash);
    if (valid == 1 && rehash) {
        /* Hashed under another method or iteration count than the configured ones */
        secret_rehash(db, TBL_USER_ACCOUNT, pin, SECRET_USER, password, hash);
    }
    OPENSSL_cleanse(salt, sizeof(salt));
    OPENSSL_cleanse(hash, sizeof(hash));

    if (valid == 1) {
        if (out_pin != NULL) {
            *out_pin = pin;
        }
        if (out_id != NULL) {
            memcpy(out_id, user_id, 16);
        }
        if (out_require_mfa != NULL) {
            *out_require_mfa = require_mfa;
        }
    }

    return valid;
}

int user_make_org_admin(db_handle_t *db, const unsigned char *user_id,
                        const char *org_code_name) {
    if (!db || !user_id || !org_code_name) {
        log_error("Invalid arguments to user_make_org_admin");
        return -1;
    }

    const char *sql =
        "INSERT INTO " TBL_ORGANIZATION_ADMIN " (organization_pin, user_account_pin) "
        "SELECT A.pin, B.pin "
        "FROM " TBL_ORGANIZATION " A "
        "CROSS JOIN " TBL_USER_ACCOUNT " B "
        "LEFT JOIN " TBL_ORGANIZATION_ADMIN " C "
        "  ON C.organization_pin = A.pin AND C.user_account_pin = B.pin "
        "WHERE A.code_name = " P"1 AND B.id = " P"2 AND C.pin IS NULL "
        "LIMIT 1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare user_make_org_admin statement");
        return -1;
    }

    db_bind_text(stmt, 1, org_code_name, -1);
    db_bind_blob(stmt, 2, user_id, 16);

    int rc = db_step(stmt);
    db_finalize(stmt);

    if (rc != DB_DONE) {
        log_error("Failed to insert organization_admin");
        return -1;
    }

    log_info("Made user org admin: org='%s'", org_code_name);
    return 0;
}

int user_remove_org_admin(db_handle_t *db, const unsigned char *user_id,
                          const char *org_code_name) {
    if (!db || !user_id || !org_code_name) {
        log_error("Invalid arguments to user_remove_org_admin");
        return -1;
    }

    const char *sql =
        "DELETE FROM " TBL_ORGANIZATION_ADMIN " "
        "WHERE organization_pin = (SELECT pin FROM " TBL_ORGANIZATION " "
        "                          WHERE code_name = " P"1) "
        "AND user_account_pin = (SELECT pin FROM " TBL_USER_ACCOUNT " WHERE id = " P"2) "
        "RETURNING pin";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare user_remove_org_admin statement");
        return -1;
    }

    db_bind_text(stmt, 1, org_code_name, -1);
    db_bind_blob(stmt, 2, user_id, 16);

    int rc = db_step(stmt);
    db_finalize(stmt);

    if (rc == DB_ROW) {
        log_info("Removed user org admin: org='%s'", org_code_name);
        return 0;
    }
    if (rc == DB_DONE) return 1;
    log_error("Failed to delete organization_admin");
    return -1;
}

int user_list_org_admins(db_handle_t *db, const char *org_code_name, int max,
                         org_admin_t **out, int *out_count, int *out_total) {
    if (!db || !org_code_name || max <= 0 || !out || !out_count) {
        log_error("Invalid arguments to user_list_org_admins");
        return -1;
    }
    *out = NULL;
    *out_count = 0;
    if (out_total) *out_total = 0;

    const char *sql =
        "SELECT U.id, U.username, U.is_active, COUNT(*) OVER() "
        "FROM " TBL_ORGANIZATION_ADMIN " OA "
        "JOIN " TBL_ORGANIZATION " O ON O.pin = OA.organization_pin "
        "JOIN " TBL_USER_ACCOUNT " U ON U.pin = OA.user_account_pin "
        "WHERE O.code_name = " P"1 "
        "ORDER BY OA.pin "
        "LIMIT " P"2";

    org_admin_t *list = calloc((size_t)max, sizeof(*list));
    if (!list) {
        log_error("Failed to allocate the organization's admins");
        return -1;
    }

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare user_list_org_admins statement");
        free(list);
        return -1;
    }
    db_bind_text(stmt, 1, org_code_name, -1);
    db_bind_int(stmt, 2, max);

    int n = 0, total = 0, failed = 0, rc;
    while ((rc = db_step(stmt)) == DB_ROW && n < max) {
        const unsigned char *id_blob = db_column_blob(stmt, 0);
        if (!id_blob || db_column_bytes(stmt, 0) != 16) {
            log_error("Invalid user ID in an organization's admins");
            failed = 1;
            break;
        }
        memcpy(list[n].user_id, id_blob, 16);
        const char *encrypted = (const char *)db_column_text(stmt, 1);
        if (encrypted && decrypt_field(encrypted, list[n].username,
                                       sizeof(list[n].username)) != 0) {
            log_error("Failed to decrypt an organization admin's username");
            failed = 1;
            break;
        }
        list[n].is_active = db_column_int(stmt, 2);
        total = db_column_int(stmt, 3);
        n++;
    }
    db_finalize(stmt);

    if (failed || (rc != DB_DONE && rc != DB_ROW)) {
        for (int i = 0; i < n; i++) OPENSSL_cleanse(list[i].username, sizeof(list[i].username));
        free(list);
        if (!failed) log_error("Failed to list an organization's admins");
        return -1;
    }
    if (n == 0) {
        free(list);
        list = NULL;
    }
    *out = list;
    *out_count = n;
    if (out_total) *out_total = total;
    return 0;
}

int user_get_management_ui_setups(db_handle_t *db, long long user_account_pin,
                                   const char *callback_url, const char *api_url,
                                   int limit, int offset,
                                   management_ui_setup_t **out_setups, int *out_count) {
    if (!db || !callback_url || !api_url || !out_setups || !out_count) {
        log_error("Invalid arguments to user_get_management_ui_setups");
        return -1;
    }

    if (limit <= 0 || offset < 0) {
        log_error("Invalid limit/offset parameters: limit=%d, offset=%d", limit, offset);
        return -1;
    }

    const char *sql =
        "SELECT DISTINCT "
        "  D.code_name, D.display_name, "
        "  C.id, C.code_name, C.display_name, "
        "  F.address "
        "FROM " TBL_USER_ACCOUNT " A "
        /* Asked by the pair, which client_user's index is on: joined by the user alone,
           it was read whole */
        "JOIN " TBL_CLIENT " C ON C.is_universal = " BOOL_TRUE " "
        "  OR EXISTS (SELECT 1 FROM " TBL_CLIENT_USER " B "
        "             WHERE B.client_pin = C.pin AND B.user_account_pin = A.pin) "
        "JOIN " TBL_ORGANIZATION " D ON C.organization_pin = D.pin "
        "JOIN " TBL_CLIENT_RESOURCE_SERVER " E ON C.pin = E.client_pin "
        "JOIN " TBL_RESOURCE_SERVER " F ON E.resource_server_pin = F.pin "
        "JOIN " TBL_CLIENT_REDIRECT_URI " G ON C.pin = G.client_pin "
        "WHERE A.pin = " P"1 "
        "  AND A.is_active = " BOOL_TRUE " "
        "  AND D.is_active = " BOOL_TRUE " "
        "  AND C.is_active = " BOOL_TRUE " "
        "  AND F.is_active = " BOOL_TRUE " "
        "  AND G.redirect_uri = " P"2 "
        "  AND F.address = " P"3 "
        "ORDER BY D.code_name ASC, C.code_name ASC "
        "LIMIT " P"4 OFFSET " P"5";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare user_get_management_ui_setups statement");
        return -1;
    }

    db_bind_int64(stmt, 1, user_account_pin);
    db_bind_text(stmt, 2, callback_url, -1);
    db_bind_text(stmt, 3, api_url, -1);
    db_bind_int(stmt, 4, limit);
    db_bind_int(stmt, 5, offset);

    /* Build linked list */
    db_result_node_t *list = NULL, *list_tail = NULL;

    int rc;
    while ((rc = db_step(stmt)) == DB_ROW) {
        management_ui_setup_t setup;

        /* Extract row data */
        const char *org_code_name = (const char *)db_column_text(stmt, 0);
        const char *org_display_name = (const char *)db_column_text(stmt, 1);
        const unsigned char *client_id = db_column_blob(stmt, 2);
        int client_id_len = db_column_bytes(stmt, 2);
        const char *client_code_name = (const char *)db_column_text(stmt, 3);
        const char *client_display_name = (const char *)db_column_text(stmt, 4);
        const char *rs_address = (const char *)db_column_text(stmt, 5);

        /* Copy to struct (str_copy handles NULL; client_id must be checked --
           for length too: a short blob is non-NULL and would over-read) */
        if (!client_id || client_id_len != 16) continue;
        str_copy(setup.org_code_name, sizeof(setup.org_code_name), org_code_name);
        str_copy(setup.org_display_name, sizeof(setup.org_display_name), org_display_name);
        memcpy(setup.client_id, client_id, 16);
        str_copy(setup.client_code_name, sizeof(setup.client_code_name), client_code_name);
        str_copy(setup.client_display_name, sizeof(setup.client_display_name), client_display_name);
        str_copy(setup.resource_server_address, sizeof(setup.resource_server_address), rs_address);

        /* Append to list */
        if (db_results_append(&list, &list_tail, &setup, sizeof(setup)) != 0) {
            log_error("Failed to append management UI setup to result list");
            db_results_free(list);
            db_finalize(stmt);
            return -1;
        }
    }

    db_finalize(stmt);

    if (rc != DB_DONE) {
        log_error("Error listing management UI setups");
        db_results_free(list);
        return -1;
    }

    /* Convert linked list to array */
    int count;
    management_ui_setup_t *setups = DB_RESULTS_TO_ARRAY(list, &count, management_ui_setup_t);

    /* Handle empty result (returns NULL from macro) */
    if (count == 0) {
        *out_setups = NULL;
        *out_count = 0;
        log_info("No management UI setups found for user");
        return 0;
    }

    if (!setups) {
        log_error("Failed to convert management UI setups to array");
        *out_count = 0;
        return -1;
    }

    *out_setups = setups;
    *out_count = count;

    log_info("Found %d management UI setup%s for user (limit=%d, offset=%d)",
             count, count == 1 ? "" : "s", limit, offset);
    return 0;
}

int user_get_profile(db_handle_t *db, long long user_account_pin,
                     user_profile_t *out_profile) {
    if (!db || !out_profile) {
        log_error("Invalid arguments to user_get_profile");
        return -1;
    }

    const char *sql =
        "SELECT id, username, has_mfa, require_mfa, allow_passwordless_login "
        "FROM " TBL_USER_ACCOUNT " "
        "WHERE pin = " P"1 AND is_active = " BOOL_TRUE " "
        "LIMIT 1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare user_get_profile statement");
        return -1;
    }

    db_bind_int64(stmt, 1, user_account_pin);

    int rc = db_step(stmt);

    if (rc == DB_ROW) {
        /* Extract user_id (blob) */
        const unsigned char *id_blob = db_column_blob(stmt, 0);
        int blob_len = db_column_bytes(stmt, 0);
        if (blob_len != 16) {
            log_error("Invalid user_id length: %d", blob_len);
            db_finalize(stmt);
            return -1;
        }
        memcpy(out_profile->user_id, id_blob, 16);

        /* Extract and decrypt username (may be NULL for email-only accounts) */
        const char *encrypted_username = (const char *)db_column_text(stmt, 1);
        if (encrypted_username) {
            if (decrypt_field(encrypted_username, out_profile->username,
                              sizeof(out_profile->username)) != 0) {
                log_error("Failed to decrypt username");
                db_finalize(stmt);
                return -1;
            }
        } else {
            out_profile->username[0] = '\0';
        }

        /* Extract flags */
        out_profile->has_mfa = db_column_int(stmt, 2);
        out_profile->require_mfa = db_column_int(stmt, 3);
        out_profile->allow_passwordless_login = db_column_int(stmt, 4);

        db_finalize(stmt);
        return 0;
    } else {
        db_finalize(stmt);
        log_error("User not found or inactive");
        return -1;
    }
}

int user_get_emails(db_handle_t *db, long long user_account_pin,
                    int limit, int offset,
                    user_email_t **out_emails, int *out_count, int *out_total) {
    if (!db || !out_emails || !out_count) {
        log_error("Invalid arguments to user_get_emails");
        return -1;
    }

    if (limit <= 0 || offset < 0) {
        log_error("Invalid limit/offset parameters: limit=%d, offset=%d", limit, offset);
        return -1;
    }

    const char *sql =
        "SELECT email_address, is_primary, is_verified, " TIMESTAMP_TEXT("created_at") ", "
        TIMESTAMP_TEXT("verified_at") ", "
        "COUNT(*) OVER() as total_count "
        "FROM " TBL_USER_EMAIL " "
        "WHERE user_account_pin = " P"1 "
        "ORDER BY is_primary DESC, created_at ASC, pin ASC "
        "LIMIT " P"2 OFFSET " P"3";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare user_get_emails statement");
        return -1;
    }

    db_bind_int64(stmt, 1, user_account_pin);
    db_bind_int(stmt, 2, limit);
    db_bind_int(stmt, 3, offset);

    /* Build linked list */
    db_result_node_t *list = NULL, *list_tail = NULL;
    int total_count = 0;
    int first_row = 1;

    int rc;
    while ((rc = db_step(stmt)) == DB_ROW) {
        user_email_t email;
        memset(&email, 0, sizeof(email));

        /* Extract and decrypt email_address */
        const char *encrypted_email = (const char *)db_column_text(stmt, 0);
        int is_primary = db_column_int(stmt, 1);
        int is_verified = db_column_int(stmt, 2);
        const char *added_at = (const char *)db_column_text(stmt, 3);
        const char *verified_at = (const char *)db_column_text(stmt, 4);
        if (added_at) str_copy(email.added_at, sizeof(email.added_at), added_at);
        if (verified_at) str_copy(email.verified_at, sizeof(email.verified_at), verified_at);

        /* Extract total count from first row (same in all rows) */
        if (first_row) {
            total_count = db_column_int(stmt, 5);
            first_row = 0;
        }

        /* Decrypt email address */
        if (decrypt_field(encrypted_email, email.email_address,
                          sizeof(email.email_address)) != 0) {
            log_error("Failed to decrypt email address");
            db_results_free(list);
            db_finalize(stmt);
            return -1;
        }
        email.is_primary = is_primary;
        email.is_verified = is_verified;

        /* Append to list */
        if (db_results_append(&list, &list_tail, &email, sizeof(email)) != 0) {
            log_error("Failed to append email to result list");
            db_results_free(list);
            db_finalize(stmt);
            return -1;
        }
    }

    db_finalize(stmt);

    if (rc != DB_DONE) {
        log_error("Error listing user emails");
        db_results_free(list);
        return -1;
    }

    /* Convert linked list to array */
    int count;
    user_email_t *emails = DB_RESULTS_TO_ARRAY(list, &count, user_email_t);

    /* Handle empty result (returns NULL from macro) */
    if (count == 0) {
        *out_emails = NULL;
        *out_count = 0;
        if (out_total) {
            *out_total = 0;
        }
        log_info("No emails found for user");
        return 0;
    }

    if (!emails) {
        log_error("Failed to convert emails to array");
        *out_count = 0;
        if (out_total) {
            *out_total = 0;
        }
        return -1;
    }

    *out_emails = emails;
    *out_count = count;
    if (out_total) {
        *out_total = total_count;
    }

    log_info("Found %d email%s for user (limit=%d, offset=%d, total=%d)",
             count, count == 1 ? "" : "s", limit, offset, total_count);
    return 0;
}

int user_add_email(db_handle_t *db, long long user_account_pin,
                   const char *email) {
    if (!db || !email) {
        log_error("Invalid arguments to user_add_email");
        return -1;
    }

    /* Encrypt email and compute hash */
    char encrypted_email[512];
    if (encrypt_field(email, encrypted_email, sizeof(encrypted_email)) != 0) {
        log_error("Failed to encrypt email");
        return -1;
    }

    char lower_buf[256];
    str_to_lower(lower_buf, sizeof(lower_buf), email);
    char email_hash[HMAC_SHA256_HEX_LENGTH];
    if (hash_field(lower_buf, email_hash, sizeof(email_hash)) != 0) {
        log_error("Failed to hash email");
        return -1;
    }

    const char *sql =
        "INSERT INTO " TBL_USER_EMAIL " "
        "(user_account_pin, email_address, email_hash) "
        "VALUES (" P"1, " P"2, " P"3)";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare user_add_email statement");
        return -1;
    }

    db_bind_int64(stmt, 1, user_account_pin);
    db_bind_text(stmt, 2, encrypted_email, -1);
    db_bind_text(stmt, 3, email_hash, -1);

    int rc = db_step(stmt);
    db_finalize(stmt);

    if (rc != DB_DONE) {
        log_error("Failed to insert user_email");
        return -1;
    }

    return 0;
}

int user_delete_email(db_handle_t *db, long long user_account_pin,
                      const char *email) {
    if (!db || !email) {
        log_error("Invalid arguments to user_delete_email");
        return -1;
    }

    char lower_buf[256];
    str_to_lower(lower_buf, sizeof(lower_buf), email);
    char email_hash[HMAC_SHA256_HEX_LENGTH];
    if (hash_field(lower_buf, email_hash, sizeof(email_hash)) != 0) {
        log_error("Failed to hash email for deletion");
        return -1;
    }

    if (db_execute_trusted(db, BEGIN_WRITE) != 0) {
        log_error("Failed to begin transaction for email delete");
        return -1;
    }

    /* Delete verification tokens first (FK child) */
    const char *tokens_sql =
        "DELETE FROM " TBL_EMAIL_VERIFICATION_TOKEN " "
        "WHERE user_email_pin IN ("
            "SELECT pin FROM " TBL_USER_EMAIL " "
            "WHERE user_account_pin = " P"1 AND email_hash = " P"2"
        ")";

    db_stmt_t *t_stmt = NULL;
    if (db_prepare(db, &t_stmt, tokens_sql) != 0) {
        log_error("Failed to prepare verification token cleanup for email delete");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    db_bind_int64(t_stmt, 1, user_account_pin);
    db_bind_text(t_stmt, 2, email_hash, -1);

    int rc = db_step(t_stmt);
    db_finalize(t_stmt);

    if (rc != DB_DONE) {
        log_error("Failed to delete verification tokens for email");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    /* Delete invitation tokens (FK child) */
    const char *invite_sql =
        "DELETE FROM " TBL_INVITATION_TOKEN " "
        "WHERE user_email_pin IN ("
            "SELECT pin FROM " TBL_USER_EMAIL " "
            "WHERE user_account_pin = " P"1 AND email_hash = " P"2"
        ")";

    db_stmt_t *inv_stmt = NULL;
    if (db_prepare(db, &inv_stmt, invite_sql) != 0) {
        log_error("Failed to prepare invitation token cleanup for email delete");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    db_bind_int64(inv_stmt, 1, user_account_pin);
    db_bind_text(inv_stmt, 2, email_hash, -1);

    rc = db_step(inv_stmt);
    db_finalize(inv_stmt);

    if (rc != DB_DONE) {
        log_error("Failed to delete invitation tokens for email");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    /* Delete the email row */
    const char *sql =
        "DELETE FROM " TBL_USER_EMAIL " "
        "WHERE user_account_pin = " P"1 AND email_hash = " P"2 "
        "RETURNING pin";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare user_delete_email statement");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    db_bind_int64(stmt, 1, user_account_pin);
    db_bind_text(stmt, 2, email_hash, -1);

    rc = db_step(stmt);
    db_finalize(stmt);

    if (rc != DB_ROW && rc != DB_DONE) {
        log_error("Failed to delete user_email");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    /* With the address gone, a link emailed to it must stop working too: void the
       account's outstanding sign-in and reset links, as deactivating does. Neither
       kind is kept by address (a sign-in link's address is sealed), so it's all of
       them; any still wanted can be asked for again. */
    if (rc == DB_ROW) {
        const char *void_links[] = {
            "UPDATE " TBL_PASSWORD_RESET_TOKEN " "
            "SET is_revoked = " BOOL_TRUE ", revoked_at = " NOW ", updated_at = " NOW " "
            "WHERE user_account_pin = " P"1 AND is_used = " BOOL_FALSE
            " AND is_revoked = " BOOL_FALSE,

            /* No revoked flag: marking it used is what refuses it */
            "UPDATE " TBL_PASSWORDLESS_LOGIN_TOKEN " "
            "SET is_used = " BOOL_TRUE ", used_at = " NOW ", updated_at = " NOW " "
            "WHERE user_account_pin = " P"1 AND is_used = " BOOL_FALSE,
        };
        for (size_t i = 0; i < sizeof(void_links) / sizeof(void_links[0]); i++) {
            db_stmt_t *v_stmt = NULL;
            if (db_prepare(db, &v_stmt, void_links[i]) != 0) {
                log_error("Failed to prepare the link cleanup for email delete");
                db_execute_trusted(db, "ROLLBACK");
                return -1;
            }
            db_bind_int64(v_stmt, 1, user_account_pin);
            int v_rc = db_step(v_stmt);
            db_finalize(v_stmt);
            if (v_rc != DB_DONE) {
                log_error("Failed to void the account's sign-in and reset links");
                db_execute_trusted(db, "ROLLBACK");
                return -1;
            }
        }
    }

    if (db_execute_trusted(db, "COMMIT") != 0) {
        log_error("Failed to commit email delete transaction");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    return rc == DB_ROW ? 0 : 1;
}

int user_set_primary_email(db_handle_t *db, long long user_account_pin,
                           const char *email) {
    if (!db) {
        log_error("Invalid arguments to user_set_primary_email");
        return -1;
    }

    char email_hash[HMAC_SHA256_HEX_LENGTH];
    int have_email = 0;

    if (email) {
        char lower_buf[256];
        str_to_lower(lower_buf, sizeof(lower_buf), email);
        if (hash_field(lower_buf, email_hash, sizeof(email_hash)) != 0) {
            log_error("Failed to hash email for set primary");
            return -1;
        }

        /* Verify email exists for this user */
        const char *check_sql =
            "SELECT 1 FROM " TBL_USER_EMAIL " "
            "WHERE user_account_pin = " P"1 AND email_hash = " P"2 "
            "LIMIT 1";

        db_stmt_t *check_stmt = NULL;
        if (db_prepare(db, &check_stmt, check_sql) != 0) {
            log_error("Failed to prepare email check statement");
            return -1;
        }

        db_bind_int64(check_stmt, 1, user_account_pin);
        db_bind_text(check_stmt, 2, email_hash, -1);

        int rc = db_step(check_stmt);
        db_finalize(check_stmt);

        if (rc == DB_DONE) {
            return 1;  /* Not found */
        } else if (rc != DB_ROW) {
            log_error("Error checking email existence for set primary");
            return -1;
        }

        have_email = 1;
    }

    /* Clear old primary, then set new — two statements in a transaction.
     * A single CASE UPDATE would be elegant but SQLite checks its partial
     * unique index (user_account_pin WHERE is_primary = 1) per-row, so
     * the new row can be set TRUE before the old one is cleared.
     * When email is NULL, only the clear step runs (unset primary). */
    if (db_execute_trusted(db, BEGIN_WRITE) != 0) {
        log_error("Failed to begin transaction for set primary");
        return -1;
    }

    const char *clear_sql =
        "UPDATE " TBL_USER_EMAIL " "
        "SET is_primary = " BOOL_FALSE ", updated_at = " NOW " "
        "WHERE user_account_pin = " P"1 AND is_primary = " BOOL_TRUE;

    db_stmt_t *clear_stmt = NULL;
    if (db_prepare(db, &clear_stmt, clear_sql) != 0) {
        log_error("Failed to prepare clear primary statement");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    db_bind_int64(clear_stmt, 1, user_account_pin);
    int rc = db_step(clear_stmt);
    db_finalize(clear_stmt);

    if (rc != DB_DONE) {
        log_error("Failed to clear existing primary email");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    if (have_email) {
        const char *set_sql =
            "UPDATE " TBL_USER_EMAIL " "
            "SET is_primary = " BOOL_TRUE ", updated_at = " NOW " "
            "WHERE user_account_pin = " P"1 AND email_hash = " P"2";

        db_stmt_t *set_stmt = NULL;
        if (db_prepare(db, &set_stmt, set_sql) != 0) {
            log_error("Failed to prepare set primary statement");
            db_execute_trusted(db, "ROLLBACK");
            return -1;
        }

        db_bind_int64(set_stmt, 1, user_account_pin);
        db_bind_text(set_stmt, 2, email_hash, -1);
        rc = db_step(set_stmt);
        db_finalize(set_stmt);

        if (rc != DB_DONE) {
            log_error("Failed to set primary email");
            db_execute_trusted(db, "ROLLBACK");
            return -1;
        }
    }

    if (db_execute_trusted(db, "COMMIT") != 0) {
        log_error("Failed to commit set primary transaction");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    return 0;
}

/*
 * A new password, by whichever path, closes the user's sessions still waiting
 * on MFA, if the user requires it. Such a session was opened with a password
 * now gone and is only half signed in: all it can do is submit codes, which
 * count against the user's daily cap. Closing it costs the user nothing.
 * Fully signed-in sessions stay (see user_change_password in
 * include/db/queries/user.h). Runs inside the caller's transaction.
 *
 * Returns: 0, or -1 on error
 */
static int close_mfa_pending_sessions(db_handle_t *db, long long user_account_pin) {
    const char *sql =
        "UPDATE " TBL_BROWSER " "
        "SET is_closed = " BOOL_TRUE ", closed_at = " NOW ", updated_at = " NOW " "
        "WHERE user_account_pin = " P"1 "
        "AND is_closed = " BOOL_FALSE " "
        "AND mfa_completed = " BOOL_FALSE " "
        "AND EXISTS (SELECT 1 FROM " TBL_USER_ACCOUNT " "
        "WHERE pin = " P"1 AND require_mfa = " BOOL_TRUE ")";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare the MFA-pending session close");
        return -1;
    }

    db_bind_int64(stmt, 1, user_account_pin);
    int rc = db_step(stmt);
    db_finalize(stmt);

    if (rc != DB_DONE) {
        log_error("Failed to close the sessions waiting on MFA");
        return -1;
    }
    return 0;
}

/*
 * A new password, by whichever path (a change, a reset, an invitation, the
 * operator), voids the account's reset links and invitations still outstanding:
 * any of them could set another password over this one until it expired, whoever
 * held it. The link the caller just used is marked used already, so it isn't
 * touched. Passwordless sign-in links set no password, and stay. Runs inside the
 * caller's transaction.
 *
 * Returns: 0, or -1 on error
 */
static int void_password_links(db_handle_t *db, long long user_account_pin) {
    const char *steps[] = {
        "UPDATE " TBL_PASSWORD_RESET_TOKEN " "
        "SET is_revoked = " BOOL_TRUE ", revoked_at = " NOW ", updated_at = " NOW " "
        "WHERE user_account_pin = " P"1 AND is_used = " BOOL_FALSE
        " AND is_revoked = " BOOL_FALSE,

        /* No revoked flag; marking it used is what refuses it */
        "UPDATE " TBL_INVITATION_TOKEN " "
        "SET is_used = " BOOL_TRUE ", used_at = " NOW ", updated_at = " NOW " "
        "WHERE user_account_pin = " P"1 AND is_used = " BOOL_FALSE,
    };

    for (size_t i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
        db_stmt_t *stmt = NULL;
        if (db_prepare(db, &stmt, steps[i]) != 0) {
            log_error("Failed to prepare the link voiding statement");
            return -1;
        }

        db_bind_int64(stmt, 1, user_account_pin);
        int rc = db_step(stmt);
        db_finalize(stmt);

        if (rc != DB_DONE) {
            log_error("Failed to void the account's reset and invitation links");
            return -1;
        }
    }
    return 0;
}

/* DESIGN DECISION: this deliberately does NOT invalidate existing sessions or
 * refresh tokens. Password change is credential hygiene here, not incident
 * response — see the rationale above user_change_password() in
 * include/db/queries/user.h before "fixing" it. */
int user_change_password(db_handle_t *db, long long user_account_pin,
                         const unsigned char *user_account_id,
                         const char *current_password,
                         const char *new_password) {
    if (!db || !user_account_id || !current_password || !new_password) {
        log_error("Invalid arguments to user_change_password");
        return -1;
    }

    /* Step 1: Get current password hash for verification */
    const char *verify_sql =
        "SELECT salt, hash_iterations, secret_hash FROM " TBL_USER_ACCOUNT " "
        "WHERE pin = " P"1 AND is_active = " BOOL_TRUE " "
        "LIMIT 1";

    db_stmt_t *verify_stmt = NULL;
    if (db_prepare(db, &verify_stmt, verify_sql) != 0) {
        log_error("Failed to prepare password verification statement");
        return -1;
    }

    db_bind_int64(verify_stmt, 1, user_account_pin);

    int rc = db_step(verify_stmt);
    if (rc != DB_ROW) {
        db_finalize(verify_stmt);
        log_error("User not found or inactive");
        return -1;
    }

    const char *salt_ptr = (const char *)db_column_text(verify_stmt, 0);
    int iterations = db_column_int(verify_stmt, 1);
    const char *hash_ptr = (const char *)db_column_text(verify_stmt, 2);

    if (!salt_ptr || !hash_ptr) {
        log_error("NULL password fields in user_account");
        db_finalize(verify_stmt);
        return -1;
    }

    /* Copy column data before finalize — pointers are invalid after */
    char salt[256], hash[256];
    snprintf(salt, sizeof(salt), "%s", salt_ptr);
    snprintf(hash, sizeof(hash), "%s", hash_ptr);

    db_finalize(verify_stmt);

    /* Step 2: Verify current password */
    int valid = crypto_password_verify(SECRET_USER, current_password, strlen(current_password),
                                       salt, iterations, hash, NULL);
    OPENSSL_cleanse(salt, sizeof(salt));
    OPENSSL_cleanse(hash, sizeof(hash));

    if (valid < 0) {
        return -1;  /* A stored hash that can't be checked (logged) */
    }
    if (valid != 1) {
        log_warn("Current password verification failed for password change");
        return 0;  /* Invalid current password */
    }

    /* Step 3: Generate new password hash */
    char new_salt[PASSWORD_SALT_HEX_MAX_LENGTH];
    int new_iterations;
    char new_hash[PASSWORD_HASH_MAX_LENGTH];

    int hash_rc = crypto_password_hash(SECRET_USER, new_password, strlen(new_password),
                            new_salt, sizeof(new_salt),
                            &new_iterations,
                            new_hash, sizeof(new_hash));
    if (hash_rc != 0) {
        OPENSSL_cleanse(new_salt, sizeof(new_salt));
        if (hash_rc == -2) {
            log_info("Password refused: its length is out of range");
            return -2;
        }
        log_error("Failed to hash new password");
        return -1;
    }

    /* Step 4: Update password in database, and close the sessions the old one
       left waiting on MFA, together */
    if (db_execute_trusted(db, BEGIN_WRITE) != 0) {
        log_error("Failed to begin password change transaction");
        OPENSSL_cleanse(new_salt, sizeof(new_salt));
        OPENSSL_cleanse(new_hash, sizeof(new_hash));
        return -1;
    }

    const char *update_sql =
        "UPDATE " TBL_USER_ACCOUNT " "
        "SET salt = " P"1, "
        "hash_iterations = " P"2, "
        "secret_hash = " P"3, "
        "updated_at = " NOW " "
        "WHERE pin = " P"4 AND is_active = " BOOL_TRUE;

    db_stmt_t *update_stmt = NULL;
    if (db_prepare(db, &update_stmt, update_sql) != 0) {
        log_error("Failed to prepare password update statement");
        db_execute_trusted(db, "ROLLBACK");
        OPENSSL_cleanse(new_salt, sizeof(new_salt));
        OPENSSL_cleanse(new_hash, sizeof(new_hash));
        return -1;
    }

    db_bind_text(update_stmt, 1, new_salt, -1);
    db_bind_int(update_stmt, 2, new_iterations);
    db_bind_text(update_stmt, 3, new_hash, -1);
    db_bind_int64(update_stmt, 4, user_account_pin);

    rc = db_step(update_stmt);
    db_finalize(update_stmt);

    OPENSSL_cleanse(new_salt, sizeof(new_salt));
    OPENSSL_cleanse(new_hash, sizeof(new_hash));

    if (rc != DB_DONE) {
        log_error("Failed to update password");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    if (void_password_links(db, user_account_pin) != 0 ||
        close_mfa_pending_sessions(db, user_account_pin) != 0) {
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    if (db_execute_trusted(db, "COMMIT") != 0) {
        log_error("Failed to commit the password change");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    char user_id_hex[33];
    bytes_to_hex(user_account_id, 16, user_id_hex, sizeof(user_id_hex));
    log_info("Password changed successfully for user_id=%s", user_id_hex);
    return 1;  /* Success */
}

int user_set_password(db_handle_t *db, const unsigned char *user_id,
                      const char *new_password) {
    if (!db || !user_id || !new_password) {
        log_error("Invalid arguments to user_set_password");
        return -1;
    }

    /* Hashed before the transaction, which on SQLite holds the write lock */
    char salt[PASSWORD_SALT_HEX_MAX_LENGTH];
    int iterations;
    char hash[PASSWORD_HASH_MAX_LENGTH];

    int hash_rc = crypto_password_hash(SECRET_USER, new_password, strlen(new_password),
                            salt, sizeof(salt),
                            &iterations,
                            hash, sizeof(hash));
    if (hash_rc != 0) {
        OPENSSL_cleanse(salt, sizeof(salt));
        if (hash_rc == -2) {
            log_info("Password refused: its length is out of range");
            return -2;
        }
        log_error("Failed to hash the password to set");
        return -1;
    }

    if (db_execute_trusted(db, BEGIN_WRITE) != 0) {
        log_error("Failed to begin transaction");
        OPENSSL_cleanse(salt, sizeof(salt));
        OPENSSL_cleanse(hash, sizeof(hash));
        return -1;
    }

    /* Active or not: a deactivated account's password is the one this is for */
    const char *update_sql =
        "UPDATE " TBL_USER_ACCOUNT " "
        "SET salt = " P"1, "
        "hash_iterations = " P"2, "
        "secret_hash = " P"3, "
        "updated_at = " NOW " "
        "WHERE id = " P"4 "
        "RETURNING pin";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, update_sql) != 0) {
        log_error("Failed to prepare password update statement");
        db_execute_trusted(db, "ROLLBACK");
        OPENSSL_cleanse(salt, sizeof(salt));
        OPENSSL_cleanse(hash, sizeof(hash));
        return -1;
    }

    db_bind_text(stmt, 1, salt, -1);
    db_bind_int(stmt, 2, iterations);
    db_bind_text(stmt, 3, hash, -1);
    db_bind_blob(stmt, 4, user_id, 16);

    int rc = db_step(stmt);
    long long user_account_pin = rc == DB_ROW ? db_column_int64(stmt, 0) : 0;
    db_finalize(stmt);

    OPENSSL_cleanse(salt, sizeof(salt));
    OPENSSL_cleanse(hash, sizeof(hash));

    if (rc != DB_ROW) {
        db_execute_trusted(db, "ROLLBACK");
        if (rc == DB_DONE) return 1;  /* No such user */
        log_error("Failed to set password");
        return -1;
    }

    if (void_password_links(db, user_account_pin) != 0 ||
        close_mfa_pending_sessions(db, user_account_pin) != 0) {
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    if (db_execute_trusted(db, "COMMIT") != 0) {
        log_error("Failed to commit the password");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    char user_id_hex[33];
    bytes_to_hex(user_id, 16, user_id_hex, sizeof(user_id_hex));
    log_info("Password set by the operator for user_id=%s", user_id_hex);
    return 0;
}

int user_change_username(db_handle_t *db, long long user_account_pin,
                         const unsigned char *user_account_id,
                         const char *new_username) {
    if (!db || !user_account_id || !new_username) {
        log_error("Invalid arguments to user_change_username");
        return -1;
    }

    /* Validate username format */
    char error_msg[256];
    if (validate_username(new_username, error_msg, sizeof(error_msg)) != 0) {
        log_info("Username validation failed: %s", error_msg);
        return -1;
    }

    /* Encrypt new username and compute hash */
    char encrypted_username[512];
    if (encrypt_field(new_username, encrypted_username, sizeof(encrypted_username)) != 0) {
        log_error("Failed to encrypt new username");
        return -1;
    }
    char lower_buf[256];
    str_to_lower(lower_buf, sizeof(lower_buf), new_username);
    char new_hash[HMAC_SHA256_HEX_LENGTH];
    if (hash_field(lower_buf, new_hash, sizeof(new_hash)) != 0) {
        log_error("Failed to hash new username");
        return -1;
    }

    /* Update username. NOT EXISTS is the uniqueness check, over every other account,
       deactivated ones included, as the unique index counts them. It leaves out the
       caller's own account, so changing only the case of your own name goes through;
       user_username_exists can't, so it isn't asked first. */
    const char *update_sql =
        "UPDATE " TBL_USER_ACCOUNT " "
        "SET username = " P"1, "
        "username_hash = " P"2, "
        "updated_at = " NOW " "
        "WHERE pin = " P"3 AND is_active = " BOOL_TRUE " "
        "AND NOT EXISTS ("
            "SELECT 1 FROM " TBL_USER_ACCOUNT " "
            "WHERE username_hash = " P"2 AND pin != " P"3 "
        ") "
        "RETURNING pin";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, update_sql) != 0) {
        log_error("Failed to prepare username update statement");
        return -1;
    }

    db_bind_text(stmt, 1, encrypted_username, -1);
    db_bind_text(stmt, 2, new_hash, -1);
    db_bind_int64(stmt, 3, user_account_pin);

    int rc = db_step(stmt);
    db_finalize(stmt);

    if (rc == DB_ROW) {
        char user_id_hex[33];
        bytes_to_hex(user_account_id, 16, user_id_hex, sizeof(user_id_hex));
        log_info("Username changed for user_id=%s", user_id_hex);
        return 1;  /* Success */
    }

    if (rc == DB_DONE) {
        return 0;  /* Username taken or user not active */
    }

    log_error("Failed to update username");
    return -1;
}

int user_get_userinfo_by_id(db_handle_t *db, const unsigned char *user_id,
                            user_userinfo_t *out) {
    if (!db || !user_id || !out) {
        log_error("Invalid arguments to user_get_userinfo_by_id");
        return -1;
    }

    memset(out, 0, sizeof(*out));
    memcpy(out->user_id, user_id, 16);

    /* The account, and its primary address once it's verified. An unverified one is
       whatever the account holder typed, someone else's included, and an app reading
       the email claim without email_verified would take it for theirs. A verified
       address is a fact the server vouches for, so that's all it releases. */
    const char *sql =
        "SELECT A.username, E.email_address, E.is_verified "
        "FROM " TBL_USER_ACCOUNT " A "
        "LEFT JOIN " TBL_USER_EMAIL " E "
        "ON E.user_account_pin = A.pin AND E.is_primary = " BOOL_TRUE " "
        "AND E.is_verified = " BOOL_TRUE " "
        "WHERE A.id = " P"1 AND A.is_active = " BOOL_TRUE " "
        "LIMIT 1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare userinfo lookup");
        return -1;
    }

    db_bind_blob(stmt, 1, user_id, 16);

    int rc = db_step(stmt);
    if (rc != DB_ROW) {
        db_finalize(stmt);
        if (rc != DB_DONE) {
            log_error("Failed to look up user for userinfo");
            return -1;
        }
        log_info("User not found or inactive for userinfo");
        return 1;
    }

    /* Decrypt username */
    const char *encrypted_username = (const char *)db_column_text(stmt, 0);
    if (encrypted_username) {
        if (decrypt_field(encrypted_username, out->username,
                          sizeof(out->username)) != 0) {
            log_error("Failed to decrypt username for userinfo");
            db_finalize(stmt);
            return -1;
        }
    }

    /* Decrypt primary email (NULL if no email on account) */
    const char *encrypted_email = (const char *)db_column_text(stmt, 1);
    if (encrypted_email) {
        if (decrypt_field(encrypted_email, out->email,
                          sizeof(out->email)) != 0) {
            log_error("Failed to decrypt email for userinfo");
            db_finalize(stmt);
            return -1;
        }
        out->email_verified = db_column_int(stmt, 2);
    }

    db_finalize(stmt);
    return 0;
}

int user_create_email_verification_token(db_handle_t *db,
                                          long long user_account_pin,
                                          const char *email,
                                          int ttl_seconds,
                                          const char *source_ip,
                                          char *out_token) {
    if (!db || !email || !out_token) {
        log_error("Invalid arguments to user_create_email_verification_token");
        return -1;
    }

    /* Compute email hash for lookup */
    char lower_buf[256];
    str_to_lower(lower_buf, sizeof(lower_buf), email);
    char email_hash[HMAC_SHA256_HEX_LENGTH];
    if (hash_field(lower_buf, email_hash, sizeof(email_hash)) != 0) {
        log_error("Failed to hash email for verification token");
        return -1;
    }

    /* Generate UUID for token row */
    unsigned char id[16];
    if (crypto_random_bytes(id, sizeof(id)) != 0) {
        log_error("Failed to generate UUID for verification token");
        return -1;
    }

    /* Generate random token string */
    char token[VERIFICATION_TOKEN_BUF_SIZE];
    if (crypto_random_token(token, sizeof(token), VERIFICATION_TOKEN_BYTES) < 0) {
        log_error("Failed to generate verification token");
        return -1;
    }

    /* INSERT-SELECT with rate limit guard, RETURNING to tell success: only for an
     * address the account has, only while the account has had fewer than five in the
     * hour, across all its addresses, and only while the address has, whichever
     * accounts asked. A count per address row would start again from nothing for each
     * address added, and when one was removed and added back, which would mail anyone
     * without end; and a resource server provisioning by username alone takes the
     * invitations back itself, so it can make accounts enough to send five each. DELETE
     * /api/user/emails keeps an address for the hour after its last one
     * (user_email_verification_sent_recently), so removing it can't take its links out
     * of either count. */
    const char *sql =
        "INSERT INTO " TBL_EMAIL_VERIFICATION_TOKEN " "
        "(id, user_email_pin, token, issued_at, expected_expiry, source_ip) "
        "SELECT " P"1, E.pin, " P"2, " NOW ", " INTERVAL_SECONDS(P"3") ", " P"4 "
        "FROM " TBL_USER_EMAIL " E "
        "JOIN " TBL_USER_ACCOUNT " U ON U.pin = E.user_account_pin "
        "WHERE E.user_account_pin = " P"5 AND E.email_hash = " P"6 "
        "AND U.is_active = " BOOL_TRUE " "
        "AND NOT EXISTS ("
            "SELECT 1 FROM " TBL_EMAIL_VERIFICATION_TOKEN " T "
            "JOIN " TBL_USER_EMAIL " A ON A.pin = T.user_email_pin "
            "WHERE A.user_account_pin = " P"5 "
            "AND T.issued_at > " SECONDS_AGO("3600") " "
            "LIMIT 1 OFFSET 4"
        ") "
        "AND NOT EXISTS ("
            "SELECT 1 FROM " TBL_EMAIL_VERIFICATION_TOKEN " T "
            "JOIN " TBL_USER_EMAIL " A ON A.pin = T.user_email_pin "
            "WHERE A.email_hash = " P"6 "
            "AND T.issued_at > " SECONDS_AGO("3600") " "
            "LIMIT 1 OFFSET 4"
        ") "
        "RETURNING id";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare verification token insert");
        OPENSSL_cleanse(token, sizeof(token));
        return -1;
    }

    /* Hash token for storage (plaintext returned to caller via out_token) */
    char token_hash[SHA256_HEX_LENGTH];
    if (crypto_sha256_hex(token, strlen(token), token_hash, sizeof(token_hash)) != 0) {
        log_error("Failed to hash verification token");
        OPENSSL_cleanse(token, sizeof(token));
        db_finalize(stmt);
        return -1;
    }

    db_bind_blob(stmt, 1, id, sizeof(id));
    db_bind_text(stmt, 2, token_hash, -1);
    db_bind_int(stmt, 3, ttl_seconds);
    db_bind_text_or_null(stmt, 4, source_ip);
    db_bind_int64(stmt, 5, user_account_pin);
    db_bind_text(stmt, 6, email_hash, -1);

    int rc = db_step(stmt);
    db_finalize(stmt);

    if (rc == DB_ROW) {
        /* Token created — return plaintext to caller (hash stored in DB) */
        memcpy(out_token, token, VERIFICATION_TOKEN_BUF_SIZE);
        OPENSSL_cleanse(token, sizeof(token));
        return 0;
    }

    OPENSSL_cleanse(token, sizeof(token));

    if (rc == DB_DONE) {
        /* No row inserted: email not found or rate limited */
        return 1;
    }

    log_error("Failed to insert verification token");
    return -1;
}

int user_email_verification_sent_recently(db_handle_t *db, long long user_account_pin,
                                          const char *email) {
    if (!db || !email) {
        log_error("Invalid arguments to user_email_verification_sent_recently");
        return -1;
    }

    char lower_buf[256];
    str_to_lower(lower_buf, sizeof(lower_buf), email);
    char email_hash[HMAC_SHA256_HEX_LENGTH];
    if (hash_field(lower_buf, email_hash, sizeof(email_hash)) != 0) {
        log_error("Failed to hash email for the verification check");
        return -1;
    }

    const char *sql =
        "SELECT 1 FROM " TBL_EMAIL_VERIFICATION_TOKEN " T "
        "JOIN " TBL_USER_EMAIL " E ON E.pin = T.user_email_pin "
        "WHERE E.user_account_pin = " P"1 AND E.email_hash = " P"2 "
        "AND T.issued_at > " SECONDS_AGO("3600") " "
        "LIMIT 1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare the verification check");
        return -1;
    }
    db_bind_int64(stmt, 1, user_account_pin);
    db_bind_text(stmt, 2, email_hash, -1);
    int rc = db_step(stmt);
    db_finalize(stmt);
    if (rc == DB_ROW) return 1;
    if (rc == DB_DONE) return 0;
    log_error("Failed to check for a recent verification email");
    return -1;
}

int user_lookup_email_verification_token(db_handle_t *db, const char *token,
                                          email_verification_result_t *out_result) {
    if (!db || !token || !out_result) {
        log_error("Invalid arguments to user_lookup_email_verification_token");
        return -1;
    }

    memset(out_result, 0, sizeof(*out_result));

    const char *sql =
        "SELECT E.email_address, U.username, U.id "
        "FROM " TBL_EMAIL_VERIFICATION_TOKEN " T "
        "JOIN " TBL_USER_EMAIL " E ON E.pin = T.user_email_pin "
        "JOIN " TBL_USER_ACCOUNT " U ON U.pin = E.user_account_pin "
        "WHERE T.token = " P"1 "
        "AND T.is_used = " BOOL_FALSE " "
        "AND T.is_revoked = " BOOL_FALSE " "
        "AND T.expected_expiry > " NOW " "
        "AND U.is_active = " BOOL_TRUE " "
        "LIMIT 1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare verification token lookup");
        return -1;
    }

    char token_hash[SHA256_HEX_LENGTH];
    if (crypto_sha256_hex(token, strlen(token), token_hash, sizeof(token_hash)) != 0) {
        log_error("Failed to hash verification token for lookup");
        db_finalize(stmt);
        return -1;
    }

    db_bind_text(stmt, 1, token_hash, -1);

    int rc = db_step(stmt);
    if (rc != DB_ROW) {
        db_finalize(stmt);
        if (rc == DB_DONE) return 1;
        log_error("Error looking up verification token");
        return -1;
    }

    const char *encrypted_email = (const char *)db_column_text(stmt, 0);
    if (encrypted_email) {
        if (decrypt_field(encrypted_email, out_result->email_address,
                          sizeof(out_result->email_address)) != 0) {
            log_error("Failed to decrypt email for verification lookup");
            db_finalize(stmt);
            return -1;
        }
    }

    const char *encrypted_username = (const char *)db_column_text(stmt, 1);
    if (encrypted_username) {
        if (decrypt_field(encrypted_username, out_result->username,
                          sizeof(out_result->username)) != 0) {
            log_error("Failed to decrypt username for verification lookup");
            db_finalize(stmt);
            return -1;
        }
    }

    const unsigned char *id_blob = db_column_blob(stmt, 2);
    int id_len = db_column_bytes(stmt, 2);
    if (id_blob && id_len == 16) {
        memcpy(out_result->user_id, id_blob, 16);
    }

    db_finalize(stmt);
    return 0;
}

int user_verify_email_token(db_handle_t *db, const char *token,
                             email_verification_result_t *out_result) {
    if (!db || !token || !out_result) {
        log_error("Invalid arguments to user_verify_email_token");
        return -1;
    }

    memset(out_result, 0, sizeof(*out_result));

    /* Hash token once for all queries in this function */
    char token_hash[SHA256_HEX_LENGTH];
    if (crypto_sha256_hex(token, strlen(token), token_hash, sizeof(token_hash)) != 0) {
        log_error("Failed to hash verification token");
        return -1;
    }

    /* Step 1: Look up token, join to email + user account */
    const char *lookup_sql =
        "SELECT T.user_email_pin, E.email_address, E.email_hash, "
               "E.user_account_pin, U.username, U.id "
        "FROM " TBL_EMAIL_VERIFICATION_TOKEN " T "
        "JOIN " TBL_USER_EMAIL " E ON E.pin = T.user_email_pin "
        "JOIN " TBL_USER_ACCOUNT " U ON U.pin = E.user_account_pin "
        "WHERE T.token = " P"1 "
        "AND T.is_used = " BOOL_FALSE " "
        "AND T.is_revoked = " BOOL_FALSE " "
        "AND T.expected_expiry > " NOW " "
        "AND U.is_active = " BOOL_TRUE " "
        "LIMIT 1";

    db_stmt_t *lookup_stmt = NULL;
    if (db_prepare(db, &lookup_stmt, lookup_sql) != 0) {
        log_error("Failed to prepare verification token lookup");
        return -1;
    }

    db_bind_text(lookup_stmt, 1, token_hash, -1);

    int rc = db_step(lookup_stmt);
    if (rc != DB_ROW) {
        db_finalize(lookup_stmt);
        if (rc == DB_DONE) return 1;  /* Token not found / expired / used */
        log_error("Error looking up verification token");
        return -1;
    }

    /* Extract data before finalize */
    long long user_email_pin = db_column_int64(lookup_stmt, 0);
    long long user_account_pin = db_column_int64(lookup_stmt, 3);

    /* Decrypt email address */
    const char *encrypted_email = (const char *)db_column_text(lookup_stmt, 1);
    if (encrypted_email) {
        if (decrypt_field(encrypted_email, out_result->email_address,
                          sizeof(out_result->email_address)) != 0) {
            log_error("Failed to decrypt email for verification");
            db_finalize(lookup_stmt);
            return -1;
        }
    }

    /* Copy email_hash for squatter cleanup */
    const char *email_hash_ptr = (const char *)db_column_text(lookup_stmt, 2);
    char email_hash[HMAC_SHA256_HEX_LENGTH];
    if (email_hash_ptr) {
        snprintf(email_hash, sizeof(email_hash), "%s", email_hash_ptr);
    } else {
        email_hash[0] = '\0';
    }

    /* Decrypt username */
    const char *encrypted_username = (const char *)db_column_text(lookup_stmt, 4);
    if (encrypted_username) {
        if (decrypt_field(encrypted_username, out_result->username,
                          sizeof(out_result->username)) != 0) {
            log_error("Failed to decrypt username for verification");
            db_finalize(lookup_stmt);
            return -1;
        }
    }

    /* Extract user_id */
    const unsigned char *id_blob = db_column_blob(lookup_stmt, 5);
    int id_len = db_column_bytes(lookup_stmt, 5);
    if (id_blob && id_len == 16) {
        memcpy(out_result->user_id, id_blob, 16);
    }

    db_finalize(lookup_stmt);

    /* Begin transaction for the mutation steps */
    if (db_execute_trusted(db, BEGIN_WRITE) != 0) {
        log_error("Failed to begin verification transaction");
        return -1;
    }

    /* Step 2: Mark token as used. This statement is the check, with all of the
     * lookup's conditions on the link: one voided or expired since the lookup
     * (a deactivation's sweep, say) isn't used, and RETURNING shows whether this
     * call is the one that used it. */
    const char *use_sql =
        "UPDATE " TBL_EMAIL_VERIFICATION_TOKEN " "
        "SET is_used = " BOOL_TRUE ", used_at = " NOW ", updated_at = " NOW " "
        "WHERE token = " P"1 "
        "AND is_used = " BOOL_FALSE " "
        "AND is_revoked = " BOOL_FALSE " "
        "AND expected_expiry > " NOW " "
        "RETURNING is_used";

    db_stmt_t *use_stmt = NULL;
    if (db_prepare(db, &use_stmt, use_sql) != 0) {
        log_error("Failed to prepare token use update");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    db_bind_text(use_stmt, 1, token_hash, -1);
    rc = db_step(use_stmt);
    db_finalize(use_stmt);

    if (rc != DB_ROW) {
        db_execute_trusted(db, "ROLLBACK");
        return (rc == DB_DONE) ? 1 : -1;
    }

    /* Step 3: Mark email as verified, while its account is active: one
     * deactivated since the lookup gets nothing verified */
    const char *verify_sql =
        "UPDATE " TBL_USER_EMAIL " "
        "SET is_verified = " BOOL_TRUE ", verified_at = " NOW ", updated_at = " NOW " "
        "WHERE pin = " P"1 "
        "AND user_account_pin = ("
            "SELECT pin FROM " TBL_USER_ACCOUNT " WHERE pin = " P"2 AND is_active = " BOOL_TRUE
        ") "
        "RETURNING pin";

    db_stmt_t *verify_stmt = NULL;
    if (db_prepare(db, &verify_stmt, verify_sql) != 0) {
        log_error("Failed to prepare email verify update");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    db_bind_int64(verify_stmt, 1, user_email_pin);
    db_bind_int64(verify_stmt, 2, user_account_pin);
    rc = db_step(verify_stmt);
    db_finalize(verify_stmt);

    if (rc != DB_ROW) {
        db_execute_trusted(db, "ROLLBACK");
        if (rc == DB_DONE) return 1;  /* Deactivated since the lookup */
        log_error("Failed to mark email as verified");
        return -1;
    }

    /* Step 4: Squatter cleanup — delete verification tokens for other users'
     * unverified rows with the same email_hash (FK children first) */
    if (email_hash[0] != '\0') {
        /* Delete squatter verification tokens (FK child of user_email) */
        const char *cleanup_tokens_sql =
            "DELETE FROM " TBL_EMAIL_VERIFICATION_TOKEN " "
            "WHERE user_email_pin IN ("
                "SELECT pin FROM " TBL_USER_EMAIL " "
                "WHERE email_hash = " P"1 "
                "AND user_account_pin != " P"2 "
                "AND is_verified = " BOOL_FALSE
            ")";

        db_stmt_t *ct_stmt = NULL;
        if (db_prepare(db, &ct_stmt, cleanup_tokens_sql) != 0) {
            log_error("Failed to prepare squatter token cleanup");
            db_execute_trusted(db, "ROLLBACK");
            return -1;
        }

        db_bind_text(ct_stmt, 1, email_hash, -1);
        db_bind_int64(ct_stmt, 2, user_account_pin);
        rc = db_step(ct_stmt);
        db_finalize(ct_stmt);

        if (rc != DB_DONE) {
            log_error("Failed to delete squatter verification tokens");
            db_execute_trusted(db, "ROLLBACK");
            return -1;
        }

        /* Delete squatter invitation tokens (FK child of user_email) */
        const char *cleanup_invite_sql =
            "DELETE FROM " TBL_INVITATION_TOKEN " "
            "WHERE user_email_pin IN ("
                "SELECT pin FROM " TBL_USER_EMAIL " "
                "WHERE email_hash = " P"1 "
                "AND user_account_pin != " P"2 "
                "AND is_verified = " BOOL_FALSE
            ")";

        db_stmt_t *ci_stmt = NULL;
        if (db_prepare(db, &ci_stmt, cleanup_invite_sql) != 0) {
            log_error("Failed to prepare squatter invitation token cleanup");
            db_execute_trusted(db, "ROLLBACK");
            return -1;
        }

        db_bind_text(ci_stmt, 1, email_hash, -1);
        db_bind_int64(ci_stmt, 2, user_account_pin);
        rc = db_step(ci_stmt);
        db_finalize(ci_stmt);

        if (rc != DB_DONE) {
            log_error("Failed to delete squatter invitation tokens");
            db_execute_trusted(db, "ROLLBACK");
            return -1;
        }

        /* Delete the squatter email rows themselves */
        const char *cleanup_emails_sql =
            "DELETE FROM " TBL_USER_EMAIL " "
            "WHERE email_hash = " P"1 "
            "AND user_account_pin != " P"2 "
            "AND is_verified = " BOOL_FALSE;

        db_stmt_t *ce_stmt = NULL;
        if (db_prepare(db, &ce_stmt, cleanup_emails_sql) != 0) {
            log_error("Failed to prepare squatter email cleanup");
            db_execute_trusted(db, "ROLLBACK");
            return -1;
        }

        db_bind_text(ce_stmt, 1, email_hash, -1);
        db_bind_int64(ce_stmt, 2, user_account_pin);
        rc = db_step(ce_stmt);
        db_finalize(ce_stmt);

        if (rc != DB_DONE) {
            log_error("Failed to delete squatter email rows");
            db_execute_trusted(db, "ROLLBACK");
            return -1;
        }
    }

    /* Commit */
    if (db_execute_trusted(db, "COMMIT") != 0) {
        log_error("Failed to commit verification transaction");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    log_info("Email verified for user_email_pin=%lld", user_email_pin);
    return 0;
}

int user_create_password_reset_token(db_handle_t *db, const char *email,
                                      int ttl_seconds, const char *source_ip,
                                      char *out_token) {
    if (!db || !email || !out_token) {
        log_error("Invalid arguments to user_create_password_reset_token");
        return -1;
    }

    /* Compute email hash for lookup */
    char lower_buf[256];
    str_to_lower(lower_buf, sizeof(lower_buf), email);
    char email_hash[HMAC_SHA256_HEX_LENGTH];
    if (hash_field(lower_buf, email_hash, sizeof(email_hash)) != 0) {
        log_error("Failed to hash email for password reset token");
        return -1;
    }

    unsigned char id[16];
    if (crypto_random_bytes(id, sizeof(id)) != 0) {
        log_error("Failed to generate UUID for password reset token");
        return -1;
    }

    char token[VERIFICATION_TOKEN_BUF_SIZE];
    if (crypto_random_token(token, sizeof(token), VERIFICATION_TOKEN_BYTES) < 0) {
        log_error("Failed to generate password reset token");
        return -1;
    }

    /* INSERT-SELECT: resolve verified email → user_account_pin, rate limit */
    const char *sql =
        "INSERT INTO " TBL_PASSWORD_RESET_TOKEN " "
        "(id, user_account_pin, token, issued_at, expected_expiry, source_ip) "
        "SELECT " P"1, U.pin, " P"2, " NOW ", " INTERVAL_SECONDS(P"3") ", " P"4 "
        "FROM " TBL_USER_EMAIL " E "
        "JOIN " TBL_USER_ACCOUNT " U ON U.pin = E.user_account_pin "
        "WHERE E.email_hash = " P"5 AND E.is_verified = " BOOL_TRUE " "
        "AND U.is_active = " BOOL_TRUE " "
        "AND NOT EXISTS ("
            "SELECT 1 FROM " TBL_PASSWORD_RESET_TOKEN " T "
            "WHERE T.user_account_pin = U.pin "
            "AND T.issued_at > " SECONDS_AGO("3600") " "
            "LIMIT 1 OFFSET 4"
        ") "
        "RETURNING id";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare password reset token insert");
        OPENSSL_cleanse(token, sizeof(token));
        return -1;
    }

    char token_hash[SHA256_HEX_LENGTH];
    if (crypto_sha256_hex(token, strlen(token), token_hash, sizeof(token_hash)) != 0) {
        log_error("Failed to hash password reset token");
        OPENSSL_cleanse(token, sizeof(token));
        db_finalize(stmt);
        return -1;
    }

    db_bind_blob(stmt, 1, id, sizeof(id));
    db_bind_text(stmt, 2, token_hash, -1);
    db_bind_int(stmt, 3, ttl_seconds);
    db_bind_text_or_null(stmt, 4, source_ip);
    db_bind_text(stmt, 5, email_hash, -1);

    int rc = db_step(stmt);
    db_finalize(stmt);

    if (rc == DB_ROW) {
        memcpy(out_token, token, VERIFICATION_TOKEN_BUF_SIZE);
        OPENSSL_cleanse(token, sizeof(token));
        return 0;
    }

    OPENSSL_cleanse(token, sizeof(token));

    if (rc == DB_DONE) {
        return 1;  /* Not found or rate limited */
    }

    log_error("Failed to insert password reset token");
    return -1;
}

int user_lookup_password_reset_token(db_handle_t *db, const char *token) {
    if (!db || !token) {
        log_error("Invalid arguments to user_lookup_password_reset_token");
        return -1;
    }

    const char *sql =
        "SELECT 1 "
        "FROM " TBL_PASSWORD_RESET_TOKEN " T "
        "JOIN " TBL_USER_ACCOUNT " U ON U.pin = T.user_account_pin "
        "WHERE T.token = " P"1 "
        "AND T.is_used = " BOOL_FALSE " "
        "AND T.is_revoked = " BOOL_FALSE " "
        "AND T.expected_expiry > " NOW " "
        "AND U.is_active = " BOOL_TRUE " "
        "LIMIT 1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare password reset token lookup");
        return -1;
    }

    char token_hash[SHA256_HEX_LENGTH];
    if (crypto_sha256_hex(token, strlen(token), token_hash, sizeof(token_hash)) != 0) {
        log_error("Failed to hash password reset token for lookup");
        db_finalize(stmt);
        return -1;
    }

    db_bind_text(stmt, 1, token_hash, -1);

    int rc = db_step(stmt);
    db_finalize(stmt);

    if (rc == DB_ROW) return 0;
    if (rc == DB_DONE) return 1;
    log_error("Error looking up password reset token");
    return -1;
}

int user_consume_password_reset_token(db_handle_t *db, const char *token,
                                       const char *new_password) {
    if (!db || !token || !new_password) {
        log_error("Invalid arguments to user_consume_password_reset_token");
        return -1;
    }

    char token_hash[SHA256_HEX_LENGTH];
    if (crypto_sha256_hex(token, strlen(token), token_hash, sizeof(token_hash)) != 0) {
        log_error("Failed to hash password reset token");
        return -1;
    }

    /* Step 1: Look up token and get user_account_pin */
    const char *lookup_sql =
        "SELECT T.user_account_pin "
        "FROM " TBL_PASSWORD_RESET_TOKEN " T "
        "JOIN " TBL_USER_ACCOUNT " U ON U.pin = T.user_account_pin "
        "WHERE T.token = " P"1 "
        "AND T.is_used = " BOOL_FALSE " "
        "AND T.is_revoked = " BOOL_FALSE " "
        "AND T.expected_expiry > " NOW " "
        "AND U.is_active = " BOOL_TRUE " "
        "LIMIT 1";

    db_stmt_t *lookup_stmt = NULL;
    if (db_prepare(db, &lookup_stmt, lookup_sql) != 0) {
        log_error("Failed to prepare password reset token lookup");
        return -1;
    }

    db_bind_text(lookup_stmt, 1, token_hash, -1);

    int rc = db_step(lookup_stmt);
    if (rc != DB_ROW) {
        db_finalize(lookup_stmt);
        if (rc == DB_DONE) return 1;
        log_error("Error looking up password reset token");
        return -1;
    }

    long long user_account_pin = db_column_int64(lookup_stmt, 0);
    db_finalize(lookup_stmt);

    /* Step 2: Hash new password */
    char salt[PASSWORD_SALT_HEX_MAX_LENGTH];
    int iterations;
    char hash[PASSWORD_HASH_MAX_LENGTH];

    int hash_rc = crypto_password_hash(SECRET_USER, new_password, strlen(new_password),
                            salt, sizeof(salt),
                            &iterations,
                            hash, sizeof(hash));
    if (hash_rc != 0) {
        OPENSSL_cleanse(salt, sizeof(salt));
        if (hash_rc == -2) {
            log_info("Password refused: its length is out of range");
            return -2;
        }
        log_error("Failed to hash new password for reset");
        return -1;
    }

    /* Step 3: Transaction — mark token used + update password (and close the
     * sessions the old password left waiting on MFA).
     *
     * The lookup above is a fast path: a dead link costs no hash and gets the
     * right page. These two statements are the authority, each for what it
     * writes: marking the link used repeats the link's checks, and the password
     * write requires the account still active. A link used, revoked or expired
     * since, or an account deactivated since, matches no row, and the reset is
     * refused and rolled back. */
    if (db_execute_trusted(db, BEGIN_WRITE) != 0) {
        log_error("Failed to begin password reset transaction");
        OPENSSL_cleanse(salt, sizeof(salt));
        OPENSSL_cleanse(hash, sizeof(hash));
        return -1;
    }

    const char *use_sql =
        "UPDATE " TBL_PASSWORD_RESET_TOKEN " "
        "SET is_used = " BOOL_TRUE ", used_at = " NOW ", updated_at = " NOW " "
        "WHERE token = " P"1 "
        "AND is_used = " BOOL_FALSE " "
        "AND is_revoked = " BOOL_FALSE " "
        "AND expected_expiry > " NOW " "
        "RETURNING is_used";

    db_stmt_t *use_stmt = NULL;
    if (db_prepare(db, &use_stmt, use_sql) != 0) {
        log_error("Failed to prepare token use update");
        db_execute_trusted(db, "ROLLBACK");
        OPENSSL_cleanse(salt, sizeof(salt));
        OPENSSL_cleanse(hash, sizeof(hash));
        return -1;
    }

    db_bind_text(use_stmt, 1, token_hash, -1);
    rc = db_step(use_stmt);
    db_finalize(use_stmt);

    if (rc != DB_ROW) {
        db_execute_trusted(db, "ROLLBACK");
        OPENSSL_cleanse(salt, sizeof(salt));
        OPENSSL_cleanse(hash, sizeof(hash));
        return (rc == DB_DONE) ? 1 : -1;
    }

    const char *update_sql =
        "UPDATE " TBL_USER_ACCOUNT " "
        "SET salt = " P"1, "
        "hash_iterations = " P"2, "
        "secret_hash = " P"3, "
        "updated_at = " NOW " "
        "WHERE pin = " P"4 AND is_active = " BOOL_TRUE " "
        "RETURNING pin";

    db_stmt_t *update_stmt = NULL;
    if (db_prepare(db, &update_stmt, update_sql) != 0) {
        log_error("Failed to prepare password update statement");
        db_execute_trusted(db, "ROLLBACK");
        OPENSSL_cleanse(salt, sizeof(salt));
        OPENSSL_cleanse(hash, sizeof(hash));
        return -1;
    }

    db_bind_text(update_stmt, 1, salt, -1);
    db_bind_int(update_stmt, 2, iterations);
    db_bind_text(update_stmt, 3, hash, -1);
    db_bind_int64(update_stmt, 4, user_account_pin);

    rc = db_step(update_stmt);
    db_finalize(update_stmt);

    OPENSSL_cleanse(salt, sizeof(salt));
    OPENSSL_cleanse(hash, sizeof(hash));

    if (rc != DB_ROW) {
        db_execute_trusted(db, "ROLLBACK");
        if (rc == DB_DONE) return 1;  /* Deactivated since the link was marked used */
        log_error("Failed to update password");
        return -1;
    }

    if (void_password_links(db, user_account_pin) != 0 ||
        close_mfa_pending_sessions(db, user_account_pin) != 0) {
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    if (db_execute_trusted(db, "COMMIT") != 0) {
        log_error("Failed to commit password reset transaction");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    log_info("Password reset completed for user_account_pin=%lld", user_account_pin);
    return 0;
}

/* ============================================================================
 * Passwordless Login Token Functions
 * ========================================================================== */

int user_create_passwordless_login_token(db_handle_t *db, const char *email,
                                          int ttl_seconds, const char *source_ip,
                                          const char *return_to, char *out_token) {
    if (!db || !email || !out_token) {
        log_error("Invalid arguments to user_create_passwordless_login_token");
        return -1;
    }

    char lower_buf[256];
    str_to_lower(lower_buf, sizeof(lower_buf), email);
    char email_hash[HMAC_SHA256_HEX_LENGTH];
    if (hash_field(lower_buf, email_hash, sizeof(email_hash)) != 0) {
        log_error("Failed to hash email for passwordless login token");
        return -1;
    }

    unsigned char id[16];
    if (crypto_random_bytes(id, sizeof(id)) != 0) {
        log_error("Failed to generate UUID for passwordless login token");
        return -1;
    }

    char token[VERIFICATION_TOKEN_BUF_SIZE];
    if (crypto_random_token(token, sizeof(token), VERIFICATION_TOKEN_BYTES) < 0) {
        log_error("Failed to generate passwordless login token");
        return -1;
    }

    /* Encrypt plaintext email for storage */
    char encrypted_email[512];
    if (encrypt_field(email, encrypted_email, sizeof(encrypted_email)) != 0) {
        log_error("Failed to encrypt email for passwordless login token");
        OPENSSL_cleanse(token, sizeof(token));
        return -1;
    }

    const char *sql =
        "INSERT INTO " TBL_PASSWORDLESS_LOGIN_TOKEN " "
        "(id, user_account_pin, email_address, token, issued_at, expected_expiry, source_ip, return_to) "
        "SELECT " P"1" ", U.pin, " P"2" ", " P"3" ", "
        NOW ", " INTERVAL_SECONDS(P"4") ", " P"5" ", " P"6 "
        "FROM " TBL_USER_EMAIL " E "
        "JOIN " TBL_USER_ACCOUNT " U ON U.pin = E.user_account_pin "
        "WHERE E.email_hash = " P"7 AND E.is_verified = " BOOL_TRUE " "
        "AND U.is_active = " BOOL_TRUE " "
        "AND U.allow_passwordless_login = " BOOL_TRUE " "
        "AND NOT EXISTS ("
            "SELECT 1 FROM " TBL_PASSWORDLESS_LOGIN_TOKEN " T "
            "WHERE T.user_account_pin = U.pin "
            "AND T.issued_at > " SECONDS_AGO("3600") " "
            "LIMIT 1 OFFSET 4"
        ") "
        "RETURNING id";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare passwordless login token insert");
        OPENSSL_cleanse(token, sizeof(token));
        return -1;
    }

    char token_hash[SHA256_HEX_LENGTH];
    if (crypto_sha256_hex(token, strlen(token), token_hash, sizeof(token_hash)) != 0) {
        log_error("Failed to hash passwordless login token");
        OPENSSL_cleanse(token, sizeof(token));
        db_finalize(stmt);
        return -1;
    }

    db_bind_blob(stmt, 1, id, sizeof(id));
    db_bind_text(stmt, 2, encrypted_email, -1);
    db_bind_text(stmt, 3, token_hash, -1);
    db_bind_int(stmt, 4, ttl_seconds);
    db_bind_text_or_null(stmt, 5, source_ip);
    if (return_to && return_to[0]) {
        db_bind_text(stmt, 6, return_to, -1);
    } else {
        db_bind_null(stmt, 6);
    }
    db_bind_text(stmt, 7, email_hash, -1);

    int rc = db_step(stmt);
    db_finalize(stmt);

    if (rc == DB_ROW) {
        memcpy(out_token, token, VERIFICATION_TOKEN_BUF_SIZE);
        OPENSSL_cleanse(token, sizeof(token));
        return 0;
    }

    OPENSSL_cleanse(token, sizeof(token));

    if (rc == DB_DONE) {
        return 1;
    }

    log_error("Failed to insert passwordless login token");
    return -1;
}

int user_lookup_passwordless_login_token(db_handle_t *db, const char *token,
                                          passwordless_login_lookup_t *out_result) {
    if (!db || !token || !out_result) {
        log_error("Invalid arguments to user_lookup_passwordless_login_token");
        return -1;
    }

    const char *sql =
        "SELECT T.email_address, U.username "
        "FROM " TBL_PASSWORDLESS_LOGIN_TOKEN " T "
        "JOIN " TBL_USER_ACCOUNT " U ON U.pin = T.user_account_pin "
        "WHERE T.token = " P"1 "
        "AND T.is_used = " BOOL_FALSE " "
        "AND T.expected_expiry > " NOW " "
        "AND U.is_active = " BOOL_TRUE " "
        "AND U.allow_passwordless_login = " BOOL_TRUE " "
        "LIMIT 1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare passwordless login token lookup");
        return -1;
    }

    char token_hash[SHA256_HEX_LENGTH];
    if (crypto_sha256_hex(token, strlen(token), token_hash, sizeof(token_hash)) != 0) {
        log_error("Failed to hash passwordless login token for lookup");
        db_finalize(stmt);
        return -1;
    }

    db_bind_text(stmt, 1, token_hash, -1);

    int rc = db_step(stmt);
    if (rc == DB_ROW) {
        const char *enc_email = db_column_text(stmt, 0);
        if (enc_email) {
            if (decrypt_field(enc_email, out_result->email_address, sizeof(out_result->email_address)) != 0) {
                log_error("Failed to decrypt email for passwordless login lookup");
                db_finalize(stmt);
                return -1;
            }
        } else {
            out_result->email_address[0] = '\0';
        }

        const char *enc_username = db_column_text(stmt, 1);
        if (enc_username) {
            if (decrypt_field(enc_username, out_result->username, sizeof(out_result->username)) != 0) {
                log_error("Failed to decrypt username for passwordless login lookup");
                db_finalize(stmt);
                return -1;
            }
        } else {
            out_result->username[0] = '\0';
        }

        db_finalize(stmt);
        return 0;
    }

    db_finalize(stmt);
    if (rc == DB_DONE) return 1;
    log_error("Error looking up passwordless login token");
    return -1;
}

int user_consume_passwordless_login_token(db_handle_t *db, const char *token,
                                           const char *session_token,
                                           const char *source_ip, const char *user_agent,
                                           int session_ttl_seconds,
                                           char *out_return_to, size_t return_to_size) {
    if (!db || !token || !session_token || !out_return_to) {
        log_error("Invalid arguments to user_consume_passwordless_login_token");
        return -1;
    }

    out_return_to[0] = '\0';

    char token_hash[SHA256_HEX_LENGTH];
    if (crypto_sha256_hex(token, strlen(token), token_hash, sizeof(token_hash)) != 0) {
        log_error("Failed to hash passwordless login token");
        return -1;
    }

    /* Step 1: Look up token and get user identity */
    const char *lookup_sql =
        "SELECT T.user_account_pin, U.id, T.return_to "
        "FROM " TBL_PASSWORDLESS_LOGIN_TOKEN " T "
        "JOIN " TBL_USER_ACCOUNT " U ON U.pin = T.user_account_pin "
        "WHERE T.token = " P"1 "
        "AND T.is_used = " BOOL_FALSE " "
        "AND T.expected_expiry > " NOW " "
        "AND U.is_active = " BOOL_TRUE " "
        "AND U.allow_passwordless_login = " BOOL_TRUE " "
        "LIMIT 1";

    db_stmt_t *lookup_stmt = NULL;
    if (db_prepare(db, &lookup_stmt, lookup_sql) != 0) {
        log_error("Failed to prepare passwordless login token lookup");
        return -1;
    }

    db_bind_text(lookup_stmt, 1, token_hash, -1);

    int rc = db_step(lookup_stmt);
    if (rc != DB_ROW) {
        db_finalize(lookup_stmt);
        if (rc == DB_DONE) return 1;
        log_error("Error looking up passwordless login token");
        return -1;
    }

    long long user_pin = db_column_int64(lookup_stmt, 0);

    unsigned char user_id[16];
    const void *id_blob = db_column_blob(lookup_stmt, 1);
    int id_len = db_column_bytes(lookup_stmt, 1);
    if (!id_blob || id_len != 16) {
        db_finalize(lookup_stmt);
        log_error("Invalid user_account_id in passwordless token lookup");
        return -1;
    }
    memcpy(user_id, id_blob, 16);

    const char *return_to_val = db_column_text(lookup_stmt, 2);
    if (return_to_val) {
        str_copy(out_return_to, return_to_size, return_to_val);
    }

    db_finalize(lookup_stmt);

    /* Step 2: Transaction — mark the token used and create the session it signs in,
     * together: a link used without its session would be gone, and the user told to try
     * it again */
    if (db_execute_trusted(db, BEGIN_WRITE) != 0) {
        log_error("Failed to begin passwordless login transaction");
        return -1;
    }

    const char *use_sql =
        "UPDATE " TBL_PASSWORDLESS_LOGIN_TOKEN " "
        "SET is_used = " BOOL_TRUE ", used_at = " NOW ", updated_at = " NOW " "
        "WHERE token = " P"1 "
        "AND is_used = " BOOL_FALSE " "
        "RETURNING is_used";

    db_stmt_t *use_stmt = NULL;
    if (db_prepare(db, &use_stmt, use_sql) != 0) {
        log_error("Failed to prepare passwordless token use update");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    db_bind_text(use_stmt, 1, token_hash, -1);
    rc = db_step(use_stmt);
    db_finalize(use_stmt);

    if (rc != DB_ROW) {
        db_execute_trusted(db, "ROLLBACK");
        return (rc == DB_DONE) ? 1 : -1;
    }

    unsigned char session_id[16];
    if (oauth_session_create(db, user_pin, user_id, session_token, "passwordless",
                             source_ip, user_agent, session_ttl_seconds, session_id) != 0) {
        db_execute_trusted(db, "ROLLBACK");
        return -1;  /* logged */
    }

    if (db_execute_trusted(db, "COMMIT") != 0) {
        log_error("Failed to commit passwordless login transaction");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    return 0;
}

/* ============================================================================
 * Passwordless Login Toggle Functions
 * ========================================================================== */

int user_has_verified_email(db_handle_t *db, long long user_account_pin,
                             int *out_has_verified) {
    if (!db || !out_has_verified) {
        log_error("Invalid arguments to user_has_verified_email");
        return -1;
    }

    const char *sql =
        "SELECT 1 FROM " TBL_USER_EMAIL " "
        "WHERE user_account_pin = " P"1 AND is_verified = " BOOL_TRUE " "
        "LIMIT 1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare user_has_verified_email statement");
        return -1;
    }

    db_bind_int64(stmt, 1, user_account_pin);

    int rc = db_step(stmt);
    db_finalize(stmt);

    if (rc == DB_ROW) {
        *out_has_verified = 1;
        return 0;
    } else if (rc == DB_DONE) {
        *out_has_verified = 0;
        return 0;
    }

    log_error("Failed to check verified email");
    return -1;
}

int user_update_allow_passwordless_login(db_handle_t *db,
                                          long long user_account_pin,
                                          int allow) {
    if (!db) {
        log_error("Invalid arguments to user_update_allow_passwordless_login");
        return -1;
    }

    const char *sql =
        "UPDATE " TBL_USER_ACCOUNT " "
        "SET allow_passwordless_login = " P"1, updated_at = " NOW " "
        "WHERE pin = " P"2 AND allow_passwordless_login != " P"1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare user_update_allow_passwordless_login statement");
        return -1;
    }

    db_bind_int(stmt, 1, allow ? 1 : 0);
    db_bind_int64(stmt, 2, user_account_pin);

    int rc = db_step(stmt);
    db_finalize(stmt);

    if (rc != DB_DONE) {
        log_error("Failed to update allow_passwordless_login flag");
        return -1;
    }

    log_info("Updated allow_passwordless_login to %d", allow);
    return 0;
}

/* ============================================================================
 * Invitation Token Functions
 * ========================================================================== */

int user_address_invitations_capped(db_handle_t *db, const char *email) {
    if (!db || !email) {
        log_error("Invalid arguments to user_address_invitations_capped");
        return -1;
    }

    char lower_buf[256];
    str_to_lower(lower_buf, sizeof(lower_buf), email);
    char email_hash[HMAC_SHA256_HEX_LENGTH];
    if (hash_field(lower_buf, email_hash, sizeof(email_hash)) != 0) {
        log_error("Failed to hash email for the invitation count");
        return -1;
    }

    const char *sql =
        "SELECT 1 FROM " TBL_INVITATION_TOKEN " T "
        "JOIN " TBL_USER_EMAIL " A ON A.pin = T.user_email_pin "
        "WHERE A.email_hash = " P"1 "
        "AND T.issued_at > " SECONDS_AGO("3600") " "
        "LIMIT 1 OFFSET 4";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare the invitation count");
        return -1;
    }
    db_bind_text(stmt, 1, email_hash, -1);
    int rc = db_step(stmt);
    db_finalize(stmt);
    if (rc == DB_ROW) return 1;
    if (rc == DB_DONE) return 0;
    log_error("Failed to count an address's invitations");
    return -1;
}

int user_create_invitation_token(db_handle_t *db,
                                  long long user_account_pin,
                                  long long user_email_pin,
                                  int ttl_seconds,
                                  const char *source_ip,
                                  char *out_token) {
    if (!db || !out_token) {
        log_error("Invalid arguments to user_create_invitation_token");
        return -1;
    }

    unsigned char id[16];
    if (crypto_random_bytes(id, sizeof(id)) != 0) {
        log_error("Failed to generate UUID for invitation token");
        return -1;
    }

    char token[VERIFICATION_TOKEN_BUF_SIZE];
    if (crypto_random_token(token, sizeof(token), VERIFICATION_TOKEN_BYTES) < 0) {
        log_error("Failed to generate invitation token");
        return -1;
    }

    char token_hash[SHA256_HEX_LENGTH];
    if (crypto_sha256_hex(token, strlen(token), token_hash, sizeof(token_hash)) != 0) {
        log_error("Failed to hash invitation token");
        OPENSSL_cleanse(token, sizeof(token));
        return -1;
    }

    /* At most five in an hour per account, as for reset links: provisioning an
       account that is still pending invites it again, and that mustn't become a
       way to flood a mailbox. One that goes to the mailbox (it names the address's
       row) is held to five an hour per address too, whichever accounts they were
       for: each new username with the address makes an account of its own. */
    const char *sql =
        "INSERT INTO " TBL_INVITATION_TOKEN " "
        "(id, user_account_pin, user_email_pin, token, issued_at, "
        "expected_expiry, source_ip) "
        "SELECT " P"1, " P"2, " P"3, " P"4, " NOW ", "
        INTERVAL_SECONDS(P"5") ", " P"6 "
        "WHERE NOT EXISTS ("
            "SELECT 1 FROM " TBL_INVITATION_TOKEN " T "
            "WHERE T.user_account_pin = " P"2 "
            "AND T.issued_at > " SECONDS_AGO("3600") " "
            "LIMIT 1 OFFSET 4"
        ") "
        "AND NOT EXISTS ("
            "SELECT 1 FROM " TBL_INVITATION_TOKEN " T "
            "JOIN " TBL_USER_EMAIL " A ON A.pin = T.user_email_pin "
            "JOIN " TBL_USER_EMAIL " M ON M.email_hash = A.email_hash "
            "WHERE M.pin = " P"3 "
            "AND T.issued_at > " SECONDS_AGO("3600") " "
            "LIMIT 1 OFFSET 4"
        ") "
        "RETURNING id";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare invitation token insert");
        OPENSSL_cleanse(token, sizeof(token));
        return -1;
    }

    db_bind_blob(stmt, 1, id, sizeof(id));
    db_bind_int64(stmt, 2, user_account_pin);
    if (user_email_pin > 0) {
        db_bind_int64(stmt, 3, user_email_pin);
    } else {
        db_bind_null(stmt, 3);
    }
    db_bind_text(stmt, 4, token_hash, -1);
    db_bind_int(stmt, 5, ttl_seconds);
    db_bind_text_or_null(stmt, 6, source_ip);

    int rc = db_step(stmt);
    db_finalize(stmt);

    if (rc != DB_ROW) {
        OPENSSL_cleanse(token, sizeof(token));
        if (rc == DB_DONE) return 1;  /* Five already this hour */
        log_error("Failed to insert invitation token");
        return -1;
    }

    memcpy(out_token, token, VERIFICATION_TOKEN_BUF_SIZE);
    OPENSSL_cleanse(token, sizeof(token));
    return 0;
}

int user_void_earlier_invitations(db_handle_t *db, const char *token) {
    if (!db || !token) {
        log_error("Invalid arguments to user_void_earlier_invitations");
        return -1;
    }

    char token_hash[SHA256_HEX_LENGTH];
    if (crypto_sha256_hex(token, strlen(token), token_hash, sizeof(token_hash)) != 0) {
        log_error("Failed to hash invitation token");
        return -1;
    }

    /* Voided as used, which is what refuses them. Only those issued before this
     * one: two re-invitations that overlap each void the other's link otherwise,
     * and neither works. This way the later keeps its link, and two issued in the
     * same second (SQLite's resolution) both keep theirs. */
    const char *sql =
        "UPDATE " TBL_INVITATION_TOKEN " "
        "SET is_used = " BOOL_TRUE ", used_at = " NOW ", updated_at = " NOW " "
        "WHERE user_account_pin = ("
            "SELECT user_account_pin FROM " TBL_INVITATION_TOKEN " WHERE token = " P"1"
        ") AND issued_at < ("
            "SELECT issued_at FROM " TBL_INVITATION_TOKEN " WHERE token = " P"1"
        ") AND is_used = " BOOL_FALSE;

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare the earlier invitations' voiding");
        return -1;
    }

    db_bind_text(stmt, 1, token_hash, -1);

    int rc = db_step(stmt);
    db_finalize(stmt);

    if (rc != DB_DONE) {
        log_error("Failed to void the earlier invitations");
        return -1;
    }
    return 0;
}

int user_lookup_invitation_token(db_handle_t *db, const char *token,
                                  invitation_token_lookup_t *out_result) {
    if (!db || !token || !out_result) {
        log_error("Invalid arguments to user_lookup_invitation_token");
        return -1;
    }

    memset(out_result, 0, sizeof(*out_result));

    const char *sql =
        "SELECT U.id, U.username, E.email_address, E.is_verified "
        "FROM " TBL_INVITATION_TOKEN " T "
        "JOIN " TBL_USER_ACCOUNT " U ON U.pin = T.user_account_pin "
        "LEFT JOIN " TBL_USER_EMAIL " E ON E.pin = T.user_email_pin "
        "WHERE T.token = " P"1 "
        "AND T.is_used = " BOOL_FALSE " "
        "AND T.expected_expiry > " NOW " "
        "AND U.is_active = " BOOL_TRUE " "
        "LIMIT 1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare invitation token lookup");
        return -1;
    }

    char token_hash[SHA256_HEX_LENGTH];
    if (crypto_sha256_hex(token, strlen(token), token_hash, sizeof(token_hash)) != 0) {
        log_error("Failed to hash invitation token for lookup");
        db_finalize(stmt);
        return -1;
    }

    db_bind_text(stmt, 1, token_hash, -1);

    int rc = db_step(stmt);
    if (rc != DB_ROW) {
        db_finalize(stmt);
        if (rc == DB_DONE) return 1;
        log_error("Error looking up invitation token");
        return -1;
    }

    const unsigned char *id_blob = db_column_blob(stmt, 0);
    int id_len = db_column_bytes(stmt, 0);
    if (id_blob && id_len == 16) {
        memcpy(out_result->user_id, id_blob, 16);
    }

    const char *encrypted_username = (const char *)db_column_text(stmt, 1);
    if (encrypted_username) {
        if (decrypt_field(encrypted_username, out_result->username,
                          sizeof(out_result->username)) != 0) {
            log_error("Failed to decrypt username for invitation lookup");
            db_finalize(stmt);
            return -1;
        }
    }

    const char *encrypted_email = (const char *)db_column_text(stmt, 2);
    if (encrypted_email) {
        if (decrypt_field(encrypted_email, out_result->email_address,
                          sizeof(out_result->email_address)) != 0) {
            log_error("Failed to decrypt email for invitation lookup");
            db_finalize(stmt);
            return -1;
        }
    }

    out_result->email_is_verified = db_column_int(stmt, 3);

    db_finalize(stmt);
    return 0;
}

int user_consume_invitation_token(db_handle_t *db, const char *token,
                                    const char *new_password) {
    if (!db || !token || !new_password) {
        log_error("Invalid arguments to user_consume_invitation_token");
        return -1;
    }

    char token_hash[SHA256_HEX_LENGTH];
    if (crypto_sha256_hex(token, strlen(token), token_hash, sizeof(token_hash)) != 0) {
        log_error("Failed to hash invitation token");
        return -1;
    }

    /* Step 1: Look up token + user + optional email */
    const char *lookup_sql =
        "SELECT T.user_account_pin, T.user_email_pin, "
               "E.email_hash, E.is_verified "
        "FROM " TBL_INVITATION_TOKEN " T "
        "JOIN " TBL_USER_ACCOUNT " U ON U.pin = T.user_account_pin "
        "LEFT JOIN " TBL_USER_EMAIL " E ON E.pin = T.user_email_pin "
        "WHERE T.token = " P"1 "
        "AND T.is_used = " BOOL_FALSE " "
        "AND T.expected_expiry > " NOW " "
        "AND U.is_active = " BOOL_TRUE " "
        "LIMIT 1";

    db_stmt_t *lookup_stmt = NULL;
    if (db_prepare(db, &lookup_stmt, lookup_sql) != 0) {
        log_error("Failed to prepare invitation token lookup for consume");
        return -1;
    }

    db_bind_text(lookup_stmt, 1, token_hash, -1);

    int rc = db_step(lookup_stmt);
    if (rc != DB_ROW) {
        db_finalize(lookup_stmt);
        if (rc == DB_DONE) return 1;
        log_error("Error looking up invitation token for consume");
        return -1;
    }

    long long user_account_pin = db_column_int64(lookup_stmt, 0);
    long long user_email_pin = db_column_int64(lookup_stmt, 1);

    char email_hash[HMAC_SHA256_HEX_LENGTH];
    email_hash[0] = '\0';
    int needs_email_verification = 0;

    const char *email_hash_ptr = (const char *)db_column_text(lookup_stmt, 2);
    if (email_hash_ptr) {
        snprintf(email_hash, sizeof(email_hash), "%s", email_hash_ptr);
        if (!db_column_int(lookup_stmt, 3)) {
            needs_email_verification = 1;
        }
    }

    db_finalize(lookup_stmt);

    /* Step 1.5: Check for email conflict before expensive password hash */
    if (needs_email_verification) {
        const char *conflict_sql =
            "SELECT 1 FROM " TBL_USER_EMAIL " "
            "WHERE email_hash = " P"1 "
            "AND is_verified = " BOOL_TRUE " "
            "AND user_account_pin != " P"2 "
            "LIMIT 1";

        db_stmt_t *conflict_stmt = NULL;
        if (db_prepare(db, &conflict_stmt, conflict_sql) != 0) {
            log_error("Failed to prepare email conflict check for invitation");
            return -1;
        }

        db_bind_text(conflict_stmt, 1, email_hash, -1);
        db_bind_int64(conflict_stmt, 2, user_account_pin);

        rc = db_step(conflict_stmt);
        db_finalize(conflict_stmt);

        if (rc == DB_ROW) {
            log_info("Invitation email conflict: another user verified this email");
            return 2;
        }
        if (rc != DB_DONE) {
            log_error("Error checking email conflict for invitation");
            return -1;
        }
    }

    /* Step 2: Hash new password */
    char salt[PASSWORD_SALT_HEX_MAX_LENGTH];
    int iterations;
    char hash[PASSWORD_HASH_MAX_LENGTH];

    int hash_rc = crypto_password_hash(SECRET_USER, new_password, strlen(new_password),
                            salt, sizeof(salt),
                            &iterations,
                            hash, sizeof(hash));
    if (hash_rc != 0) {
        OPENSSL_cleanse(salt, sizeof(salt));
        if (hash_rc == -2) {
            log_info("Password refused: its length is out of range");
            return -2;
        }
        log_error("Failed to hash password for invitation accept");
        return -1;
    }

    /* Step 3: Transaction.
     *
     * The lookup above is a fast path: a dead link costs no hash and gets the
     * right page. Marking the link used and setting the password are the
     * authority, each for what it writes: the first repeats the link's checks,
     * the second requires the account still active. A link used or expired since
     * (a deactivation voids it by marking it used), or an account deactivated
     * since, matches no row, and the redemption is refused and rolled back, email
     * verification included. So a second redemption racing the first can't set
     * the password again. */
    if (db_execute_trusted(db, BEGIN_WRITE) != 0) {
        log_error("Failed to begin invitation consume transaction");
        OPENSSL_cleanse(salt, sizeof(salt));
        OPENSSL_cleanse(hash, sizeof(hash));
        return -1;
    }

    /* Step 4: Mark token used */
    const char *use_sql =
        "UPDATE " TBL_INVITATION_TOKEN " "
        "SET is_used = " BOOL_TRUE ", used_at = " NOW ", updated_at = " NOW " "
        "WHERE token = " P"1 "
        "AND is_used = " BOOL_FALSE " "
        "AND expected_expiry > " NOW " "
        "RETURNING is_used";

    db_stmt_t *use_stmt = NULL;
    if (db_prepare(db, &use_stmt, use_sql) != 0) {
        log_error("Failed to prepare invitation token use update");
        db_execute_trusted(db, "ROLLBACK");
        OPENSSL_cleanse(salt, sizeof(salt));
        OPENSSL_cleanse(hash, sizeof(hash));
        return -1;
    }

    db_bind_text(use_stmt, 1, token_hash, -1);
    rc = db_step(use_stmt);
    db_finalize(use_stmt);

    if (rc != DB_ROW) {
        db_execute_trusted(db, "ROLLBACK");
        OPENSSL_cleanse(salt, sizeof(salt));
        OPENSSL_cleanse(hash, sizeof(hash));
        if (rc == DB_DONE) return 1;  /* Used, expired or voided since the lookup */
        log_error("Failed to mark invitation token as used");
        return -1;
    }

    /* Step 5: Verify email if needed + squatter cleanup */
    if (needs_email_verification) {
        const char *verify_sql =
            "UPDATE " TBL_USER_EMAIL " "
            "SET is_verified = " BOOL_TRUE ", verified_at = " NOW ", "
            "updated_at = " NOW " "
            "WHERE pin = " P"1";

        db_stmt_t *verify_stmt = NULL;
        if (db_prepare(db, &verify_stmt, verify_sql) != 0) {
            log_error("Failed to prepare email verify for invitation");
            db_execute_trusted(db, "ROLLBACK");
            OPENSSL_cleanse(salt, sizeof(salt));
            OPENSSL_cleanse(hash, sizeof(hash));
            return -1;
        }

        db_bind_int64(verify_stmt, 1, user_email_pin);
        rc = db_step(verify_stmt);
        db_finalize(verify_stmt);

        if (rc != DB_DONE) {
            log_error("Failed to verify email for invitation");
            db_execute_trusted(db, "ROLLBACK");
            OPENSSL_cleanse(salt, sizeof(salt));
            OPENSSL_cleanse(hash, sizeof(hash));
            return -1;
        }

        /* Squatter cleanup: delete other users' unverified rows with same email */
        const char *cleanup_vt_sql =
            "DELETE FROM " TBL_EMAIL_VERIFICATION_TOKEN " "
            "WHERE user_email_pin IN ("
                "SELECT pin FROM " TBL_USER_EMAIL " "
                "WHERE email_hash = " P"1 "
                "AND user_account_pin != " P"2 "
                "AND is_verified = " BOOL_FALSE
            ")";

        db_stmt_t *cvt_stmt = NULL;
        if (db_prepare(db, &cvt_stmt, cleanup_vt_sql) != 0) {
            log_error("Failed to prepare squatter verification token cleanup");
            db_execute_trusted(db, "ROLLBACK");
            OPENSSL_cleanse(salt, sizeof(salt));
            OPENSSL_cleanse(hash, sizeof(hash));
            return -1;
        }

        db_bind_text(cvt_stmt, 1, email_hash, -1);
        db_bind_int64(cvt_stmt, 2, user_account_pin);
        rc = db_step(cvt_stmt);
        db_finalize(cvt_stmt);

        if (rc != DB_DONE) {
            log_error("Failed to delete squatter verification tokens");
            db_execute_trusted(db, "ROLLBACK");
            OPENSSL_cleanse(salt, sizeof(salt));
            OPENSSL_cleanse(hash, sizeof(hash));
            return -1;
        }

        const char *cleanup_it_sql =
            "DELETE FROM " TBL_INVITATION_TOKEN " "
            "WHERE user_email_pin IN ("
                "SELECT pin FROM " TBL_USER_EMAIL " "
                "WHERE email_hash = " P"1 "
                "AND user_account_pin != " P"2 "
                "AND is_verified = " BOOL_FALSE
            ")";

        db_stmt_t *cit_stmt = NULL;
        if (db_prepare(db, &cit_stmt, cleanup_it_sql) != 0) {
            log_error("Failed to prepare squatter invitation token cleanup");
            db_execute_trusted(db, "ROLLBACK");
            OPENSSL_cleanse(salt, sizeof(salt));
            OPENSSL_cleanse(hash, sizeof(hash));
            return -1;
        }

        db_bind_text(cit_stmt, 1, email_hash, -1);
        db_bind_int64(cit_stmt, 2, user_account_pin);
        rc = db_step(cit_stmt);
        db_finalize(cit_stmt);

        if (rc != DB_DONE) {
            log_error("Failed to delete squatter invitation tokens");
            db_execute_trusted(db, "ROLLBACK");
            OPENSSL_cleanse(salt, sizeof(salt));
            OPENSSL_cleanse(hash, sizeof(hash));
            return -1;
        }

        const char *cleanup_emails_sql =
            "DELETE FROM " TBL_USER_EMAIL " "
            "WHERE email_hash = " P"1 "
            "AND user_account_pin != " P"2 "
            "AND is_verified = " BOOL_FALSE;

        db_stmt_t *ce_stmt = NULL;
        if (db_prepare(db, &ce_stmt, cleanup_emails_sql) != 0) {
            log_error("Failed to prepare squatter email cleanup");
            db_execute_trusted(db, "ROLLBACK");
            OPENSSL_cleanse(salt, sizeof(salt));
            OPENSSL_cleanse(hash, sizeof(hash));
            return -1;
        }

        db_bind_text(ce_stmt, 1, email_hash, -1);
        db_bind_int64(ce_stmt, 2, user_account_pin);
        rc = db_step(ce_stmt);
        db_finalize(ce_stmt);

        if (rc != DB_DONE) {
            log_error("Failed to delete squatter email rows");
            db_execute_trusted(db, "ROLLBACK");
            OPENSSL_cleanse(salt, sizeof(salt));
            OPENSSL_cleanse(hash, sizeof(hash));
            return -1;
        }
    }

    /* Step 6: Set password */
    const char *update_sql =
        "UPDATE " TBL_USER_ACCOUNT " "
        "SET salt = " P"1, "
        "hash_iterations = " P"2, "
        "secret_hash = " P"3, "
        "updated_at = " NOW " "
        "WHERE pin = " P"4 AND is_active = " BOOL_TRUE " "
        "RETURNING pin";

    db_stmt_t *update_stmt = NULL;
    if (db_prepare(db, &update_stmt, update_sql) != 0) {
        log_error("Failed to prepare password update for invitation");
        db_execute_trusted(db, "ROLLBACK");
        OPENSSL_cleanse(salt, sizeof(salt));
        OPENSSL_cleanse(hash, sizeof(hash));
        return -1;
    }

    db_bind_text(update_stmt, 1, salt, -1);
    db_bind_int(update_stmt, 2, iterations);
    db_bind_text(update_stmt, 3, hash, -1);
    db_bind_int64(update_stmt, 4, user_account_pin);

    rc = db_step(update_stmt);
    db_finalize(update_stmt);

    OPENSSL_cleanse(salt, sizeof(salt));
    OPENSSL_cleanse(hash, sizeof(hash));

    if (rc != DB_ROW) {
        db_execute_trusted(db, "ROLLBACK");
        if (rc == DB_DONE) return 1;  /* Deactivated since the link was marked used */
        log_error("Failed to set password for invitation");
        return -1;
    }

    if (void_password_links(db, user_account_pin) != 0) {
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    /* Step 7: Commit */
    if (db_execute_trusted(db, "COMMIT") != 0) {
        log_error("Failed to commit invitation consume transaction");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    log_info("Invitation accepted for user_account_pin=%lld", user_account_pin);
    return 0;
}

/* ============================================================================
 * RS User Provisioning Functions
 * ========================================================================== */

int user_find_by_identity(db_handle_t *db, const char *username,
                           const char *email,
                           user_identity_t *out_match) {
    if (!db || !out_match || (!username && !email)) {
        log_error("Invalid arguments to user_find_by_identity");
        return -1;
    }

    memset(out_match, 0, sizeof(*out_match));

    int username_found = 0;
    user_identity_t username_match;
    memset(&username_match, 0, sizeof(username_match));

    int email_found = 0;
    user_identity_t email_match;
    memset(&email_match, 0, sizeof(email_match));

    /* Query 1: Username match */
    if (username) {
        char lower_buf[256];
        str_to_lower(lower_buf, sizeof(lower_buf), username);
        char hash_hex[HMAC_SHA256_HEX_LENGTH];
        if (hash_field(lower_buf, hash_hex, sizeof(hash_hex)) != 0) {
            log_error("Failed to hash username for identity match");
            return -1;
        }

        const char *sql =
            "SELECT pin, id, username, is_active "
            "FROM " TBL_USER_ACCOUNT " "
            "WHERE username_hash = " P"1 "
            "LIMIT 1";

        db_stmt_t *stmt = NULL;
        if (db_prepare(db, &stmt, sql) != 0) {
            log_error("Failed to prepare username identity match");
            return -1;
        }

        db_bind_text(stmt, 1, hash_hex, -1);

        int rc = db_step(stmt);
        if (rc == DB_ROW) {
            username_found = 1;
            username_match.user_account_pin = db_column_int64(stmt, 0);

            const unsigned char *id_blob = db_column_blob(stmt, 1);
            int id_len = db_column_bytes(stmt, 1);
            if (id_blob && id_len == 16) {
                memcpy(username_match.user_id, id_blob, 16);
            }

            const char *encrypted = (const char *)db_column_text(stmt, 2);
            if (encrypted) {
                if (decrypt_field(encrypted, username_match.username,
                                  sizeof(username_match.username)) != 0) {
                    log_error("Failed to decrypt username in identity match");
                    db_finalize(stmt);
                    return -1;
                }
            }

            username_match.is_active = db_column_int(stmt, 3);
        } else if (rc != DB_DONE) {
            db_finalize(stmt);
            log_error("Error in username identity match query");
            return -1;
        }

        db_finalize(stmt);
    }

    /* Query 2: Verified email match */
    if (email) {
        char lower_buf[256];
        str_to_lower(lower_buf, sizeof(lower_buf), email);
        char hash_hex[HMAC_SHA256_HEX_LENGTH];
        if (hash_field(lower_buf, hash_hex, sizeof(hash_hex)) != 0) {
            log_error("Failed to hash email for identity match");
            return -1;
        }

        const char *sql =
            "SELECT U.pin, U.id, U.username, U.is_active "
            "FROM " TBL_USER_EMAIL " E "
            "JOIN " TBL_USER_ACCOUNT " U ON U.pin = E.user_account_pin "
            "WHERE E.email_hash = " P"1 AND E.is_verified = " BOOL_TRUE " "
            "LIMIT 1";

        db_stmt_t *stmt = NULL;
        if (db_prepare(db, &stmt, sql) != 0) {
            log_error("Failed to prepare email identity match");
            return -1;
        }

        db_bind_text(stmt, 1, hash_hex, -1);

        int rc = db_step(stmt);
        if (rc == DB_ROW) {
            email_found = 1;
            email_match.user_account_pin = db_column_int64(stmt, 0);

            const unsigned char *id_blob = db_column_blob(stmt, 1);
            int id_len = db_column_bytes(stmt, 1);
            if (id_blob && id_len == 16) {
                memcpy(email_match.user_id, id_blob, 16);
            }

            const char *encrypted = (const char *)db_column_text(stmt, 2);
            if (encrypted) {
                if (decrypt_field(encrypted, email_match.username,
                                  sizeof(email_match.username)) != 0) {
                    log_error("Failed to decrypt username in email identity match");
                    db_finalize(stmt);
                    return -1;
                }
            }

            email_match.is_active = db_column_int(stmt, 3);
        } else if (rc != DB_DONE) {
            db_finalize(stmt);
            log_error("Error in email identity match query");
            return -1;
        }

        db_finalize(stmt);
    }

    /* Resolve matches */
    if (username_found && email_found) {
        if (username_match.user_account_pin != email_match.user_account_pin) {
            return 2;  /* Ambiguous: username and email belong to different users */
        }
        memcpy(out_match, &username_match, sizeof(*out_match));
        return 0;
    }

    if (username_found) {
        memcpy(out_match, &username_match, sizeof(*out_match));
        return 0;
    }

    if (email_found) {
        memcpy(out_match, &email_match, sizeof(*out_match));
        return 0;
    }

    return 1;  /* Not found */
}

int user_find_pending_by_email(db_handle_t *db, const char *email,
                               user_identity_t *out_match, long long *out_email_pin) {
    if (!db || !email || !out_match || !out_email_pin) {
        log_error("Invalid arguments to user_find_pending_by_email");
        return -1;
    }

    memset(out_match, 0, sizeof(*out_match));
    *out_email_pin = 0;

    char lower_buf[256];
    str_to_lower(lower_buf, sizeof(lower_buf), email);
    char hash_hex[HMAC_SHA256_HEX_LENGTH];
    if (hash_field(lower_buf, hash_hex, sizeof(hash_hex)) != 0) {
        log_error("Failed to hash email for the pending match");
        return -1;
    }

    /* No password yet is what pending means. The oldest, should there be two for
       one address. */
    const char *sql =
        "SELECT U.pin, U.id, U.username, U.is_active, E.pin "
        "FROM " TBL_USER_EMAIL " E "
        "JOIN " TBL_USER_ACCOUNT " U ON U.pin = E.user_account_pin "
        "WHERE E.email_hash = " P"1 AND E.is_verified = " BOOL_FALSE " "
        "AND U.secret_hash IS NULL "
        "ORDER BY U.pin "
        "LIMIT 1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare the pending account match");
        return -1;
    }

    db_bind_text(stmt, 1, hash_hex, -1);

    int rc = db_step(stmt);
    if (rc != DB_ROW) {
        db_finalize(stmt);
        if (rc == DB_DONE) return 1;
        log_error("Error in the pending account match");
        return -1;
    }

    out_match->user_account_pin = db_column_int64(stmt, 0);

    const unsigned char *id_blob = db_column_blob(stmt, 1);
    if (!id_blob || db_column_bytes(stmt, 1) != 16) {
        log_error("Malformed user id in the pending account match");
        db_finalize(stmt);
        return -1;
    }
    memcpy(out_match->user_id, id_blob, 16);

    const char *encrypted = (const char *)db_column_text(stmt, 2);
    if (encrypted && decrypt_field(encrypted, out_match->username,
                                   sizeof(out_match->username)) != 0) {
        log_error("Failed to decrypt username in the pending account match");
        db_finalize(stmt);
        return -1;
    }

    out_match->is_active = db_column_int(stmt, 3);
    *out_email_pin = db_column_int64(stmt, 4);

    db_finalize(stmt);
    return 0;
}

int user_create_no_password(db_handle_t *db, const char *username,
                             const char *email,
                             long long *out_user_pin,
                             unsigned char *out_user_id,
                             long long *out_email_pin) {
    if (!db || (!username && !email) || !out_user_pin || !out_user_id || !out_email_pin) {
        log_error("Invalid arguments to user_create_no_password");
        return -1;
    }

    *out_email_pin = 0;

    unsigned char id[16];
    if (crypto_random_bytes(id, sizeof(id)) != 0) {
        log_error("Failed to generate UUID for provisioned user");
        return -1;
    }

    char encrypted_username[512];
    char username_hash[HMAC_SHA256_HEX_LENGTH];
    if (username) {
        if (encrypt_field(username, encrypted_username, sizeof(encrypted_username)) != 0) {
            log_error("Failed to encrypt username for provisioned user");
            return -1;
        }
        char lower_buf[256];
        str_to_lower(lower_buf, sizeof(lower_buf), username);
        if (hash_field(lower_buf, username_hash, sizeof(username_hash)) != 0) {
            log_error("Failed to hash username for provisioned user");
            return -1;
        }
    }

    char encrypted_email[512];
    char email_hash_hex[HMAC_SHA256_HEX_LENGTH];
    if (email) {
        if (encrypt_field(email, encrypted_email, sizeof(encrypted_email)) != 0) {
            log_error("Failed to encrypt email for provisioned user");
            return -1;
        }
        char lower_buf[256];
        str_to_lower(lower_buf, sizeof(lower_buf), email);
        if (hash_field(lower_buf, email_hash_hex, sizeof(email_hash_hex)) != 0) {
            log_error("Failed to hash email for provisioned user");
            return -1;
        }
    }

    /* Begin transaction if email provided (multi-table insert) */
    if (email) {
        if (db_execute_trusted(db, BEGIN_WRITE) != 0) {
            log_error("Failed to begin provisioned user creation transaction");
            return -1;
        }
    }

    /* Insert user_account with no password fields */
    const char *sql =
        "INSERT INTO " TBL_USER_ACCOUNT " (id, username, username_hash) "
        "VALUES (" P"1, " P"2, " P"3) "
        "RETURNING pin";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare provisioned user insert");
        if (email) db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    db_bind_blob(stmt, 1, id, sizeof(id));
    if (username) {
        db_bind_text(stmt, 2, encrypted_username, -1);
        db_bind_text(stmt, 3, username_hash, -1);
    } else {
        db_bind_null(stmt, 2);
        db_bind_null(stmt, 3);
    }

    int rc = db_step(stmt);
    if (rc != DB_ROW) {
        log_error("Failed to insert provisioned user_account");
        db_finalize(stmt);
        if (email) db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    long long user_pin = db_column_int64(stmt, 0);
    db_finalize(stmt);

    /* Insert user_email if provided (unverified, primary) */
    if (email) {
        const char *email_sql =
            "INSERT INTO " TBL_USER_EMAIL " "
            "(user_account_pin, email_address, email_hash, is_primary) "
            "VALUES (" P"1, " P"2, " P"3, " BOOL_TRUE ") "
            "RETURNING pin";

        db_stmt_t *email_stmt = NULL;
        if (db_prepare(db, &email_stmt, email_sql) != 0) {
            log_error("Failed to prepare provisioned user_email insert");
            db_execute_trusted(db, "ROLLBACK");
            return -1;
        }

        db_bind_int64(email_stmt, 1, user_pin);
        db_bind_text(email_stmt, 2, encrypted_email, -1);
        db_bind_text(email_stmt, 3, email_hash_hex, -1);

        rc = db_step(email_stmt);
        if (rc != DB_ROW) {
            log_error("Failed to insert provisioned user_email");
            db_finalize(email_stmt);
            db_execute_trusted(db, "ROLLBACK");
            return -1;
        }

        *out_email_pin = db_column_int64(email_stmt, 0);
        db_finalize(email_stmt);

        if (db_execute_trusted(db, "COMMIT") != 0) {
            log_error("Failed to commit provisioned user creation");
            db_execute_trusted(db, "ROLLBACK");
            return -1;
        }
    }

    *out_user_pin = user_pin;
    memcpy(out_user_id, id, 16);

    char id_hex[33];
    bytes_to_hex(id, sizeof(id), id_hex, sizeof(id_hex));
    log_info("Created provisioned user: id=%s", id_hex);
    return 0;
}

int user_get_by_id(db_handle_t *db, const unsigned char *user_id,
                    user_identity_t *out_info) {
    if (!db || !user_id || !out_info) {
        log_error("Invalid arguments to user_get_by_id");
        return -1;
    }

    memset(out_info, 0, sizeof(*out_info));

    const char *sql =
        "SELECT pin, username, is_active "
        "FROM " TBL_USER_ACCOUNT " "
        "WHERE id = " P"1 "
        "LIMIT 1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare user_get_by_id");
        return -1;
    }

    db_bind_blob(stmt, 1, user_id, 16);

    int rc = db_step(stmt);
    if (rc != DB_ROW) {
        db_finalize(stmt);
        if (rc == DB_DONE) return 1;
        log_error("Error in user_get_by_id query");
        return -1;
    }

    out_info->user_account_pin = db_column_int64(stmt, 0);
    memcpy(out_info->user_id, user_id, 16);

    const char *encrypted = (const char *)db_column_text(stmt, 1);
    if (encrypted) {
        if (decrypt_field(encrypted, out_info->username,
                          sizeof(out_info->username)) != 0) {
            log_error("Failed to decrypt username in user_get_by_id");
            db_finalize(stmt);
            return -1;
        }
    }

    out_info->is_active = db_column_int(stmt, 2);

    db_finalize(stmt);
    return 0;
}

int user_set_active(db_handle_t *db, const unsigned char *user_id, int active) {
    if (!db || !user_id) {
        log_error("Invalid arguments to user_set_active");
        return -1;
    }

    int val = active ? 1 : 0;

    if (db_execute_trusted(db, BEGIN_WRITE) != 0) {
        log_error("Failed to begin transaction");
        return -1;
    }

    /* Check current state */
    const char *check_sql =
        "SELECT pin, is_active FROM " TBL_USER_ACCOUNT " WHERE id = " P"1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, check_sql) != 0) {
        log_error("Failed to prepare user_set_active check");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    db_bind_blob(stmt, 1, user_id, 16);

    int rc = db_step(stmt);
    if (rc != DB_ROW) {
        db_finalize(stmt);
        db_execute_trusted(db, "ROLLBACK");
        if (rc == DB_DONE) return 1; /* not found */
        log_error("Error in user_set_active check");
        return -1;
    }

    long long user_account_pin = db_column_int64(stmt, 0);
    int current = db_column_int(stmt, 1);
    db_finalize(stmt);

    if (current != val) {
        const char *update_sql =
            "UPDATE " TBL_USER_ACCOUNT " "
            "SET is_active = " P"1, updated_at = " NOW " "
            "WHERE pin = " P"2 "
            "AND is_active IS DISTINCT FROM " P"1";

        if (db_prepare(db, &stmt, update_sql) != 0) {
            log_error("Failed to prepare user_set_active update");
            db_execute_trusted(db, "ROLLBACK");
            return -1;
        }

        db_bind_int(stmt, 1, val);
        db_bind_int64(stmt, 2, user_account_pin);

        rc = db_step(stmt);
        db_finalize(stmt);

        if (rc != DB_DONE) {
            log_error("Error in user_set_active update");
            db_execute_trusted(db, "ROLLBACK");
            return -1;
        }
    }

    /* Deactivation is the compromise lever, and the flag alone doesn't pull it:
     * every use-time check reads is_active, so reactivating would bring back
     * every session and token the account still held, an attacker's included,
     * MFA-complete sessions and all, and every emailed link still in date. So
     * deactivating also spends the authorization codes not yet exchanged, closes
     * the sessions, revokes the refresh and access tokens, and voids outstanding
     * password-reset, passwordless-login,
     * invitation and email-verification links (an address an attacker added
     * would otherwise still verify, and then take reset links). It does so on
     * every call, so deactivating again sweeps up whatever the account still
     * holds.
     *
     * Reactivating sweeps again. An inactive account can't come by any of these
     * legitimately, so whatever it holds now was created while its deactivation
     * ran and escaped that sweep: a sign-in that read the account as active an
     * instant before, say. Activating an account that is already active touches
     * nothing. */
    if (!val || !current) {
        const char *revoke_steps[] = {
            /* The codes first. An exchange under way holds its code's row until it
             * commits, so on PostgreSQL this waits for it, and the steps below see the
             * tokens it made. Only the last minute's codes are unexpired, which the
             * expiry index finds. */
            "UPDATE " TBL_AUTHORIZATION_CODE " "
            "SET is_exchanged = " BOOL_TRUE ", exchanged_at = " NOW ", updated_at = " NOW " "
            "WHERE user_account_pin = " P"1 AND is_exchanged = " BOOL_FALSE " "
            "AND expected_expiry > " NOW,

            "UPDATE " TBL_BROWSER " "
            "SET is_closed = " BOOL_TRUE ", closed_at = " NOW ", updated_at = " NOW " "
            "WHERE user_account_pin = " P"1 AND is_closed = " BOOL_FALSE,

            "UPDATE " TBL_REFRESH_TOKEN " "
            "SET is_revoked = " BOOL_TRUE ", revoked_at = " NOW ", updated_at = " NOW " "
            "WHERE user_account_pin = " P"1 AND is_revoked = " BOOL_FALSE,

            "UPDATE " TBL_ACCESS_TOKEN " "
            "SET is_revoked = " BOOL_TRUE ", revoked_at = " NOW ", updated_at = " NOW " "
            "WHERE user_account_pin = " P"1 AND is_revoked = " BOOL_FALSE " "
            "AND expected_expiry > " NOW,

            "UPDATE " TBL_PASSWORD_RESET_TOKEN " "
            "SET is_revoked = " BOOL_TRUE ", revoked_at = " NOW ", updated_at = " NOW " "
            "WHERE user_account_pin = " P"1 AND is_used = " BOOL_FALSE
            " AND is_revoked = " BOOL_FALSE,

            "UPDATE " TBL_EMAIL_VERIFICATION_TOKEN " "
            "SET is_revoked = " BOOL_TRUE ", revoked_at = " NOW ", updated_at = " NOW " "
            "WHERE user_email_pin IN ("
                "SELECT pin FROM " TBL_USER_EMAIL " WHERE user_account_pin = " P"1"
            ") AND is_used = " BOOL_FALSE " AND is_revoked = " BOOL_FALSE,

            /* These two have no revoked flag; marking them used is what refuses them */
            "UPDATE " TBL_PASSWORDLESS_LOGIN_TOKEN " "
            "SET is_used = " BOOL_TRUE ", used_at = " NOW ", updated_at = " NOW " "
            "WHERE user_account_pin = " P"1 AND is_used = " BOOL_FALSE,

            "UPDATE " TBL_INVITATION_TOKEN " "
            "SET is_used = " BOOL_TRUE ", used_at = " NOW ", updated_at = " NOW " "
            "WHERE user_account_pin = " P"1 AND is_used = " BOOL_FALSE,
        };

        for (size_t i = 0; i < sizeof(revoke_steps) / sizeof(revoke_steps[0]); i++) {
            if (db_prepare(db, &stmt, revoke_steps[i]) != 0) {
                log_error("Failed to prepare the account sweep");
                db_execute_trusted(db, "ROLLBACK");
                return -1;
            }

            db_bind_int64(stmt, 1, user_account_pin);

            rc = db_step(stmt);
            db_finalize(stmt);

            if (rc != DB_DONE) {
                log_error("Failed to close the account's sessions, tokens and links");
                db_execute_trusted(db, "ROLLBACK");
                return -1;
            }
        }
    }

    if (db_execute_trusted(db, "COMMIT") != 0) {
        log_error("Failed to commit user_set_active");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    if (current != val) {
        char user_id_hex[33];
        bytes_to_hex(user_id, 16, user_id_hex, sizeof(user_id_hex));
        log_info("%s account for user_id=%s", val ? "Activated" : "Deactivated", user_id_hex);
    }
    return 0;
}
