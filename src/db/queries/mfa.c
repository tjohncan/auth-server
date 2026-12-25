/* Define POSIX features before including headers */
#define _POSIX_C_SOURCE 200809L

#include "db/queries/mfa.h"
#include "db/queries/oauth.h"
#include "db/db_sql.h"
#include "crypto/random.h"
#include "crypto/password.h"
#include "crypto/totp.h"
#include "util/log.h"
#include "util/data.h"
#include "util/str.h"
#include <openssl/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ============================================================================
 * MFA Method Management
 * ========================================================================== */

int mfa_method_create(db_handle_t *db,
                      long long user_account_pin,
                      const char *mfa_method,
                      const char *display_name,
                      const char *secret,
                      unsigned char *out_method_id) {
    if (!db || !mfa_method || !display_name || !secret || !out_method_id) {
        log_error("Invalid arguments to mfa_method_create");
        return -1;
    }

    /* Generate UUID for MFA method */
    unsigned char id[16];
    if (crypto_random_bytes(id, sizeof(id)) != 0) {
        log_error("Failed to generate UUID for MFA method");
        return -1;
    }

    /* Insert MFA method (is_confirmed defaults to 0), up to the account's most */
    const char *sql =
        "INSERT INTO " TBL_USER_MFA " "
        "(id, user_account_pin, mfa_method, display_name, secret) "
        "SELECT " P"1, " P"2, " P"3, " P"4, " P"5 "
        "WHERE (SELECT COUNT(*) FROM " TBL_USER_MFA " WHERE user_account_pin = " P"2) < " P"6 "
        "RETURNING pin";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare mfa_method_create statement");
        return -1;
    }

    db_bind_blob(stmt, 1, id, sizeof(id));
    db_bind_int64(stmt, 2, user_account_pin);
    db_bind_text(stmt, 3, mfa_method, -1);
    db_bind_text(stmt, 4, display_name, -1);
    db_bind_text(stmt, 5, secret, -1);
    db_bind_int(stmt, 6, USER_MFA_METHODS_MAX);

    int rc = db_step(stmt);
    db_finalize(stmt);

    if (rc == DB_DONE) {
        log_info("MFA method not created: the account has its most already");
        return 1;
    }
    if (rc != DB_ROW) {
        log_error("Failed to insert MFA method");
        return -1;
    }

    /* Copy UUID to output */
    memcpy(out_method_id, id, 16);

    char id_hex[33];
    bytes_to_hex(id, sizeof(id), id_hex, sizeof(id_hex));
    log_info("Created MFA method: id=%s, method=%s", id_hex, mfa_method);
    return 0;
}

/* ============================================================================
 * A recovery code set, hashed and then stored
 * ========================================================================== */

/*
 * A set's codes, hashed before any write transaction opens. On SQLite, BEGIN
 * IMMEDIATE holds the database's one write lock until COMMIT, and a machine
 * secret hashed with Argon2id at the password defaults takes about a fifth of a
 * second: ten inside the transaction would keep every other write, a sign-in's
 * included, waiting for the set. One method, salt and iteration count for the
 * whole set: a code is found by hashing what's submitted as the set's codes were.
 */
typedef struct {
    unsigned char id[16];
    char salt_hex[33];
    int iterations;
    int count;
    const char **codes;                       /* the plaintext, for each one's last four */
    char (*hashes)[PASSWORD_HASH_MAX_LENGTH];
} hashed_code_set_t;

static void code_set_free(hashed_code_set_t *set) {
    if (set->hashes) {
        OPENSSL_cleanse(set->hashes, (size_t)set->count * sizeof(*set->hashes));
        free(set->hashes);
        set->hashes = NULL;
    }
    OPENSSL_cleanse(set->salt_hex, sizeof(set->salt_hex));
}

/* Returns: 0, or -1 (logged) with nothing left to free */
static int code_set_hash(const char **codes, int count, hashed_code_set_t *out) {
    memset(out, 0, sizeof(*out));
    for (int i = 0; i < count; i++) {
        if (!codes[i] || strlen(codes[i]) < 4) {
            log_error("Recovery code too short (must be at least 4 characters)");
            return -1;
        }
    }

    unsigned char salt_bytes[16];
    if (crypto_random_bytes(out->id, sizeof(out->id)) != 0 ||
        crypto_random_bytes(salt_bytes, sizeof(salt_bytes)) != 0) {
        log_error("Failed to generate the id and salt for a recovery code set");
        return -1;
    }
    bytes_to_hex(salt_bytes, sizeof(salt_bytes), out->salt_hex, sizeof(out->salt_hex));
    OPENSSL_cleanse(salt_bytes, sizeof(salt_bytes));

    const char *method = crypto_password_method(SECRET_MACHINE);
    out->iterations = crypto_password_min_iterations(SECRET_MACHINE);
    out->count = count;
    out->codes = codes;
    out->hashes = calloc((size_t)count, sizeof(*out->hashes));
    if (!out->hashes) {
        log_error("Failed to allocate recovery code hashes");
        code_set_free(out);
        return -1;
    }
    for (int i = 0; i < count; i++) {
        if (crypto_password_hash_with_salt(method, codes[i], strlen(codes[i]), out->salt_hex,
                                           out->iterations, out->hashes[i],
                                           sizeof(out->hashes[i])) != 0) {
            log_error("Failed to hash recovery code");
            code_set_free(out);
            return -1;
        }
    }
    return 0;
}

/*
 * The set's rows, in the caller's write transaction: the user's active set, if
 * any, revoked, and this one stored as the active set.
 *
 * Returns: 0, or -1 (logged), for the caller to roll back
 */
static int code_set_store(db_handle_t *db, long long user_account_pin,
                          const hashed_code_set_t *set) {
    const char *revoke_sql =
        "UPDATE " TBL_RECOVERY_CODE_SET " "
        "SET is_active = " BOOL_FALSE ", "
        "    revoked_at = " NOW ", "
        "    updated_at = " NOW " "
        "WHERE user_account_pin = " P"1 AND is_active = " BOOL_TRUE;

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, revoke_sql) != 0) {
        log_error("Failed to prepare recovery code set revoke statement");
        return -1;
    }
    db_bind_int64(stmt, 1, user_account_pin);
    int rc = db_step(stmt);
    db_finalize(stmt);
    if (rc != DB_DONE) {
        log_error("Failed to revoke existing recovery code set");
        return -1;
    }

    const char *set_sql =
        "INSERT INTO " TBL_RECOVERY_CODE_SET " "
        "(id, user_account_pin, generated_at, salt, hash_iterations) "
        "VALUES (" P"1, " P"2, " NOW ", " P"3, " P"4) "
        "RETURNING pin";

    if (db_prepare(db, &stmt, set_sql) != 0) {
        log_error("Failed to prepare recovery_code_set insert");
        return -1;
    }
    db_bind_blob(stmt, 1, set->id, sizeof(set->id));
    db_bind_int64(stmt, 2, user_account_pin);
    db_bind_text(stmt, 3, set->salt_hex, -1);
    db_bind_int(stmt, 4, set->iterations);
    rc = db_step(stmt);
    long long set_pin = rc == DB_ROW ? db_column_int64(stmt, 0) : 0;
    db_finalize(stmt);
    if (rc != DB_ROW) {
        log_error("Failed to insert recovery code set");
        return -1;
    }

    /* Each code, hashed */
    const char *code_sql =
        "INSERT INTO " TBL_RECOVERY_CODE " "
        "(recovery_code_set_pin, secret_hash, plaintext_last4) "
        "VALUES (" P"1, " P"2, " P"3)";

    if (db_prepare(db, &stmt, code_sql) != 0) {
        log_error("Failed to prepare recovery_code insert");
        return -1;
    }
    for (int i = 0; i < set->count; i++) {
        const char *last4 = set->codes[i] + (strlen(set->codes[i]) - 4);

        db_bind_int64(stmt, 1, set_pin);
        db_bind_text(stmt, 2, set->hashes[i], -1);
        db_bind_text(stmt, 3, last4, -1);
        if (db_step(stmt) != DB_DONE) {
            log_error("Failed to insert recovery code");
            db_finalize(stmt);
            return -1;
        }
        db_reset(stmt);
    }
    db_finalize(stmt);
    return 0;
}

int mfa_method_confirm(db_handle_t *db, const unsigned char *method_id,
                       const char **recovery_codes, int code_count) {
    if (!db || !method_id || (recovery_codes && code_count <= 0)) {
        log_error("Invalid arguments to mfa_method_confirm");
        return -1;
    }

    hashed_code_set_t set = {0};
    if (recovery_codes && code_set_hash(recovery_codes, code_count, &set) != 0) {
        return -1;
    }

    int result = -1;
    if (db_execute_trusted(db, BEGIN_WRITE) != 0) {
        log_error("Failed to begin transaction");
        goto done;
    }

    const char *update_sql =
        "UPDATE " TBL_USER_MFA " "
        "SET is_confirmed = " BOOL_TRUE ", "
        "    confirmed_at = " NOW ", "
        "    updated_at = " NOW " "
        "WHERE id = " P"1 AND is_confirmed = " BOOL_FALSE " "
        "RETURNING user_account_pin";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, update_sql) != 0) {
        log_error("Failed to prepare mfa_method_confirm statement");
        goto rollback;
    }

    db_bind_blob(stmt, 1, method_id, 16);

    int rc = db_step(stmt);
    long long user_account_pin = rc == DB_ROW ? db_column_int64(stmt, 0) : 0;
    db_finalize(stmt);

    if (rc != DB_ROW) {
        log_error("Failed to confirm MFA method (not found or already confirmed)");
        goto rollback;
    }

    const char *update_user_sql =
        "UPDATE " TBL_USER_ACCOUNT " "
        "SET has_mfa = " BOOL_TRUE ", updated_at = " NOW " "
        "WHERE pin = " P"1 AND has_mfa = " BOOL_FALSE;

    db_stmt_t *user_stmt = NULL;
    if (db_prepare(db, &user_stmt, update_user_sql) != 0) {
        log_error("Failed to prepare has_mfa update statement");
        goto rollback;
    }

    db_bind_int64(user_stmt, 1, user_account_pin);

    rc = db_step(user_stmt);
    db_finalize(user_stmt);

    if (rc != DB_DONE) {
        log_error("Failed to update user has_mfa flag");
        goto rollback;
    }

    if (recovery_codes && code_set_store(db, user_account_pin, &set) != 0) {
        goto rollback;
    }

    if (db_execute_trusted(db, "COMMIT") != 0) {
        log_error("Failed to commit transaction");
        goto rollback;
    }

    log_info(recovery_codes ? "Confirmed MFA method, with recovery codes"
                            : "Confirmed MFA method");
    result = 0;
    goto done;

rollback:
    db_execute_trusted(db, "ROLLBACK");
done:
    code_set_free(&set);
    return result;
}

int mfa_method_get_by_id(db_handle_t *db,
                         const unsigned char *method_id,
                         mfa_method_t *out_method) {
    if (!db || !method_id || !out_method) {
        log_error("Invalid arguments to mfa_method_get_by_id");
        return -1;
    }

    /* Rate limited: 5 failures in the last minute on this method, or 10 in the
     * last day across all of the user's methods. Three codes in a million are
     * valid at any moment (the current step and one either side), so 5 a minute
     * alone let someone with the password guess 7,200 times a day: about 2% a
     * day, even odds within a month. 10 a day is about 1% a year. A successful
     * code doesn't reset the day's count, and the operator's MFA reset (new
     * methods, new pins) clears it. */
    const char *sql =
        "SELECT M.id, M.pin, M.user_account_pin, M.mfa_method, M.display_name, M.secret, "
        "       M.is_confirmed, " TIMESTAMP_TEXT("M.confirmed_at") ", "
        "       EXISTS ("
        "           SELECT 1 FROM " TBL_USER_MFA_USAGE " "
        "           WHERE user_mfa_pin = M.pin "
        "           AND success = " BOOL_FALSE " "
        "           AND submitted_at > " SECONDS_AGO("60") " "
        "           LIMIT 1 OFFSET 4"
        "       ) OR EXISTS ("
        "           SELECT 1 FROM " TBL_USER_MFA_USAGE " "
        "           WHERE user_mfa_pin IN ("
        "               SELECT pin FROM " TBL_USER_MFA " WHERE user_account_pin = M.user_account_pin"
        "           ) "
        "           AND success = " BOOL_FALSE " "
        "           AND submitted_at > " SECONDS_AGO("86400") " "
        "           LIMIT 1 OFFSET 9"
        "       ) AS is_rate_limited "
        "FROM " TBL_USER_MFA " M "
        "WHERE M.id = " P"1 "
        "LIMIT 1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare mfa_method_get_by_id statement");
        return -1;
    }

    db_bind_blob(stmt, 1, method_id, 16);

    int rc = db_step(stmt);

    if (rc == DB_ROW) {
        /* Extract MFA method data */
        const unsigned char *id_blob = db_column_blob(stmt, 0);
        if (!id_blob || db_column_bytes(stmt, 0) != 16) {
            log_error("NULL or malformed method ID in MFA lookup");
            db_finalize(stmt);
            return -1;
        }
        memcpy(out_method->id, id_blob, 16);

        out_method->pin = db_column_int64(stmt, 1);
        out_method->user_account_pin = db_column_int64(stmt, 2);

        const char *method_str = db_column_text(stmt, 3);
        str_copy(out_method->mfa_method, sizeof(out_method->mfa_method), method_str);

        const char *display_str = db_column_text(stmt, 4);
        str_copy(out_method->display_name, sizeof(out_method->display_name), display_str);

        const char *secret_str = db_column_text(stmt, 5);
        str_copy(out_method->secret, sizeof(out_method->secret), secret_str);

        out_method->is_confirmed = db_column_int(stmt, 6);

        const char *confirmed_at = db_column_text(stmt, 7);
        if (confirmed_at) {
            str_copy(out_method->confirmed_at, sizeof(out_method->confirmed_at), confirmed_at);
        } else {
            out_method->confirmed_at[0] = '\0';
        }

        out_method->is_rate_limited = db_column_int(stmt, 8);

        db_finalize(stmt);
        return 0;
    } else if (rc == DB_DONE) {
        db_finalize(stmt);
        log_debug("MFA method not found");
        return 1;
    } else {
        log_error("Error retrieving MFA method");
        db_finalize(stmt);
        return -1;
    }
}

int mfa_method_list(db_handle_t *db,
                    long long user_account_pin,
                    int filter_confirmed,
                    mfa_method_t **out_methods,
                    int *out_count) {
    if (!db || !out_methods || !out_count) {
        log_error("Invalid arguments to mfa_method_list");
        return -1;
    }

    static const char *sql_confirmed =
        "SELECT id, pin, user_account_pin, mfa_method, display_name, secret, "
        "       is_confirmed, " TIMESTAMP_TEXT("confirmed_at") " "
        "FROM " TBL_USER_MFA " "
        "WHERE user_account_pin = " P"1 AND is_confirmed = " BOOL_TRUE " "
        "ORDER BY confirmed_at ASC";

    static const char *sql_all =
        "SELECT id, pin, user_account_pin, mfa_method, display_name, secret, "
        "       is_confirmed, " TIMESTAMP_TEXT("confirmed_at") " "
        "FROM " TBL_USER_MFA " "
        "WHERE user_account_pin = " P"1 "
        "ORDER BY pin ASC";

    const char *sql = filter_confirmed ? sql_confirmed : sql_all;

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare mfa_method_list statement");
        return -1;
    }

    db_bind_int64(stmt, 1, user_account_pin);

    /* Collect results */
    int count = 0;
    int capacity = 4;
    mfa_method_t *methods = malloc(capacity * sizeof(mfa_method_t));
    if (!methods) {
        log_error("Failed to allocate memory for MFA methods list");
        db_finalize(stmt);
        return -1;
    }

    int rc;
    while ((rc = db_step(stmt)) == DB_ROW) {
        if (count >= capacity) {
            capacity *= 2;
            mfa_method_t *new_methods = realloc(methods, capacity * sizeof(mfa_method_t));
            if (!new_methods) {
                log_error("Failed to reallocate memory for MFA methods list");
                OPENSSL_cleanse(methods, count * sizeof(mfa_method_t));
                free(methods);
                db_finalize(stmt);
                return -1;
            }
            methods = new_methods;
        }

        /* Extract MFA method data */
        mfa_method_t *method = &methods[count];
        memset(method, 0, sizeof(*method));

        const unsigned char *id_blob = db_column_blob(stmt, 0);
        if (!id_blob || db_column_bytes(stmt, 0) != 16) continue;
        memcpy(method->id, id_blob, 16);

        method->pin = db_column_int64(stmt, 1);
        method->user_account_pin = db_column_int64(stmt, 2);

        const char *method_str = db_column_text(stmt, 3);
        str_copy(method->mfa_method, sizeof(method->mfa_method), method_str);

        const char *display_str = db_column_text(stmt, 4);
        str_copy(method->display_name, sizeof(method->display_name), display_str);

        const char *secret_str = db_column_text(stmt, 5);
        str_copy(method->secret, sizeof(method->secret), secret_str);

        method->is_confirmed = db_column_int(stmt, 6);

        const char *confirmed_at = db_column_text(stmt, 7);
        if (confirmed_at) {
            str_copy(method->confirmed_at, sizeof(method->confirmed_at), confirmed_at);
        } else {
            method->confirmed_at[0] = '\0';
        }

        count++;
    }

    db_finalize(stmt);

    if (rc != DB_DONE) {
        log_error("Error listing MFA methods");
        OPENSSL_cleanse(methods, count * sizeof(mfa_method_t));
        free(methods);
        return -1;
    }

    *out_methods = methods;
    *out_count = count;
    return 0;
}

int mfa_method_delete(db_handle_t *db, const unsigned char *method_id) {
    if (!db || !method_id) {
        log_error("Invalid arguments to mfa_method_delete");
        return -1;
    }

    if (db_execute_trusted(db, BEGIN_WRITE) != 0) {
        log_error("Failed to begin transaction");
        return -1;
    }

    const char *select_sql =
        "SELECT user_account_pin FROM " TBL_USER_MFA " "
        "WHERE id = " P"1";

    db_stmt_t *select_stmt = NULL;
    if (db_prepare(db, &select_stmt, select_sql) != 0) {
        log_error("Failed to prepare select statement");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    db_bind_blob(select_stmt, 1, method_id, 16);

    int rc = db_step(select_stmt);

    if (rc != DB_ROW) {
        log_error("MFA method not found");
        db_finalize(select_stmt);
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    long long user_account_pin = db_column_int64(select_stmt, 0);
    db_finalize(select_stmt);

    const char *delete_sql =
        "DELETE FROM " TBL_USER_MFA " "
        "WHERE id = " P"1";

    db_stmt_t *delete_stmt = NULL;
    if (db_prepare(db, &delete_stmt, delete_sql) != 0) {
        log_error("Failed to prepare mfa_method_delete statement");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    db_bind_blob(delete_stmt, 1, method_id, 16);

    rc = db_step(delete_stmt);
    db_finalize(delete_stmt);

    if (rc != DB_DONE) {
        log_error("Failed to delete MFA method");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    const char *count_sql =
        "SELECT COUNT(*) FROM " TBL_USER_MFA " "
        "WHERE user_account_pin = " P"1 AND is_confirmed = " BOOL_TRUE;

    db_stmt_t *count_stmt = NULL;
    if (db_prepare(db, &count_stmt, count_sql) != 0) {
        log_error("Failed to prepare count statement");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    db_bind_int64(count_stmt, 1, user_account_pin);

    rc = db_step(count_stmt);

    if (rc != DB_ROW) {
        log_error("Failed to count confirmed MFA methods");
        db_finalize(count_stmt);
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    int confirmed_count = db_column_int(count_stmt, 0);
    db_finalize(count_stmt);

    if (confirmed_count == 0) {
        /* Revoke active recovery codes since user has no MFA methods left */
        recovery_code_set_t active_set;
        int found = recovery_code_set_get_active(db, user_account_pin, &active_set);
        if (found < 0) {
            /* Not "none": the codes would stay active on an account without MFA */
            log_error("Failed to look up the recovery codes");
            db_execute_trusted(db, "ROLLBACK");
            return -1;
        }
        if (found == 0) {
            if (recovery_code_set_revoke(db, active_set.id) != 0) {
                log_error("Failed to revoke recovery codes");
                OPENSSL_cleanse(&active_set, sizeof(active_set));
                db_execute_trusted(db, "ROLLBACK");
                return -1;
            }
            OPENSSL_cleanse(&active_set, sizeof(active_set));
            log_info("Revoked recovery codes (no MFA methods remaining)");
        }

        const char *update_user_sql =
            "UPDATE " TBL_USER_ACCOUNT " "
            "SET has_mfa = " BOOL_FALSE ", require_mfa = " BOOL_FALSE ", updated_at = " NOW " "
            "WHERE pin = " P"1 AND has_mfa = " BOOL_TRUE;

        db_stmt_t *update_stmt = NULL;
        if (db_prepare(db, &update_stmt, update_user_sql) != 0) {
            log_error("Failed to prepare has_mfa update statement");
            db_execute_trusted(db, "ROLLBACK");
            return -1;
        }

        db_bind_int64(update_stmt, 1, user_account_pin);

        rc = db_step(update_stmt);
        db_finalize(update_stmt);

        if (rc != DB_DONE) {
            log_error("Failed to update user has_mfa flag");
            db_execute_trusted(db, "ROLLBACK");
            return -1;
        }
    }

    if (db_execute_trusted(db, "COMMIT") != 0) {
        log_error("Failed to commit transaction");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    log_info("Deleted MFA method");
    return 0;
}

int mfa_method_count_confirmed(db_handle_t *db,
                                long long user_account_pin,
                                int *out_count) {
    if (!db || !out_count) {
        log_error("Invalid arguments to mfa_method_count_confirmed");
        return -1;
    }

    const char *sql =
        "SELECT COUNT(*) FROM " TBL_USER_MFA " "
        "WHERE user_account_pin = " P"1 AND is_confirmed = " BOOL_TRUE;

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare mfa_method_count_confirmed statement");
        return -1;
    }

    db_bind_int64(stmt, 1, user_account_pin);

    int rc = db_step(stmt);

    if (rc == DB_ROW) {
        *out_count = db_column_int(stmt, 0);
        db_finalize(stmt);
        return 0;
    } else {
        log_error("Error counting confirmed MFA methods");
        db_finalize(stmt);
        return -1;
    }
}

/* ============================================================================
 * Recovery Code Management
 * ========================================================================== */

int recovery_code_set_create(db_handle_t *db,
                              long long user_account_pin,
                              const char **plaintext_codes,
                              int code_count,
                              unsigned char *out_set_id) {
    if (!db || !plaintext_codes || code_count <= 0 || !out_set_id) {
        log_error("Invalid arguments to recovery_code_set_create");
        return -1;
    }

    hashed_code_set_t set;
    if (code_set_hash(plaintext_codes, code_count, &set) != 0) {
        return -1;
    }

    int result = -1;
    if (db_execute_trusted(db, BEGIN_WRITE) != 0) {
        log_error("Failed to begin transaction");
    } else if (code_set_store(db, user_account_pin, &set) != 0) {
        db_execute_trusted(db, "ROLLBACK");
    } else if (db_execute_trusted(db, "COMMIT") != 0) {
        log_error("Failed to commit transaction");
        db_execute_trusted(db, "ROLLBACK");
    } else {
        memcpy(out_set_id, set.id, 16);
        log_info("Created recovery code set with %d codes", code_count);
        result = 0;
    }

    code_set_free(&set);
    return result;
}

int recovery_code_set_get_active(db_handle_t *db,
                                  long long user_account_pin,
                                  recovery_code_set_t *out_set) {
    if (!db || !out_set) {
        log_error("Invalid arguments to recovery_code_set_get_active");
        return -1;
    }

    /* The set's method is its codes' label: they all carry the same one. It's
       read from an unused code, the only kind that can match; with none left,
       nothing can */
    const char *sql =
        "SELECT S.id, S.user_account_pin, S.salt, S.hash_iterations, S.is_active, S.generated_at, "
        "(SELECT C.secret_hash FROM " TBL_RECOVERY_CODE " C "
        " WHERE C.recovery_code_set_pin = S.pin AND C.is_used = " BOOL_FALSE " LIMIT 1) "
        "FROM " TBL_RECOVERY_CODE_SET " S "
        "WHERE S.user_account_pin = " P"1 AND S.is_active = " BOOL_TRUE " "
        "LIMIT 1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare recovery_code_set_get_active statement");
        return -1;
    }

    db_bind_int64(stmt, 1, user_account_pin);

    int rc = db_step(stmt);

    if (rc == DB_ROW) {
        const unsigned char *id_blob = db_column_blob(stmt, 0);
        if (!id_blob || db_column_bytes(stmt, 0) != 16) {
            log_error("NULL or malformed recovery code set ID");
            db_finalize(stmt);
            return -1;
        }
        memcpy(out_set->id, id_blob, 16);

        out_set->user_account_pin = db_column_int64(stmt, 1);

        const char *salt = db_column_text(stmt, 2);
        str_copy(out_set->salt, sizeof(out_set->salt), salt);

        out_set->hash_iterations = db_column_int(stmt, 3);
        out_set->is_active = db_column_int(stmt, 4);

        const char *generated_at = db_column_text(stmt, 5);
        str_copy(out_set->generated_at, sizeof(out_set->generated_at), generated_at);

        const char *code_hash = db_column_text(stmt, 6);
        out_set->codes_left = code_hash != NULL;
        if (crypto_password_hash_method(code_hash, out_set->method,
                                        sizeof(out_set->method)) != 0) {
            out_set->method[0] = '\0';
        }

        db_finalize(stmt);
        return 0;
    } else if (rc == DB_DONE) {
        db_finalize(stmt);
        log_debug("No active recovery code set found");
        return 1;  /* No active set */
    } else {
        log_error("Error retrieving active recovery code set");
        db_finalize(stmt);
        return -1;
    }
}

int recovery_code_verify(db_handle_t *db,
                         long long user_account_pin,
                         const unsigned char *session_id,
                         const char *code,
                         const char *source_ip) {
    if (!db || !session_id || !code) {
        log_error("Invalid arguments to recovery_code_verify");
        return -1;
    }

    /* Get active recovery code set */
    recovery_code_set_t set;
    int result = recovery_code_set_get_active(db, user_account_pin, &set);

    if (result < 0) {
        return -1;  /* DB error */
    }
    if (result != 0) {
        log_debug("No active recovery code set found");
        return 0;  /* Invalid - no active set */
    }
    if (!set.codes_left) {
        log_debug("Every code of the active recovery code set is used");
        OPENSSL_cleanse(&set, sizeof(set));
        return 0;
    }

    /* Hash the provided code as the set's codes were: its method, salt and
       iterations */
    if (!set.method[0]) {
        log_error("The active recovery code set's hashes don't start with the method that "
                  "made them (argon2id$ or pbkdf2-sha256$), so no code can be checked");
        OPENSSL_cleanse(&set, sizeof(set));
        return -1;
    }
    char hash_hex[PASSWORD_HASH_MAX_LENGTH];
    if (crypto_password_hash_with_salt(set.method, code, strlen(code),
                                     set.salt, set.hash_iterations,
                                     hash_hex, sizeof(hash_hex)) != 0) {
        log_error("Failed to hash recovery code for verification");
        OPENSSL_cleanse(&set, sizeof(set));
        return -1;
    }

    /* Check and use in one statement: it marks the matching code used only if
     * the code is still unused and its set still active, and its RETURNING row
     * is the verdict. Of two submissions of one code, the second matches
     * nothing: SQLite runs them one at a time, and on PostgreSQL the second
     * waits on the first's row lock and then finds the code used.
     *
     * The session is marked in the same transaction, so a code isn't spent on a
     * sign-in that didn't complete. The hash above is made before it opens: it's
     * slow, and on SQLite this transaction holds the write lock. */
    const char *use_sql =
        "UPDATE " TBL_RECOVERY_CODE " "
        "SET is_used = " BOOL_TRUE ", "
        "    used_at = " NOW ", "
        "    used_from_ip = " P"3, "
        "    updated_at = " NOW " "
        "WHERE recovery_code_set_pin = ("
        "    SELECT pin FROM " TBL_RECOVERY_CODE_SET " "
        "    WHERE id = " P"1 AND is_active = " BOOL_TRUE
        ") "
        "AND secret_hash = " P"2 "
        "AND is_used = " BOOL_FALSE " "
        "RETURNING pin";

    if (db_execute_trusted(db, BEGIN_WRITE) != 0) {
        log_error("Failed to begin using a recovery code");
        OPENSSL_cleanse(&set, sizeof(set));
        OPENSSL_cleanse(hash_hex, sizeof(hash_hex));
        return -1;
    }

    db_stmt_t *use_stmt = NULL;
    if (db_prepare(db, &use_stmt, use_sql) != 0) {
        log_error("Failed to prepare recovery code use");
        db_execute_trusted(db, "ROLLBACK");
        OPENSSL_cleanse(&set, sizeof(set));
        OPENSSL_cleanse(hash_hex, sizeof(hash_hex));
        return -1;
    }

    db_bind_blob(use_stmt, 1, set.id, 16);
    db_bind_text(use_stmt, 2, hash_hex, -1);
    db_bind_text_or_null(use_stmt, 3, source_ip);
    OPENSSL_cleanse(&set, sizeof(set));

    int rc = db_step(use_stmt);
    db_finalize(use_stmt);
    OPENSSL_cleanse(hash_hex, sizeof(hash_hex));

    if (rc == DB_DONE) {
        db_execute_trusted(db, "ROLLBACK");
        log_debug("Recovery code not found or already used");
        return 0;  /* Invalid */
    }
    if (rc != DB_ROW) {
        log_error("Failed to use recovery code");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    if (oauth_session_set_mfa_completed(db, session_id) != 0) {
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }
    if (db_execute_trusted(db, "COMMIT") != 0) {
        log_error("Failed to commit a recovery code's use");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    log_info("Recovery code verified and marked as used");
    return 1;  /* Valid */
}

int recovery_code_set_revoke(db_handle_t *db, const unsigned char *set_id) {
    if (!db || !set_id) {
        log_error("Invalid arguments to recovery_code_set_revoke");
        return -1;
    }

    const char *sql =
        "UPDATE " TBL_RECOVERY_CODE_SET " "
        "SET is_active = " BOOL_FALSE ", "
        "    revoked_at = " NOW ", "
        "    updated_at = " NOW " "
        "WHERE id = " P"1 AND is_active = " BOOL_TRUE;

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare recovery_code_set_revoke statement");
        return -1;
    }

    db_bind_blob(stmt, 1, set_id, 16);

    int rc = db_step(stmt);
    db_finalize(stmt);

    if (rc != DB_DONE) {
        log_error("Failed to revoke recovery code set");
        return -1;
    }

    log_info("Revoked recovery code set");
    return 0;
}

int recovery_code_get_masked_list(db_handle_t *db,
                                   long long user_account_pin,
                                   recovery_code_masked_t **out_codes,
                                   int *out_count) {
    if (!db || !out_codes || !out_count) {
        log_error("Invalid arguments to recovery_code_get_masked_list");
        return -1;
    }

    *out_codes = NULL;
    *out_count = 0;

    /* The account's active set: user_account_pin picks it, and an account has
       one active set at most (uix_recovery_code_set_user_active) */
    const char *sql =
        "SELECT rc.plaintext_last4, rc.is_used "
        "FROM " TBL_RECOVERY_CODE " rc "
        "JOIN " TBL_RECOVERY_CODE_SET " rcs ON rcs.pin = rc.recovery_code_set_pin "
        "WHERE rcs.user_account_pin = " P"1 "
        "AND rcs.is_active = " BOOL_TRUE " "
        "ORDER BY rc.pin";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare recovery_code_get_masked_list statement");
        return -1;
    }

    db_bind_int64(stmt, 1, user_account_pin);

    recovery_code_masked_t *codes = NULL;
    int count = 0;
    int capacity = 0;
    int rc;
    while ((rc = db_step(stmt)) == DB_ROW) {
        if (count == capacity) {
            int grown = capacity ? capacity * 2 : 16;
            recovery_code_masked_t *bigger = realloc(codes, (size_t)grown * sizeof(*codes));
            if (!bigger) {
                log_error("Failed to allocate memory for masked codes list");
                free(codes);
                db_finalize(stmt);
                return -1;
            }
            codes = bigger;
            capacity = grown;
        }

        const char *last4 = db_column_text(stmt, 0);
        str_copy(codes[count].last4, sizeof(codes[count].last4), last4 ? last4 : "");
        codes[count].is_used = db_column_int(stmt, 1);
        count++;
    }

    db_finalize(stmt);

    if (rc != DB_DONE) {
        log_error("Error listing recovery codes");
        free(codes);
        return -1;
    }

    *out_codes = codes;
    *out_count = count;
    return 0;
}

/* ============================================================================
 * User Flag Management
 * ========================================================================== */

int mfa_update_require_mfa_flag(db_handle_t *db,
                                 long long user_account_pin,
                                 int require_mfa) {
    if (!db) {
        log_error("Invalid arguments to mfa_update_require_mfa_flag");
        return -1;
    }

    const char *sql =
        "UPDATE " TBL_USER_ACCOUNT " "
        "SET require_mfa = " P"1, updated_at = " NOW " "
        "WHERE pin = " P"2 AND require_mfa != " P"1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare mfa_update_require_mfa_flag statement");
        return -1;
    }

    db_bind_int(stmt, 1, require_mfa ? 1 : 0);
    db_bind_int64(stmt, 2, user_account_pin);

    int rc = db_step(stmt);
    db_finalize(stmt);

    if (rc != DB_DONE) {
        log_error("Failed to update require_mfa flag");
        return -1;
    }

    log_info("Updated require_mfa flag to %d", require_mfa);
    return 0;
}

int mfa_reset_user(db_handle_t *db, const unsigned char *user_id) {
    if (!db || !user_id) {
        log_error("Invalid arguments to mfa_reset_user");
        return -1;
    }

    if (db_execute_trusted(db, BEGIN_WRITE) != 0) {
        log_error("Failed to begin transaction");
        return -1;
    }

    const char *select_sql =
        "SELECT pin FROM " TBL_USER_ACCOUNT " WHERE id = " P"1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, select_sql) != 0) {
        log_error("Failed to prepare mfa_reset_user lookup");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    db_bind_blob(stmt, 1, user_id, 16);

    int rc = db_step(stmt);
    if (rc != DB_ROW) {
        db_finalize(stmt);
        db_execute_trusted(db, "ROLLBACK");
        if (rc == DB_DONE) return 1;  /* not found */
        log_error("Failed to look up user for MFA reset");
        return -1;
    }

    long long user_account_pin = db_column_int64(stmt, 0);
    db_finalize(stmt);

    /* The state mfa_method_delete leaves when the last confirmed method goes,
     * for every method at once: the methods themselves, confirmed or not; the
     * active recovery-code set, revoked as recovery_code_set_revoke does; and
     * both flags, cleared together as the schema's CHECK requires. */
    const char *steps[] = {
        "DELETE FROM " TBL_USER_MFA " "
        "WHERE user_account_pin = " P"1",

        "UPDATE " TBL_RECOVERY_CODE_SET " "
        "SET is_active = " BOOL_FALSE ", revoked_at = " NOW ", updated_at = " NOW " "
        "WHERE user_account_pin = " P"1 AND is_active = " BOOL_TRUE,

        "UPDATE " TBL_USER_ACCOUNT " "
        "SET has_mfa = " BOOL_FALSE ", require_mfa = " BOOL_FALSE ", updated_at = " NOW " "
        "WHERE pin = " P"1 AND has_mfa = " BOOL_TRUE,
    };

    for (size_t i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
        if (db_prepare(db, &stmt, steps[i]) != 0) {
            log_error("Failed to prepare MFA reset statement");
            db_execute_trusted(db, "ROLLBACK");
            return -1;
        }

        db_bind_int64(stmt, 1, user_account_pin);

        rc = db_step(stmt);
        db_finalize(stmt);

        if (rc != DB_DONE) {
            log_error("Failed to reset MFA");
            db_execute_trusted(db, "ROLLBACK");
            return -1;
        }
    }

    if (db_execute_trusted(db, "COMMIT") != 0) {
        log_error("Failed to commit MFA reset");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    char user_id_hex[33];
    bytes_to_hex(user_id, 16, user_id_hex, sizeof(user_id_hex));
    log_info("Reset MFA for user_id=%s", user_id_hex);
    return 0;
}

/* ============================================================================
 * Logging
 * ========================================================================== */

int mfa_log_usage(db_handle_t *db,
                  long long user_mfa_pin,
                  int success,
                  const char *source_ip,
                  const char *user_agent) {
    if (!db) {
        log_warn("mfa_log_usage: no db connection");
        return -1;
    }

    const char *sql =
        "INSERT INTO " TBL_USER_MFA_USAGE " "
        "(user_mfa_pin, submitted_at, success, source_ip, user_agent) "
        "VALUES (" P"1, " NOW ", " P"2, " P"3, " P"4)";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_warn("mfa_log_usage: failed to prepare statement");
        return -1;
    }

    db_bind_int64(stmt, 1, user_mfa_pin);
    db_bind_int(stmt, 2, success ? 1 : 0);

    db_bind_text_or_null(stmt, 3, source_ip);

    if (user_agent) {
        int ua_len = (int)strlen(user_agent);
        if (ua_len > 512) ua_len = 512;
        db_bind_text(stmt, 4, user_agent, ua_len);
    } else {
        db_bind_null(stmt, 4);
    }

    int rc = db_step(stmt);
    db_finalize(stmt);

    if (rc != DB_DONE) {
        log_warn("mfa_log_usage: failed to insert");
        return -1;
    }
    return 0;
}
