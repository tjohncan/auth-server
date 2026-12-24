#ifndef DB_QUERIES_MFA_H
#define DB_QUERIES_MFA_H

#include "db/db.h"
#include <time.h>

/* ============================================================================
 * MFA Method Data Structure
 * ========================================================================== */

typedef struct {
    unsigned char id[16];           /* UUID */
    long long pin;                  /* Internal PK */
    long long user_account_pin;
    char mfa_method[16];            /* "TOTP", "SMS" */
    char display_name[201];         /* User-chosen name: "My Phone", "Work Laptop", etc.
                                       Whole: validate_display_name allows 200 bytes, and a
                                       name cut short could end inside a character */
    char secret[256];               /* Base32-encoded for TOTP, phone number for SMS */
    int is_confirmed;
    char confirmed_at[32];
    int is_rate_limited;
} mfa_method_t;

/* ============================================================================
 * MFA Method Management
 * ========================================================================== */

/* Create new MFA method (always unconfirmed initially)
 * For TOTP: secret is base32-encoded random bytes
 * For SMS: secret is phone number
 * Up to USER_MFA_METHODS_MAX of them, unconfirmed ones included: nothing else limits
 * the setups a user starts, and the list of them is read, and answered, whole.
 * Returns: 0 on success, 1 if the account has its most already, -1 on error */
#define USER_MFA_METHODS_MAX 10
int mfa_method_create(db_handle_t *db,
                      long long user_account_pin,
                      const char *mfa_method,
                      const char *display_name,
                      const char *secret,
                      unsigned char *out_method_id);

/* Confirm MFA method (mark is_confirmed = 1, set confirmed_at), and mark the
 * user as having MFA. Used by both TOTP and SMS flows.
 *
 * recovery_codes (NULL for none, else code_count of them): the codes a first
 * confirmed method comes with, stored as the user's active set in the same
 * transaction, so a failure leaves neither the method confirmed nor the codes.
 * They're hashed before the transaction opens, as recovery_code_set_create's are.
 *
 * Returns: 0 on success, -1 on error */
int mfa_method_confirm(db_handle_t *db, const unsigned char *method_id,
                       const char **recovery_codes, int code_count);

/* Get single method by ID
 * Returns: 0 on success, 1 if there's no such method, -1 on error */
int mfa_method_get_by_id(db_handle_t *db,
                         const unsigned char *method_id,
                         mfa_method_t *out_method);

/* List all methods for user
 * filter_confirmed: if 1, only return confirmed methods; if 0, return all
 * Returns: 0 on success, -1 on error
 * Caller must free *out_methods with free() */
int mfa_method_list(db_handle_t *db,
                    long long user_account_pin,
                    int filter_confirmed,
                    mfa_method_t **out_methods,
                    int *out_count);

/* Delete method (hard delete)
 * Returns: 0 on success, -1 on error */
int mfa_method_delete(db_handle_t *db, const unsigned char *method_id);

/* Count confirmed methods for user
 * Returns: 0 on success, -1 on error */
int mfa_method_count_confirmed(db_handle_t *db,
                                long long user_account_pin,
                                int *out_count);

/* ============================================================================
 * Recovery Code Management
 * ========================================================================== */

typedef struct {
    unsigned char id[16];           /* UUID */
    long long user_account_pin;
    char salt[256];
    int hash_iterations;
    int is_active;
    char generated_at[32];
    char method[16];                /* its unused codes' hashing method; "" if they name none */
    int codes_left;                 /* 0 once every code is used (the cleaner purges used
                                       ones, so a set can end up with none at all) */
} recovery_code_set_t;

/* Create recovery code set with hashed codes
 * plaintext_codes: array of plaintext recovery codes (will be hashed)
 * code_count: number of codes in array
 * Returns: 0 on success, -1 on error */
int recovery_code_set_create(db_handle_t *db,
                              long long user_account_pin,
                              const char **plaintext_codes,
                              int code_count,
                              unsigned char *out_set_id);

/* Get active recovery code set for user
 * Returns: 0 on success, -1 on error, 1 if no active set found */
int recovery_code_set_get_active(db_handle_t *db,
                                  long long user_account_pin,
                                  recovery_code_set_t *out_set);

/* Verify recovery code. A valid one is marked used and the session's MFA marked
 * complete in one transaction, so a failure leaves the code unused. Checking and
 * marking the code are one statement, so a code submitted twice at once is
 * accepted once. source_ip (NULL if not known) is kept with the code it used.
 * Returns: 1 if valid, 0 if invalid, -1 on error */
int recovery_code_verify(db_handle_t *db,
                         long long user_account_pin,
                         const unsigned char *session_id,
                         const char *code,
                         const char *source_ip);

/* Revoke recovery code set (set is_active = 0)
 * Returns: 0 on success, -1 on error */
int recovery_code_set_revoke(db_handle_t *db,
                              const unsigned char *set_id);

/* A recovery code as it can be shown again: its last four characters, and
 * whether it's been used. The whole code is shown once, when it's made; only
 * its hash is kept. */
typedef struct {
    char last4[5];
    int is_used;
} recovery_code_masked_t;

/* The account's active recovery codes, masked, in the order they were made.
 * An account with no active set has none.
 * Returns: 0 on success, -1 on error. The caller frees *out_codes. */
int recovery_code_get_masked_list(db_handle_t *db,
                                   long long user_account_pin,
                                   recovery_code_masked_t **out_codes,
                                   int *out_count);

/* ============================================================================
 * User Flag Management
 * ========================================================================== */

/* Update user.require_mfa flag (user preference)
 * Returns: 0 on success, -1 on error */
int mfa_update_require_mfa_flag(db_handle_t *db,
                                 long long user_account_pin,
                                 int require_mfa);

/* Reset a user's MFA, for an operator helping someone who has lost every factor
 * and every recovery code. In one transaction: deletes all of the user's methods,
 * confirmed or not; revokes the active recovery-code set; clears has_mfa and
 * require_mfa. The user is back where first enrollment starts. The password and
 * sessions are untouched.
 * Returns: 0 on success, including for a user with no MFA; 1 if no user has
 *          that id; -1 on error */
int mfa_reset_user(db_handle_t *db, const unsigned char *user_id);

/* ============================================================================
 * Logging
 * ========================================================================== */

/* Record an MFA attempt: the rows the attempt limits count
 * user_mfa_pin: which method was used
 * success: 1 if code was valid, 0 if invalid
 * Returns: 0, or -1 if it wasn't recorded (logged): mfa_verify then refuses to
 * answer the attempt, so no attempt goes uncounted. */
int mfa_log_usage(db_handle_t *db,
                  long long user_mfa_pin,
                  int success,
                  const char *source_ip,
                  const char *user_agent);

#endif /* DB_QUERIES_MFA_H */
