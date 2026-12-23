#ifndef CRYPTO_SIGNING_KEYS_H
#define CRYPTO_SIGNING_KEYS_H

#include "db/db.h"
#include <stddef.h>
#include <time.h>

/*
 * Signing Key Management
 *
 * Manages cryptographic signing keys for JWTs:
 * - Auth Request Signing: HMAC-SHA256 keys (internal authorization requests)
 * - Access Token Signing: ES256 keypairs (OAuth2 access tokens)
 *
 * Features:
 * - Automatic key generation on first use
 * - Passive rotation (checks staleness on every get, rotates if needed)
 * - Graceful key rollover (prior keys retained for validation)
 */

/* Maximum key sizes */
#define SIGNING_KEY_HMAC_SECRET_MAX      128   /* Base64url-encoded HMAC secret */
#define SIGNING_KEY_PEM_MAX              2048  /* PEM-encoded ECDSA keys */

/* Rotation intervals (hardcoded for security) */
#define AUTH_REQUEST_ROTATION_SECONDS    (24 * 3600)        /* 24 hours */
#define ACCESS_TOKEN_ROTATION_SECONDS    (60 * 24 * 3600)   /* 60 days */

/* JWKS endpoint caching and key activation delay
 *
 * After rotation, the new key is published in JWKS immediately but not used
 * for signing until the activation delay has elapsed. This guarantees all
 * JWKS caches (server-side and client-side) have the new key before any
 * token is signed with it — zero verification failures during rotation.
 *
 * Constraint: activation delay >= cache TTL + Cache-Control max-age
 */
#define JWKS_CACHE_TTL_SECONDS         300   /* 5 minutes — server-side cache per worker */
#define JWKS_CACHE_CONTROL_SECONDS     1800  /* 30 minutes — HTTP Cache-Control max-age */
#define JWKS_ACTIVATION_DELAY_SECONDS  2700  /* 45 minutes — sign with prior key until elapsed */

/* Longest kid this server emits: a decimal time_t, its sign and a terminator */
#define SIGNING_KEY_KID_MAX 32

/*
 * Signing key types
 */
typedef enum {
    SIGNING_KEY_AUTH_REQUEST,    /* HMAC-SHA256 for internal auth requests */
    SIGNING_KEY_ACCESS_TOKEN     /* ES256 (ECDSA P-256) for OAuth2 access tokens */
} signing_key_type_t;

/*
 * Signing key data structure
 *
 * Contains either HMAC secrets OR ECDSA keypairs (not both).
 * Check 'type' field to determine which fields are populated.
 */
/*
 * Every field here is copied by hand in clone_signing_key() (signing_keys.c),
 * which is what the per-worker cache hands to callers. A field added below and
 * not added there is dropped silently, and only on a cache HIT — so it would
 * pass every test that misses the cache and fail once a worker is warm.
 */
typedef struct {
    signing_key_type_t type;

    /* HMAC type (auth_request) */
    char *current_secret;               /* Base64url-encoded (32 bytes -> ~44 chars) */
    char *prior_secret;                 /* NULL if no prior key */

    /* ES256 type (access_token) */
    char *current_private_key;          /* PEM format */
    char *current_public_key;           /* PEM format */
    char *prior_private_key;            /* NULL if no prior key */
    char *prior_public_key;             /* NULL if no prior key */

    /* Common */
    time_t current_generated_at;
    time_t prior_generated_at;          /* 0 if no prior key */
} signing_key_t;

/*
 * Get signing key (auto-initializes or rotates if needed)
 *
 * This is the main entry point for all signing key operations.
 * Automatically handles:
 * - First run: Generates and inserts new key if table is empty
 * - Stale key: Rotates if current_generated_at + rotation_interval < now
 * - Fresh key: Returns current key immediately
 *
 * Parameters:
 *   db       - Database handle
 *   type     - Key type (auth_request or access_token)
 *   out_key  - Output buffer for key data (caller must free with signing_key_free)
 *
 * Returns: 0 on success, -1 on error
 *
 * Thread safety: Uses transaction (BEGIN IMMEDIATE) to prevent concurrent rotation
 *
 * Example:
 *   signing_key_t *key = NULL;
 *   if (signing_key_get_or_rotate(db, SIGNING_KEY_AUTH_REQUEST, &key) == 0) {
 *       // Use key->current_secret for HMAC signing
 *       signing_key_free(key);
 *   }
 */
int signing_key_get_or_rotate(db_handle_t *db, signing_key_type_t type,
                                signing_key_t **out_key);

/*
 * When a signing key's row was written, raw as the database gave it: what each worker's
 * cached copy is checked against at every use
 */
typedef struct {
    char current[40];  /* "" if there's none here: the check asks for it */
    char prior[40];
    int has_prior;
} signing_key_stamp_t;

/* Read one from a row: current_generated_at in column col, prior_generated_at after it */
void signing_key_read_stamp(db_stmt_t *stmt, int col, signing_key_stamp_t *out);

/*
 * The same as signing_key_get_or_rotate, with the row's stamp as another query of the same
 * request brought it (the client lookup does), so the check needs no statement of its own
 */
int signing_key_get_stamped(db_handle_t *db, signing_key_type_t type,
                            const signing_key_stamp_t *stamp, signing_key_t **out_key);

/*
 * Free signing key structure
 *
 * Securely zeros out key material before freeing memory.
 *
 * Parameters:
 *   key - Key structure to free (NULL-safe)
 */
void signing_key_free(signing_key_t *key);

/*
 * Get the active private key for ES256 signing
 *
 * After key rotation, returns the PRIOR private key until the activation
 * delay has elapsed, giving JWKS caches time to propagate the new key.
 * Falls back to current key if no prior key exists (first run).
 *
 * Parameters:
 *   key - Signing key structure (must be SIGNING_KEY_ACCESS_TOKEN type)
 *
 * Returns: PEM private key string to use for signing (do not free)
 */
const char *signing_key_active_private(const signing_key_t *key);

/*
 * Format a key's generation timestamp as its key ID
 *
 * One rule shared by the JWKS document and the token header, so a token can
 * never name a key by a scheme the published key set does not use.
 *
 * Returns: 0 on success, -1 if the buffer is too small
 */
int signing_key_format_kid(time_t generated_at, char *out_kid, size_t kid_len);

/*
 * Get the key ID naming whichever key signing_key_active_private() returned
 *
 * Pass back the pointer that function gave you. It is matched against the key
 * set rather than re-deciding current-versus-prior, so the header cannot name a
 * key other than the one that signed — including across the instant the
 * activation delay elapses, where two separate evaluations could disagree.
 *
 * Parameters:
 *   key            - Signing key structure (must be SIGNING_KEY_ACCESS_TOKEN type)
 *   active_private - The PEM pointer returned by signing_key_active_private()
 *   out_kid        - Output buffer, SIGNING_KEY_KID_MAX is always enough
 *   kid_len        - Size of the output buffer
 *
 * Returns: 0 on success, -1 on error
 */
int signing_key_active_kid(const signing_key_t *key, const char *active_private,
                           char *out_kid, size_t kid_len);

/*
 * Release this thread's cached signing keys
 *
 * Each worker caches the key row it last validated against the database, so it
 * holds live ES256 private keys and HMAC secrets for its lifetime. Call once
 * per worker on exit, beside crypto_jwt_thread_cleanup(); signing_key_free()
 * cleanses the material on the way out.
 */
void signing_key_thread_cleanup(void);

/*
 * Check encryption_key against what the database already holds, at startup
 *
 * Opens a username, else an email address: one that won't open means the key
 * isn't the one that sealed the database, which would otherwise show up later as
 * failed sign-ins and token issuance. Then every stored signing key, current and
 * prior: one that won't open under a key that opens the users was sealed under
 * another key (rows copied in from another deployment), and the fix is to delete
 * the signing rows, not to look for another key. A signing key in the older
 * plaintext format is passed over. A fresh database holds nothing, and passes.
 *
 * Returns: 0 if everything opens or there is nothing to open, -1 if the user
 *          data won't open or on error, -2 if a signing key won't (logged, with
 *          the fix)
 */
int signing_key_check_encryption_key(db_handle_t *db);

#endif /* CRYPTO_SIGNING_KEYS_H */
