#ifndef DB_QUERIES_USER_H
#define DB_QUERIES_USER_H

#include "db/db.h"

/*
 * User Account Query Functions
 *
 * Entity-based query layer for user_account and user_email operations.
 * Reusable across bootstrap, invitation, registration, and login flows.
 */

/*
 * Check if username exists (case-insensitive), on any account, deactivated ones
 * included: the unique index on username_hash covers every account, so a
 * deactivated account keeps its name. Deactivation can be undone, and the name
 * reaches apps as preferred_username, so handing it to someone else would hand
 * them what an app keeps under it.
 *
 * Returns: 1 if exists, 0 if not exists, -1 on error
 */
int user_username_exists(db_handle_t *db, const char *username);

/*
 * Check if email is taken (case-insensitive)
 *
 * Returns 1 (taken) if:
 *   - The same user already has this email (verified or not), OR
 *   - A different user has this email verified
 *
 * Pass user_account_pin = -1 for new user creation (skips same-user check).
 *
 * Returns: 1 if taken, 0 if available, -1 on error
 */
int user_email_exists(db_handle_t *db, const char *email, long long user_account_pin);

/*
 * Check if user exists by ID: an active one, or with active_only 0 one in any state
 *
 * Returns: 1 if exists, 0 if not exists, -1 on error
 */
int user_id_exists(db_handle_t *db, const unsigned char *user_id, int active_only);

/*
 * Look up user ID by username
 *
 * Parameters:
 *   db         - Database handle
 *   username   - Username to look up
 *   active_only - 1 for an active account only; 0 for one in any state, as taking an
 *                 org admin away needs (a deactivated account keeps its grants)
 *   out_user_id - Output: 16-byte UUID of user
 *
 * Returns: 0 on success, 1 if no such user has the name, -1 on error
 */
int user_lookup_id_by_username(db_handle_t *db, const char *username, int active_only,
                                unsigned char *out_user_id);

/*
 * Create user account with optional email
 *
 * Creates user_account record, optionally with user_email record.
 * Hashes password using crypto/password module (must be initialized first).
 * If email provided, it's marked as primary but not verified.
 *
 * Parameters:
 *   db           - Database handle
 *   username     - Unique username (can be NULL for email-only accounts)
 *   email        - Email address (optional, can be NULL)
 *   password     - Plaintext password (will be hashed)
 *   out_user_id  - Output: 16-byte UUID for created user
 *
 * Transaction: Creates user_account + user_email in single transaction if email provided
 *
 * Returns: 0 on success, -1 on error, -2 if password below minimum length
 */
int user_create(db_handle_t *db, const char *username,
                const char *email, const char *password,
                unsigned char *out_user_id);

/*
 * Verify user password
 *
 * Looks up user by username and verifies password hash.
 * Uses timing-safe comparison.
 * Optionally returns user PIN and ID on successful authentication.
 *
 * Parameters:
 *   db       - Database handle
 *   username - Username to authenticate
 *   password - Plaintext password to verify
 *   out_pin  - Output: User PIN (optional, can be NULL)
 *   out_id   - Output: User ID (16-byte UUID, optional, can be NULL)
 *   out_require_mfa - Output: whether the user requires a second factor
 *                     (optional, can be NULL)
 *
 * Returns: 1 if password valid (and sets each output if provided),
 *          0 if invalid,
 *          -1 on error
 */
int user_verify_password(db_handle_t *db, const char *username,
                         const char *password, long long *out_pin,
                         unsigned char *out_id, int *out_require_mfa);

/*
 * Verify user password by verified email
 *
 * Looks up user by verified email address and verifies password hash.
 * Same semantics as user_verify_password. In every build, though only a link
 * that reached the mailbox verifies an address: a server that can't email
 * verifies none.
 *
 * Returns: 1 if password valid, 0 if invalid, -1 on error
 */
int user_verify_password_by_email(db_handle_t *db, const char *email,
                                   const char *password, long long *out_pin,
                                   unsigned char *out_id, int *out_require_mfa);

/*
 * Make user an admin of organization
 *
 * Creates organization_admin record.
 *
 * Parameters:
 *   db            - Database handle
 *   user_id       - User UUID (16 bytes)
 *   org_code_name - Organization code name (e.g., "system")
 *
 * Returns: 0 on success, -1 on error
 */
int user_make_org_admin(db_handle_t *db, const unsigned char *user_id,
                        const char *org_code_name);

/*
 * Take a user's admin of an organization away: the operator's, on the admin
 * listener. Every org-admin check reads the grant, so it ends with the user's next
 * request.
 *
 * Returns: 0 removed, 1 the user wasn't its admin, -1 on error
 */
int user_remove_org_admin(db_handle_t *db, const unsigned char *user_id,
                          const char *org_code_name);

/* An organization's admin, as GET /api/admin/org-admins lists one */
typedef struct {
    unsigned char user_id[16];
    char username[256];  /* "" for an account without one */
    int is_active;
} org_admin_t;

/*
 * An organization's admins, oldest grant first, at most max of them.
 *
 * out       - Output: the admins (the caller frees it), NULL if none
 * out_total - Output: how many it has in all
 *
 * Returns: 0 on success, -1 on error
 */
int user_list_org_admins(db_handle_t *db, const char *org_code_name, int max,
                         org_admin_t **out, int *out_count, int *out_total);

/*
 * Management UI Setup Info
 *
 * Represents a valid management UI configuration that the user can access.
 */
typedef struct {
    char org_code_name[128];
    char org_display_name[256];
    unsigned char client_id[16];
    char client_code_name[128];
    char client_display_name[256];
    char resource_server_address[2001];
} management_ui_setup_t;

/*
 * Get management UI setups for user
 *
 * Returns valid management UI configurations that:
 * - Are open to the user: the client is universal, or the user is linked to it
 *   (client_user) and administers its organization. Linking takes only a resource
 *   server's key, so a link alone would let any organization add its own to anyone's
 * - Have active org, client, and resource server
 * - Client redirect_uri matches the provided callback URL (exact match)
 * - Resource server address matches the provided API URL (exact match)
 *
 * Results ordered by: universal clients first, then org_code_name ASC,
 * client_code_name ASC (stable pagination)
 *
 * Parameters:
 *   db                - Database handle
 *   user_account_pin  - User account PIN
 *   callback_url      - Expected callback URL (e.g., "http://localhost:8080/callback")
 *   api_url           - Expected API URL (e.g., "http://localhost:8080/api")
 *   limit             - Maximum number of records to return
 *   offset            - Number of records to skip (for pagination)
 *   out_setups        - Output: Array of setups (caller must free)
 *   out_count         - Output: Number of setups found
 *
 * Returns: 0 on success, -1 on error
 */
int user_get_management_ui_setups(db_handle_t *db, long long user_account_pin,
                                   const char *callback_url, const char *api_url,
                                   int limit, int offset,
                                   management_ui_setup_t **out_setups, int *out_count);

/* User profile data structure */
typedef struct {
    unsigned char user_id[16];  /* User UUID */
    char username[256];          /* Username (may be empty string if not set) */
    int has_mfa;                 /* 1 if user has at least one confirmed MFA method */
    int require_mfa;             /* 1 if user opted in to enforce MFA themselves */
    int allow_passwordless_login; /* 1 if user allows passwordless login via email link */
} user_profile_t;

/*
 * Get user profile by PIN
 *
 * Returns basic profile information for authenticated user.
 * Username may be empty string if not set (email-only accounts).
 *
 * Parameters:
 *   db                - Database handle
 *   user_account_pin  - User account PIN (from session)
 *   out_profile       - Output: User profile data
 *
 * Returns: 0 on success, -1 on error or user not found
 */
int user_get_profile(db_handle_t *db, long long user_account_pin,
                     user_profile_t *out_profile);

/* What /userinfo says of a user (oauth_access_token_user) */
typedef struct {
    unsigned char user_id[16];   /* User UUID; all zero for a token with no user */
    char username[256];          /* Decrypted username (empty if none) */
    char email[256];             /* Decrypted primary email, if it's verified (else empty) */
    int email_verified;          /* 1 if there is one */
} user_userinfo_t;

/* User email data structure */
typedef struct {
    char email_address[256];
    int is_primary;
    int is_verified;
    char added_at[32];       /* When it was added */
    char verified_at[32];    /* When it was verified; empty if it isn't */
} user_email_t;

/*
 * Get user emails by PIN
 *
 * Returns email addresses for the authenticated user.
 * Users may have zero emails (username-only accounts).
 *
 * Results ordered by: is_primary DESC, created_at ASC (stable pagination)
 *
 * Parameters:
 *   db                - Database handle
 *   user_account_pin  - User account PIN (from session)
 *   limit             - Maximum number of records to return
 *   offset            - Number of records to skip (for pagination)
 *   out_emails        - Output: Array of emails (caller must free)
 *   out_count         - Output: Number of emails returned in this page
 *   out_total         - Output: Total number of emails across all pages (optional, can be NULL)
 *
 * Returns: 0 on success, -1 on error
 */
int user_get_emails(db_handle_t *db, long long user_account_pin,
                    int limit, int offset,
                    user_email_t **out_emails, int *out_count, int *out_total);

/*
 * Add email to user account
 *
 * Inserts a new unverified, non-primary email, up to USER_EMAILS_MAX of them. Nothing
 * else limits what a user adds or takes unverified ones away, and the console shows one
 * page of this many.
 * Caller should check user_email_exists() first.
 *
 * Returns: 0 on success, 1 if the account has its most already, -1 on error
 */
#define USER_EMAILS_MAX 20
int user_add_email(db_handle_t *db, long long user_account_pin,
                   const char *email);

/*
 * Whether this account's address, still unverified, was sent a verification email in
 * the last hour. The caps on those (five an hour per account, across its addresses, and
 * per address, across accounts) count the links the addresses hold, which go with an
 * address removed, so the user's own removal waits out the hour
 * (DELETE /api/user/emails).
 *
 * Never for a verified address: it takes password-reset links, so an owner has to be
 * able to remove one an intruder added, at once. The caps lose nothing they're for by it:
 * whoever verified it reads that mailbox.
 *
 * Returns: 1 if one was, 0 if not, or the address is verified, -1 on error
 */
int user_email_verification_sent_recently(db_handle_t *db, long long user_account_pin,
                                          const char *email);

/*
 * Delete email from user account (idempotent), with its verification and
 * invitation links. Deleting one also voids the account's outstanding
 * password-reset and passwordless sign-in links, as deactivating does: neither is
 * kept by address, and one emailed to the address removed mustn't still work.
 *
 * Returns: 0 on success, 1 if the account has no such address (nothing
 * changed), -1 on error
 */
int user_delete_email(db_handle_t *db, long long user_account_pin,
                      const char *email);

/*
 * Set an email as primary for user account
 *
 * Clears current primary (if any) and sets the specified email
 * in a transaction (two UPDATEs). Pass email = NULL to just
 * clear the primary flag without setting a new one.
 *
 * Returns: 0 on success, 1 if email not found, -1 on error
 */
int user_set_primary_email(db_handle_t *db, long long user_account_pin,
                           const char *email);

/*
 * Change user password
 *
 * Verifies current password and updates to new password.
 * Uses crypto/password module for secure hashing.
 *
 * Parameters:
 *   db                  - Database handle
 *   user_account_pin    - User account PIN (from session)
 *   user_account_id     - User UUID (for logging)
 *   current_password    - Current plaintext password (for verification)
 *   new_password        - New plaintext password (will be hashed)
 *
 * Returns: 1 if password changed successfully,
 *          0 if current password is invalid,
 *          -1 on error,
 *          -2 if new password below minimum length
 *
 * DESIGN DECISION: this does NOT invalidate existing sessions or refresh tokens.
 *
 * Most systems close every session on password change. We deliberately do not:
 * a password change here rotates the credential and nothing else, and live
 * browser sessions and refresh-token chains survive it.
 *
 * A password change in this system is credential hygiene, not incident response.
 * The recovery paths for an actual compromise are explicit and stronger —
 * account deactivation (localhost-only, see admin_http.c) and token revocation
 * (POST /revoke, plus automatic replay-chain revocation). Password change is not
 * asked to carry that weight.
 *
 * The cost of mass invalidation, meanwhile, is paid by everyone every time: a
 * user rotating their password as routine hygiene would be signed out of every
 * device they own, on every rotation. We are not willing to do that to an honest
 * user in order to evict a hypothetical attacker whom, in the case that actually
 * matters, this would not evict anyway — an attacker who changed the password
 * already knows the new one, and the victim is already locked out.
 *
 * Accepted: if an attacker holds a live session and the user responds by changing
 * their password *and nothing else*, the attacker survives until that session
 * expires (see session_ttl_seconds).
 *
 * One exception, which costs the user nothing: for a user who requires MFA, the
 * sessions still waiting on it are closed. Opened with the old password, they
 * are only half signed in, and all they can do is submit codes, which count
 * against the user's daily MFA cap. Someone who had only the old password keeps
 * nothing. A reset and the operator's set-password do the same.
 *
 * The account's reset links and invitations still outstanding are voided with it,
 * since any of them could set another password over this one. Every path that
 * sets a password does that: a reset, an invitation, the operator's set-password.
 *
 * Revisit if: account-takeover recovery becomes a first-class goal. The shape is
 * then not "close everything" but "close everything except the caller's own
 * session" — the requesting cookie identifies the session to spare, evicting the
 * attacker without signing the honest user out of the device in front of them.
 */
int user_change_password(db_handle_t *db, long long user_account_pin,
                         const unsigned char *user_account_id,
                         const char *current_password,
                         const char *new_password);

/*
 * Set a user's password, for the operator (POST /api/admin/users/set-password)
 *
 * No current password, and the account may be inactive: after a compromise, the
 * recovery order is deactivate, set the password, reactivate, and the old
 * password works at no point in between. It doesn't reactivate, and like
 * user_change_password it leaves sessions and tokens alone, apart from sessions
 * waiting on MFA; deactivating is what evicts. Outstanding reset links and
 * invitations are voided in the same transaction, since either could set
 * another password over this one.
 *
 * Returns: 0 on success, 1 if no such user, -1 on error,
 *          -2 if password below minimum length
 */
int user_set_password(db_handle_t *db, const unsigned char *user_id,
                      const char *new_password);

/*
 * Change username
 *
 * Validates format and updates username, unless another account holds it
 * (case-insensitive; deactivated accounts included, as for user_username_exists).
 * The caller's own name in another case is theirs to take.
 *
 * Parameters:
 *   db                  - Database handle
 *   user_account_pin    - User account PIN (from session)
 *   user_account_id     - User UUID (for logging)
 *   new_username        - New username (validated and checked for uniqueness)
 *
 * Returns: 1 if username changed successfully,
 *          0 if another account holds it (or the caller's account isn't active),
 *          -1 on error (validation failure or database error)
 */
int user_change_username(db_handle_t *db, long long user_account_pin,
                         const unsigned char *user_account_id,
                         const char *new_username);

/*
 * Create email verification token
 *
 * Generates a random token and inserts into email_verification_token via
 * INSERT-SELECT (resolves user_email.pin internally from natural keys).
 * Rate-limited: fails once the account has been issued five links in the hour, across
 * its addresses, or the address has, across accounts, used or not. An address already
 * verified gets none.
 *
 * Parameters:
 *   db                - Database handle
 *   user_account_pin  - User account PIN (from session)
 *   email             - Email address to verify
 *   ttl_seconds       - Token lifetime in seconds
 *   source_ip         - Client IP for audit trail (can be NULL)
 *   out_token         - Output: token string (caller-provided buffer, >= 44 bytes)
 *   out_email         - Output: the address as the account has it, for the link to go
 *                       to: email finds it whatever its case
 *
 * Returns: 0 on success (token created),
 *          1 on failure (rate limited, email not found, or verified already),
 *          -1 on error
 */
#define USER_EMAIL_SIZE 256
int user_create_email_verification_token(db_handle_t *db,
                                          long long user_account_pin,
                                          const char *email,
                                          int ttl_seconds,
                                          const char *source_ip,
                                          char *out_token,
                                          char out_email[USER_EMAIL_SIZE]);

/* Verification result data (returned by lookup/verify token functions) */
typedef struct {
    unsigned char user_id[16]; /* User UUID */
    char email_address[256];   /* Decrypted email that was verified */
    char username[256];        /* Decrypted username (empty string if not set) */
} email_verification_result_t;

/*
 * Look up email verification token (read-only)
 *
 * Validates token is usable (exists, not expired, not used, not revoked,
 * user is active) and returns the email address + username for display
 * on the confirmation page. Does NOT consume the token.
 *
 * Parameters:
 *   db         - Database handle
 *   token      - Token string from verification link
 *   out_result - Output: email address + username
 *
 * Returns: 0 on success, 1 if token invalid/expired/used, -1 on error
 */
int user_lookup_email_verification_token(db_handle_t *db, const char *token,
                                          email_verification_result_t *out_result);

/*
 * Verify email using token
 *
 * Single transaction:
 *   1. Validate token (exists, not expired, not used, not revoked)
 *   2. Mark token used
 *   3. Mark email verified
 *   4. Squatter cleanup: delete other users' unverified rows with same
 *      email_hash (and their verification tokens — FK children first)
 *
 * Parameters:
 *   db         - Database handle
 *   token      - Token string from verification link
 *   out_result - Output: email address + username (for confirmation page)
 *
 * Returns: 0 on success, 1 if token invalid/expired/used, -1 on error
 */
int user_verify_email_token(db_handle_t *db, const char *token,
                             email_verification_result_t *out_result);

/*
 * Create password reset token
 *
 * Looks up user by verified email, generates token, inserts into
 * password_reset_token. Rate-limited: fails if >= 5 tokens issued
 * in last hour for this user. out_email is the address as the account has it, for the
 * link to go to.
 *
 * Returns: 0 on success, 1 on failure (not found/rate limited), -1 on error
 */
int user_create_password_reset_token(db_handle_t *db, const char *email,
                                      int ttl_seconds, const char *source_ip,
                                      char *out_token, char out_email[USER_EMAIL_SIZE]);

/*
 * Look up password reset token (read-only)
 *
 * Validates token is usable (exists, not expired, not used, not revoked,
 * user is active).
 *
 * Returns: 0 if valid, 1 if invalid/expired/used, -1 on error
 */
int user_lookup_password_reset_token(db_handle_t *db, const char *token);

/*
 * Consume password reset token and set new password
 *
 * Checks the token, hashes the new password outside any transaction, then in
 * one transaction marks the token used and sets the password. Both statements
 * re-check (the token, then the account), so a token used, revoked or expired
 * since the first check, or an account deactivated since, is refused and nothing
 * is written. Sessions waiting on MFA close with it, as for user_change_password,
 * and the account's other reset links and its invitations still outstanding are
 * voided, since any of them could set another password over this one.
 *
 * Returns: 0 on success, 1 if token invalid/expired/used/revoked or the account
 *          inactive, -1 on error, -2 if password below minimum length
 */
int user_consume_password_reset_token(db_handle_t *db, const char *token,
                                       const char *new_password);

/*
 * Create passwordless login token
 *
 * Looks up user by verified email where allow_passwordless_login is enabled.
 * Rate-limited: fails if >= 5 tokens issued in last hour for this user.
 *
 * Parameters:
 *   return_to  - OAuth authorize query string to redirect after login (can be NULL)
 *   out_email  - Output: the address as the account has it, for the link to go to
 *
 * Returns: 0 on success, 1 on failure (not found/not allowed/rate limited), -1 on error
 */
int user_create_passwordless_login_token(db_handle_t *db, const char *email,
                                          int ttl_seconds, const char *source_ip,
                                          const char *return_to, char *out_token,
                                          char out_email[USER_EMAIL_SIZE]);

/* Passwordless login lookup result */
typedef struct {
    char email_address[256];
    char username[256];
} passwordless_login_lookup_t;

/*
 * Look up passwordless login token (read-only)
 *
 * Validates token is usable (exists, not expired, not used, user active,
 * passwordless login still allowed) and returns email + username for display.
 *
 * Returns: 0 if valid, 1 if invalid/expired/used, -1 on error
 */
int user_lookup_passwordless_login_token(db_handle_t *db, const char *token,
                                          passwordless_login_lookup_t *out_result);

/*
 * Consume passwordless login token
 *
 * Validates the token, then in one transaction marks it used and creates the
 * session it signs in, so a fault storing the session leaves the link to try again.
 *
 * Parameters:
 *   session_token - The session's token, pre-generated (oauth_session_create)
 *   source_ip     - Client IP address (optional, can be NULL)
 *   user_agent    - Browser user agent (optional, can be NULL)
 *   session_ttl_seconds - Session lifetime in seconds
 *   out_return_to - Output: return_to query string (caller-provided buffer, can be empty)
 *   return_to_size - Size of out_return_to buffer
 *
 * Returns: 0 on success, 1 if token invalid/expired/used, -1 on error
 */
int user_consume_passwordless_login_token(db_handle_t *db, const char *token,
                                           const char *session_token,
                                           const char *source_ip, const char *user_agent,
                                           int session_ttl_seconds,
                                           char *out_return_to, size_t return_to_size);

/*
 * Check if user has at least one verified email
 *
 * Returns: 0 on success (result in out_has_verified), -1 on error
 */
int user_has_verified_email(db_handle_t *db, long long user_account_pin,
                             int *out_has_verified);

/*
 * Update user allow_passwordless_login flag
 *
 * Returns: 0 on success, -1 on error
 */
int user_update_allow_passwordless_login(db_handle_t *db,
                                          long long user_account_pin,
                                          int allow);

/* Invitation token lookup result */
typedef struct {
    unsigned char user_id[16];
    char username[256];
    char email_address[256];    /* empty string if no email or email row deleted */
    int email_is_verified;
} invitation_token_lookup_t;

/*
 * Whether an address has had five invitations mailed to it in the last hour,
 * whichever accounts they were for: provisioning makes no account for it then
 * (user_create_invitation_token would refuse the account its invitation).
 *
 * Returns: 1 if it has, 0 if not, -1 on error
 */
int user_address_invitations_capped(db_handle_t *db, const char *email);

/*
 * Create invitation token
 *
 * For a new account, or one still pending invited again. At most five per
 * account in an hour, like reset links, and one that names its address
 * (mailed to it) at most five per address in an hour, whichever accounts they
 * were for. The account's earlier invitations stay valid:
 * user_void_earlier_invitations voids them once this one has been handed on, so
 * one that never arrives costs the user nothing.
 *
 * Parameters:
 *   user_email_pin - Email PIN (0 for no email)
 *   out_token      - Output: token string (caller buffer, >= 44 bytes)
 *   out_email      - Output: where to mail it, that address as the account has it, which
 *                    accepting it verifies (may be NULL for no email, and is then left alone)
 *
 * Returns: 0 on success, 1 if five were issued in the last hour, to the
 *          account or the address, -1 on error
 */
int user_create_invitation_token(db_handle_t *db,
                                  long long user_account_pin,
                                  long long user_email_pin,
                                  int ttl_seconds,
                                  const char *source_ip,
                                  char *out_token,
                                  char out_email[USER_EMAIL_SIZE]);

/*
 * Void every unused invitation of the account this token invites that was
 * issued before it, so only the newest works. Never a later one: overlapping
 * re-invitations would void each other. Two issued in the same second (SQLite's
 * resolution) both stay valid.
 *
 * Returns: 0 on success (whether or not there were any), -1 on error
 */
int user_void_earlier_invitations(db_handle_t *db, const char *token);

/*
 * Look up invitation token (read-only)
 *
 * Validates token is usable (exists, not expired, not used, user active)
 * and returns display data for the accept-invitation page.
 * LEFT JOINs user_email (nullable on invitation).
 *
 * Returns: 0 on success, 1 if token invalid/expired/used, -1 on error
 */
int user_lookup_invitation_token(db_handle_t *db, const char *token,
                                  invitation_token_lookup_t *out_result);

/*
 * Consume invitation token: set the password, and verify the address an emailed
 * invitation names (one handed back to the resource server names none)
 *
 * Checks the token (exists, not expired, not used, user active) and the email for
 * a conflict, and hashes the new password outside any transaction. Then, in one
 * transaction:
 *   1. Mark token used, re-checking it
 *   2. If email present and not yet verified: verify + squatter cleanup
 *   3. Set the password, re-checking that the account is active
 *   4. Void the account's other invitations and its reset links still
 *      outstanding, any of which could set another password over this one
 * A re-check that fails rolls all of it back and returns 1.
 *
 * Returns: 0 on success,
 *          1 if token invalid/expired/used,
 *          2 if email conflict (another user verified same email),
 *          -1 on error,
 *          -2 if password below minimum length
 */
int user_consume_invitation_token(db_handle_t *db, const char *token,
                                    const char *new_password);

/* User identity data (used by RS provisioning lookups) */
typedef struct {
    long long user_account_pin;
    unsigned char user_id[16];
    char username[256];
    int is_active;
} user_identity_t;

/*
 * Find user by username and/or verified email
 *
 * Identity matching for RS user provisioning:
 *   - Username: exact match (case-insensitive)
 *   - Email: verified email match only
 *   - Both provided resolving to different users: ambiguous match
 *
 * Does not filter by is_active — returns all matching users.
 *
 * Returns: 0 found, 1 not found, 2 ambiguous match, -1 on error
 */
int user_find_by_identity(db_handle_t *db, const char *username,
                           const char *email,
                           user_identity_t *out_match);

/*
 * Find the pending account holding an address: one provisioned for it that
 * hasn't accepted its invitation, so has no password yet and holds the address
 * unverified. The oldest, if there are two. Doesn't filter by is_active.
 *
 * out_email_pin - Output: the pin of that address's row, for a new invitation
 *
 * Returns: 0 found, 1 none, -1 on error
 */
int user_find_pending_by_email(db_handle_t *db, const char *email,
                               user_identity_t *out_match, long long *out_email_pin);

/*
 * Create user account without password, inside the caller's transaction
 *
 * For RS provisioning — creates ACTIVE user with no password fields.
 * Optionally creates unverified primary email.
 * At least one of username or email must be provided.
 *
 * Parameters:
 *   out_email_pin  - Output: email PIN (0 if no email created)
 *
 * Returns: 0 on success, -1 on error
 */
int user_create_no_password(db_handle_t *db, const char *username,
                             const char *email,
                             long long *out_user_pin,
                             unsigned char *out_user_id,
                             long long *out_email_pin);

/*
 * Get user by UUID
 *
 * Looks up user by UUID, returns basic identity data.
 * Does not filter by is_active.
 *
 * Returns: 0 found, 1 not found, -1 on error
 */
int user_get_by_id(db_handle_t *db, const unsigned char *user_id,
                    user_identity_t *out_info);

/*
 * Set user active/inactive
 *
 * Deactivating also spends the user's authorization codes not yet exchanged,
 * closes their browser sessions, revokes their refresh and access tokens, and
 * voids their outstanding password-reset, passwordless-login, invitation and
 * email-verification links, in the same transaction, so reactivating later
 * brings none of them back. It does that on every call,
 * already inactive or not. Reactivating an inactive user sweeps the same way,
 * for anything created while the deactivation ran. Activating an active user is
 * a no-op.
 * active: 1 = active, 0 = inactive
 *
 * Returns: 0 success, 1 not found, -1 on error
 */
int user_set_active(db_handle_t *db, const unsigned char *user_id, int active);

#endif /* DB_QUERIES_USER_H */
