#ifndef DB_QUERIES_OAUTH_H
#define DB_QUERIES_OAUTH_H

#include "db/db.h"
#include "db/queries/user.h"
#include "crypto/signing_keys.h"
#include <time.h>

/*
 * OAuth2 Query Functions
 *
 * Query layer for OAuth2 flows: client validation, sessions, authorization codes,
 * tokens, and redirect URI validation.
 */

/* Client information structure for OAuth2 flows */
typedef struct {
    unsigned char id[16];           /* Client UUID */
    long long pin;                  /* Internal PIN */
    long long organization_pin;     /* Organization PIN */
    char code_name[128];            /* Client code name */
    char client_type[16];           /* "public" or "confidential" */
    char grant_type[32];            /* "authorization_code" or "client_credentials" */
    int require_mfa;                /* 1 if MFA required, 0 otherwise */
    int access_token_ttl_seconds;   /* Access token TTL */
    int issue_refresh_tokens;       /* 1 if refresh tokens issued, 0 otherwise */
    int refresh_token_ttl_seconds;  /* Refresh token TTL (-1 if NULL) */
    int maximum_session_seconds;    /* Maximum session duration (-1 if NULL) */
    int secret_rotation_seconds;    /* Key max age (-1 if NULL) */
    int is_universal;               /* 1 if universal client, 0 otherwise */
    /* The signing keys' stamps, read with it: what a request that looks up its client goes
     * on to sign, or to check, needs one (signing_key_get_stamped) */
    signing_key_stamp_t key_stamps[2];  /* by signing_key_type_t */
} oauth_client_info_t;

/*
 * Look up client by ID and retrieve configuration
 *
 * Used at /authorize endpoint to validate client_id and get client settings.
 *
 * Parameters:
 *   db          - Database handle
 *   client_id   - Client UUID (16 bytes)
 *   out_client  - Output: Client configuration
 *
 * Returns: 0 on success (client found and active), -1 if it isn't found or
 *          isn't active, -2 on error (nothing is wrong with the caller's request)
 */
int oauth_client_lookup(db_handle_t *db, const unsigned char *client_id,
                        oauth_client_info_t *out_client);

/*
 * oauth_client_lookup, with the client's document URL from the same row in out_url ("" if
 * it has none): what a URL client's token request compares its client_id with, in the one
 * query a hex client's lookup costs. out_listed (may be NULL) says whether the document
 * still lists a redirect URI: a withdrawn registration lists none, since registering takes
 * at least one. It's 0 for a client with no document.
 *
 * Returns: as oauth_client_lookup
 */
int oauth_client_lookup_with_url(db_handle_t *db, const unsigned char *client_id,
                                 oauth_client_info_t *out_client, char *out_url, size_t url_size,
                                 int *out_listed);

/*
 * Validate redirect URI is registered for client
 *
 * Performs exact string match validation: whether the client has this exact URI,
 * as registration asks. /authorize asks oauth_redirect_uri_allowed instead.
 * OAuth2 security requirement: no wildcard matching allowed.
 *
 * Parameters:
 *   db           - Database handle
 *   client_pin   - Client PIN (from oauth_client_lookup)
 *   redirect_uri - Redirect URI to validate
 *
 * Returns: 1 if valid (registered), 0 if not registered, -1 on error
 */
int oauth_redirect_uri_validate(db_handle_t *db, long long client_pin,
                                 const char *redirect_uri);

/*
 * Whether /authorize may send a code to this redirect URI: the exact match first,
 * then, for a loopback redirect URI (redirect_uri_is_loopback) only, one of the
 * client's registered with any port, or none (RFC 8252 Section 7.3). Nothing else
 * about it may differ.
 *
 * Returns: 1 if registered exactly, 2 if it reaches a port on this computer the client
 * didn't register: a loopback URI matched on another port, or an http URI to this computer
 * in any spelling (redirect_uri_portless_on_this_computer) registered without a port, which
 * a browser sends to port 80 (any program on the computer could be listening, so a public
 * client's user is asked), 0 if not allowed, -1 on error
 */
int oauth_redirect_uri_allowed(db_handle_t *db, long long client_pin,
                               const char *redirect_uri);

/*
 * A client's display name, for the page that asks the user about a sign-in.
 *
 * Returns: 0 found, 1 no such client, -1 on error
 */
int oauth_client_display_name(db_handle_t *db, long long client_pin,
                              char *out, size_t out_size);

/*
 * Check if a user account is linked to a client (client_user membership)
 *
 * Enforces per-client access control at /authorize: a user must have an
 * explicit client_user row before a code is issued. Callers should short-circuit
 * on client.is_universal before invoking this check.
 *
 * Parameters:
 *   db               - Database handle
 *   client_pin       - Client PIN
 *   user_account_pin - User account PIN
 *
 * Returns: 1 if linked, 0 if not linked, -1 on error
 */
int oauth_client_user_check(db_handle_t *db, long long client_pin,
                             long long user_account_pin);

/*
 * Create authenticated browser session
 *
 * Creates session after successful user authentication.
 * Session token should be pre-generated random value (used as cookie value).
 *
 * Parameters:
 *   db                - Database handle
 *   user_account_pin  - User PIN (REQUIRED - only called after successful auth)
 *   user_account_id   - User UUID (for logging purposes)
 *   session_token     - Pre-generated session token (random, base64url)
 *   authentication_method - Authentication method used (e.g., "password", "passwordless")
 *   source_ip         - Client IP address (optional, can be NULL)
 *   user_agent        - Browser user agent (optional, can be NULL)
 *   ttl_seconds       - Session lifetime in seconds
 *   out_id            - Output: 16-byte session UUID
 *
 * Returns: 0 on success, -1 on error
 */
int oauth_session_create(db_handle_t *db, long long user_account_pin,
                         const unsigned char *user_account_id,
                         const char *session_token,
                         const char *authentication_method,
                         const char *source_ip, const char *user_agent,
                         int ttl_seconds,
                         unsigned char *out_id);

/* Session information structure */
typedef struct {
    unsigned char id[16];           /* Session UUID */
    long long user_account_pin;     /* User PIN (for internal DB operations) */
    unsigned char user_account_id[16]; /* User account UUID (for external JWTs) */
    int authentication_complete;    /* 1 if auth complete, 0 otherwise */
    int mfa_completed;              /* 1 if MFA done, 0 otherwise */
    int user_requires_mfa;          /* 1 if user opted in to enforce MFA (preference flag) */
    int user_has_mfa;               /* 1 if user has at least one confirmed MFA method */
    time_t started_at;              /* Session creation time (Unix epoch) */
} oauth_session_info_t;

/* Which MFA a session-authenticated endpoint asks for is the handlers' policy:
 * see session_mfa_policy_t in handlers.h. */

/*
 * Look up browser session by session token
 *
 * Used to validate session cookie and retrieve session state.
 * Only returns active, non-expired sessions.
 *
 * Parameters:
 *   db            - Database handle
 *   session_token - Session token from cookie
 *   out_session   - Output: Session information
 *
 * Returns: 0 on success (found active session), 1 if there's none, -1 on error
 */
int oauth_session_get_by_token(db_handle_t *db, const char *session_token,
                                oauth_session_info_t *out_session);

/*
 * Close browser session (logout)
 *
 * Marks session as closed, preventing further use.
 * Used for explicit logout operations.
 *
 * Parameters:
 *   db            - Database handle
 *   session_token - Session token from cookie
 *
 * Returns: 0 on success (session closed), 1 if no open session has this token
 *          (closed already, or unknown), -1 on error
 */
int oauth_session_close(db_handle_t *db, const char *session_token);

/*
 * Mark session MFA as completed
 *
 * Sets mfa_completed = TRUE after successful MFA verification.
 *
 * Parameters:
 *   db         - Database handle
 *   session_id - The session's id, as oauth_session_get_by_token returned it
 *
 * Returns: 0 on success, and also when there's nothing to mark (the session closed, or has
 *          completed MFA, since it was read), -1 on error
 */
int oauth_session_set_mfa_completed(db_handle_t *db, const unsigned char *session_id);

/*
 * Create authorization code
 *
 * Generates short-lived code for OAuth2 authorization code flow.
 * Code expires quickly (typically 60-90 seconds).
 * Note: redirect_uri and scopes validated at /authorize and /token, not stored in DB.
 *
 * Parameters:
 *   db                    - Database handle
 *   client_pin            - Client PIN
 *   client_id             - Client UUID (for logging)
 *   user_account_pin      - User PIN
 *   user_account_id       - User UUID (for logging)
 *   code                  - Pre-generated authorization code (random, base64url)
 *   code_challenge        - PKCE code challenge (oauth_authorize requires one of every client)
 *   code_challenge_method - PKCE method: "S256"
 *   ttl_seconds           - Code lifetime
 *   out_id                - Output: 16-byte authorization code UUID
 *
 * Returns: 0 on success, -1 on error
 */
int oauth_auth_code_create(db_handle_t *db, long long client_pin,
                            const unsigned char *client_id,
                            long long user_account_pin,
                            const unsigned char *user_account_id,
                            const char *code,
                            const char *code_challenge,
                            const char *code_challenge_method,
                            int ttl_seconds,
                            unsigned char *out_id);

/* Authorization code data structure */
typedef struct {
    unsigned char id[16];           /* Authorization code UUID */
    long long client_pin;           /* Client PIN */
    long long user_account_pin;     /* User PIN */
    /* Note: redirect_uri, scope, and PKCE fields are in JWT and validated there */
} oauth_auth_code_data_t;

/*
 * Consume authorization code (atomic single-use)
 *
 * Atomically retrieves code data and marks as exchanged.
 * Critical for security: prevents authorization code replay attacks.
 * Executes a single statement (UPDATE) without its own transaction.
 * Caller must provide BEGIN_WRITE / COMMIT to also cover token creation.
 *
 * Parameters:
 *   db           - Database handle
 *   code         - Authorization code from client
 *   out_data     - Output: Authorization code data
 *
 * Returns: 0 on success (code valid and consumed),
 *          1 if already exchanged (replay attack detected),
 *          2 if not found or expired,
 *          -1 on error
 */
int oauth_auth_code_consume(db_handle_t *db, const char *code,
                             oauth_auth_code_data_t *out_data);

/*
 * Create access token
 *
 * Creates access token for any grant type.
 * Handles authorization_code, refresh_token, and client_credentials flows.
 *
 * Parameters:
 *   db                   - Database handle
 *   resource_server_pin  - Resource server PIN (audience)
 *   client_pin           - Client PIN
 *   user_account_pin     - User PIN (0 for client_credentials grant, will bind NULL)
 *   authorization_code_id - Auth code UUID (NULL for refresh/client_credentials)
 *   refresh_token_id     - Refresh token UUID (NULL for auth_code/client_credentials)
 *   token                - Pre-generated token string (JWT or random)
 *   scopes               - Space-separated scopes (optional, can be NULL)
 *   ttl_seconds          - Token lifetime (from client.access_token_ttl_seconds)
 *   out_id               - Output: 16-byte access token UUID
 *
 * Returns: 0 on success, -1 on error
 */
int oauth_token_create_access(db_handle_t *db, long long resource_server_pin,
                               long long client_pin, long long user_account_pin,
                               const unsigned char *authorization_code_id,
                               const unsigned char *refresh_token_id,
                               const char *token, const char *scopes,
                               int ttl_seconds,
                               unsigned char *out_id);

/*
 * Create refresh token
 *
 * Creates refresh token for authorization_code grant (initial creation).
 * For rotation (creating new from old), use oauth_token_rotate_refresh() instead.
 *
 * Parameters:
 *   db                   - Database handle
 *   client_pin           - Client PIN
 *   user_account_pin     - User PIN
 *   authorization_code_id - Auth code UUID (links to original authorization)
 *   token                - Pre-generated refresh token (random, base64url)
 *   scopes               - Space-separated scopes (optional, can be NULL)
 *   ttl_seconds          - Token lifetime (from client.refresh_token_ttl_seconds, -1 if NULL/infinite)
 *   out_id               - Output: 16-byte refresh token UUID
 *
 * Returns: 0 on success, -1 on error
 */
int oauth_token_create_refresh(db_handle_t *db, long long client_pin,
                                long long user_account_pin,
                                const unsigned char *authorization_code_id,
                                const char *token, const char *scopes,
                                int ttl_seconds,
                                unsigned char *out_id);

/* Refresh token data structure */
typedef struct {
    unsigned char id[16];                    /* Refresh token UUID */
    unsigned char origin_id[16];             /* Origin token UUID (first in chain, or self if gen 1) */
    long long client_pin;                    /* Client PIN */
    long long user_account_pin;              /* User PIN */
    unsigned char authorization_code_id[16]; /* Original auth code UUID */
    int generation;                          /* Generation number */
    char scopes[256];                        /* Scopes (empty string if NULL) */
} oauth_refresh_token_data_t;

/*
 * Rotate refresh token (atomic consume + create)
 *
 * Atomically consumes old refresh token and creates new one.
 * Critical for security: prevents refresh token replay attacks.
 * Executes two statements (UPDATE + INSERT) without its own transaction.
 * Caller must provide BEGIN_WRITE / COMMIT to also cover access token creation.
 *
 * Parameters:
 *   db           - Database handle
 *   old_token    - Old refresh token from client
 *   new_token    - Pre-generated new refresh token
 *   ttl_seconds  - Token lifetime (-1 for infinite)
 *   out_data     - Output: Old token data (for creating access token)
 *   out_new_id   - Output: New refresh token UUID
 *
 * Returns: 0 on success (rotated),
 *          1 if already exchanged (a replay; out_data holds only its chain's
 *            origin_id and its client_pin, for the caller to check the client),
 *          2 if not found, expired or revoked,
 *          -1 on error
 */
int oauth_token_rotate_refresh(db_handle_t *db, const char *old_token,
                                const char *new_token, int ttl_seconds,
                                oauth_refresh_token_data_t *out_data,
                                unsigned char *out_new_id);

/*
 * Authenticate confidential client with secret
 *
 * Validates client_id, client_key_id, and client_secret for confidential clients.
 * Used in client_credentials grant and confidential client authentication.
 *
 * Requires explicit client_key_id to:
 * - Support key rotation (client may have multiple active keys)
 * - Avoid timing attacks from trying multiple keys
 * - Be explicit about which key is being used
 *
 * Parameters:
 *   db            - Database handle
 *   client_id     - Client UUID (16 bytes)
 *   client_key_id - Client key UUID (16 bytes, identifies which key)
 *   secret        - Client secret (plaintext, will be verified against hash)
 *   out_client    - Output: The client, if authentication successful, as
 *                   oauth_client_lookup reads it (NULL if the caller has it)
 *   out_key_pin   - Output: Client key PIN (for usage logging)
 *
 * Returns: 1 if authenticated, 0 if invalid credentials, -1 on error
 */
int oauth_client_authenticate(db_handle_t *db,
                               const unsigned char *client_id,
                               const unsigned char *client_key_id,
                               const char *secret,
                               oauth_client_info_t *out_client,
                               long long *out_key_pin);

/*
 * Resolve resource server for token issuance
 *
 * Implements RFC 8707 Resource Indicators with fallback logic:
 * 1. If resource_address provided: look up by address and validate client linkage
 * 2. If resource_address NULL: return single linked resource server if exactly 1 exists
 *
 * Validates is_active on both client and resource_server (required for token operations).
 *
 * Parameters:
 *   db                      - Database handle
 *   client_pin              - Client PIN
 *   resource_address        - Resource server address (optional, can be NULL)
 *   out_resource_server_pin - Output: Resource server PIN
 *   out_resource_server_id  - Output: Resource server UUID (16 bytes)
 *
 * Returns: 0 on success (resource resolved),
 *          1 if none fits (not found, not linked, inactive, or ambiguous),
 *          -1 on error
 */
int oauth_resolve_resource_server(db_handle_t *db, long long client_pin,
                                    const char *resource_address,
                                    long long *out_resource_server_pin,
                                    unsigned char *out_resource_server_id);

/* Who a grant's tokens are for */
typedef struct {
    int user_active;                       /* the user account is there and active, with its ID: */
    unsigned char user_account_id[16];
    int user_linked;                       /* linked to the client, universal or not */
    int resource_server_found;             /* oauth_resolve_resource_server's 0, with: */
    long long resource_server_pin;
    unsigned char resource_server_id[16];
} oauth_grant_parties_t;

/*
 * What a code exchange or a refresh must know of its user and its resource server before
 * it issues a token, in one query: three would each be a round trip on PostgreSQL. Each
 * part is told apart, since the caller answers each with an error of its own.
 *
 * Returns: 0, or -1 on error
 */
int oauth_grant_parties(db_handle_t *db, long long client_pin, long long user_account_pin,
                        const char *resource_address, oauth_grant_parties_t *out);

/*
 * Authenticate resource server with secret
 *
 * Validates resource_server_id, resource_server_key_id, and secret for resource servers.
 * Used in token introspection endpoint to authenticate the caller.
 *
 * Requires explicit resource_server_key_id to:
 * - Support key rotation (resource server may have multiple active keys)
 * - Avoid timing attacks from trying multiple keys
 * - Be explicit about which key is being used
 *
 * Parameters:
 *   db                      - Database handle
 *   resource_server_id      - Resource server UUID (16 bytes)
 *   resource_server_key_id  - Resource server key UUID (16 bytes, identifies which key)
 *   secret                  - Resource server secret (plaintext, will be verified against hash)
 *   out_pin                 - Output: Resource server PIN if authentication successful
 *   out_key_pin             - Output: Resource server key PIN (for usage logging)
 *
 * Returns: 1 if authenticated, 0 if invalid credentials, -1 on error
 */
int oauth_resource_server_authenticate(db_handle_t *db,
                                        const unsigned char *resource_server_id,
                                        const unsigned char *resource_server_key_id,
                                        const char *secret,
                                        long long *out_pin,
                                        long long *out_key_pin);

/*
 * Introspect a token (RFC 7662 Token Introspection)
 *
 * Returns token metadata for resource servers to validate tokens.
 * Used by POST /introspect endpoint.
 *
 * Security considerations:
 * - Only resource servers can introspect (must authenticate with resource_server_key)
 * - Returns active=false for invalid/revoked/expired tokens
 * - Returns token details only if active=true
 *
 * Response structure (matches RFC 7662):
 *   active: boolean (required) - true if token is active
 *   If active=true, also includes:
 *     - scope: space-separated scopes
 *     - client_id: client UUID
 *     - token_type: "Bearer"
 *     - exp: expiration timestamp (Unix epoch)
 *     - iat: issued-at timestamp (Unix epoch)
 *     - sub: user account UUID (NULL for client_credentials tokens)
 *     - aud: resource server UUID
 *
 * Parameters:
 *   db                     - Database handle
 *   token                  - Token string to introspect
 *   token_type_hint        - Optional hint: "access_token" or "refresh_token" (can be NULL)
 *   resource_server_pin    - Authenticated resource server PIN (must be target of token)
 *   out_active             - Output: 1 if token is active, 0 otherwise
 *   out_scope              - Output: scopes (caller must free, NULL if not active)
 *   out_client_id           - Output: client UUID (zeroed if not active)
 *   out_user_id             - Output: user UUID (zeroed if not active or no user context)
 *   out_resource_server_id  - Output: resource server UUID (zeroed if not active)
 *   out_expires_at         - Output: expiration timestamp (0 if not active)
 *   out_issued_at          - Output: issued timestamp (0 if not active)
 *
 * Returns: 0 when the token's state is known (out_active says which), -1 on
 *          error (a failed query, or a malformed id in the token's row), which
 *          says nothing about the token
 */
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
                           long long *out_issued_at);

/*
 * Whose access token this is, if it's live
 *
 * Access tokens are self-contained ES256 JWTs, so signature and expiry can be
 * verified offline. Two things cannot be: revocation, and whether what the token
 * stands on still holds (its client, user, resource server and the client's
 * organization still active, the client still linked to the resource server,
 * the user still linked to the client) -- both live in the database. Endpoints
 * that accept a Bearer token (e.g. GET /userinfo) must consult this to honor
 * POST /revoke, replay-chain revocation, deactivation and unlinking; otherwise
 * such a token keeps working until exp.
 *
 * Applies the same liveness predicate as oauth_introspect_token(), but takes no
 * resource_server_pin -- it answers only "is this token still valid at all", not
 * "is it valid for a given audience". The user comes with the same query.
 *
 * Parameters:
 *   db    - Database handle
 *   token - Access token string (hashed internally for lookup)
 *   out   - Output: the user, all zero for a client's own token, which has none
 *           (NULL to ask only whether the token is live)
 *
 * Returns: 1 if live, 0 if revoked/expired/unknown/deactivated, -1 on error
 */
int oauth_access_token_user(db_handle_t *db, const char *token, user_userinfo_t *out);

/*
 * Revoke a single token (RFC 7009 Token Revocation)
 *
 * Revokes an access or refresh token owned by the authenticated client/resource server.
 * Used by POST /revoke endpoint.
 *
 * Security considerations:
 * - Validates token belongs to authenticated client_pin
 * - Returns success even if token doesn't exist (prevents enumeration)
 * - Idempotent (revoking already-revoked token succeeds)
 * - Revoking a REFRESH token revokes its whole grant: every refresh token of its
 *   rotation chain, and every access token issued under it, the code exchange's
 *   and each rotation's (RFC 7009 Section 2.1). Without that cascade a logout is
 *   theatre: the refresh token dies while an access token lifted out of storage
 *   keeps working until it expires. Revoking an ACCESS token revokes only that token.
 * - The same tokens oauth_revoke_token_chain() revokes on a replay, which is
 *   logged as an attack; this is an ordinary logout.
 *
 * Parameters:
 *   db              - Database handle
 *   token           - Token string to revoke (access or refresh token)
 *   token_type_hint - Optional hint: "access_token" or "refresh_token" (can be NULL)
 *   client_pin      - Authenticated client PIN (must own the token)
 *
 * Returns: 0 on success (token revoked or not found), -1 on error
 *
 * Note: Per RFC 7009, this endpoint returns 200 OK even if token is invalid/unknown
 *       to prevent information disclosure to unauthorized parties.
 */
int oauth_revoke_token(db_handle_t *db,
                       const char *token,
                       const char *token_type_hint,
                       long long client_pin);

/*
 * Revoke every grant a user holds for a client, as when the user disconnects an app, in
 * one transaction: the user's unexchanged codes for it are spent, each grant's refresh
 * tokens and the access tokens issued from them are revoked (revoke_grant), and so is a
 * live access token no refresh token reached, a grant of its own.
 *
 * Returns: how many grants were revoked (0 if the user held none), or -1 on error
 */
int oauth_revoke_user_client_grants(db_handle_t *db, long long user_account_pin,
                                    long long client_pin);

/*
 * Cut every credential any user holds for a client, or is about to, inside the caller's
 * transaction, as when the operator withdraws an agent's registration:
 * - its unexchanged codes are spent, so a later exchange is refused as a replay;
 * - every grant is revoked: each grant's refresh tokens and the access tokens issued from
 *   them (revoke_grant), and any live access token from a sign-in that issued no refresh
 *   token.
 *
 * Returns: 0, with out_grants and out_codes set to how many grants were revoked and codes
 * spent, or -1 on error (the caller rolls back)
 */
int oauth_revoke_client_credentials_in(db_handle_t *db, long long client_pin,
                                       int *out_grants, int *out_codes);

/*
 * Revoke entire token chain from replay attack detection
 *
 * When a replay attack is detected (authorization code or refresh token reuse),
 * revoke all descendant tokens in the chain to prevent further use of compromised tokens.
 *
 * For authorization code replay:
 *   - Pass the authorization_code_id as origin_id
 *   - Revokes the access token the code's exchange issued, even when its client
 *     issues no refresh tokens
 *   - Revokes all refresh tokens derived from that code
 *   - Revokes all access tokens linked to those refresh tokens
 *
 * For refresh token replay:
 *   - Pass the origin_refresh_token_id as origin_id
 *   - Revokes all refresh tokens in the rotation chain
 *   - Revokes all access tokens linked to those refresh tokens, and the one the
 *     code exchange issued
 *
 * Implementation:
 *   - Sets is_revoked = 1, revoked_at = current_timestamp on all affected tokens
 *   - Uses transaction for atomicity
 *   - Does NOT revoke ancestor tokens (only descendants)
 *
 * Parameters:
 *   db                    - Database handle
 *   origin_id             - Origin UUID (authorization_code_id or origin_refresh_token_id)
 *   is_authorization_code - 1 if origin_id is authorization_code_id, 0 if origin_refresh_token_id
 *   out_refresh_revoked   - Output: Count of refresh tokens revoked (optional, can be NULL)
 *   out_access_revoked    - Output: Count of access tokens revoked (optional, can be NULL)
 *
 * Returns: 0 on success, -1 on error
 */
int oauth_revoke_token_chain(db_handle_t *db,
                              const unsigned char *origin_id,
                              int is_authorization_code,
                              int *out_refresh_revoked,
                              int *out_access_revoked);

/* ============================================================================
 * Key Usage Logging (fire-and-forget)
 * ========================================================================== */

typedef enum {
    KEY_USAGE_CLIENT,
    KEY_USAGE_RESOURCE_SERVER,
    KEY_USAGE_ORGANIZATION
} key_usage_type_t;

/*
 * Log a key authentication event to the appropriate usage table.
 * Fire-and-forget: logs warning on failure, never propagates errors. Not inside a
 * transaction: on PostgreSQL its commit doesn't wait for the disk (see there).
 * User-agent is truncated to 512 chars.
 */
void log_key_usage(db_handle_t *db, key_usage_type_t type, long long key_pin,
                   const char *operation, const char *source_ip,
                   const char *user_agent);

#endif /* DB_QUERIES_OAUTH_H */
