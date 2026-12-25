#ifndef HANDLERS_OAUTH_H
#define HANDLERS_OAUTH_H

#include "db/db.h"
#include "db/queries/oauth.h"
#include "crypto/signing_keys.h"

/*
 * OAuth2 Handler Functions
 *
 * Business logic layer for OAuth2 token endpoint operations.
 * These handlers coordinate authorization code exchange, token refresh,
 * and client credentials flow.
 *
 * All handlers:
 * - Perform validation
 * - Coordinate multiple query operations within transactions
 * - Return 0 on success, specific error codes on failure
 *
 * Note: HTTP layer (JSON parsing, response formatting) is separate.
 */

/* Token response structure */
typedef struct {
    char *access_token;      /* Access token (JWT or opaque) - caller must free */
    char *refresh_token;     /* Refresh token (optional) - caller must free */
    int expires_in;          /* Access token TTL in seconds */
    const char *token_type;  /* "Bearer" (string literal, not heap-allocated) */
    char *scope;             /* Space-separated scopes (optional) - caller must free */
} oauth_token_response_t;

/*
 * Free token response structure
 *
 * Frees all allocated strings in response.
 */
void oauth_token_response_free(oauth_token_response_t *resp);

/* Authorization response structure */
typedef struct {
    char *code;  /* Authorization code (stateless JWT) - caller must free */
    char *state; /* State parameter (CSRF protection) - caller must free */
    long long user_account_pin;  /* Set on rc=-3 (MFA required) for method lookup, and on
                                    rc=-8, whose page names the account */
    char client_name[1024];      /* Set on rc=-8 for a client named by its ID: its
                                    display name, for the consent page */
} oauth_authorize_response_t;

/*
 * Free authorization response structure
 *
 * Frees all allocated strings in response.
 */
void oauth_authorize_response_free(oauth_authorize_response_t *resp);

/*
 * Process authorization request
 *
 * Validates client, redirect_uri, and session.
 * Generates stateless JWT authorization code and creates DB record.
 *
 * Parameters:
 *   db              - Database handle
 *   client_id       - Client UUID (16 bytes)
 *   redirect_uri    - Redirect URI (must be registered for client)
 *   scope           - Requested scopes (optional, space-separated)
 *   code_challenge  - PKCE code challenge (required, for a confidential client too)
 *   code_challenge_method - PKCE method: "S256", the only one taken
 *   state           - State parameter from client (CSRF protection, optional)
 *   refused         - What the caller found wrong with the request, NULL if nothing: the
 *                     answer is then -1, where it would otherwise go on to PKCE
 *   session_token   - Browser session token from cookie
 *   document_pin    - For a client named by its document's URL, the document (its
 *                     redirect URIs are the document's); 0 for a client named by its ID
 *   consent         - The user's answer on the consent page, for a request that asks
 *                     one: 1 allowed, -1 declined, 0 not asked yet. A document client's
 *                     request asks, and so does a public client's whose loopback
 *                     redirect URI matched only on another port. Ignored for any other.
 *   auth_key        - The auth request key, when the caller fetched it already to check
 *                     a consent (the caller frees it); NULL to fetch it here
 *   out_response    - Output: Authorization response (caller must free)
 *
 * Returns: 0 on success,
 *          -1 if the request is invalid (refused, or its PKCE parameters),
 *          -2 if session not authenticated (need login),
 *          -3 if MFA required but not completed,
 *          -4 if client not found or redirect_uri not registered (do NOT redirect),
 *          -5 if user is not linked to this client (access denied),
 *          -6 if the server failed before redirect_uri was trusted (do NOT redirect),
 *          -7 if the server failed after it was,
 *          -8 if the user's consent is still to be asked (out_response->client_name
 *             names a client named by its ID),
 *          -9 if the user declined it,
 *          -10 if the client's grant type isn't authorization_code
 */
int oauth_authorize(db_handle_t *db,
                    const unsigned char *client_id,
                    const char *redirect_uri,
                    const char *scope,
                    const char *code_challenge,
                    const char *code_challenge_method,
                    const char *state,
                    const char *refused,
                    const char *session_token,
                    long long document_pin,
                    int consent,
                    const signing_key_t *auth_key,
                    oauth_authorize_response_t *out_response);

/*
 * Exchange authorization code for tokens
 *
 * Validates authorization code, PKCE verifier, and redirect URI.
 * Atomically consumes code and issues access token + optional refresh token.
 * All operations within a transaction.
 *
 * Parameters:
 *   db             - Database handle
 *   client_row     - The client, as the caller's authentication looked it up
 *                    (oauth_client_lookup): active, in an active organization
 *   code           - Authorization code from client
 *   redirect_uri   - Redirect URI (must match code's redirect_uri)
 *   code_verifier  - PKCE code verifier, required for every client: 43 to 128 unreserved
 *                    characters (RFC 7636)
 *   resource       - Resource server address (RFC 8707, optional - NULL uses client's single linked resource if unambiguous)
 *   out_response   - Output: Token response (caller must free with oauth_token_response_free)
 *
 * Returns: 0 on success,
 *          1 if code already exchanged (replay attack - should revoke tokens),
 *          -1 if the grant is refused (the code, client, verifier or user won't do),
 *          -2 if the server failed, so nothing is known to be wrong with the code,
 *          -3 if the resource won't do, -5 if the client may not use this grant type:
 *          the code still holds
 */
int oauth_exchange_authorization_code(db_handle_t *db,
                                       const oauth_client_info_t *client_row,
                                       const char *code,
                                       const char *redirect_uri,
                                       const char *code_verifier,
                                       const char *resource,
                                       oauth_token_response_t *out_response);

/*
 * Refresh access token
 *
 * Validates refresh token and rotates it (consumes old, issues new).
 * Issues new access token.
 * All operations within a transaction.
 *
 * Parameters:
 *   db             - Database handle
 *   client_row     - The client, as the caller's authentication looked it up
 *                    (oauth_client_lookup): active, in an active organization
 *   refresh_token  - Refresh token from client
 *   scope          - Requested scope (optional, must be subset of original)
 *   resource       - Resource server address (RFC 8707, optional - NULL uses client's single linked resource if unambiguous)
 *   out_response   - Output: Token response (caller must free with oauth_token_response_free)
 *
 * Returns: 0 on success,
 *          1 if refresh token already exchanged (replay attack - should revoke chain),
 *          -1 if the grant is refused (the token, client or user won't do),
 *          -2 if the server failed, so nothing is known to be wrong with the token,
 *          -3 if the resource won't do, -4 if the scope is beyond the grant: the token
 *          still holds
 */
int oauth_refresh_access_token(db_handle_t *db,
                                const oauth_client_info_t *client_row,
                                const char *refresh_token,
                                const char *scope,
                                const char *resource,
                                oauth_token_response_t *out_response);

/*
 * Issue access token for client credentials grant
 *
 * Machine-to-machine authentication (RFC 6749 Section 4.4).
 * No user context - client authenticates with client_id + client_secret.
 *
 * Parameters:
 *   db              - Database handle
 *   client_id       - Client UUID (16 bytes)
 *   client_key_id   - Client key UUID (16 bytes, identifies which key)
 *   client_secret   - Client secret (plaintext)
 *   scope           - Requested scopes (optional)
 *   resource        - Resource server address (RFC 8707, optional)
 *   source_ip       - Client IP address (optional, for audit logging)
 *   user_agent      - Client user agent (optional, for audit logging)
 *   out_response    - Output: Token response (caller must free)
 *
 * Returns: 0 on success, -1 if the client's authentication is refused,
 *          -2 if the server failed, so nothing is known to be wrong with the
 *          credentials, -3 if the resource won't do, -5 if the client may not
 *          use this grant type
 */
int oauth_client_credentials(db_handle_t *db,
                              const unsigned char *client_id,
                              const unsigned char *client_key_id,
                              const char *client_secret,
                              const char *scope,
                              const char *resource,
                              const char *source_ip,
                              const char *user_agent,
                              oauth_token_response_t *out_response);

/*
 * Authenticate resource server
 *
 * Validates resource server credentials. Caller is responsible for logging
 * usage via log_key_usage() after successful authentication.
 *
 * Parameters:
 *   db                      - Database handle
 *   resource_server_id      - Resource server UUID (16 bytes)
 *   resource_server_key_id  - Resource server key UUID (16 bytes)
 *   secret                  - Resource server secret (plaintext)
 *   out_pin                 - Output: Resource server PIN if authentication succeeds
 *   out_key_pin             - Output: Resource server key PIN (for usage logging)
 *
 * Returns: 1 on success (authenticated), 0 on auth failure, -1 on error
 */
int oauth_handler_resource_server_authenticate(db_handle_t *db,
                                                const unsigned char *resource_server_id,
                                                const unsigned char *resource_server_key_id,
                                                const char *secret,
                                                long long *out_pin,
                                                long long *out_key_pin);

/*
 * Revoke token
 *
 * Revokes an access or refresh token (RFC 7009).
 * Per RFC 7009, succeeds even if token is invalid or already revoked.
 *
 * Parameters:
 *   db              - Database handle
 *   token           - Token to revoke
 *   token_type_hint - Hint: "access_token" or "refresh_token" (optional)
 *   client_pin      - Authenticated client PIN
 *
 * Returns: 0 on success, -1 on error
 */
int oauth_handler_revoke_token(db_handle_t *db,
                                const char *token,
                                const char *token_type_hint,
                                long long client_pin);

/*
 * Introspect token
 *
 * Returns token metadata (RFC 7662).
 *
 * Parameters:
 *   db                        - Database handle
 *   token                     - Token to introspect
 *   token_type_hint           - Hint: "access_token" or "refresh_token" (optional)
 *   resource_server_pin       - Authenticated resource server PIN
 *   out_active                - Output: 1 if valid and active, 0 otherwise
 *   out_scope                 - Output: Space-separated scopes (caller must free, may be NULL)
 *   out_client_id             - Output: Client UUID (16 bytes, zeroed if not active)
 *   out_user_id               - Output: User UUID (16 bytes, zeroed for client_credentials)
 *   out_resource_server_id    - Output: Resource server UUID (16 bytes, zeroed if not active)
 *   out_expires_at            - Output: Expiration timestamp (may be NULL)
 *   out_issued_at             - Output: Issuance timestamp (may be NULL)
 *
 * Returns: 0 on success, -1 on error
 */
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
                                    long long *out_issued_at);

#endif /* HANDLERS_OAUTH_H */
