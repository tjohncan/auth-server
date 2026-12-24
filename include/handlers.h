#ifndef HANDLERS_H
#define HANDLERS_H

#include "server/http.h"
#include "server/router.h"
#include "util/config.h"
#include "util/json.h"
#include "db/queries/oauth.h"

/* Global configuration (set once in main.c, read-only thereafter) */
extern const config_t *g_config;

/* Name of the browser-session cookie, set at login and read by every
 * session-authenticated handler.
 *
 * The __Host- prefix makes browsers refuse the cookie unless it is Secure, has
 * Path=/ and no Domain, and comes from this host. Without it, a page on a sibling
 * subdomain could set its own "session" cookie for the parent domain, with a
 * longer path so it is sent first, and /authorize would sign the visitor in as
 * the attacker. Every Set-Cookie below already meets the prefix's rules. */
#define SESSION_COOKIE_NAME "__Host-session"

/* ============================================================================
 * Session Authentication
 * ============================================================================ */

/*
 * What a session must have proved, beyond signing in, for an endpoint to let it
 * through. Every session-authenticated endpoint names one, so none can leave
 * the MFA question unasked. The two MFA rules differ on purpose; unifying them
 * either way changes behavior.
 *
 * SESSION_MFA_IF_ENROLLED, for managing factors (TOTP setup and confirm, method
 *   deletion, recovery-code regeneration, the require toggle): a user who has a
 *   factor proves it first. Keyed on enrollment, not on the require_mfa
 *   preference, because several of these end in a factor the session can then
 *   present (fresh recovery codes, a newly enrolled authenticator): gated on the
 *   preference, a password-only session could satisfy a client's require_mfa
 *   for any user who has enrolled but not opted in. require_mfa implies has_mfa
 *   (schema CHECK), so this covers both. A user with no factor yet isn't gated:
 *   first enrollment is open to whoever holds the password, by necessity (see
 *   "Deliberate Tradeoffs" in README.md).
 *
 * SESSION_MFA_IF_REQUIRED, for the user's own /api/user endpoints and the cookie
 *   leg of /api/admin: the factor once the user has turned require on. MFA is
 *   optional until the user, or a client at /authorize, requires it, and
 *   enrolling must not lock a user out of their own profile. For an admin with
 *   require on, /login asks for the factor before the console loads, and a
 *   session that skipped that step gets 403 "MFA verification required" from the
 *   admin API as from /api/user, which the console turns into the MFA step. The
 *   management UI client's own require_mfa stays off: the console is where a
 *   first factor gets enrolled, and a client that requires MFA turns away users
 *   who have none. Set on that client anyway, it is enforced by /authorize when
 *   the console signs in, not by the admin API, which never learns the client.
 *
 * SESSION_MFA_NONE, for the MFA step itself (verify, recover) and for listing
 *   one's own methods.
 *
 * /authorize applies the client's rule on top, in oauth_authorize.
 */
typedef enum {
    SESSION_MFA_NONE,
    SESSION_MFA_IF_ENROLLED,
    SESSION_MFA_IF_REQUIRED
} session_mfa_policy_t;

/*
 * Authenticate a request by its session cookie, under an MFA policy
 *
 * Returns: 0 with *out_session filled, 1 if there is no session cookie, 2 if it
 *          names no live session, 3 if the session owes the factor the policy
 *          asks for, 4 if the check itself failed, which says nothing about the
 *          cookie
 */
int session_authenticate(const HttpRequest *req, db_handle_t *db,
                         session_mfa_policy_t policy, oauth_session_info_t *out_session);

/*
 * session_authenticate, answered: NULL with *out_session filled, or the error
 * response, 401 without a live session, 403 "MFA verification required" when it
 * owes a factor, and 500 when the check itself failed
 */
HttpResponse *session_require(const HttpRequest *req, db_handle_t *db,
                              session_mfa_policy_t policy, oauth_session_info_t *out_session);

/*
 * Handler function declarations
 *
 * All handlers follow the RouteHandler signature:
 *   HttpResponse *handler(const HttpRequest *req)
 */

/* ============================================================================
 * Content-Type Constants
 * ============================================================================ */

#define CONTENT_TYPE_JSON "application/json; charset=utf-8"
#define CONTENT_TYPE_HTML "text/html; charset=utf-8"

/* ============================================================================
 * Common Response Helpers
 * ============================================================================ */

/*
 * Validate Content-Type header on request
 *
 * Checks that the request Content-Type starts with the expected type.
 * Use at the top of POST/PUT handlers to reject mistyped requests.
 *
 * Parameters:
 *   req      - HTTP request to check
 *   expected - Expected Content-Type prefix (e.g., "application/json")
 *
 * Returns: NULL if Content-Type matches, or 415 error response if not
 */
HttpResponse *require_content_type(const HttpRequest *req, const char *expected);

/* Create 200 OK response with JSON body.
 * All endpoints (including resource creation) use 200 for uniform client handling. */
HttpResponse *response_json_ok(const char *json);

/* Create error response with JSON error format: {"error":"message"} */
HttpResponse *response_json_error(int status_code, const char *message);

/*
 * The fields of an admin or /api/rs request body. read_int_field and
 * read_bool_field return 1 if the field is read into *out, and 0 if it's left
 * out, as json_get_int and json_get_bool count that; read_text_field returns the
 * text (the caller frees it), or NULL if it's left out. A value of another kind
 * ("3600" in quotes, 1.5, 1 for true, 12345 for a name) is neither guessed at nor
 * taken as left out: *bad gets a 400 naming the first such field, which the
 * caller answers before anything else it checks.
 */
int read_int_field(const char *body, const char *field, int *out, HttpResponse **bad);
int read_bool_field(const char *body, const char *field, int *out, HttpResponse **bad);
char *read_text_field(const char *body, const char *field, HttpResponse **bad);

/* Create 405 Method Not Allowed with Allow header (RFC 7231 Section 6.5.5) */
HttpResponse *response_method_not_allowed(const char *allowed);

/*
 * Create OAuth2 error response per RFC 6749 Section 5.2
 *
 * Format: {"error":"<code>","error_description":"<description>"}
 *
 * Used by /token, /revoke, /introspect endpoints where the spec mandates
 * machine-readable error codes (e.g., "invalid_grant", "invalid_request").
 */
HttpResponse *response_oauth_error(int status_code, const char *error_code,
                                    const char *description);

/*
 * Parse query string parameter
 *
 * Extracts value for given key from URL query string.
 *
 * Parameters:
 *   query_string - Query string (e.g., "key1=value1&key2=value2")
 *   key          - Parameter key to find
 *
 * Returns: Dynamically allocated value (caller must free), or NULL if not found
 */
char *http_query_get_param(const char *query_string, const char *key);

/*
 * Parse integer query parameter with bounds checking
 *
 * Extracts and parses integer from query string with default and bounds.
 *
 * Parameters:
 *   query_string  - Query string
 *   param_name    - Parameter key to find
 *   default_value - Value to return if parameter not found
 *   min_value     - Minimum allowed value (clamps if below)
 *   max_value     - Maximum allowed value (clamps if above)
 *
 * Returns: Parsed and bounded integer value
 */
int parse_query_int(const char *query_string, const char *param_name,
                   int default_value, int min_value, int max_value);

/*
 * Parse boolean query parameter
 *
 * Extracts and parses boolean from query string.
 * Accepts: "true"/"1" for true, "false"/"0" for false.
 *
 * Parameters:
 *   query_string - Query string
 *   param_name   - Parameter key to find
 *   out_value    - Output: 1 for true, 0 for false
 *
 * Returns: 0 on success, -1 if parameter not found or invalid value
 */
int parse_query_bool(const char *query_string, const char *param_name, int *out_value);

/*
 * Parse cookie value from Cookie header
 *
 * Extracts value for given cookie name from Cookie header.
 *
 * Parameters:
 *   cookie_header - Cookie header value (e.g., "session=abc; user=xyz")
 *   name          - Cookie name to find
 *
 * Returns: Dynamically allocated value (caller must free), or NULL if not found
 */
char *http_cookie_get_value(const char *cookie_header, const char *name);

/*
 * Attempt organization key authentication
 *
 * Extracts X-Org-Key-Id and X-Org-Key-Secret headers and validates them.
 * On success, logs usage to organization_key_usage with the given operation.
 * Defined in admin_org_http.c, not common.c: it needs the database layer, and
 * the helpers above don't.
 *
 * Parameters:
 *   req         - HTTP request containing auth headers
 *   operation   - Operation name for audit logging (e.g., "get_clients")
 *   out_org_pin - Output: organization pin on success
 *   out_key_pin - Output: key pin on success
 *
 * Returns: 0 on success, -1 if refused (no key headers, or not a good key), -2 if
 *          the check itself failed, which says nothing about the key
 */
int try_org_key_auth(const HttpRequest *req, const char *operation,
                     long long *out_org_pin, long long *out_key_pin);

/* ============================================================================
 * Endpoint Handlers
 * ============================================================================ */

/* GET /health - Health check endpoint */
HttpResponse *health_handler(const HttpRequest *req);

/* ============================================================================
 * Admin API Endpoints (Localhost-Only)
 * ============================================================================ */

/* POST /api/admin/bootstrap - Bootstrap system with initial org and admin user */
HttpResponse *admin_bootstrap_handler(const HttpRequest *req);

/* POST /api/admin/organizations - Create organization */
HttpResponse *admin_create_organization_handler(const HttpRequest *req);

/* POST /api/admin/users - Create user */
HttpResponse *admin_create_user_handler(const HttpRequest *req);

/* POST /api/admin/org-admins - Grant org admin privileges */
HttpResponse *admin_make_org_admin_handler(const HttpRequest *req);

/* GET /api/admin/org-admins - List an organization's admins (localhost-only) */
HttpResponse *admin_list_org_admins_handler(const HttpRequest *req);

/* DELETE /api/admin/org-admins - Take a user's org admin away (localhost-only) */
HttpResponse *admin_remove_org_admin_handler(const HttpRequest *req);

/* POST /api/admin/client-documents - Register an MCP agent's client document for a resource
   server (admin listener only) */
HttpResponse *admin_register_client_document_handler(const HttpRequest *req);

/* DELETE /api/admin/client-documents - Withdraw an agent's registration for a resource
   server: no redirect URIs, every grant revoked (admin listener only) */
HttpResponse *admin_withdraw_client_document_handler(const HttpRequest *req);

/* GET /api/admin/list-all-organizations - List all organizations (localhost-only) */
HttpResponse *admin_list_all_organizations_handler(const HttpRequest *req);

/* POST /api/admin/organization-keys - Create organization key (localhost-only) */
HttpResponse *admin_create_organization_key_handler(const HttpRequest *req);

/* GET /api/admin/organization-keys - List organization keys (dual-auth) */
HttpResponse *admin_list_organization_keys_handler(const HttpRequest *req);

/* DELETE /api/admin/organization-keys - Revoke organization key (dual-auth) */
HttpResponse *admin_revoke_organization_key_handler(const HttpRequest *req);

/* POST /api/admin/users/activate - Activate user account (localhost-only) */
HttpResponse *server_activate_user_handler(const HttpRequest *req);

/* POST /api/admin/users/deactivate - Deactivate user account (localhost-only) */
HttpResponse *server_deactivate_user_handler(const HttpRequest *req);

/* POST /api/admin/organizations/activate - Activate an organization (localhost-only) */
HttpResponse *server_activate_organization_handler(const HttpRequest *req);

/* POST /api/admin/organizations/deactivate - Deactivate an organization (localhost-only) */
HttpResponse *server_deactivate_organization_handler(const HttpRequest *req);

/* POST /api/admin/users/reset-mfa - Remove a user's MFA methods and recovery codes (localhost-only) */
HttpResponse *server_reset_user_mfa_handler(const HttpRequest *req);

/* POST /api/admin/users/set-password - Set a user's password, active or not (localhost-only) */
HttpResponse *server_set_user_password_handler(const HttpRequest *req);

/* GET /api/admin/users/emails - List a user's addresses, with when added and verified (localhost-only) */
HttpResponse *server_list_user_emails_handler(const HttpRequest *req);

/* DELETE /api/admin/users/emails - Remove an address from a user's account (localhost-only) */
HttpResponse *server_delete_user_email_handler(const HttpRequest *req);

/* ============================================================================
 * Authentication Endpoints
 * ============================================================================ */

/* POST /login - User login (creates session) */
HttpResponse *login_handler(const HttpRequest *req);

/* GET /api/user/management-setups - Get management UI setups for current user */
HttpResponse *management_setups_handler(const HttpRequest *req);

/* GET /api/user/profile - Get current user's profile */
HttpResponse *profile_handler(const HttpRequest *req);

/* GET /api/user/emails - Get current user's email addresses */
HttpResponse *emails_handler(const HttpRequest *req);

/* POST /api/user/emails - Add email to current user */
HttpResponse *add_email_handler(const HttpRequest *req);

/* DELETE /api/user/emails - Remove email from current user */
HttpResponse *delete_email_handler(const HttpRequest *req);

/* GET /api/user/connected-apps - The MCP agents the user has connected */
HttpResponse *connected_apps_handler(const HttpRequest *req);

/* DELETE /api/user/connected-apps - Disconnect one: revoke the user's grants for it */
HttpResponse *delete_connected_app_handler(const HttpRequest *req);

/* POST /api/user/emails/set-primary - Set primary email */
HttpResponse *set_primary_email_handler(const HttpRequest *req);

#ifdef EMAIL_SUPPORT
/* POST /email-verification-token - Create verification token and send email */
HttpResponse *create_email_verification_token_handler(const HttpRequest *req);

/* GET /verify-email - Render verification confirmation page (public, no auth) */
HttpResponse *verify_email_page_handler(const HttpRequest *req);

/* POST /verify-email - Consume token and verify email (public, no auth) */
HttpResponse *verify_email_handler(const HttpRequest *req);

/* GET /request-password-reset - Render password reset request page */
HttpResponse *request_password_reset_page_handler(const HttpRequest *req);

/* POST /request-password-reset - Create reset token and send email */
HttpResponse *request_password_reset_handler(const HttpRequest *req);

/* GET /reset-password - Render set-new-password page (public, no auth) */
HttpResponse *reset_password_page_handler(const HttpRequest *req);

/* POST /reset-password - Consume token and set new password (public, no auth) */
HttpResponse *reset_password_handler(const HttpRequest *req);

/* GET /request-passwordless-login - Render passwordless login request page */
HttpResponse *request_passwordless_login_page_handler(const HttpRequest *req);

/* POST /request-passwordless-login - Create token and send email */
HttpResponse *request_passwordless_login_handler(const HttpRequest *req);

/* GET /passwordless-login - Render login confirmation page (public, no auth) */
HttpResponse *passwordless_login_page_handler(const HttpRequest *req);

/* POST /passwordless-login - Consume token, create session, answer a page that goes on: a
 * redirect would be refused by the confirmation page's form-action (public, no auth) */
HttpResponse *passwordless_login_handler(const HttpRequest *req);

/* POST /api/user/passwordless-login - Toggle allow_passwordless_login */
HttpResponse *passwordless_login_toggle_handler(const HttpRequest *req);
#endif

/* ============================================================================
 * Invitation Endpoints (Public, No Auth)
 * ============================================================================ */

/* GET /accept-invitation - Render password-set form (public, no auth) */
HttpResponse *accept_invitation_page_handler(const HttpRequest *req);

/* POST /accept-invitation - Consume token and set password */
HttpResponse *accept_invitation_handler(const HttpRequest *req);

/* POST /api/user/password - Change current user's password */
HttpResponse *change_password_handler(const HttpRequest *req);

/* POST /api/user/username - Change current user's username */
HttpResponse *change_username_handler(const HttpRequest *req);

/* POST /logout - User logout (closes session) */
HttpResponse *logout_handler(const HttpRequest *req);

/* ============================================================================
 * MFA Endpoints (Session Auth)
 * ============================================================================ */

/* POST /api/user/mfa/totp/setup - Begin TOTP enrollment */
HttpResponse *mfa_totp_setup_handler(const HttpRequest *req);

/* POST /api/user/mfa/totp/confirm - Confirm TOTP enrollment */
HttpResponse *mfa_totp_confirm_handler(const HttpRequest *req);

/* POST /api/user/mfa/verify - Verify TOTP code during authentication */
HttpResponse *mfa_verify_handler(const HttpRequest *req);

/* POST /api/user/mfa/recover - Verify recovery code */
HttpResponse *mfa_recover_handler(const HttpRequest *req);

/* GET /api/user/mfa/methods - List MFA methods */
HttpResponse *mfa_list_methods_handler(const HttpRequest *req);

/* DELETE /api/user/mfa/methods - Delete MFA method (method specified via query/body) */
HttpResponse *mfa_delete_method_handler(const HttpRequest *req);

/* GET /api/user/mfa/recovery-codes - The caller's recovery codes, masked */
HttpResponse *mfa_list_recovery_codes_handler(const HttpRequest *req);

/* POST /api/user/mfa/recovery-codes/regenerate - Regenerate recovery codes */
HttpResponse *mfa_regenerate_recovery_codes_handler(const HttpRequest *req);

/* POST /api/user/mfa/require - Set user MFA preference (enforce or not) */
HttpResponse *mfa_set_require_handler(const HttpRequest *req);

/* ============================================================================
 * OAuth2 Endpoints
 * ============================================================================ */

/* GET /authorize - OAuth2 authorization endpoint (authorization code flow) */
HttpResponse *authorize_handler(const HttpRequest *req);

/* POST /token - OAuth2 token endpoint (authorization_code, refresh_token, client_credentials) */
HttpResponse *token_handler(const HttpRequest *req);

/* GET /.well-known/jwks.json - JWKS endpoint (public keys for token verification) */
HttpResponse *jwks_handler(const HttpRequest *req);

/* GET /.well-known/oauth-authorization-server - Authorization server metadata (RFC 8414) */
HttpResponse *authorization_server_metadata_handler(const HttpRequest *req);

/* The metadata document and the issuer's iss parameter, built from g_config once, at
 * start, before any request: both follow from configuration alone, so a failure here
 * refuses the start rather than answering every /authorize with 500.
 * Returns 0, or -1 (logged) */
int oauth_metadata_init(void);

/* POST /revoke - OAuth2 token revocation endpoint (RFC 7009) */
HttpResponse *revoke_handler(const HttpRequest *req);

/* POST /introspect - OAuth2 token introspection endpoint (RFC 7662) */
HttpResponse *introspect_handler(const HttpRequest *req);

/* GET /userinfo - OIDC UserInfo endpoint (Bearer token auth) */
HttpResponse *userinfo_handler(const HttpRequest *req);

/* ============================================================================
 * Admin Organization Management API (Authenticated Org-Admin)
 * ============================================================================ */

/* Organizations */
HttpResponse *admin_get_organizations_handler(const HttpRequest *req);
HttpResponse *admin_update_organization_handler(const HttpRequest *req);

/* Resource Servers */
HttpResponse *admin_get_resource_servers_handler(const HttpRequest *req);
HttpResponse *admin_create_resource_server_handler(const HttpRequest *req);
HttpResponse *admin_update_resource_server_handler(const HttpRequest *req);

/* Clients */
HttpResponse *admin_get_clients_handler(const HttpRequest *req);
HttpResponse *admin_create_client_handler(const HttpRequest *req);
HttpResponse *admin_update_client_handler(const HttpRequest *req);

/* Client Redirect URIs */
HttpResponse *admin_get_client_redirect_uris_handler(const HttpRequest *req);
HttpResponse *admin_create_client_redirect_uri_handler(const HttpRequest *req);
HttpResponse *admin_delete_client_redirect_uri_handler(const HttpRequest *req);

/* Client-Resource-Server Links */
HttpResponse *admin_get_client_resource_servers_handler(const HttpRequest *req);
HttpResponse *admin_get_resource_server_clients_handler(const HttpRequest *req);
HttpResponse *admin_create_client_resource_server_link_handler(const HttpRequest *req);
HttpResponse *admin_delete_client_resource_server_link_handler(const HttpRequest *req);

/* Resource Server Key Management */
HttpResponse *admin_create_resource_server_key_handler(const HttpRequest *req);
HttpResponse *admin_get_resource_server_keys_handler(const HttpRequest *req);
HttpResponse *admin_delete_resource_server_key_handler(const HttpRequest *req);

/* Client Key Management */
HttpResponse *admin_create_client_key_handler(const HttpRequest *req);
HttpResponse *admin_get_client_keys_handler(const HttpRequest *req);
HttpResponse *admin_delete_client_key_handler(const HttpRequest *req);

/* ============================================================================
 * RS User Provisioning API (RS Key Auth)
 * ============================================================================ */

/* POST /api/rs/users - Find-or-create user + generate invitation */
HttpResponse *rs_provision_user_handler(const HttpRequest *req);

/* GET /api/rs/users - Look up user */
HttpResponse *rs_lookup_user_handler(const HttpRequest *req);

/* POST /api/rs/client-users - Link user to client */
HttpResponse *rs_link_client_user_handler(const HttpRequest *req);

/* DELETE /api/rs/client-users - Unlink user from client */
HttpResponse *rs_unlink_client_user_handler(const HttpRequest *req);

/* GET /api/rs/client-users - List users linked to client */
HttpResponse *rs_list_client_users_handler(const HttpRequest *req);

/* ============================================================================
 * Static File Serving
 * ============================================================================ */

/* GET / - Serves index.html */
HttpResponse *index_handler(const HttpRequest *req);

/* GET /css/..., /js/..., /library/..., /favicon/... - Serves the files of ./static/ */
HttpResponse *static_file_handler(const HttpRequest *req);

/* Register all static files from ./static/ directory as routes. Returns 0, or -1 (logged) */
int register_static_files(Router *router, const config_t *config);

/* html with each link to a static file (href="/css/base.css") naming the version it has
 * (href="/css/base.css?v=<hash>"), which is what lets a browser keep the file for good.
 * After register_static_files, for the pages rendered from templates; the static ones have
 * theirs. The caller frees it; NULL (logged) if out of memory. */
char *static_version_links(const char *html);

/* Register every API endpoint (routes.c). main.c and test-handlers both use it,
 * so the tests dispatch through the server's own route table. */
void register_routes(Router *router);

/* Free all cached static file buffers */
void static_files_cleanup(void);

#endif /* HANDLERS_H */
