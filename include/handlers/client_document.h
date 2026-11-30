#ifndef HANDLERS_CLIENT_DOCUMENT_H
#define HANDLERS_CLIENT_DOCUMENT_H

#include "db/db.h"
#include <stddef.h>

/*
 * Client ID Metadata Documents, registered by the operator
 *
 * An MCP agent's client ID can be the HTTPS URL of a small JSON document its publisher
 * hosts: its name and the redirect URIs it accepts codes at. auth-server never fetches
 * one. The operator fetches it and registers it for a resource server, vouching that
 * the URL's publisher wrote it, and auth-server makes an ordinary public client from it
 * (one per URL and resource server).
 */

#define CLIENT_DOCUMENT_MAX_BYTES 5120          /* the draft's recommended read limit */
#define CLIENT_DOCUMENT_URL_MAX 255
#define CLIENT_DOCUMENT_MAX_REDIRECT_URIS 16

/* A document, read and checked */
typedef struct {
    char *url;              /* its client_id */
    char *client_name;
    char **redirect_uris;
    int redirect_count;
    int refresh_tokens;     /* refresh_token is among its grant types */
} client_document_t;

/*
 * Read a document and check what registration requires:
 * - one well-formed JSON object of at most 5 KB, each name once;
 * - client_id an https URL with a host and a path other than /, no userinfo, query,
 *   fragment or dot segments, at most 255 bytes;
 * - client_name, and 1 to 16 redirect URIs: https, http on loopback, or a private-use
 *   scheme in RFC 8252's reverse-domain form, each at most 500 bytes, none twice;
 * - in client_id and every redirect URI, printable ASCII without spaces and no '\', and
 *   no '@' or '%' in an https host, so that the host a page shows, read plainly, is the
 *   host a browser goes to; no '@' at all in an http (loopback) redirect URI;
 * - no client_secret; an auth method of none, from token_endpoint_auth_methods_supported,
 *   else token_endpoint_auth_method, else none, never RFC 7591's client_secret_basic;
 * - authorization_code among its grant types and code among its response types, RFC
 *   7591's defaults where they're left out.
 *
 * Returns: 0 (free with client_document_free), or -1 with why in err
 */
int client_document_read(const char *body, client_document_t *out, char *err, size_t err_size);
void client_document_free(client_document_t *doc);

/*
 * What the operator sets, beside what the document says. A setting the request leaves
 * out is NULL: a new client takes its default (require_mfa false, an access token for
 * an hour, no limit on refresh tokens or sessions), and a registered one keeps its value,
 * so registering again without it undoes nothing.
 */
typedef struct {
    int any_user;                            /* is_universal, required every time */
    const int *require_mfa;
    const int *access_token_ttl_seconds;
    const int *refresh_token_ttl_seconds;    /* -1: no limit */
    const int *maximum_session_seconds;      /* -1: no limit */
} client_document_options_t;

/*
 * Register a document for a resource server, in one transaction. The same document
 * again changes nothing; a changed one updates the client row and its redirect URIs,
 * writing only what changed. A deactivated client stays deactivated.
 *
 * Refused (2, with why in err): a URL that is any resource server's address, or one
 * already registered for another resource server at the same address, so that a URL
 * and a resource always name one row.
 *
 * Returns: 0 done (out_created, out_changed say what happened); 1 the resource server
 * isn't found or isn't active; 2 refused; -1 failed (logged)
 */
int client_document_register(db_handle_t *db, const client_document_t *doc,
                             const unsigned char *resource_server_id,
                             const client_document_options_t *options,
                             unsigned char *out_client_id, int *out_created, int *out_changed,
                             char *err, size_t err_size);

/*
 * Decide, once at start, whether document clients can exist in this run, from
 * client_id_documents and the database:
 * - on: they can, and the database must have their tables, or the start is refused;
 * - off: registration is refused, so they exist only if some were registered while it was
 *   on. Then the organization API keeps guarding them. If none were, nothing reads their
 *   tables at all, and a database without them works.
 *
 * Returns: 0 decided; -1 if the setting is on and the tables are missing, or the database
 * couldn't be read (logged)
 */
int client_documents_decide(db_handle_t *db, int setting_on);

/*
 * Whether document clients can exist in this run, as decided at start. A path that would
 * look one up, or guard one, asks this first, so a server that never had an agent reads
 * nothing for them. 1 if the decision couldn't be made (logged): guard, as if they can.
 */
int client_documents_live(void);

/*
 * Withdraw a registration, in one transaction: the operator's "no" to the registration's
 * "yes", which a tenant can't undo. The document's redirect URIs are removed, so nothing
 * signs in through the client whatever its active flag says. Every credential any user
 * holds for it is cut (oauth_revoke_client_credentials_in): its unexchanged codes, and every
 * grant, refresh tokens and access tokens alike. The registration itself stays, so the
 * client is still guarded, and registering the document again restores it.
 *
 * Returns: 0 done (out_grants and out_codes say how many grants were revoked and codes
 * spent); 1 url isn't registered for that resource server; -1 failed (logged)
 */
int client_document_withdraw(db_handle_t *db, const char *url,
                             const unsigned char *resource_server_id,
                             unsigned char *out_client_id, int *out_grants, int *out_codes);

#endif /* HANDLERS_CLIENT_DOCUMENT_H */
