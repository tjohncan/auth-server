#ifndef DB_QUERIES_CLIENT_DOCUMENT_H
#define DB_QUERIES_CLIENT_DOCUMENT_H

#include "db/db.h"
#include <stddef.h>

/*
 * Client Document Query Functions
 *
 * A client known by the URL of its Client ID Metadata Document is an ordinary client
 * row, one per (URL, resource server), with a client_document row holding the URL and
 * client_document_redirect_uri rows holding the redirect URIs its document lists. The
 * operator registers them; nothing here authorizes a tenant.
 *
 * Query functions answer 0 for found (or done), 1 for not found, -1 when the query
 * failed (logged), unless a function says otherwise.
 */

/* What a registration sets on the client row */
typedef struct {
    const char *display_name;        /* the document's client_name */
    const char *note;                /* the URL, so the console shows it */
    int is_universal;
    int require_mfa;
    int issue_refresh_tokens;
    int access_token_ttl_seconds;
    int refresh_token_ttl_seconds;   /* -1: no limit (NULL) */
    int maximum_session_seconds;     /* -1: no limit (NULL) */
} client_document_fields_t;

/*
 * The resource server a registration names, by its UUID: its pin, its organization's
 * pin and its address, if it and its organization are active.
 */
int client_document_resource_server(db_handle_t *db, const unsigned char *resource_server_id,
                                    long long *out_resource_server_pin,
                                    long long *out_organization_pin,
                                    char *out_address, size_t address_size);

/*
 * Whether a URL is any resource server's address, in any organization, active or not:
 * 1 yes, with one such server's UUID (16 bytes) and its organization's code name; 0 no; -1
 */
int client_document_url_is_resource(db_handle_t *db, const char *url, unsigned char *out_id,
                                    char *out_org, size_t org_size);

/*
 * Whether a URL is registered for a resource server other than resource_server_pin
 * whose address is the same, so (URL, resource) would name two rows: 1 yes, 0 no, -1
 */
int client_document_address_taken(db_handle_t *db, const char *url, const char *address,
                                  long long resource_server_pin);

/*
 * Whether a resource server may take an address without undoing what registration checked:
 * 1 if the address is a registered document's URL; 2 if a document client of the server
 * has its URL registered for another resource server at that address, so (URL, resource)
 * would name two rows; 0 if neither; -1 if a query failed. Every server and registration
 * counts, active or not, as at registration. resource_server_pin is -1 for a server not
 * yet made, which has no document clients.
 */
int client_document_address_conflict(db_handle_t *db, long long resource_server_pin,
                                     const char *address);

/* The registration of a URL for a resource server: its document's pin and its client */
int client_document_find(db_handle_t *db, const char *url, long long resource_server_pin,
                         long long *out_document_pin, long long *out_client_pin,
                         unsigned char *out_client_id);

/*
 * A new document client: the public client row, its link to the resource server, and the
 * document row. In the caller's transaction. Returns 0 or -1.
 */
int client_document_create(db_handle_t *db, long long organization_pin,
                           long long resource_server_pin, const char *url,
                           const char *code_name, const client_document_fields_t *fields,
                           unsigned char *out_client_id, long long *out_document_pin);

/*
 * The operator's settings as the client row holds them, into fields: require_mfa and the
 * three lifetimes (-1 for no limit). The rest of fields is left as it is. Returns 0, or -1.
 */
int client_document_settings(db_handle_t *db, long long client_pin, client_document_fields_t *fields);

/*
 * The client row's registration fields as they are: 1 if any differs from fields, 0 if
 * all are the same, -1 if the query failed
 */
int client_document_fields_differ(db_handle_t *db, long long client_pin,
                                  const client_document_fields_t *fields);

/* Set the client row's registration fields. Returns 0 or -1. */
int client_document_update_client(db_handle_t *db, long long client_pin,
                                  const client_document_fields_t *fields);

/*
 * The document's redirect URIs, at most max. Returns 0 with them (free with
 * json_free_string_array), or -1.
 */
int client_document_redirect_uris(db_handle_t *db, long long document_pin, int max,
                                  char ***out_uris, int *out_count);

/* Add or remove one of the document's redirect URIs. Returns 0 or -1. */
int client_document_redirect_uri_add(db_handle_t *db, long long document_pin, const char *uri);
int client_document_redirect_uri_remove(db_handle_t *db, long long document_pin, const char *uri);

/* Remove all of the document's redirect URIs, as a withdrawal does. Returns 0 or -1. */
int client_document_redirect_uris_clear(db_handle_t *db, long long document_pin);

/*
 * The registration of url for the resource server with this ID, whether or not the
 * resource server and its organization are active, as a withdrawal finds it.
 *
 * Returns: 0 found (outputs set), 1 not registered there, -1 on error
 */
int client_document_find_for_withdraw(db_handle_t *db, const char *url,
                                      const unsigned char *resource_server_id,
                                      long long *out_document_pin, long long *out_client_pin,
                                      unsigned char *out_client_id);

/*
 * Whether a client is a document client, and its URL if it is: 0 it is (out_url set),
 * 1 it isn't, -1 failed. Read by the organization API's guard.
 */
int client_document_url_of(db_handle_t *db, long long client_pin, char *out_url, size_t url_size);

/* A sign-in's URL client, as /authorize finds it */
typedef struct {
    unsigned char client_id[16];     /* the client row's UUID, which tokens carry */
    long long document_pin;
    char client_name[256];           /* the document's client_name, as registered */
    char resource_name[256];         /* the resource server's display_name */
} client_document_signin_t;

/*
 * The registration a URL and a resource address name, if the client, the resource server
 * and the organization are active: 0 found, 1 not, 2 if two answer (registration and the
 * organization API keep a pair to one row, so that's a fault, and none is picked), -1
 * failed. The one query /authorize adds for a URL client.
 */
int client_document_resolve(db_handle_t *db, const char *url, const char *resource,
                            client_document_signin_t *out);

/*
 * Whether a redirect URI is one of the document's: an exact match, or a loopback one on
 * any port (redirect_uri_loopback_match), as oauth_redirect_uri_allowed answers for an
 * ordinary client. 1 yes, 0 no, -1 failed.
 */
int client_document_redirect_uri_allowed(db_handle_t *db, long long document_pin,
                                         const char *redirect_uri);


/* An agent a user has connected: a document client they hold a live token of */
typedef struct {
    unsigned char client_id[16];
    long long client_pin;
    char url[256];
    char client_name[256];
    char resource_name[256];
    long long connected_at;          /* Unix time its oldest live grant began */
} client_document_connected_t;

/*
 * The agents a user has connected, oldest first, at most max: the document clients they
 * hold a live grant of. That's a refresh token (not revoked, the newest of its chain, not
 * expired), or an access token, all that a sign-in with no refresh token leaves.
 * Returns 0 with them (the caller frees *out), or -1.
 */
int client_document_connected_apps(db_handle_t *db, long long user_account_pin, int max,
                                   client_document_connected_t **out, int *out_count);

/*
 * The document client a user disconnects, by its UUID: its pin if it's a document
 * client, 0 found, 1 not a document client, -1 failed
 */
int client_document_pin_by_client_id(db_handle_t *db, const unsigned char *client_id,
                                     long long *out_client_pin);

/*
 * The document client a token belongs to, by the token's SHA-256 hex: a refresh token,
 * or, unless refresh_only, an access token too. 0 found (out_client_id and out_url set),
 * 1 no such token or not a document client's, -1 failed. With refresh_only, out_listed
 * (may be NULL) says whether the document still lists a redirect URI, which a withdrawn
 * registration doesn't; otherwise it's 1.
 */
int client_document_by_token(db_handle_t *db, const char *token_hash, int refresh_only,
                             unsigned char *out_client_id, char *out_url, size_t url_size,
                             int *out_listed);

#endif /* DB_QUERIES_CLIENT_DOCUMENT_H */
