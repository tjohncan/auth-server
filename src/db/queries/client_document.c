#include "db/queries/client_document.h"
#include "db/db_sql.h"
#include "crypto/random.h"
#include "util/json.h"
#include "util/log.h"
#include "util/str.h"
#include "util/validation.h"
#include <stdlib.h>
#include <string.h>

/* More than a document can list (16), so a list that doesn't fit is a fault, not a cut */
#define CLIENT_DOCUMENT_LISTED_MAX 32

int client_document_resource_server(db_handle_t *db, const unsigned char *resource_server_id,
                                    long long *out_resource_server_pin,
                                    long long *out_organization_pin,
                                    char *out_address, size_t address_size) {
    const char *sql =
        "SELECT RS.pin, RS.organization_pin, RS.address "
        "FROM " TBL_RESOURCE_SERVER " RS "
        "JOIN " TBL_ORGANIZATION " O ON O.pin = RS.organization_pin "
        "WHERE RS.id = " P"1 AND RS.is_active = " BOOL_TRUE " AND O.is_active = " BOOL_TRUE " "
        "LIMIT 1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare the resource server lookup for a client document");
        return -1;
    }
    db_bind_blob(stmt, 1, resource_server_id, 16);

    int rc = db_step(stmt);
    if (rc == DB_ROW) {
        const char *address = (const char *)db_column_text(stmt, 2);
        *out_resource_server_pin = db_column_int64(stmt, 0);
        *out_organization_pin = db_column_int64(stmt, 1);
        str_copy(out_address, address_size, address ? address : "");
        db_finalize(stmt);
        return 0;
    }
    db_finalize(stmt);
    if (rc == DB_DONE) return 1;
    log_error("Error looking up the resource server for a client document");
    return -1;
}

/* 1 if the one-row query finds a row, 0 if not, -1 if it failed */
static int exists(db_stmt_t *stmt, const char *what) {
    int rc = db_step(stmt);
    db_finalize(stmt);
    if (rc == DB_ROW) return 1;
    if (rc == DB_DONE) return 0;
    log_error("Error checking %s", what);
    return -1;
}

int client_document_url_is_resource(db_handle_t *db, const char *url, unsigned char *out_id,
                                    char *out_org, size_t org_size) {
    const char *sql =
        "SELECT RS.id, O.code_name FROM " TBL_RESOURCE_SERVER " RS "
        "JOIN " TBL_ORGANIZATION " O ON O.pin = RS.organization_pin "
        "WHERE RS.address = " P"1 LIMIT 1";
    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare the client document URL's resource check");
        return -1;
    }
    db_bind_text(stmt, 1, url, -1);
    int rc = db_step(stmt);
    const unsigned char *id = rc == DB_ROW ? db_column_blob(stmt, 0) : NULL;
    int found = id && db_column_bytes(stmt, 0) == 16;
    if (found) {
        memcpy(out_id, id, 16);
        str_copy(out_org, org_size, (const char *)db_column_text(stmt, 1));
    }
    db_finalize(stmt);
    if (found) return 1;
    if (rc == DB_DONE) return 0;
    log_error("Error checking whether a client document URL is a resource server's address");
    return -1;
}

int client_document_address_taken(db_handle_t *db, const char *url, const char *address,
                                  long long resource_server_pin) {
    const char *sql =
        "SELECT 1 FROM " TBL_CLIENT_DOCUMENT " D "
        "JOIN " TBL_CLIENT_RESOURCE_SERVER " L ON L.client_pin = D.client_pin "
        "JOIN " TBL_RESOURCE_SERVER " RS ON RS.pin = L.resource_server_pin "
        "WHERE D.url = " P"1 AND RS.address = " P"2 AND RS.pin <> " P"3 "
        "LIMIT 1";
    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare the client document address check");
        return -1;
    }
    db_bind_text(stmt, 1, url, -1);
    db_bind_text(stmt, 2, address, -1);
    db_bind_int64(stmt, 3, resource_server_pin);
    return exists(stmt, "whether a client document's resource address is taken");
}

int client_document_address_conflict(db_handle_t *db, long long resource_server_pin,
                                     const char *address) {
    const char *url_sql = "SELECT 1 FROM " TBL_CLIENT_DOCUMENT " WHERE url = " P"1 LIMIT 1";
    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, url_sql) != 0) {
        log_error("Failed to prepare the check of a resource address against document URLs");
        return -1;
    }
    db_bind_text(stmt, 1, address, -1);
    int rc = exists(stmt, "whether a resource address is a client document's URL");
    if (rc != 0 || resource_server_pin < 0) return rc;

    const char *pair_sql =
        "SELECT 1 FROM " TBL_CLIENT_DOCUMENT " D "
        "JOIN " TBL_CLIENT_RESOURCE_SERVER " L ON L.client_pin = D.client_pin "
        "JOIN " TBL_CLIENT_DOCUMENT " D2 ON D2.url = D.url "
        "JOIN " TBL_CLIENT_RESOURCE_SERVER " L2 ON L2.client_pin = D2.client_pin "
        "JOIN " TBL_RESOURCE_SERVER " RS ON RS.pin = L2.resource_server_pin "
        "WHERE L.resource_server_pin = " P"1 AND RS.pin <> " P"2 AND RS.address = " P"3 "
        "LIMIT 1";
    if (db_prepare(db, &stmt, pair_sql) != 0) {
        log_error("Failed to prepare the check of a resource address against document pairs");
        return -1;
    }
    db_bind_int64(stmt, 1, resource_server_pin);
    db_bind_int64(stmt, 2, resource_server_pin);
    db_bind_text(stmt, 3, address, -1);
    rc = exists(stmt, "whether a resource address would give a client document a second row");
    return rc == 1 ? 2 : rc;
}

int client_document_find(db_handle_t *db, const char *url, long long resource_server_pin,
                         long long *out_document_pin, long long *out_client_pin,
                         unsigned char *out_client_id) {
    const char *sql =
        "SELECT D.pin, C.pin, C.id "
        "FROM " TBL_CLIENT_DOCUMENT " D "
        "JOIN " TBL_CLIENT " C ON C.pin = D.client_pin "
        "JOIN " TBL_CLIENT_RESOURCE_SERVER " L ON L.client_pin = C.pin "
        "WHERE D.url = " P"1 AND L.resource_server_pin = " P"2 "
        "LIMIT 1";
    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare the client document lookup");
        return -1;
    }
    db_bind_text(stmt, 1, url, -1);
    db_bind_int64(stmt, 2, resource_server_pin);

    int rc = db_step(stmt);
    if (rc == DB_ROW) {
        if (db_column_bytes(stmt, 2) != 16) {
            log_error("Invalid client ID length for a client document");
            db_finalize(stmt);
            return -1;
        }
        *out_document_pin = db_column_int64(stmt, 0);
        *out_client_pin = db_column_int64(stmt, 1);
        memcpy(out_client_id, db_column_blob(stmt, 2), 16);
        db_finalize(stmt);
        return 0;
    }
    db_finalize(stmt);
    if (rc == DB_DONE) return 1;
    log_error("Error looking up a client document");
    return -1;
}

/* A nullable duration: -1 is no limit, stored as NULL */
static void bind_duration(db_stmt_t *stmt, int index, int seconds) {
    if (seconds >= 0) {
        db_bind_int(stmt, index, seconds);
    } else {
        db_bind_null(stmt, index);
    }
}

int client_document_create(db_handle_t *db, long long organization_pin,
                           long long resource_server_pin, const char *url,
                           const char *code_name, const client_document_fields_t *fields,
                           unsigned char *out_client_id, long long *out_document_pin) {
    unsigned char id[16];
    if (crypto_random_bytes(id, sizeof(id)) != 0) {
        log_error("Failed to generate a client document's client UUID");
        return -1;
    }

    const char *client_sql =
        "INSERT INTO " TBL_CLIENT " "
        "(id, organization_pin, code_name, display_name, client_type, grant_type, note, "
        "require_mfa, access_token_ttl_seconds, issue_refresh_tokens, "
        "refresh_token_ttl_seconds, maximum_session_seconds, is_universal) "
        "VALUES (" P"1, " P"2, " P"3, " P"4, 'public', 'authorization_code', " P"5, "
        P"6, " P"7, " P"8, " P"9, " P"10, " P"11) "
        "RETURNING pin";
    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, client_sql) != 0) {
        log_error("Failed to prepare a client document's client insert");
        return -1;
    }
    db_bind_blob(stmt, 1, id, sizeof(id));
    db_bind_int64(stmt, 2, organization_pin);
    db_bind_text(stmt, 3, code_name, -1);
    db_bind_text(stmt, 4, fields->display_name, -1);
    db_bind_text_or_null(stmt, 5, fields->note);
    db_bind_int(stmt, 6, fields->require_mfa);
    db_bind_int(stmt, 7, fields->access_token_ttl_seconds);
    db_bind_int(stmt, 8, fields->issue_refresh_tokens);
    bind_duration(stmt, 9, fields->refresh_token_ttl_seconds);
    bind_duration(stmt, 10, fields->maximum_session_seconds);
    db_bind_int(stmt, 11, fields->is_universal);
    if (db_step(stmt) != DB_ROW) {
        db_finalize(stmt);
        log_error("Failed to insert a client document's client");
        return -1;
    }
    long long client_pin = db_column_int64(stmt, 0);
    db_finalize(stmt);

    const char *link_sql =
        "INSERT INTO " TBL_CLIENT_RESOURCE_SERVER " (organization_pin, client_pin, resource_server_pin) "
        "VALUES (" P"1, " P"2, " P"3)";
    if (db_prepare(db, &stmt, link_sql) != 0) {
        log_error("Failed to prepare a client document's resource server link");
        return -1;
    }
    db_bind_int64(stmt, 1, organization_pin);
    db_bind_int64(stmt, 2, client_pin);
    db_bind_int64(stmt, 3, resource_server_pin);
    int rc = db_step(stmt);
    db_finalize(stmt);
    if (rc != DB_DONE) {
        log_error("Failed to link a client document's client to its resource server");
        return -1;
    }

    const char *document_sql =
        "INSERT INTO " TBL_CLIENT_DOCUMENT " (client_pin, url) VALUES (" P"1, " P"2) RETURNING pin";
    if (db_prepare(db, &stmt, document_sql) != 0) {
        log_error("Failed to prepare a client document insert");
        return -1;
    }
    db_bind_int64(stmt, 1, client_pin);
    db_bind_text(stmt, 2, url, -1);
    if (db_step(stmt) != DB_ROW) {
        db_finalize(stmt);
        log_error("Failed to insert a client document");
        return -1;
    }
    *out_document_pin = db_column_int64(stmt, 0);
    db_finalize(stmt);

    memcpy(out_client_id, id, 16);
    return 0;
}

/* A nullable duration as read: -1 for NULL */
static int column_duration(db_stmt_t *stmt, int column) {
    return db_column_type(stmt, column) == DB_NULL ? -1 : db_column_int(stmt, column);
}

int client_document_settings(db_handle_t *db, long long client_pin, client_document_fields_t *fields) {
    const char *sql =
        "SELECT require_mfa, access_token_ttl_seconds, refresh_token_ttl_seconds, "
        "maximum_session_seconds FROM " TBL_CLIENT " WHERE pin = " P"1";
    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare a client document's settings read");
        return -1;
    }
    db_bind_int64(stmt, 1, client_pin);
    if (db_step(stmt) != DB_ROW) {
        db_finalize(stmt);
        log_error("Failed to read a client document's settings");
        return -1;
    }
    fields->require_mfa = db_column_int(stmt, 0);
    fields->access_token_ttl_seconds = db_column_int(stmt, 1);
    fields->refresh_token_ttl_seconds = column_duration(stmt, 2);
    fields->maximum_session_seconds = column_duration(stmt, 3);
    db_finalize(stmt);
    return 0;
}

int client_document_fields_differ(db_handle_t *db, long long client_pin,
                                  const client_document_fields_t *fields) {
    const char *sql =
        "SELECT display_name, note, is_universal, require_mfa, issue_refresh_tokens, "
        "access_token_ttl_seconds, refresh_token_ttl_seconds, maximum_session_seconds "
        "FROM " TBL_CLIENT " WHERE pin = " P"1";
    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare a client document's client read");
        return -1;
    }
    db_bind_int64(stmt, 1, client_pin);
    if (db_step(stmt) != DB_ROW) {
        db_finalize(stmt);
        log_error("Failed to read a client document's client");
        return -1;
    }
    const char *display_name = (const char *)db_column_text(stmt, 0);
    const char *note = (const char *)db_column_text(stmt, 1);
    int differ = !display_name || strcmp(display_name, fields->display_name) != 0 ||
                 (note ? !fields->note || strcmp(note, fields->note) != 0 : fields->note != NULL) ||
                 db_column_int(stmt, 2) != fields->is_universal ||
                 db_column_int(stmt, 3) != fields->require_mfa ||
                 db_column_int(stmt, 4) != fields->issue_refresh_tokens ||
                 db_column_int(stmt, 5) != fields->access_token_ttl_seconds ||
                 column_duration(stmt, 6) != fields->refresh_token_ttl_seconds ||
                 column_duration(stmt, 7) != fields->maximum_session_seconds;
    db_finalize(stmt);
    return differ;
}

int client_document_update_client(db_handle_t *db, long long client_pin,
                                  const client_document_fields_t *fields) {
    const char *sql =
        "UPDATE " TBL_CLIENT " SET updated_at = " NOW ", display_name = " P"2, "
        "note = " P"3, is_universal = " P"4, require_mfa = " P"5, issue_refresh_tokens = " P"6, "
        "access_token_ttl_seconds = " P"7, refresh_token_ttl_seconds = " P"8, "
        "maximum_session_seconds = " P"9 "
        "WHERE pin = " P"1";
    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare a client document's client update");
        return -1;
    }
    db_bind_int64(stmt, 1, client_pin);
    db_bind_text(stmt, 2, fields->display_name, -1);
    db_bind_text_or_null(stmt, 3, fields->note);
    db_bind_int(stmt, 4, fields->is_universal);
    db_bind_int(stmt, 5, fields->require_mfa);
    db_bind_int(stmt, 6, fields->issue_refresh_tokens);
    db_bind_int(stmt, 7, fields->access_token_ttl_seconds);
    bind_duration(stmt, 8, fields->refresh_token_ttl_seconds);
    bind_duration(stmt, 9, fields->maximum_session_seconds);
    int rc = db_step(stmt);
    db_finalize(stmt);
    if (rc != DB_DONE) {
        log_error("Failed to update a client document's client");
        return -1;
    }
    return 0;
}

int client_document_redirect_uris(db_handle_t *db, long long document_pin, int max,
                                  char ***out_uris, int *out_count) {
    *out_uris = NULL;
    *out_count = 0;
    const char *sql =
        "SELECT redirect_uri FROM " TBL_CLIENT_DOCUMENT_REDIRECT_URI " "
        "WHERE client_document_pin = " P"1 ORDER BY pin";
    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare a client document's redirect URI list");
        return -1;
    }
    db_bind_int64(stmt, 1, document_pin);

    char **uris = calloc((size_t)(max > 0 ? max : 1), sizeof(char *));
    if (!uris) {
        db_finalize(stmt);
        log_error("Failed to allocate a client document's redirect URI list");
        return -1;
    }
    int count = 0, rc;
    while ((rc = db_step(stmt)) == DB_ROW) {
        const char *uri = (const char *)db_column_text(stmt, 0);
        char *copy = uri && count < max ? str_dup(uri) : NULL;
        if (!copy) {
            db_finalize(stmt);
            json_free_string_array(uris, count);
            log_error("A client document's redirect URIs didn't fit their list");
            return -1;
        }
        uris[count++] = copy;
    }
    db_finalize(stmt);
    if (rc != DB_DONE) {
        json_free_string_array(uris, count);
        log_error("Error reading a client document's redirect URIs");
        return -1;
    }
    *out_uris = uris;
    *out_count = count;
    return 0;
}

int client_document_redirect_uri_add(db_handle_t *db, long long document_pin, const char *uri) {
    const char *sql =
        "INSERT INTO " TBL_CLIENT_DOCUMENT_REDIRECT_URI " (client_document_pin, redirect_uri) "
        "VALUES (" P"1, " P"2)";
    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare a client document redirect URI insert");
        return -1;
    }
    db_bind_int64(stmt, 1, document_pin);
    db_bind_text(stmt, 2, uri, -1);
    int rc = db_step(stmt);
    db_finalize(stmt);
    if (rc != DB_DONE) {
        log_error("Failed to insert a client document redirect URI");
        return -1;
    }
    return 0;
}

int client_document_find_for_withdraw(db_handle_t *db, const char *url,
                                      const unsigned char *resource_server_id,
                                      long long *out_document_pin, long long *out_client_pin,
                                      unsigned char *out_client_id) {
    /* By the resource server's ID, active or not: a registration can be withdrawn whatever
       state its resource server or organization is in */
    const char *sql =
        "SELECT D.pin, C.pin, C.id "
        "FROM " TBL_CLIENT_DOCUMENT " D "
        "JOIN " TBL_CLIENT " C ON C.pin = D.client_pin "
        "JOIN " TBL_CLIENT_RESOURCE_SERVER " L ON L.client_pin = C.pin "
        "JOIN " TBL_RESOURCE_SERVER " RS ON RS.pin = L.resource_server_pin "
        "WHERE D.url = " P"1 AND RS.id = " P"2 "
        "LIMIT 1";
    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare the lookup of a client document to withdraw");
        return -1;
    }
    db_bind_text(stmt, 1, url, -1);
    db_bind_blob(stmt, 2, resource_server_id, 16);

    int rc = db_step(stmt);
    if (rc == DB_ROW && db_column_bytes(stmt, 2) == 16) {
        *out_document_pin = db_column_int64(stmt, 0);
        *out_client_pin = db_column_int64(stmt, 1);
        memcpy(out_client_id, db_column_blob(stmt, 2), 16);
        db_finalize(stmt);
        return 0;
    }
    db_finalize(stmt);
    if (rc == DB_DONE) return 1;
    log_error("Error looking up a client document to withdraw");
    return -1;
}

int client_document_redirect_uris_clear(db_handle_t *db, long long document_pin) {
    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, "DELETE FROM " TBL_CLIENT_DOCUMENT_REDIRECT_URI " "
                              "WHERE client_document_pin = " P"1") != 0) {
        log_error("Failed to prepare clearing a client document's redirect URIs");
        return -1;
    }
    db_bind_int64(stmt, 1, document_pin);
    int rc = db_step(stmt);
    db_finalize(stmt);
    if (rc != DB_DONE) {
        log_error("Failed to clear a client document's redirect URIs");
        return -1;
    }
    return 0;
}

int client_document_redirect_uri_remove(db_handle_t *db, long long document_pin, const char *uri) {
    const char *sql =
        "DELETE FROM " TBL_CLIENT_DOCUMENT_REDIRECT_URI " "
        "WHERE client_document_pin = " P"1 AND redirect_uri = " P"2";
    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare a client document redirect URI delete");
        return -1;
    }
    db_bind_int64(stmt, 1, document_pin);
    db_bind_text(stmt, 2, uri, -1);
    int rc = db_step(stmt);
    db_finalize(stmt);
    if (rc != DB_DONE) {
        log_error("Failed to delete a client document redirect URI");
        return -1;
    }
    return 0;
}

int client_document_resolve(db_handle_t *db, const char *url, const char *resource,
                            client_document_signin_t *out) {
    memset(out, 0, sizeof(*out));
    const char *sql =
        "SELECT C.id, D.pin, C.display_name, RS.display_name "
        "FROM " TBL_CLIENT_DOCUMENT " D "
        "JOIN " TBL_CLIENT " C ON C.pin = D.client_pin "
        "JOIN " TBL_CLIENT_RESOURCE_SERVER " L ON L.client_pin = C.pin "
        "JOIN " TBL_RESOURCE_SERVER " RS ON RS.pin = L.resource_server_pin "
        "JOIN " TBL_ORGANIZATION " O ON O.pin = C.organization_pin "
        "WHERE D.url = " P"1 AND RS.address = " P"2 AND C.is_active = " BOOL_TRUE " "
        "AND RS.is_active = " BOOL_TRUE " AND O.is_active = " BOOL_TRUE " "
        "LIMIT 2";
    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare the URL client lookup");
        return -1;
    }
    db_bind_text(stmt, 1, url, -1);
    db_bind_text(stmt, 2, resource, -1);

    int rc = db_step(stmt);
    if (rc == DB_DONE) {
        db_finalize(stmt);
        return 1;
    }
    if (rc != DB_ROW || db_column_bytes(stmt, 0) != 16) {
        db_finalize(stmt);
        log_error("Error looking up a URL client");
        return -1;
    }
    memcpy(out->client_id, db_column_blob(stmt, 0), 16);
    out->document_pin = db_column_int64(stmt, 1);
    const char *client_name = (const char *)db_column_text(stmt, 2);
    const char *resource_name = (const char *)db_column_text(stmt, 3);
    str_copy(out->client_name, sizeof(out->client_name), client_name ? client_name : "");
    str_copy(out->resource_name, sizeof(out->resource_name), resource_name ? resource_name : "");

    rc = db_step(stmt);
    db_finalize(stmt);
    if (rc == DB_ROW) {
        log_error("A URL and a resource address name two clients: refused, none picked");
        memset(out, 0, sizeof(*out));
        return 2;
    }
    if (rc != DB_DONE) {
        log_error("Error finishing the URL client lookup");
        memset(out, 0, sizeof(*out));
        return -1;
    }
    return 0;
}

int client_document_redirect_uri_allowed(db_handle_t *db, long long document_pin,
                                         const char *redirect_uri) {
    const char *exact_sql =
        "SELECT 1 FROM " TBL_CLIENT_DOCUMENT_REDIRECT_URI " "
        "WHERE client_document_pin = " P"1 AND redirect_uri = " P"2";
    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, exact_sql) != 0) {
        log_error("Failed to prepare the document redirect URI check");
        return -1;
    }
    db_bind_int64(stmt, 1, document_pin);
    db_bind_text(stmt, 2, redirect_uri, -1);
    int rc = exists(stmt, "a document's redirect URI");
    if (rc != 0) return rc;

    /* RFC 8252 Section 7.3, as for an ordinary client: a loopback redirect URI matches
       one listed with any port, or none. Only a URI the exact match missed gets here. */
    if (!redirect_uri_is_loopback(redirect_uri)) return 0;
    char **listed = NULL;
    int count = 0;
    if (client_document_redirect_uris(db, document_pin, CLIENT_DOCUMENT_LISTED_MAX,
                                      &listed, &count) != 0) {
        return -1;
    }
    int match = 0;
    for (int i = 0; i < count && !match; i++) {
        match = redirect_uri_loopback_match(redirect_uri, listed[i]);
    }
    json_free_string_array(listed, count);
    return match;
}

int client_document_by_token(db_handle_t *db, const char *token_hash, int refresh_only,
                             unsigned char *out_client_id, char *out_url, size_t url_size,
                             int *out_listed) {
    /* A refresh also reads whether the document still lists a redirect URI, in the same
       query; /revoke takes a withdrawn registration's tokens, so it doesn't ask */
    const char *refresh_sql =
        "SELECT C.id, D.url, "
        "CASE WHEN EXISTS (SELECT 1 FROM " TBL_CLIENT_DOCUMENT_REDIRECT_URI " R "
        "WHERE R.client_document_pin = D.pin) THEN 1 ELSE 0 END "
        "FROM " TBL_REFRESH_TOKEN " T "
        "JOIN " TBL_CLIENT " C ON C.pin = T.client_pin "
        "JOIN " TBL_CLIENT_DOCUMENT " D ON D.client_pin = C.pin WHERE T.token = " P"1";
    const char *either_sql =
        "SELECT C.id, D.url, 1 FROM " TBL_REFRESH_TOKEN " T "
        "JOIN " TBL_CLIENT " C ON C.pin = T.client_pin "
        "JOIN " TBL_CLIENT_DOCUMENT " D ON D.client_pin = C.pin WHERE T.token = " P"1 "
        "UNION ALL "
        "SELECT C.id, D.url, 1 FROM " TBL_ACCESS_TOKEN " T "
        "JOIN " TBL_CLIENT " C ON C.pin = T.client_pin "
        "JOIN " TBL_CLIENT_DOCUMENT " D ON D.client_pin = C.pin WHERE T.token = " P"2 "
        "LIMIT 1";
    if (out_listed) *out_listed = 0;
    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, refresh_only ? refresh_sql : either_sql) != 0) {
        log_error("Failed to prepare the token's URL client lookup");
        return -1;
    }
    db_bind_text(stmt, 1, token_hash, -1);
    if (!refresh_only) db_bind_text(stmt, 2, token_hash, -1);
    int rc = db_step(stmt);
    if (rc == DB_ROW && db_column_bytes(stmt, 0) == 16) {
        const char *url = (const char *)db_column_text(stmt, 1);
        memcpy(out_client_id, db_column_blob(stmt, 0), 16);
        str_copy(out_url, url_size, url ? url : "");
        if (out_listed) *out_listed = db_column_int(stmt, 2);
        db_finalize(stmt);
        return 0;
    }
    db_finalize(stmt);
    if (rc == DB_DONE) return 1;
    log_error("Error looking up a token's URL client");
    return -1;
}

int client_document_connected_apps(db_handle_t *db, long long user_account_pin, int max,
                                   client_document_connected_t **out, int *out_count) {
    *out = NULL;
    *out_count = 0;
    /* An app is connected while the user holds a live grant of it: a refresh token, by
       idx_refresh_token_user_client, or an access token, by idx_access_token_user_client,
       which is all a sign-in that issued no refresh token leaves. A grant's newest refresh
       token is the one not exchanged; an older one, exchanged, doesn't make a connection
       of its own. When the user connected the app is when its oldest live grant began: for
       a refresh chain, the issue time of its first token (O), which the cleaner keeps while
       the chain lives, since the newest token's time is only the last refresh. */
    const char *sql =
        "SELECT C.id, C.pin, D.url, C.display_name, MIN(RS.display_name), "
        UNIX_TS("MIN(G.began)") " "
        "FROM ("
            "SELECT T.client_pin AS client_pin, O.issued_at AS began "
            "FROM " TBL_REFRESH_TOKEN " T "
            "JOIN " TBL_REFRESH_TOKEN " O ON O.id = COALESCE(T.origin_refresh_token_id, T.id) "
            "WHERE T.user_account_pin = " P"1 AND T.is_revoked = " BOOL_FALSE " "
            "AND T.is_exchanged = " BOOL_FALSE " "
            "AND (T.expected_expiry IS NULL OR T.expected_expiry > " NOW ") "
            "UNION ALL "
            "SELECT A.client_pin, A.issued_at "
            "FROM " TBL_ACCESS_TOKEN " A "
            "WHERE A.user_account_pin = " P"1 AND A.is_revoked = " BOOL_FALSE " "
            "AND A.expected_expiry > " NOW
        ") G "
        "JOIN " TBL_CLIENT " C ON C.pin = G.client_pin "
        "JOIN " TBL_CLIENT_DOCUMENT " D ON D.client_pin = C.pin "
        "JOIN " TBL_CLIENT_RESOURCE_SERVER " L ON L.client_pin = C.pin "
        "JOIN " TBL_RESOURCE_SERVER " RS ON RS.pin = L.resource_server_pin "
        "GROUP BY C.id, C.pin, D.url, C.display_name "
        "ORDER BY MIN(G.began) "
        "LIMIT " P"2";
    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare a user's connected apps");
        return -1;
    }
    db_bind_int64(stmt, 1, user_account_pin);
    db_bind_int(stmt, 2, max);

    client_document_connected_t *apps = calloc((size_t)(max > 0 ? max : 1), sizeof(*apps));
    if (!apps) {
        db_finalize(stmt);
        log_error("Failed to allocate a user's connected apps");
        return -1;
    }
    int count = 0, rc;
    while ((rc = db_step(stmt)) == DB_ROW && count < max) {
        client_document_connected_t *a = &apps[count];
        if (db_column_bytes(stmt, 0) != 16) {
            rc = -1;
            break;
        }
        memcpy(a->client_id, db_column_blob(stmt, 0), 16);
        a->client_pin = db_column_int64(stmt, 1);
        const char *url = (const char *)db_column_text(stmt, 2);
        const char *name = (const char *)db_column_text(stmt, 3);
        const char *resource = (const char *)db_column_text(stmt, 4);
        str_copy(a->url, sizeof(a->url), url ? url : "");
        str_copy(a->client_name, sizeof(a->client_name), name ? name : "");
        str_copy(a->resource_name, sizeof(a->resource_name), resource ? resource : "");
        a->connected_at = db_column_int64(stmt, 5);
        count++;
    }
    db_finalize(stmt);
    if (rc != DB_DONE && rc != DB_ROW) {
        free(apps);
        log_error("Error reading a user's connected apps");
        return -1;
    }
    *out = apps;
    *out_count = count;
    return 0;
}

int client_document_pin_by_client_id(db_handle_t *db, const unsigned char *client_id,
                                     long long *out_client_pin) {
    const char *sql =
        "SELECT C.pin FROM " TBL_CLIENT " C "
        "JOIN " TBL_CLIENT_DOCUMENT " D ON D.client_pin = C.pin WHERE C.id = " P"1";
    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare the document client lookup by ID");
        return -1;
    }
    db_bind_blob(stmt, 1, client_id, 16);
    int rc = db_step(stmt);
    if (rc == DB_ROW) {
        *out_client_pin = db_column_int64(stmt, 0);
        db_finalize(stmt);
        return 0;
    }
    db_finalize(stmt);
    if (rc == DB_DONE) return 1;
    log_error("Error looking up a document client by ID");
    return -1;
}

int client_document_url_of(db_handle_t *db, long long client_pin, char *out_url, size_t url_size) {
    const char *sql = "SELECT url FROM " TBL_CLIENT_DOCUMENT " WHERE client_pin = " P"1";
    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare the client document check");
        return -1;
    }
    db_bind_int64(stmt, 1, client_pin);
    int rc = db_step(stmt);
    if (rc == DB_ROW) {
        const char *url = (const char *)db_column_text(stmt, 0);
        if (out_url) str_copy(out_url, url_size, url ? url : "");
        db_finalize(stmt);
        return 0;
    }
    db_finalize(stmt);
    if (rc == DB_DONE) return 1;
    log_error("Error checking whether a client is a document client");
    return -1;
}
