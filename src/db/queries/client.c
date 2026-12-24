#include "db/queries/client.h"
#include "db/db_sql.h"
#include "crypto/random.h"
#include "crypto/password.h"
#include "util/log.h"
#include "util/data.h"
#include "util/str.h"
#include <openssl/crypto.h>
#include <stdio.h>
#include <string.h>

int client_create_bootstrap(db_handle_t *db, const char *org_code_name,
                             const char *code_name, const char *display_name,
                             const char *client_type, const char *grant_type,
                             const char *note,
                             int require_mfa, int access_token_ttl_seconds,
                             int issue_refresh_tokens, int refresh_token_ttl_seconds,
                             int maximum_session_seconds, int secret_rotation_seconds,
                             int is_universal,
                             unsigned char *out_id, long long *out_pin) {
    if (!db || !org_code_name || !code_name || !display_name || !client_type || !grant_type || !out_id || !out_pin) {
        log_error("Invalid arguments to client_create_bootstrap");
        return -1;
    }

    /* Generate UUID for client */
    unsigned char id[16];
    if (crypto_random_bytes(id, sizeof(id)) != 0) {
        log_error("Failed to generate UUID for client");
        return -1;
    }

    /* Insert client with subquery validation and RETURNING clause */
    const char *sql =
        "INSERT INTO " TBL_CLIENT " "
        "(id, organization_pin, code_name, display_name, client_type, grant_type, note, "
        "require_mfa, access_token_ttl_seconds, issue_refresh_tokens, "
        "refresh_token_ttl_seconds, maximum_session_seconds, secret_rotation_seconds, is_universal) "
        "SELECT " P"1, pin, " P"3, " P"4, " P"5, " P"6, " P"7, " P"8, " P"9, " P"10, " P"11, " P"12, " P"13, " P"14 "
        "FROM " TBL_ORGANIZATION " "
        "WHERE code_name = " P"2 "
        "LIMIT 1 "
        "RETURNING pin";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare client_create_bootstrap statement");
        return -1;
    }

    /* Bind parameters */
    db_bind_blob(stmt, 1, id, sizeof(id));
    db_bind_text(stmt, 2, org_code_name, -1);
    db_bind_text(stmt, 3, code_name, -1);
    db_bind_text(stmt, 4, display_name, -1);
    db_bind_text(stmt, 5, client_type, -1);
    db_bind_text(stmt, 6, grant_type, -1);

    db_bind_text_or_null(stmt, 7, note);

    db_bind_int(stmt, 8, require_mfa);
    db_bind_int(stmt, 9, access_token_ttl_seconds);
    db_bind_int(stmt, 10, issue_refresh_tokens);

    if (refresh_token_ttl_seconds >= 0) {
        db_bind_int(stmt, 11, refresh_token_ttl_seconds);
    } else {
        db_bind_null(stmt, 11);
    }

    if (maximum_session_seconds >= 0) {
        db_bind_int(stmt, 12, maximum_session_seconds);
    } else {
        db_bind_null(stmt, 12);
    }

    if (secret_rotation_seconds >= 0) {
        db_bind_int(stmt, 13, secret_rotation_seconds);
    } else {
        db_bind_null(stmt, 13);
    }

    db_bind_int(stmt, 14, is_universal);

    /* Execute and get returned pin */
    int rc = db_step(stmt);

    if (rc == DB_ROW) {
        *out_pin = db_column_int64(stmt, 0);
        db_finalize(stmt);
    } else {
        log_error("Failed to insert client: org_code_name='%s', code_name='%s'",
                  org_code_name, code_name);
        db_finalize(stmt);
        return -1;
    }

    /* Copy UUID to output */
    memcpy(out_id, id, 16);

    log_info("Created client: code_name='%s', type='%s', grant_type='%s'",
             code_name, client_type, grant_type);
    return 0;
}

int client_add_redirect_uri_bootstrap(db_handle_t *db, const unsigned char *client_id,
                            const char *redirect_uri, const char *note) {
    if (!db || !client_id || !redirect_uri) {
        log_error("Invalid arguments to client_add_redirect_uri_bootstrap");
        return -1;
    }

    /* Insert redirect URI with subquery validation */
    const char *sql =
        "INSERT INTO " TBL_CLIENT_REDIRECT_URI " (client_pin, redirect_uri, note) "
        "SELECT pin, " P"2, " P"3 "
        "FROM " TBL_CLIENT " "
        "WHERE id = " P"1 "
        "LIMIT 1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare client_add_redirect_uri_bootstrap statement");
        return -1;
    }

    db_bind_blob(stmt, 1, client_id, 16);
    db_bind_text(stmt, 2, redirect_uri, -1);

    db_bind_text_or_null(stmt, 3, note);

    int rc = db_step(stmt);
    db_finalize(stmt);

    if (rc != DB_DONE) {
        log_error("Failed to insert redirect URI");
        return -1;
    }

    log_info("Added redirect URI: uri='%s'", redirect_uri);
    return 0;
}

int client_create(db_handle_t *db,
                  long long user_account_pin,
                  long long organization_key_pin,
                  const unsigned char *organization_id,
                  const char *code_name,
                  const char *display_name,
                  const char *client_type,
                  const char *grant_type,
                  const char *note,
                  int require_mfa,
                  int access_token_ttl_seconds,
                  int issue_refresh_tokens,
                  int refresh_token_ttl_seconds,
                  int maximum_session_seconds,
                  int secret_rotation_seconds,
                  unsigned char *out_id) {
    if (!db || !organization_id || !code_name || !display_name ||
        !client_type || !grant_type || !out_id) {
        log_error("Invalid arguments to client_create");
        return -1;
    }

    /* Generate UUID for client */
    unsigned char id[16];
    if (crypto_random_bytes(id, sizeof(id)) != 0) {
        log_error("Failed to generate UUID for client");
        return -1;
    }

    const char *sql;
    int is_org_key_auth = (user_account_pin == -1);

    if (is_org_key_auth) {
        /* Org key authentication - verify key is active */
        sql =
            "INSERT INTO " TBL_CLIENT " "
            "(id, organization_pin, code_name, display_name, client_type, grant_type, note, "
            "require_mfa, access_token_ttl_seconds, issue_refresh_tokens, "
            "refresh_token_ttl_seconds, maximum_session_seconds, secret_rotation_seconds, is_universal) "
            "SELECT " P"1, o.pin, " P"3, " P"4, " P"5, " P"6, " P"7, "
            P"8, " P"9, " P"10, " P"11, " P"12, " P"13, " BOOL_FALSE " "
            "FROM " TBL_ORGANIZATION " o "
            "JOIN " TBL_ORGANIZATION_KEY " ok ON ok.organization_pin = o.pin "
            "LEFT JOIN " TBL_CLIENT " existing_code "
            "  ON existing_code.organization_pin = o.pin "
            "  AND existing_code.code_name = " P"3 "
            "  AND existing_code.is_active = " BOOL_TRUE " "
            "WHERE o.id = " P"2 "
            "AND ok.pin = " P"14 "
            "AND ok.is_active = " BOOL_TRUE " "
            "AND existing_code.pin IS NULL "
            "LIMIT 1 "
            "RETURNING pin";
    } else {
        /* Session authentication - verify user is org admin */
        sql =
            "INSERT INTO " TBL_CLIENT " "
            "(id, organization_pin, code_name, display_name, client_type, grant_type, note, "
            "require_mfa, access_token_ttl_seconds, issue_refresh_tokens, "
            "refresh_token_ttl_seconds, maximum_session_seconds, secret_rotation_seconds, is_universal) "
            "SELECT " P"1, o.pin, " P"3, " P"4, " P"5, " P"6, " P"7, "
            P"8, " P"9, " P"10, " P"11, " P"12, " P"13, " BOOL_FALSE " "
            "FROM " TBL_ORGANIZATION " o "
            "JOIN " TBL_ORGANIZATION_ADMIN " oa ON oa.organization_pin = o.pin "
            "JOIN " TBL_USER_ACCOUNT " ua ON ua.pin = oa.user_account_pin "
            "LEFT JOIN " TBL_CLIENT " existing_code "
            "  ON existing_code.organization_pin = o.pin "
            "  AND existing_code.code_name = " P"3 "
            "  AND existing_code.is_active = " BOOL_TRUE " "
            "WHERE o.id = " P"2 "
            "AND oa.user_account_pin = " P"14 "
            "AND ua.is_active = " BOOL_TRUE " "
            "AND existing_code.pin IS NULL "
            "LIMIT 1 "
            "RETURNING pin";
    }

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare client_create statement");
        return -1;
    }

    /* Bind parameters */
    db_bind_blob(stmt, 1, id, sizeof(id));
    db_bind_blob(stmt, 2, organization_id, 16);
    db_bind_text(stmt, 3, code_name, -1);
    db_bind_text(stmt, 4, display_name, -1);
    db_bind_text(stmt, 5, client_type, -1);
    db_bind_text(stmt, 6, grant_type, -1);

    db_bind_text_or_null(stmt, 7, note);

    db_bind_int(stmt, 8, require_mfa);
    db_bind_int(stmt, 9, access_token_ttl_seconds);
    db_bind_int(stmt, 10, issue_refresh_tokens);

    if (refresh_token_ttl_seconds >= 0) {
        db_bind_int(stmt, 11, refresh_token_ttl_seconds);
    } else {
        db_bind_null(stmt, 11);
    }

    if (maximum_session_seconds >= 0) {
        db_bind_int(stmt, 12, maximum_session_seconds);
    } else {
        db_bind_null(stmt, 12);
    }

    if (secret_rotation_seconds >= 0) {
        db_bind_int(stmt, 13, secret_rotation_seconds);
    } else {
        db_bind_null(stmt, 13);
    }

    if (is_org_key_auth) {
        db_bind_int64(stmt, 14, organization_key_pin);
    } else {
        db_bind_int64(stmt, 14, user_account_pin);
    }

    /* Execute and verify a row was actually inserted */
    int rc = db_step(stmt);

    db_finalize(stmt);
    if (rc != DB_ROW) {
        /* The caller checked the organization and the code name first, so nothing
           matching means one of them changed since */
        log_error(rc == DB_DONE
                  ? "Client not inserted: its organization or an active client changed "
                    "since the check"
                  : "Failed to insert client");
        return -1;
    }

    /* Return the generated ID */
    memcpy(out_id, id, 16);

    log_info("Created client: code_name='%s', type='%s', grant='%s'",
             code_name, client_type, grant_type);
    return 0;
}

int client_link_resource_server_bootstrap(db_handle_t *db, const char *org_code_name,
                                           const unsigned char *client_id,
                                           const char *resource_server_address) {
    if (!db || !org_code_name || !client_id || !resource_server_address) {
        log_error("Invalid arguments to client_link_resource_server_bootstrap");
        return -1;
    }

    /* Insert client-resource-server link with composite FK validation and anti-join for idempotency */
    const char *sql =
        "INSERT INTO " TBL_CLIENT_RESOURCE_SERVER " (organization_pin, client_pin, resource_server_pin) "
        "SELECT C.pin, A.pin, B.pin "
        "FROM " TBL_ORGANIZATION " C "
        "JOIN " TBL_CLIENT " A ON A.organization_pin = C.pin "
        "JOIN " TBL_RESOURCE_SERVER " B ON B.organization_pin = C.pin "
        "LEFT JOIN " TBL_CLIENT_RESOURCE_SERVER " D "
        "  ON D.client_pin = A.pin AND D.resource_server_pin = B.pin "
        "WHERE C.code_name = " P"1 "
        "AND A.id = " P"2 "
        "AND B.address = " P"3 "
        "AND D.pin IS NULL "
        "LIMIT 1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare client_link_resource_server_bootstrap statement");
        return -1;
    }

    db_bind_text(stmt, 1, org_code_name, -1);
    db_bind_blob(stmt, 2, client_id, 16);
    db_bind_text(stmt, 3, resource_server_address, -1);

    int rc = db_step(stmt);
    db_finalize(stmt);

    if (rc != DB_DONE) {
        log_error("Failed to link client to resource server: org='%s', address='%s'",
                  org_code_name, resource_server_address);
        return -1;
    }

    log_info("Linked client to resource server: org='%s', address='%s'",
             org_code_name, resource_server_address);
    return 0;
}

int client_list_all(db_handle_t *db, long long user_account_pin,
                    long long organization_key_pin,
                    const unsigned char *organization_id,
                    int limit, int offset,
                    const int *filter_is_active,
                    client_data_t **out_clients, int *out_count,
                    int *out_total) {
    if (!db || !organization_id || !out_clients || !out_count) {
        log_error("Invalid arguments to client_list_all");
        return -1;
    }

    if (limit <= 0 || offset < 0) {
        log_error("Invalid limit/offset parameters: limit=%d, offset=%d", limit, offset);
        return -1;
    }

    int is_org_key_auth = (user_account_pin == -1);
    const char *sql_session =
        "SELECT c.id, c.pin, c.organization_pin, c.code_name, c.display_name, "
        "c.client_type, c.grant_type, c.note, c.require_mfa, "
        "c.access_token_ttl_seconds, c.issue_refresh_tokens, "
        "c.refresh_token_ttl_seconds, c.maximum_session_seconds, "
        "c.secret_rotation_seconds, c.is_universal, c.is_active, "
        "COUNT(*) OVER() as total_count "
        "FROM " TBL_CLIENT " c "
        "JOIN " TBL_ORGANIZATION " o ON o.pin = c.organization_pin "
        "JOIN " TBL_ORGANIZATION_ADMIN " oa ON oa.organization_pin = c.organization_pin "
        "JOIN " TBL_USER_ACCOUNT " ua ON ua.pin = oa.user_account_pin "
        "WHERE o.id = " P"1 "
        "AND oa.user_account_pin = " P"2 "
        "AND ua.is_active = " BOOL_TRUE " ";

    const char *sql_org_key =
        "SELECT c.id, c.pin, c.organization_pin, c.code_name, c.display_name, "
        "c.client_type, c.grant_type, c.note, c.require_mfa, "
        "c.access_token_ttl_seconds, c.issue_refresh_tokens, "
        "c.refresh_token_ttl_seconds, c.maximum_session_seconds, "
        "c.secret_rotation_seconds, c.is_universal, c.is_active, "
        "COUNT(*) OVER() as total_count "
        "FROM " TBL_CLIENT " c "
        "JOIN " TBL_ORGANIZATION " o ON o.pin = c.organization_pin "
        "JOIN " TBL_ORGANIZATION_KEY " ok ON ok.organization_pin = c.organization_pin "
        "WHERE o.id = " P"1 "
        "AND ok.pin = " P"2 "
        "AND ok.is_active = " BOOL_TRUE " ";

    /* Build query with optional is_active filter */
    char sql[1024];
    size_t pos = 0;
    int build_rc = 0;
    build_rc |= str_appendf(sql, sizeof(sql), &pos, "%s",
                            is_org_key_auth ? sql_org_key : sql_session);

    /* Add is_active filter if specified */
    int param_count = 3;  /* Next parameter after ?1 (org_id) and ?2 (auth_pin) */
    if (filter_is_active) {
        build_rc |= str_appendf(sql, sizeof(sql), &pos, "AND c.is_active = " P"%d ", param_count++);
    }

    build_rc |= str_appendf(sql, sizeof(sql), &pos,
        /* A retired client keeps its code name, so names repeat, and pages would
           overlap or skip rows wherever the order between equals isn't fixed */
        "ORDER BY c.code_name, c.pin "
        "LIMIT " P"%d OFFSET " P"%d", param_count, param_count + 1);

    if (build_rc != 0) {
        log_error("client_list_all SQL exceeded its %zu-byte buffer", sizeof(sql));
        return -1;
    }

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare client_list_all statement");
        return -1;
    }

    /* Bind parameters */
    int param = 1;
    db_bind_blob(stmt, param++, organization_id, 16);
    if (is_org_key_auth) {
        db_bind_int64(stmt, param++, organization_key_pin);
    } else {
        db_bind_int64(stmt, param++, user_account_pin);
    }

    /* Bind filter if present */
    if (filter_is_active) {
        db_bind_int(stmt, param++, *filter_is_active);
    }

    db_bind_int(stmt, param++, limit);
    db_bind_int(stmt, param++, offset);

    /* Build linked list of results */
    db_result_node_t *list = NULL, *list_tail = NULL;
    int total_count = 0;
    int first_row = 1;

    int rc;
    while ((rc = db_step(stmt)) == DB_ROW) {
        client_data_t client;
        memset(&client, 0, sizeof(client));

        if (first_row) {
            total_count = db_column_int(stmt, 16);
            first_row = 0;
        }

        /* Extract id */
        const unsigned char *id_blob = db_column_blob(stmt, 0);
        int blob_len = db_column_bytes(stmt, 0);
        if (blob_len == 16) {
            memcpy(client.id, id_blob, 16);
        }

        /* Extract scalar fields */
        client.pin = db_column_int64(stmt, 1);
        client.organization_pin = db_column_int64(stmt, 2);

        const char *code_name = db_column_text(stmt, 3);
        if (code_name) {
            str_copy(client.code_name, sizeof(client.code_name), code_name);
        }

        const char *display_name = db_column_text(stmt, 4);
        if (display_name) {
            str_copy(client.display_name, sizeof(client.display_name), display_name);
        }

        const char *client_type = db_column_text(stmt, 5);
        if (client_type) {
            str_copy(client.client_type, sizeof(client.client_type), client_type);
        }

        const char *grant_type = db_column_text(stmt, 6);
        if (grant_type) {
            str_copy(client.grant_type, sizeof(client.grant_type), grant_type);
        }

        const char *note = db_column_text(stmt, 7);
        if (note && db_column_type(stmt, 7) != DB_NULL) {
            str_copy(client.note, sizeof(client.note), note);
        }

        client.require_mfa = db_column_int(stmt, 8);
        client.access_token_ttl_seconds = db_column_int(stmt, 9);
        client.issue_refresh_tokens = db_column_int(stmt, 10);

        /* Handle nullable integer fields (use -1 as sentinel for NULL) */
        if (db_column_type(stmt, 11) == DB_NULL) {
            client.refresh_token_ttl_seconds = -1;
        } else {
            client.refresh_token_ttl_seconds = db_column_int(stmt, 11);
        }

        if (db_column_type(stmt, 12) == DB_NULL) {
            client.maximum_session_seconds = -1;
        } else {
            client.maximum_session_seconds = db_column_int(stmt, 12);
        }

        if (db_column_type(stmt, 13) == DB_NULL) {
            client.secret_rotation_seconds = -1;
        } else {
            client.secret_rotation_seconds = db_column_int(stmt, 13);
        }

        client.is_universal = db_column_int(stmt, 14);
        client.is_active = db_column_int(stmt, 15);

        /* Append to list */
        if (db_results_append(&list, &list_tail, &client, sizeof(client)) != 0) {
            db_finalize(stmt);
            db_results_free(list);
            log_error("Failed to append client to result list");
            return -1;
        }
    }

    db_finalize(stmt);

    if (rc != DB_DONE) {
        log_error("Error listing clients");
        db_results_free(list);
        return -1;
    }

    /* Convert list to array */
    int count;
    client_data_t *clients = DB_RESULTS_TO_ARRAY(list, &count, client_data_t);

    /* Handle empty result */
    if (count == 0) {
        *out_clients = NULL;
        *out_count = 0;
        if (out_total) *out_total = 0;
        log_info("No clients found");
        return 0;
    }

    if (!clients) {
        log_error("Failed to convert client list to array");
        *out_count = 0;
        if (out_total) *out_total = 0;
        return -1;
    }

    *out_clients = clients;
    *out_count = count;
    if (out_total) *out_total = total_count;

    log_info("Found %d client%s (limit=%d, offset=%d)",
             count, count == 1 ? "" : "s", limit, offset);
    return 0;
}

int client_get_by_id(db_handle_t *db, const unsigned char *client_id,
                     long long user_account_pin,
                     long long organization_key_pin,
                     client_data_t *out_client) {
    if (!db || !client_id || !out_client) {
        log_error("Invalid arguments to client_get_by_id");
        return -1;
    }

    const char *sql;
    int is_org_key_auth = (user_account_pin == -1);

    if (is_org_key_auth) {
        /* Org key authentication - verify key is active */
        sql =
            "SELECT c.id, c.pin, c.organization_pin, c.code_name, c.display_name, "
            "c.client_type, c.grant_type, c.note, c.require_mfa, "
            "c.access_token_ttl_seconds, c.issue_refresh_tokens, "
            "c.refresh_token_ttl_seconds, c.maximum_session_seconds, "
            "c.secret_rotation_seconds, c.is_universal, c.is_active "
            "FROM " TBL_CLIENT " c "
            "JOIN " TBL_ORGANIZATION_KEY " ok ON ok.organization_pin = c.organization_pin "
            "WHERE c.id = " P"1 "
            "AND ok.pin = " P"2 "
            "AND ok.is_active = " BOOL_TRUE " "
            "LIMIT 1";
    } else {
        /* Session authentication - verify user is org admin */
        sql =
            "SELECT c.id, c.pin, c.organization_pin, c.code_name, c.display_name, "
            "c.client_type, c.grant_type, c.note, c.require_mfa, "
            "c.access_token_ttl_seconds, c.issue_refresh_tokens, "
            "c.refresh_token_ttl_seconds, c.maximum_session_seconds, "
            "c.secret_rotation_seconds, c.is_universal, c.is_active "
            "FROM " TBL_CLIENT " c "
            "JOIN " TBL_ORGANIZATION_ADMIN " oa ON oa.organization_pin = c.organization_pin "
            "JOIN " TBL_USER_ACCOUNT " ua ON ua.pin = oa.user_account_pin "
            "WHERE c.id = " P"1 "
            "AND oa.user_account_pin = " P"2 "
            "AND ua.is_active = " BOOL_TRUE " "
            "LIMIT 1";
    }

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare client_get_by_id statement");
        return -1;
    }

    db_bind_blob(stmt, 1, client_id, 16);
    if (is_org_key_auth) {
        db_bind_int64(stmt, 2, organization_key_pin);
    } else {
        db_bind_int64(stmt, 2, user_account_pin);
    }

    int rc = db_step(stmt);

    if (rc != DB_ROW) {
        db_finalize(stmt);
        if (rc == DB_DONE) {
            log_debug("Client not found or user not authorized");
            return 1;
        }
        log_error("Failed to look up client");
        return -1;
    }

    memset(out_client, 0, sizeof(*out_client));

    /* Extract id */
    const unsigned char *id_blob = db_column_blob(stmt, 0);
    int blob_len = db_column_bytes(stmt, 0);
    if (blob_len == 16) {
        memcpy(out_client->id, id_blob, 16);
    }

    /* Extract scalar fields */
    out_client->pin = db_column_int64(stmt, 1);
    out_client->organization_pin = db_column_int64(stmt, 2);

    const char *code_name = db_column_text(stmt, 3);
    if (code_name) {
        str_copy(out_client->code_name, sizeof(out_client->code_name), code_name);
    }

    const char *display_name = db_column_text(stmt, 4);
    if (display_name) {
        str_copy(out_client->display_name, sizeof(out_client->display_name), display_name);
    }

    const char *client_type = db_column_text(stmt, 5);
    if (client_type) {
        str_copy(out_client->client_type, sizeof(out_client->client_type), client_type);
    }

    const char *grant_type = db_column_text(stmt, 6);
    if (grant_type) {
        str_copy(out_client->grant_type, sizeof(out_client->grant_type), grant_type);
    }

    const char *note = db_column_text(stmt, 7);
    if (note && db_column_type(stmt, 7) != DB_NULL) {
        str_copy(out_client->note, sizeof(out_client->note), note);
    }

    out_client->require_mfa = db_column_int(stmt, 8);
    out_client->access_token_ttl_seconds = db_column_int(stmt, 9);
    out_client->issue_refresh_tokens = db_column_int(stmt, 10);

    /* Handle nullable integer fields (use -1 as sentinel for NULL) */
    if (db_column_type(stmt, 11) == DB_NULL) {
        out_client->refresh_token_ttl_seconds = -1;
    } else {
        out_client->refresh_token_ttl_seconds = db_column_int(stmt, 11);
    }

    if (db_column_type(stmt, 12) == DB_NULL) {
        out_client->maximum_session_seconds = -1;
    } else {
        out_client->maximum_session_seconds = db_column_int(stmt, 12);
    }

    if (db_column_type(stmt, 13) == DB_NULL) {
        out_client->secret_rotation_seconds = -1;
    } else {
        out_client->secret_rotation_seconds = db_column_int(stmt, 13);
    }

    out_client->is_universal = db_column_int(stmt, 14);
    out_client->is_active = db_column_int(stmt, 15);

    db_finalize(stmt);
    return 0;
}

int client_update(db_handle_t *db, const unsigned char *client_id,
                  long long user_account_pin,
                  long long organization_key_pin,
                  const char *display_name, const char *note,
                  const int *require_mfa,
                  const int *access_token_ttl_seconds,
                  const int *issue_refresh_tokens,
                  const int *refresh_token_ttl_seconds,
                  const int *maximum_session_seconds,
                  const int *secret_rotation_seconds,
                  const int *is_active) {
    if (!db || !client_id) {
        log_error("Invalid arguments to client_update");
        return -1;
    }

    /* At least one field must be updated */
    if (!display_name && !note && !require_mfa && !access_token_ttl_seconds &&
        !issue_refresh_tokens && !refresh_token_ttl_seconds &&
        !maximum_session_seconds && !secret_rotation_seconds && !is_active) {
        log_error("No fields to update in client_update");
        return -1;
    }

    int is_org_key_auth = (user_account_pin == -1);

    /* Build UPDATE query dynamically */
    char sql[3072];
    size_t pos = 0;
    int build_rc = 0;
    int param = 3;  /* ?1 is client_id, ?2 is auth PIN (user or key) */
    int conditions = 0;

    /* Start with UPDATE SET */
    build_rc |= str_appendf(sql, sizeof(sql), &pos,
        "UPDATE " TBL_CLIENT " SET updated_at = " NOW "");

    /* Add SET clauses */
    if (display_name) {
        build_rc |= str_appendf(sql, sizeof(sql), &pos, ", display_name = " P"%d", param++);
    }
    if (note) {
        if (note[0] == '\0') {
            build_rc |= str_appendf(sql, sizeof(sql), &pos, ", note = NULL");
        } else {
            build_rc |= str_appendf(sql, sizeof(sql), &pos, ", note = " P"%d", param++);
        }
    }
    if (require_mfa) {
        build_rc |= str_appendf(sql, sizeof(sql), &pos, ", require_mfa = " P"%d", param++);
    }
    if (access_token_ttl_seconds) {
        build_rc |= str_appendf(sql, sizeof(sql), &pos, ", access_token_ttl_seconds = " P"%d", param++);
    }
    if (issue_refresh_tokens) {
        build_rc |= str_appendf(sql, sizeof(sql), &pos, ", issue_refresh_tokens = " P"%d", param++);
    }
    if (refresh_token_ttl_seconds) {
        if (*refresh_token_ttl_seconds < 0) {
            build_rc |= str_appendf(sql, sizeof(sql), &pos, ", refresh_token_ttl_seconds = NULL");
        } else {
            build_rc |= str_appendf(sql, sizeof(sql), &pos, ", refresh_token_ttl_seconds = " P"%d", param++);
        }
    }
    if (maximum_session_seconds) {
        if (*maximum_session_seconds < 0) {
            build_rc |= str_appendf(sql, sizeof(sql), &pos, ", maximum_session_seconds = NULL");
        } else {
            build_rc |= str_appendf(sql, sizeof(sql), &pos, ", maximum_session_seconds = " P"%d", param++);
        }
    }
    if (secret_rotation_seconds) {
        if (*secret_rotation_seconds < 0) {
            build_rc |= str_appendf(sql, sizeof(sql), &pos, ", secret_rotation_seconds = NULL");
        } else {
            build_rc |= str_appendf(sql, sizeof(sql), &pos, ", secret_rotation_seconds = " P"%d", param++);
        }
    }
    if (is_active) {
        build_rc |= str_appendf(sql, sizeof(sql), &pos, ", is_active = " P"%d", param++);
    }

    /* Build WHERE clause with dual-auth security check */
    build_rc |= str_appendf(sql, sizeof(sql), &pos, " WHERE id = " P"1 AND EXISTS (");

    if (is_org_key_auth) {
        /* Org key auth - verify key is active */
        build_rc |= str_appendf(sql, sizeof(sql), &pos,
            "SELECT 1 FROM " TBL_ORGANIZATION_KEY " ok "
            "WHERE ok.organization_pin = " TBL_CLIENT ".organization_pin "
            "AND ok.pin = " P"2 "
            "AND ok.is_active = " BOOL_TRUE);
    } else {
        /* Session auth - verify user is org admin */
        build_rc |= str_appendf(sql, sizeof(sql), &pos,
            "SELECT 1 FROM " TBL_ORGANIZATION_ADMIN " oa "
            "JOIN " TBL_USER_ACCOUNT " ua ON ua.pin = oa.user_account_pin "
            "WHERE oa.organization_pin = " TBL_CLIENT ".organization_pin "
            "AND oa.user_account_pin = " P"2 "
            "AND ua.is_active = " BOOL_TRUE);
    }

    build_rc |= str_appendf(sql, sizeof(sql), &pos, ") ");

    /* Uniqueness among active clients isn't decided here: the caller checks it
       first (client_active_code_name_taken), and the partial unique index is the
       database's backstop. */

    build_rc |= str_appendf(sql, sizeof(sql), &pos, "AND (");

    /* Add WHERE conditions (prevent no-op updates) */
    param = 3;
    if (display_name) {
        if (conditions++ > 0) {
            build_rc |= str_appendf(sql, sizeof(sql), &pos, " OR ");
        }
        build_rc |= str_appendf(sql, sizeof(sql), &pos,
            "display_name IS DISTINCT FROM " P"%d", param++);
    }
    if (note) {
        if (conditions++ > 0) {
            build_rc |= str_appendf(sql, sizeof(sql), &pos, " OR ");
        }
        if (note[0] == '\0') {
            build_rc |= str_appendf(sql, sizeof(sql), &pos, "note IS NOT NULL");
        } else {
            build_rc |= str_appendf(sql, sizeof(sql), &pos,
                "note IS DISTINCT FROM " P"%d", param++);
        }
    }
    if (require_mfa) {
        if (conditions++ > 0) {
            build_rc |= str_appendf(sql, sizeof(sql), &pos, " OR ");
        }
        build_rc |= str_appendf(sql, sizeof(sql), &pos,
            "require_mfa IS DISTINCT FROM " P"%d", param++);
    }
    if (access_token_ttl_seconds) {
        if (conditions++ > 0) {
            build_rc |= str_appendf(sql, sizeof(sql), &pos, " OR ");
        }
        build_rc |= str_appendf(sql, sizeof(sql), &pos,
            "access_token_ttl_seconds IS DISTINCT FROM " P"%d", param++);
    }
    if (issue_refresh_tokens) {
        if (conditions++ > 0) {
            build_rc |= str_appendf(sql, sizeof(sql), &pos, " OR ");
        }
        build_rc |= str_appendf(sql, sizeof(sql), &pos,
            "issue_refresh_tokens IS DISTINCT FROM " P"%d", param++);
    }
    if (refresh_token_ttl_seconds) {
        if (conditions++ > 0) {
            build_rc |= str_appendf(sql, sizeof(sql), &pos, " OR ");
        }
        if (*refresh_token_ttl_seconds < 0) {
            build_rc |= str_appendf(sql, sizeof(sql), &pos,
                "refresh_token_ttl_seconds IS NOT NULL");
        } else {
            build_rc |= str_appendf(sql, sizeof(sql), &pos,
                "refresh_token_ttl_seconds IS DISTINCT FROM " P"%d", param++);
        }
    }
    if (maximum_session_seconds) {
        if (conditions++ > 0) {
            build_rc |= str_appendf(sql, sizeof(sql), &pos, " OR ");
        }
        if (*maximum_session_seconds < 0) {
            build_rc |= str_appendf(sql, sizeof(sql), &pos,
                "maximum_session_seconds IS NOT NULL");
        } else {
            build_rc |= str_appendf(sql, sizeof(sql), &pos,
                "maximum_session_seconds IS DISTINCT FROM " P"%d", param++);
        }
    }
    if (secret_rotation_seconds) {
        if (conditions++ > 0) {
            build_rc |= str_appendf(sql, sizeof(sql), &pos, " OR ");
        }
        if (*secret_rotation_seconds < 0) {
            build_rc |= str_appendf(sql, sizeof(sql), &pos,
                "secret_rotation_seconds IS NOT NULL");
        } else {
            build_rc |= str_appendf(sql, sizeof(sql), &pos,
                "secret_rotation_seconds IS DISTINCT FROM " P"%d", param++);
        }
    }
    if (is_active) {
        if (conditions++ > 0) {
            build_rc |= str_appendf(sql, sizeof(sql), &pos, " OR ");
        }
        build_rc |= str_appendf(sql, sizeof(sql), &pos,
            "is_active IS DISTINCT FROM " P"%d", param++);
    }

    /* Close WHERE clause */
    build_rc |= str_appendf(sql, sizeof(sql), &pos, ")");

    if (build_rc != 0) {
        log_error("client_update SQL exceeded its %zu-byte buffer", sizeof(sql));
        return -1;
    }

    /* Prepare statement */
    db_stmt_t *stmt = NULL;
    if (db_prepare_once(db, &stmt, sql) != 0) {
        log_error("Failed to prepare client_update statement");
        return -1;
    }

    /* Bind parameters */
    db_bind_blob(stmt, 1, client_id, 16);
    if (is_org_key_auth) {
        db_bind_int64(stmt, 2, organization_key_pin);
    } else {
        db_bind_int64(stmt, 2, user_account_pin);
    }

    param = 3;
    if (display_name) {
        db_bind_text(stmt, param++, display_name, -1);
    }
    if (note && note[0] != '\0') {
        db_bind_text(stmt, param++, note, -1);
    }
    if (require_mfa) {
        db_bind_int(stmt, param++, *require_mfa);
    }
    if (access_token_ttl_seconds) {
        db_bind_int(stmt, param++, *access_token_ttl_seconds);
    }
    if (issue_refresh_tokens) {
        db_bind_int(stmt, param++, *issue_refresh_tokens);
    }
    if (refresh_token_ttl_seconds && *refresh_token_ttl_seconds >= 0) {
        db_bind_int(stmt, param++, *refresh_token_ttl_seconds);
    }
    if (maximum_session_seconds && *maximum_session_seconds >= 0) {
        db_bind_int(stmt, param++, *maximum_session_seconds);
    }
    if (secret_rotation_seconds && *secret_rotation_seconds >= 0) {
        db_bind_int(stmt, param++, *secret_rotation_seconds);
    }
    if (is_active) {
        db_bind_int(stmt, param++, *is_active);
    }

    int rc = db_step(stmt);
    db_finalize(stmt);

    if (rc != DB_DONE) {
        log_error("Failed to update client");
        return -1;
    }

    log_info("Updated client");
    return 0;
}

int client_active_code_name_taken(db_handle_t *db, long long organization_pin,
                                  long long client_pin, const char *code_name) {
    if (!db || !code_name) {
        log_error("Invalid arguments to client_active_code_name_taken");
        return -1;
    }

    const char *sql =
        "SELECT 1 FROM " TBL_CLIENT " "
        "WHERE organization_pin = " P"1 "
        "AND pin <> " P"2 "
        "AND code_name = " P"3 "
        "AND is_active = " BOOL_TRUE " "
        "LIMIT 1";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare client_active_code_name_taken statement");
        return -1;
    }

    db_bind_int64(stmt, 1, organization_pin);
    db_bind_int64(stmt, 2, client_pin);
    db_bind_text(stmt, 3, code_name, -1);

    int rc = db_step(stmt);
    db_finalize(stmt);

    if (rc != DB_ROW && rc != DB_DONE) {
        log_error("Failed to check client code name uniqueness");
        return -1;
    }

    return rc == DB_ROW ? 1 : 0;
}

int client_redirect_uri_list(db_handle_t *db, long long user_account_pin,
                              long long organization_key_pin,
                              const unsigned char *client_id,
                              int limit, int offset,
                              client_redirect_uri_data_t **out_uris,
                              int *out_count,
                              int *out_total) {
    if (!db || !client_id || !out_uris || !out_count) {
        log_error("Invalid arguments to client_redirect_uri_list");
        return -1;
    }

    if (limit <= 0 || offset < 0) {
        log_error("Invalid limit/offset parameters: limit=%d, offset=%d", limit, offset);
        return -1;
    }

    const char *sql;
    int is_org_key_auth = (user_account_pin == -1);

    if (is_org_key_auth) {
        /* Org key authentication - verify key is active */
        sql =
            "SELECT cru.redirect_uri, cru.note, "
            "COUNT(*) OVER() as total_count "
            "FROM " TBL_CLIENT_REDIRECT_URI " cru "
            "JOIN " TBL_CLIENT " c ON c.pin = cru.client_pin "
            "JOIN " TBL_ORGANIZATION_KEY " ok ON ok.organization_pin = c.organization_pin "
            "WHERE c.id = " P"1 "
            "AND ok.pin = " P"2 "
            "AND ok.is_active = " BOOL_TRUE " "
            "ORDER BY cru.redirect_uri "
            "LIMIT " P"3 OFFSET " P"4";
    } else {
        /* Session authentication - verify user is org admin */
        sql =
            "SELECT cru.redirect_uri, cru.note, "
            "COUNT(*) OVER() as total_count "
            "FROM " TBL_CLIENT_REDIRECT_URI " cru "
            "JOIN " TBL_CLIENT " c ON c.pin = cru.client_pin "
            "JOIN " TBL_ORGANIZATION_ADMIN " oa ON oa.organization_pin = c.organization_pin "
            "JOIN " TBL_USER_ACCOUNT " ua ON ua.pin = oa.user_account_pin "
            "WHERE c.id = " P"1 "
            "AND oa.user_account_pin = " P"2 "
            "AND ua.is_active = " BOOL_TRUE " "
            "ORDER BY cru.redirect_uri "
            "LIMIT " P"3 OFFSET " P"4";
    }

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare client_redirect_uri_list statement");
        return -1;
    }

    db_bind_blob(stmt, 1, client_id, 16);
    if (is_org_key_auth) {
        db_bind_int64(stmt, 2, organization_key_pin);
    } else {
        db_bind_int64(stmt, 2, user_account_pin);
    }
    db_bind_int(stmt, 3, limit);
    db_bind_int(stmt, 4, offset);

    /* Build linked list of results */
    db_result_node_t *list = NULL, *list_tail = NULL;
    int total_count = 0;
    int first_row = 1;

    int rc;
    while ((rc = db_step(stmt)) == DB_ROW) {
        client_redirect_uri_data_t uri;
        memset(&uri, 0, sizeof(uri));

        if (first_row) {
            total_count = db_column_int(stmt, 2);
            first_row = 0;
        }

        const char *redirect_uri = db_column_text(stmt, 0);
        if (redirect_uri) {
            str_copy(uri.redirect_uri, sizeof(uri.redirect_uri), redirect_uri);
        }

        const char *note = db_column_text(stmt, 1);
        if (note && db_column_type(stmt, 1) != DB_NULL) {
            str_copy(uri.note, sizeof(uri.note), note);
        }

        /* Append to list */
        if (db_results_append(&list, &list_tail, &uri, sizeof(uri)) != 0) {
            db_finalize(stmt);
            db_results_free(list);
            log_error("Failed to append redirect URI to result list");
            return -1;
        }
    }

    db_finalize(stmt);

    if (rc != DB_DONE) {
        log_error("Error listing redirect URIs");
        db_results_free(list);
        return -1;
    }

    /* Convert list to array */
    int count;
    client_redirect_uri_data_t *uris = DB_RESULTS_TO_ARRAY(list, &count, client_redirect_uri_data_t);

    /* Handle empty result */
    if (count == 0) {
        *out_uris = NULL;
        *out_count = 0;
        if (out_total) *out_total = 0;
        log_info("No redirect URIs found");
        return 0;
    }

    if (!uris) {
        log_error("Failed to convert redirect URI list to array");
        *out_count = 0;
        if (out_total) *out_total = 0;
        return -1;
    }

    *out_uris = uris;
    *out_count = count;
    if (out_total) *out_total = total_count;

    log_info("Found %d redirect URI%s (limit=%d, offset=%d)",
             count, count == 1 ? "" : "s", limit, offset);
    return 0;
}

int client_redirect_uri_create(db_handle_t *db, long long user_account_pin,
                                long long organization_key_pin,
                                const unsigned char *client_id,
                                const char *redirect_uri,
                                const char *note) {
    if (!db || !client_id || !redirect_uri) {
        log_error("Invalid arguments to client_redirect_uri_create");
        return -1;
    }

    const char *sql;
    int is_org_key_auth = (user_account_pin == -1);

    if (is_org_key_auth) {
        /* Org key authentication - verify key is active */
        sql =
            "INSERT INTO " TBL_CLIENT_REDIRECT_URI " (client_pin, redirect_uri, note) "
            "SELECT c.pin, " P"2, " P"3 "
            "FROM " TBL_CLIENT " c "
            "JOIN " TBL_ORGANIZATION_KEY " ok ON ok.organization_pin = c.organization_pin "
            "WHERE c.id = " P"1 "
            "AND ok.pin = " P"4 "
            "AND ok.is_active = " BOOL_TRUE " "
            "LIMIT 1 "
            "RETURNING pin";
    } else {
        /* Session authentication - verify user is org admin */
        sql =
            "INSERT INTO " TBL_CLIENT_REDIRECT_URI " (client_pin, redirect_uri, note) "
            "SELECT c.pin, " P"2, " P"3 "
            "FROM " TBL_CLIENT " c "
            "JOIN " TBL_ORGANIZATION_ADMIN " oa ON oa.organization_pin = c.organization_pin "
            "JOIN " TBL_USER_ACCOUNT " ua ON ua.pin = oa.user_account_pin "
            "WHERE c.id = " P"1 "
            "AND oa.user_account_pin = " P"4 "
            "AND ua.is_active = " BOOL_TRUE " "
            "LIMIT 1 "
            "RETURNING pin";
    }

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare client_redirect_uri_create statement");
        return -1;
    }

    db_bind_blob(stmt, 1, client_id, 16);
    db_bind_text(stmt, 2, redirect_uri, -1);

    db_bind_text_or_null(stmt, 3, note);

    if (is_org_key_auth) {
        db_bind_int64(stmt, 4, organization_key_pin);
    } else {
        db_bind_int64(stmt, 4, user_account_pin);
    }

    int rc = db_step(stmt);
    db_finalize(stmt);

    /* Authorization lives in the WHERE clause, so "not yours / not there" is a
       statement that inserts nothing and still completes. RETURNING is what
       tells that apart from success. */
    if (rc == DB_DONE) {
        log_info("Redirect URI not created: client not found or caller not authorized");
        return 1;
    }
    if (rc != DB_ROW) {
        log_error("Failed to create redirect URI");
        return -1;
    }

    log_info("Created redirect URI: uri='%s'", redirect_uri);
    return 0;
}

int client_redirect_uri_delete(db_handle_t *db, long long user_account_pin,
                                long long organization_key_pin,
                                const unsigned char *client_id,
                                const char *redirect_uri) {
    if (!db || !client_id || !redirect_uri) {
        log_error("Invalid arguments to client_redirect_uri_delete");
        return -1;
    }

    const char *sql;
    int is_org_key_auth = (user_account_pin == -1);

    if (is_org_key_auth) {
        /* Org key authentication - verify key is active */
        sql =
            "DELETE FROM " TBL_CLIENT_REDIRECT_URI " "
            "WHERE client_pin = ("
                "SELECT c.pin FROM " TBL_CLIENT " c "
                "JOIN " TBL_ORGANIZATION_KEY " ok ON ok.organization_pin = c.organization_pin "
                "WHERE c.id = " P"1 "
                "AND ok.pin = " P"3 "
                "AND ok.is_active = " BOOL_TRUE " "
                "LIMIT 1"
            ") "
            "AND redirect_uri = " P"2 "
            "RETURNING pin";
    } else {
        /* Session authentication - verify user is org admin */
        sql =
            "DELETE FROM " TBL_CLIENT_REDIRECT_URI " "
            "WHERE client_pin = ("
                "SELECT c.pin FROM " TBL_CLIENT " c "
                "JOIN " TBL_ORGANIZATION_ADMIN " oa ON oa.organization_pin = c.organization_pin "
                "JOIN " TBL_USER_ACCOUNT " ua ON ua.pin = oa.user_account_pin "
                "WHERE c.id = " P"1 "
                "AND oa.user_account_pin = " P"3 "
                "AND ua.is_active = " BOOL_TRUE " "
                "LIMIT 1"
            ") "
            "AND redirect_uri = " P"2 "
            "RETURNING pin";
    }

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare client_redirect_uri_delete statement");
        return -1;
    }

    db_bind_blob(stmt, 1, client_id, 16);
    db_bind_text(stmt, 2, redirect_uri, -1);
    if (is_org_key_auth) {
        db_bind_int64(stmt, 3, organization_key_pin);
    } else {
        db_bind_int64(stmt, 3, user_account_pin);
    }

    int rc = db_step(stmt);
    db_finalize(stmt);

    if (rc == DB_DONE) {
        log_info("Redirect URI not deleted: not found or caller not authorized");
        return 1;
    }
    if (rc != DB_ROW) {
        log_error("Failed to delete redirect URI");
        return -1;
    }

    log_info("Deleted redirect URI: uri='%s'", redirect_uri);
    return 0;
}

int client_resource_server_list(db_handle_t *db, long long user_account_pin,
                                 long long organization_key_pin,
                                 const unsigned char *client_id,
                                 int limit, int offset,
                                 client_resource_server_data_t **out_links,
                                 int *out_count,
                                 int *out_total) {
    if (!db || !client_id || !out_links || !out_count) {
        log_error("Invalid arguments to client_resource_server_list");
        return -1;
    }

    if (limit <= 0 || offset < 0) {
        log_error("Invalid limit/offset parameters: limit=%d, offset=%d", limit, offset);
        return -1;
    }

    const char *sql;
    int is_org_key_auth = (user_account_pin == -1);

    if (is_org_key_auth) {
        /* Org key authentication - verify key is active */
        sql =
            "SELECT rs.id, rs.code_name, rs.display_name, rs.address, "
            "COUNT(*) OVER() as total_count "
            "FROM " TBL_CLIENT_RESOURCE_SERVER " crs "
            "JOIN " TBL_CLIENT " c ON c.pin = crs.client_pin "
            "JOIN " TBL_RESOURCE_SERVER " rs ON rs.pin = crs.resource_server_pin "
            "JOIN " TBL_ORGANIZATION_KEY " ok ON ok.organization_pin = c.organization_pin "
            "WHERE c.id = " P"1 "
            "AND ok.pin = " P"2 "
            "AND ok.is_active = " BOOL_TRUE " "
            "ORDER BY rs.code_name, rs.pin "
            "LIMIT " P"3 OFFSET " P"4";
    } else {
        /* Session authentication - verify user is org admin */
        sql =
            "SELECT rs.id, rs.code_name, rs.display_name, rs.address, "
            "COUNT(*) OVER() as total_count "
            "FROM " TBL_CLIENT_RESOURCE_SERVER " crs "
            "JOIN " TBL_CLIENT " c ON c.pin = crs.client_pin "
            "JOIN " TBL_RESOURCE_SERVER " rs ON rs.pin = crs.resource_server_pin "
            "JOIN " TBL_ORGANIZATION_ADMIN " oa ON oa.organization_pin = c.organization_pin "
            "JOIN " TBL_USER_ACCOUNT " ua ON ua.pin = oa.user_account_pin "
            "WHERE c.id = " P"1 "
            "AND oa.user_account_pin = " P"2 "
            "AND ua.is_active = " BOOL_TRUE " "
            "ORDER BY rs.code_name, rs.pin "
            "LIMIT " P"3 OFFSET " P"4";
    }

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare client_resource_server_list statement");
        return -1;
    }

    db_bind_blob(stmt, 1, client_id, 16);
    if (is_org_key_auth) {
        db_bind_int64(stmt, 2, organization_key_pin);
    } else {
        db_bind_int64(stmt, 2, user_account_pin);
    }
    db_bind_int(stmt, 3, limit);
    db_bind_int(stmt, 4, offset);

    /* Build linked list of results */
    db_result_node_t *list = NULL, *list_tail = NULL;
    int total_count = 0;
    int first_row = 1;

    int rc;
    while ((rc = db_step(stmt)) == DB_ROW) {
        client_resource_server_data_t link;
        memset(&link, 0, sizeof(link));

        if (first_row) {
            total_count = db_column_int(stmt, 4);
            first_row = 0;
        }

        /* Extract resource_server_id */
        const unsigned char *rs_id_blob = db_column_blob(stmt, 0);
        int rs_blob_len = db_column_bytes(stmt, 0);
        if (rs_blob_len == 16) {
            memcpy(link.resource_server_id, rs_id_blob, 16);
        }

        const char *rs_code_name = db_column_text(stmt, 1);
        if (rs_code_name) {
            str_copy(link.resource_server_code_name, sizeof(link.resource_server_code_name), rs_code_name);
        }

        const char *rs_display_name = db_column_text(stmt, 2);
        if (rs_display_name) {
            str_copy(link.resource_server_display_name, sizeof(link.resource_server_display_name), rs_display_name);
        }

        const char *rs_address = db_column_text(stmt, 3);
        if (rs_address) {
            str_copy(link.resource_server_address, sizeof(link.resource_server_address), rs_address);
        }

        /* Append to list */
        if (db_results_append(&list, &list_tail, &link, sizeof(link)) != 0) {
            db_finalize(stmt);
            db_results_free(list);
            log_error("Failed to append link to result list");
            return -1;
        }
    }

    db_finalize(stmt);

    if (rc != DB_DONE) {
        log_error("Error listing a client's resource servers");
        db_results_free(list);
        return -1;
    }

    /* Convert list to array */
    int count;
    client_resource_server_data_t *links = DB_RESULTS_TO_ARRAY(list, &count, client_resource_server_data_t);

    /* Handle empty result */
    if (count == 0) {
        *out_links = NULL;
        *out_count = 0;
        if (out_total) *out_total = 0;
        log_info("No resource server links found");
        return 0;
    }

    if (!links) {
        log_error("Failed to convert link list to array");
        *out_count = 0;
        if (out_total) *out_total = 0;
        return -1;
    }

    *out_links = links;
    *out_count = count;
    if (out_total) *out_total = total_count;

    log_info("Found %d resource server link%s (limit=%d, offset=%d)",
             count, count == 1 ? "" : "s", limit, offset);
    return 0;
}

int resource_server_client_list(db_handle_t *db, long long user_account_pin,
                                 long long organization_key_pin,
                                 const unsigned char *resource_server_id,
                                 int limit, int offset,
                                 resource_server_client_data_t **out_links,
                                 int *out_count,
                                 int *out_total) {
    if (!db || !resource_server_id || !out_links || !out_count) {
        log_error("Invalid arguments to resource_server_client_list");
        return -1;
    }

    if (limit <= 0 || offset < 0) {
        log_error("Invalid limit/offset parameters: limit=%d, offset=%d", limit, offset);
        return -1;
    }

    const char *sql;
    int is_org_key_auth = (user_account_pin == -1);

    if (is_org_key_auth) {
        /* Org key authentication - verify key is active */
        sql =
            "SELECT c.id, c.code_name, c.display_name, "
            "COUNT(*) OVER() as total_count "
            "FROM " TBL_CLIENT_RESOURCE_SERVER " crs "
            "JOIN " TBL_CLIENT " c ON c.pin = crs.client_pin "
            "JOIN " TBL_RESOURCE_SERVER " rs ON rs.pin = crs.resource_server_pin "
            "JOIN " TBL_ORGANIZATION_KEY " ok ON ok.organization_pin = rs.organization_pin "
            "WHERE rs.id = " P"1 "
            "AND ok.pin = " P"2 "
            "AND ok.is_active = " BOOL_TRUE " "
            "ORDER BY c.code_name, c.pin "
            "LIMIT " P"3 OFFSET " P"4";
    } else {
        /* Session authentication - verify user is org admin */
        sql =
            "SELECT c.id, c.code_name, c.display_name, "
            "COUNT(*) OVER() as total_count "
            "FROM " TBL_CLIENT_RESOURCE_SERVER " crs "
            "JOIN " TBL_CLIENT " c ON c.pin = crs.client_pin "
            "JOIN " TBL_RESOURCE_SERVER " rs ON rs.pin = crs.resource_server_pin "
            "JOIN " TBL_ORGANIZATION_ADMIN " oa ON oa.organization_pin = rs.organization_pin "
            "JOIN " TBL_USER_ACCOUNT " ua ON ua.pin = oa.user_account_pin "
            "WHERE rs.id = " P"1 "
            "AND oa.user_account_pin = " P"2 "
            "AND ua.is_active = " BOOL_TRUE " "
            "ORDER BY c.code_name, c.pin "
            "LIMIT " P"3 OFFSET " P"4";
    }

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare resource_server_client_list statement");
        return -1;
    }

    db_bind_blob(stmt, 1, resource_server_id, 16);
    if (is_org_key_auth) {
        db_bind_int64(stmt, 2, organization_key_pin);
    } else {
        db_bind_int64(stmt, 2, user_account_pin);
    }
    db_bind_int(stmt, 3, limit);
    db_bind_int(stmt, 4, offset);

    /* Build linked list of results */
    db_result_node_t *list = NULL, *list_tail = NULL;
    int total_count = 0;
    int first_row = 1;

    int rc;
    while ((rc = db_step(stmt)) == DB_ROW) {
        resource_server_client_data_t link;
        memset(&link, 0, sizeof(link));

        if (first_row) {
            total_count = db_column_int(stmt, 3);
            first_row = 0;
        }

        /* Extract client_id */
        const unsigned char *client_id_blob = db_column_blob(stmt, 0);
        int client_blob_len = db_column_bytes(stmt, 0);
        if (client_blob_len == 16) {
            memcpy(link.client_id, client_id_blob, 16);
        }

        const char *client_code_name = db_column_text(stmt, 1);
        if (client_code_name) {
            str_copy(link.client_code_name, sizeof(link.client_code_name), client_code_name);
        }

        const char *client_display_name = db_column_text(stmt, 2);
        if (client_display_name) {
            str_copy(link.client_display_name, sizeof(link.client_display_name), client_display_name);
        }

        /* Append to list */
        if (db_results_append(&list, &list_tail, &link, sizeof(link)) != 0) {
            db_finalize(stmt);
            db_results_free(list);
            log_error("Failed to append client link to result list");
            return -1;
        }
    }

    db_finalize(stmt);

    if (rc != DB_DONE) {
        log_error("Error listing a resource server's clients");
        db_results_free(list);
        return -1;
    }

    /* Convert list to array */
    int count;
    resource_server_client_data_t *links = DB_RESULTS_TO_ARRAY(list, &count, resource_server_client_data_t);

    /* Handle empty result */
    if (count == 0) {
        *out_links = NULL;
        *out_count = 0;
        if (out_total) *out_total = 0;
        log_info("No client links found");
        return 0;
    }

    if (!links) {
        log_error("Failed to convert client link list to array");
        *out_count = 0;
        if (out_total) *out_total = 0;
        return -1;
    }

    *out_links = links;
    *out_count = count;
    if (out_total) *out_total = total_count;

    log_info("Found %d client link%s (limit=%d, offset=%d)",
             count, count == 1 ? "" : "s", limit, offset);
    return 0;
}

/*
 * The authorized source rows for a link, shared by the INSERT and by the
 * follow-up that tells "already linked" apart from "not found / not yours".
 * One text per auth mode, so the two statements cannot drift apart.
 */
#define CRS_SOURCE_ORG_KEY \
    "FROM " TBL_CLIENT " c " \
    "JOIN " TBL_RESOURCE_SERVER " rs ON rs.organization_pin = c.organization_pin " \
    "JOIN " TBL_ORGANIZATION_KEY " ok ON ok.organization_pin = c.organization_pin " \
    "LEFT JOIN " TBL_CLIENT_RESOURCE_SERVER " existing " \
    "  ON existing.client_pin = c.pin AND existing.resource_server_pin = rs.pin " \
    "WHERE c.id = " P"1 " \
    "AND rs.id = " P"2 " \
    "AND ok.pin = " P"3 " \
    "AND ok.is_active = " BOOL_TRUE " "

#define CRS_SOURCE_SESSION \
    "FROM " TBL_CLIENT " c " \
    "JOIN " TBL_RESOURCE_SERVER " rs ON rs.organization_pin = c.organization_pin " \
    "JOIN " TBL_ORGANIZATION_ADMIN " oa ON oa.organization_pin = c.organization_pin " \
    "JOIN " TBL_USER_ACCOUNT " ua ON ua.pin = oa.user_account_pin " \
    "LEFT JOIN " TBL_CLIENT_RESOURCE_SERVER " existing " \
    "  ON existing.client_pin = c.pin AND existing.resource_server_pin = rs.pin " \
    "WHERE c.id = " P"1 " \
    "AND rs.id = " P"2 " \
    "AND oa.user_account_pin = " P"3 " \
    "AND ua.is_active = " BOOL_TRUE " "

int client_resource_server_create(db_handle_t *db, long long user_account_pin,
                                   long long organization_key_pin,
                                   const unsigned char *client_id,
                                   const unsigned char *resource_server_id) {
    if (!db || !client_id || !resource_server_id) {
        log_error("Invalid arguments to client_resource_server_create");
        return -1;
    }

    int is_org_key_auth = (user_account_pin == -1);
    long long auth_pin = is_org_key_auth ? organization_key_pin : user_account_pin;

    const char *insert_sql = is_org_key_auth
        ? "INSERT INTO " TBL_CLIENT_RESOURCE_SERVER " (organization_pin, client_pin, resource_server_pin) "
          "SELECT c.organization_pin, c.pin, rs.pin " CRS_SOURCE_ORG_KEY
          "AND existing.pin IS NULL LIMIT 1 RETURNING pin"
        : "INSERT INTO " TBL_CLIENT_RESOURCE_SERVER " (organization_pin, client_pin, resource_server_pin) "
          "SELECT c.organization_pin, c.pin, rs.pin " CRS_SOURCE_SESSION
          "AND existing.pin IS NULL LIMIT 1 RETURNING pin";

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, insert_sql) != 0) {
        log_error("Failed to prepare client_resource_server_create statement");
        return -1;
    }

    db_bind_blob(stmt, 1, client_id, 16);
    db_bind_blob(stmt, 2, resource_server_id, 16);
    db_bind_int64(stmt, 3, auth_pin);

    int rc = db_step(stmt);
    db_finalize(stmt);

    if (rc == DB_ROW) {
        log_info("Created client-resource-server link");
        return 0;
    }
    if (rc != DB_DONE) {
        log_error("Failed to create client-resource-server link");
        return -1;
    }

    /* Nothing inserted. That is either an existing link, which stays an
       idempotent success, or a client/resource server that is missing, in
       different organizations, or not the caller's -- which must not report
       success. Same source rows, without the "not already linked" filter. */
    const char *check_sql = is_org_key_auth
        ? "SELECT existing.pin " CRS_SOURCE_ORG_KEY "LIMIT 1"
        : "SELECT existing.pin " CRS_SOURCE_SESSION "LIMIT 1";

    if (db_prepare(db, &stmt, check_sql) != 0) {
        log_error("Failed to prepare client_resource_server_create check");
        return -1;
    }

    db_bind_blob(stmt, 1, client_id, 16);
    db_bind_blob(stmt, 2, resource_server_id, 16);
    db_bind_int64(stmt, 3, auth_pin);

    rc = db_step(stmt);
    int already_linked = (rc == DB_ROW && db_column_type(stmt, 0) != DB_NULL);
    db_finalize(stmt);

    if (rc != DB_ROW && rc != DB_DONE) {
        log_error("Failed to check client-resource-server link");
        return -1;
    }
    if (already_linked) {
        log_info("Client-resource-server link already exists");
        return 0;
    }

    log_info("Link not created: client or resource server not found, not in one "
             "organization, or caller not authorized");
    return 1;
}

#undef CRS_SOURCE_ORG_KEY
#undef CRS_SOURCE_SESSION

int client_resource_server_delete(db_handle_t *db, long long user_account_pin,
                                   long long organization_key_pin,
                                   const unsigned char *client_id,
                                   const unsigned char *resource_server_id) {
    if (!db || !client_id || !resource_server_id) {
        log_error("Invalid arguments to client_resource_server_delete");
        return -1;
    }

    const char *sql;
    int is_org_key_auth = (user_account_pin == -1);

    if (is_org_key_auth) {
        /* Org key authentication - verify key is active */
        sql =
            "DELETE FROM " TBL_CLIENT_RESOURCE_SERVER " "
            "WHERE client_pin = ("
                "SELECT c.pin FROM " TBL_CLIENT " c "
                "JOIN " TBL_ORGANIZATION_KEY " ok ON ok.organization_pin = c.organization_pin "
                "WHERE c.id = " P"1 "
                "AND ok.pin = " P"3 "
                "AND ok.is_active = " BOOL_TRUE " "
                "LIMIT 1"
            ") "
            "AND resource_server_pin = ("
                "SELECT rs.pin FROM " TBL_RESOURCE_SERVER " rs "
                "WHERE rs.id = " P"2 "
                "LIMIT 1"
            ") "
            "RETURNING client_pin, resource_server_pin";
    } else {
        /* Session authentication - verify user is org admin */
        sql =
            "DELETE FROM " TBL_CLIENT_RESOURCE_SERVER " "
            "WHERE client_pin = ("
                "SELECT c.pin FROM " TBL_CLIENT " c "
                "JOIN " TBL_ORGANIZATION_ADMIN " oa ON oa.organization_pin = c.organization_pin "
                "JOIN " TBL_USER_ACCOUNT " ua ON ua.pin = oa.user_account_pin "
                "WHERE c.id = " P"1 "
                "AND oa.user_account_pin = " P"3 "
                "AND ua.is_active = " BOOL_TRUE " "
                "LIMIT 1"
            ") "
            "AND resource_server_pin = ("
                "SELECT rs.pin FROM " TBL_RESOURCE_SERVER " rs "
                "WHERE rs.id = " P"2 "
                "LIMIT 1"
            ") "
            "RETURNING client_pin, resource_server_pin";
    }

    if (db_execute_trusted(db, BEGIN_WRITE) != 0) {
        log_error("Failed to begin transaction");
        return -1;
    }

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare client_resource_server_delete statement");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    db_bind_blob(stmt, 1, client_id, 16);
    db_bind_blob(stmt, 2, resource_server_id, 16);
    if (is_org_key_auth) {
        db_bind_int64(stmt, 3, organization_key_pin);
    } else {
        db_bind_int64(stmt, 3, user_account_pin);
    }

    int rc = db_step(stmt);
    long long client_pin = rc == DB_ROW ? db_column_int64(stmt, 0) : 0;
    long long resource_server_pin = rc == DB_ROW ? db_column_int64(stmt, 1) : 0;
    db_finalize(stmt);

    if (rc == DB_DONE) {
        db_execute_trusted(db, "ROLLBACK");
        log_info("Link not deleted: not found or caller not authorized");
        return 1;
    }
    if (rc != DB_ROW) {
        db_execute_trusted(db, "ROLLBACK");
        log_error("Failed to delete client-resource-server link");
        return -1;
    }

    /* Unlinking withdraws the client's access to the server. Introspection reads
     * the link, but linking the pair again would bring back every access token
     * the client held for it, so those are revoked as the link goes: the ones still
     * in date, which are few beside the expired ones kept until the cleaner takes
     * them. Refresh tokens stay: they aren't tied to one server, and a refresh can't
     * mint a token for a server the client isn't linked to. */
    const char *revoke_sql =
        "UPDATE " TBL_ACCESS_TOKEN " "
        "SET is_revoked = " BOOL_TRUE ", revoked_at = " NOW ", updated_at = " NOW " "
        "WHERE client_pin = " P"1 AND resource_server_pin = " P"2 "
        "AND is_revoked = " BOOL_FALSE " AND expected_expiry > " NOW;

    if (db_prepare(db, &stmt, revoke_sql) != 0) {
        log_error("Failed to prepare the unlinked pair's token revocation");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    db_bind_int64(stmt, 1, client_pin);
    db_bind_int64(stmt, 2, resource_server_pin);

    rc = db_step(stmt);
    db_finalize(stmt);

    if (rc != DB_DONE) {
        log_error("Failed to revoke the unlinked pair's access tokens");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    if (db_execute_trusted(db, "COMMIT") != 0) {
        log_error("Failed to commit client_resource_server_delete");
        db_execute_trusted(db, "ROLLBACK");
        return -1;
    }

    log_info("Deleted client-resource-server link");
    return 0;
}

/* ============================================================================
 * Client Key Management Functions
 * ============================================================================ */

int client_key_create(db_handle_t *db,
                      long long user_account_pin,
                      long long organization_key_pin,
                      const unsigned char *client_id,
                      const char *secret,
                      const char *note,
                      unsigned char *out_key_id) {
    if (!out_key_id) {
        log_error("Invalid arguments to client_key_create");
        return -1;
    }
    unsigned char key_id[16];
    if (crypto_random_bytes(key_id, sizeof(key_id)) != 0) {
        log_error("Failed to generate key_id");
        return -1;
    }
    int rc = client_key_create_with_id(db, user_account_pin, organization_key_pin, client_id,
                                       key_id, secret, note);
    if (rc == 0) memcpy(out_key_id, key_id, 16);
    return rc;
}

int client_key_create_with_id(db_handle_t *db,
                              long long user_account_pin,
                              long long organization_key_pin,
                              const unsigned char *client_id,
                              const unsigned char *key_id,
                              const char *secret,
                              const char *note) {
    if (!db || !client_id || !key_id || !secret) {
        log_error("Invalid arguments to client_key_create_with_id");
        return -1;
    }

    /* Hash secret with configured algorithm */
    char salt_hex[PASSWORD_SALT_HEX_MAX_LENGTH];
    char hash_hex[PASSWORD_HASH_MAX_LENGTH];
    int iterations;

    int hash_rc = crypto_password_hash(SECRET_MACHINE, secret, strlen(secret),
                            salt_hex, sizeof(salt_hex),
                            &iterations,
                            hash_hex, sizeof(hash_hex));
    if (hash_rc != 0) {
        OPENSSL_cleanse(salt_hex, sizeof(salt_hex));
        OPENSSL_cleanse(hash_hex, sizeof(hash_hex));
        if (hash_rc == -2) {
            log_info("Secret refused: its length is out of range");
            return -2;
        }
        log_error("Failed to hash secret");
        return -1;
    }

    const char *sql;
    int is_org_key_auth = (user_account_pin == -1);

    if (is_org_key_auth) {
        /* Org key authentication - verify key is active */
        sql =
            "INSERT INTO " TBL_CLIENT_KEY " "
            "(id, client_pin, salt, hash_iterations, secret_hash, note) "
            "SELECT " P"1, c.pin, " P"3, " P"4, " P"5, " P"6 "
            "FROM " TBL_CLIENT " c "
            "JOIN " TBL_ORGANIZATION_KEY " ok ON ok.organization_pin = c.organization_pin "
            "WHERE c.id = " P"2 "
            "AND ok.pin = " P"7 "
            "AND ok.is_active = " BOOL_TRUE " "
            "AND c.client_type = 'confidential' "
            "LIMIT 1 "
            "RETURNING pin";
    } else {
        /* Session authentication - verify user is org admin */
        sql =
            "INSERT INTO " TBL_CLIENT_KEY " "
            "(id, client_pin, salt, hash_iterations, secret_hash, note) "
            "SELECT " P"1, c.pin, " P"3, " P"4, " P"5, " P"6 "
            "FROM " TBL_CLIENT " c "
            "JOIN " TBL_ORGANIZATION_ADMIN " oa ON oa.organization_pin = c.organization_pin "
            "JOIN " TBL_USER_ACCOUNT " ua ON ua.pin = oa.user_account_pin "
            "WHERE c.id = " P"2 "
            "AND oa.user_account_pin = " P"7 "
            "AND ua.is_active = " BOOL_TRUE " "
            "AND c.client_type = 'confidential' "
            "LIMIT 1 "
            "RETURNING pin";
    }

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        OPENSSL_cleanse(salt_hex, sizeof(salt_hex));
        OPENSSL_cleanse(hash_hex, sizeof(hash_hex));
        log_error("Failed to prepare client_key_create statement");
        return -1;
    }

    /* Bind parameters */
    db_bind_blob(stmt, 1, key_id, 16);
    db_bind_blob(stmt, 2, client_id, 16);
    db_bind_text(stmt, 3, salt_hex, -1);
    db_bind_int(stmt, 4, iterations);
    db_bind_text(stmt, 5, hash_hex, -1);

    db_bind_text_or_null(stmt, 6, note);

    if (is_org_key_auth) {
        db_bind_int64(stmt, 7, organization_key_pin);
    } else {
        db_bind_int64(stmt, 7, user_account_pin);
    }

    /* Execute */
    int rc = db_step(stmt);
    db_finalize(stmt);

    OPENSSL_cleanse(salt_hex, sizeof(salt_hex));
    OPENSSL_cleanse(hash_hex, sizeof(hash_hex));

    /* A public client, another org's client or a missing one all insert nothing
       and still complete. RETURNING is what tells that apart from success;
       without it the caller would be handed a key_id -- and, in generate mode, a
       secret -- for a key that does not exist. */
    if (rc == DB_DONE) {
        log_info("Client key not created: client not found, not confidential, "
                 "or caller not authorized");
        return 1;
    }
    if (rc != DB_ROW) {
        log_error("Failed to insert client key");
        return -1;
    }

    log_info("Created client key");
    return 0;
}

int client_key_list(db_handle_t *db,
                    long long user_account_pin,
                    long long organization_key_pin,
                    const unsigned char *client_id,
                    int limit, int offset,
                    const int *filter_is_active,
                    client_key_data_t **out_keys,
                    int *out_count,
                    int *out_total) {
    if (!db || !client_id || !out_keys || !out_count) {
        log_error("Invalid arguments to client_key_list");
        return -1;
    }

    if (limit <= 0 || offset < 0) {
        log_error("Invalid limit/offset parameters: limit=%d, offset=%d", limit, offset);
        return -1;
    }

    int is_org_key_auth = (user_account_pin == -1);

    /* Build query with optional is_active filter */
    char sql[1024];
    size_t pos = 0;
    int build_rc = 0;

    if (is_org_key_auth) {
        /* Org key authentication - verify key is active */
        build_rc |= str_appendf(sql, sizeof(sql), &pos,
            "SELECT ck.id, ck.is_active, " TIMESTAMP_TEXT("ck.generated_at") ", ck.note, "
            "COUNT(*) OVER() as total_count "
            "FROM " TBL_CLIENT_KEY " ck "
            "JOIN " TBL_CLIENT " c ON c.pin = ck.client_pin "
            "JOIN " TBL_ORGANIZATION_KEY " ok ON ok.organization_pin = c.organization_pin "
            "WHERE c.id = " P"1 "
            "AND ok.pin = " P"2 "
            "AND ok.is_active = " BOOL_TRUE " ");
    } else {
        /* Session authentication - verify user is org admin */
        build_rc |= str_appendf(sql, sizeof(sql), &pos,
            "SELECT ck.id, ck.is_active, " TIMESTAMP_TEXT("ck.generated_at") ", ck.note, "
            "COUNT(*) OVER() as total_count "
            "FROM " TBL_CLIENT_KEY " ck "
            "JOIN " TBL_CLIENT " c ON c.pin = ck.client_pin "
            "JOIN " TBL_ORGANIZATION_ADMIN " oa ON oa.organization_pin = c.organization_pin "
            "JOIN " TBL_USER_ACCOUNT " ua ON ua.pin = oa.user_account_pin "
            "WHERE c.id = " P"1 "
            "AND oa.user_account_pin = " P"2 "
            "AND ua.is_active = " BOOL_TRUE " ");
    }

    /* Add is_active filter if specified */
    int param_count = 3;  /* Next parameter after ?1 (client_id) and ?2 (auth_pin) */
    if (filter_is_active) {
        build_rc |= str_appendf(sql, sizeof(sql), &pos, "AND ck.is_active = " P"%d ", param_count++);
    }

    build_rc |= str_appendf(sql, sizeof(sql), &pos,
        "ORDER BY ck.generated_at DESC, ck.pin DESC "
        "LIMIT " P"%d OFFSET " P"%d", param_count, param_count + 1);

    if (build_rc != 0) {
        log_error("client_key_list SQL exceeded its %zu-byte buffer", sizeof(sql));
        return -1;
    }

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare client_key_list statement");
        return -1;
    }

    /* Bind parameters */
    int param = 1;
    db_bind_blob(stmt, param++, client_id, 16);
    if (is_org_key_auth) {
        db_bind_int64(stmt, param++, organization_key_pin);
    } else {
        db_bind_int64(stmt, param++, user_account_pin);
    }

    if (filter_is_active) {
        db_bind_int(stmt, param++, *filter_is_active);
    }

    db_bind_int(stmt, param++, limit);
    db_bind_int(stmt, param++, offset);

    /* Build linked list of results */
    db_result_node_t *list = NULL, *list_tail = NULL;
    int total_count = 0;
    int first_row = 1;

    int rc;
    while ((rc = db_step(stmt)) == DB_ROW) {
        client_key_data_t key;
        memset(&key, 0, sizeof(key));

        if (first_row) {
            total_count = db_column_int(stmt, 4);
            first_row = 0;
        }

        /* Extract id (key_id) */
        const unsigned char *id_blob = db_column_blob(stmt, 0);
        int blob_len = db_column_bytes(stmt, 0);
        if (blob_len == 16) {
            memcpy(key.id, id_blob, 16);
        }

        /* Extract scalar fields */
        key.is_active = db_column_int(stmt, 1);

        const char *generated_at = db_column_text(stmt, 2);
        if (generated_at) {
            str_copy(key.generated_at, sizeof(key.generated_at), generated_at);
        }

        const char *note = db_column_text(stmt, 3);
        if (note && db_column_type(stmt, 3) != DB_NULL) {
            str_copy(key.note, sizeof(key.note), note);
        }

        /* Append to list */
        if (db_results_append(&list, &list_tail, &key, sizeof(key)) != 0) {
            db_finalize(stmt);
            db_results_free(list);
            log_error("Failed to append client key to result list");
            return -1;
        }
    }

    db_finalize(stmt);

    if (rc != DB_DONE) {
        log_error("Error listing client keys");
        db_results_free(list);
        return -1;
    }

    /* Convert list to array */
    int count;
    client_key_data_t *keys = DB_RESULTS_TO_ARRAY(list, &count, client_key_data_t);

    /* Handle empty result */
    if (count == 0) {
        *out_keys = NULL;
        *out_count = 0;
        if (out_total) *out_total = 0;
        log_info("No client keys found");
        return 0;
    }

    if (!keys) {
        log_error("Failed to convert client key list to array");
        *out_count = 0;
        if (out_total) *out_total = 0;
        return -1;
    }

    *out_keys = keys;
    *out_count = count;
    if (out_total) *out_total = total_count;

    log_info("Found %d client key%s (limit=%d, offset=%d)",
             count, count == 1 ? "" : "s", limit, offset);
    return 0;
}

int client_key_revoke(db_handle_t *db,
                      long long user_account_pin,
                      long long organization_key_pin,
                      const unsigned char *key_id) {
    if (!db || !key_id) {
        log_error("Invalid arguments to client_key_revoke");
        return -1;
    }

    const char *sql;
    int is_org_key_auth = (user_account_pin == -1);

    if (is_org_key_auth) {
        /* Org key authentication - verify key is active */
        sql =
            "UPDATE " TBL_CLIENT_KEY " "
            "SET is_active = " BOOL_FALSE ", updated_at = " NOW " "
            "WHERE id = " P"1 "
            "AND EXISTS ("
                "SELECT 1 FROM " TBL_CLIENT " c "
                "JOIN " TBL_ORGANIZATION_KEY " ok ON ok.organization_pin = c.organization_pin "
                "WHERE c.pin = " TBL_CLIENT_KEY ".client_pin "
                "AND ok.pin = " P"2 "
                "AND ok.is_active = " BOOL_TRUE
            ") "
            "AND is_active = " BOOL_TRUE " "  /* Only revoke if currently active */
            "RETURNING pin";
    } else {
        /* Session authentication - verify user is org admin */
        sql =
            "UPDATE " TBL_CLIENT_KEY " "
            "SET is_active = " BOOL_FALSE ", updated_at = " NOW " "
            "WHERE id = " P"1 "
            "AND EXISTS ("
                "SELECT 1 FROM " TBL_CLIENT " c "
                "JOIN " TBL_ORGANIZATION_ADMIN " oa ON oa.organization_pin = c.organization_pin "
                "JOIN " TBL_USER_ACCOUNT " ua ON ua.pin = oa.user_account_pin "
                "WHERE c.pin = " TBL_CLIENT_KEY ".client_pin "
                "AND oa.user_account_pin = " P"2 "
                "AND ua.is_active = " BOOL_TRUE
            ") "
            "AND is_active = " BOOL_TRUE " "  /* Only revoke if currently active */
            "RETURNING pin";
    }

    db_stmt_t *stmt = NULL;
    if (db_prepare(db, &stmt, sql) != 0) {
        log_error("Failed to prepare client_key_revoke statement");
        return -1;
    }

    db_bind_blob(stmt, 1, key_id, 16);
    if (is_org_key_auth) {
        db_bind_int64(stmt, 2, organization_key_pin);
    } else {
        db_bind_int64(stmt, 2, user_account_pin);
    }

    int rc = db_step(stmt);
    db_finalize(stmt);

    /* Zero rows: unknown id, another org's key, or already revoked. Reported,
       not waved through -- a revoke answered with success while the key stays
       live is the one outcome an operator responding to a leak cannot afford. */
    if (rc == DB_DONE) {
        log_info("Client key not revoked: not found, not the caller's, or already revoked");
        return 1;
    }
    if (rc != DB_ROW) {
        log_error("Failed to revoke client key");
        return -1;
    }

    log_info("Revoked client key");
    return 0;
}
