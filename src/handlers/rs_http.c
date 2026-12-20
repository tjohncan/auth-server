#include "handlers.h"
#include "handlers/rs.h"
#include "handlers/oauth.h"
#include "db/db_pool.h"
#include "db/queries/oauth.h"
#include "util/log.h"
#include "util/data.h"
#include "util/json.h"
#include "util/config.h"
#include "util/validation.h"
#ifdef EMAIL_SUPPORT
#include "util/email.h"
#include "util/template.h"
#endif

#include <openssl/crypto.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

/* ============================================================================
 * RS Key Auth Helper
 * ========================================================================== */

typedef struct {
    db_handle_t *db;
    long long rs_pin;
} rs_auth_t;

/*
 * Authenticate RS key from JSON body.
 * Returns NULL on success (out populated), or error HttpResponse on failure.
 */
static HttpResponse *rs_authenticate(const HttpRequest *req,
                                      const char *operation,
                                      rs_auth_t *out) {
    HttpResponse *ct_err = require_content_type(req, "application/json");
    if (ct_err) return ct_err;

    out->db = db_pool_get_connection();
    if (!out->db) {
        log_error("Failed to acquire database connection");
        return response_json_error(503, "Service unavailable");
    }

    const char *body = req->body ? req->body : "";

    HttpResponse *bad = NULL;
    char *rs_id_str = read_text_field(body, "resource_server_id", &bad);
    char *rs_key_id_str = read_text_field(body, "resource_server_key_id", &bad);
    char *rs_secret = read_text_field(body, "resource_server_secret", &bad);

    if (bad || !rs_id_str || !rs_key_id_str || !rs_secret) {
        free(rs_id_str);
        free(rs_key_id_str);
        if (rs_secret) OPENSSL_cleanse(rs_secret, strlen(rs_secret));
        free(rs_secret);
        return bad ? bad : response_json_error(400,
            "resource_server_id, resource_server_key_id, and resource_server_secret required");
    }

    unsigned char rs_id[16];
    if (hex_to_bytes(rs_id_str, rs_id, 16) != 0) {
        free(rs_id_str);
        free(rs_key_id_str);
        OPENSSL_cleanse(rs_secret, strlen(rs_secret));
        free(rs_secret);
        return response_json_error(400, "Invalid resource_server_id format");
    }
    free(rs_id_str);

    unsigned char rs_key_id[16];
    if (hex_to_bytes(rs_key_id_str, rs_key_id, 16) != 0) {
        free(rs_key_id_str);
        OPENSSL_cleanse(rs_secret, strlen(rs_secret));
        free(rs_secret);
        return response_json_error(400, "Invalid resource_server_key_id format");
    }
    free(rs_key_id_str);

    long long rs_key_pin = 0;
    int auth_result = oauth_handler_resource_server_authenticate(
        out->db, rs_id, rs_key_id, rs_secret, &out->rs_pin, &rs_key_pin);

    OPENSSL_cleanse(rs_secret, strlen(rs_secret));
    free(rs_secret);

    if (auth_result < 0) {
        /* The server failed: 401 would report a good secret as wrong */
        return response_json_error(500, "Internal server error");  /* logged */
    }
    if (auth_result != 1) {
        log_warn("RS authentication failed for %s", operation);
        return response_json_error(401, "Authentication failed");
    }

    log_key_usage(out->db, KEY_USAGE_RESOURCE_SERVER, rs_key_pin, operation,
                  http_request_get_client_ip(req),
                  http_request_get_user_agent(req));

    return NULL;
}

/* ============================================================================
 * JSON Response Helpers
 * ========================================================================== */

/* Append user info JSON (user_id, username, is_active, emails array) */
static void append_user_json(JsonBuf *jb, const rs_user_info_t *info) {
    char id_hex[33];
    bytes_to_hex(info->user_id, 16, id_hex, sizeof(id_hex));

    jsonbuf_appendf(jb, "{\"user_id\":\"%s\",\"username\":\"", id_hex);
    jsonbuf_append_escaped(jb, info->username);
    jsonbuf_appendf(jb, "\",\"is_active\":%s,\"emails\":[",
                    info->is_active ? "true" : "false");

    for (int i = 0; i < info->email_count; i++) {
        jsonbuf_appendf(jb, "%s{\"address\":\"", i > 0 ? "," : "");
        jsonbuf_append_escaped(jb, info->emails[i].email_address);
        jsonbuf_appendf(jb, "\",\"is_verified\":%s,\"is_primary\":%s}",
                        info->emails[i].is_verified ? "true" : "false",
                        info->emails[i].is_primary ? "true" : "false");
    }

    jsonbuf_appendf(jb, "]");
}

/* Map RS handler return codes to HTTP error responses */
static HttpResponse *rs_error_response(int rc, const char *context) {
    switch (rc) {
    case 1: return response_json_error(403, "User provisioning not enabled");
    case 2: return response_json_error(409, "Ambiguous match: username and email resolve to different users");
    case 3: return response_json_error(403, "User provisioning not enabled");
    case 4: return response_json_error(400, "username required: this server can't email an "
                                            "invitation, so an account needs a username");
    case 6: return response_json_error(429, "This address has had five invitations in the "
                                            "last hour: try again later");
    default:
        log_error("RS handler error: %s", context);
        return response_json_error(500, "Internal error");
    }
}

/* ============================================================================
 * Endpoint Handlers
 * ========================================================================== */

HttpResponse *rs_provision_user_handler(const HttpRequest *req) {

    rs_auth_t auth;
    HttpResponse *err = rs_authenticate(req, "rs_provision_user", &auth);
    if (err) return err;

    const char *body = req->body;
    HttpResponse *bad = NULL;
    char *username = read_text_field(body, "username", &bad);
    char *email = read_text_field(body, "email", &bad);

    if (bad) {
        free(username); free(email);
        return bad;
    }
    if (!username && !email) {
        return response_json_error(400, "username and/or email required");
    }

    char validation_error[256];
    if (username && validate_username(username, validation_error, sizeof(validation_error)) != 0) {
        free(username); free(email);
        return response_json_error(400, validation_error);
    }
    if (email && validate_email(email, validation_error, sizeof(validation_error)) != 0) {
        free(username); free(email);
        return response_json_error(400, validation_error);
    }

    /* The patterns apply only to an account this creates: values stored before
       a pattern was set still find theirs */
    char create_error[256] = "";
    int creatable =
        (!username || validate_new_username(username, create_error, sizeof(create_error)) == 0) &&
        (!email || validate_new_email(email, create_error, sizeof(create_error)) == 0);

    /* Accepting an invitation verifies the address it was sent to, as proof
     * of control. So when the server can email the link, only the mailbox
     * gets it: a resource server holding it could verify an address it
     * doesn't control. A link handed back names no address, and verifies
     * nothing (rs_handler_provision_user). A server with no email command
     * configured can't email, and is treated as a build without email support. */
    int by_email = 0;
#ifdef EMAIL_SUPPORT
    by_email = email && g_config->email_command && g_config->email_command[0];
#endif

    rs_user_info_t info = {0};
    int rc = rs_handler_provision_user(auth.db, auth.rs_pin, username, email,
                                        g_config->invitation_token_ttl_seconds,
                                        http_request_get_client_ip(req),
                                        by_email, creatable, &info);

    if (rc != 0) {
        free(username);
        free(email);
        rs_user_info_free(&info);
        if (rc == 5) return response_json_error(400, create_error);
        return rs_error_response(rc, "provision_user");
    }

    /* Build response */
    JsonBuf *jb = jsonbuf_new(2048);
    append_user_json(jb, &info);
    jsonbuf_appendf(jb, ",\"created\":%s", info.was_created ? "true" : "false");

    if (info.invitation_token[0]) {
        char invite_url[512];
        snprintf(invite_url, sizeof(invite_url), "%s/accept-invitation?token=%s",
                 g_config->public_base_url, info.invitation_token);

#ifdef EMAIL_SUPPORT
        /* Handed to the email command or not, it isn't returned; provisioning
         * the account again sends a fresh one. The account's earlier links are
         * voided only once this one is on its way, so a hand-off that fails
         * leaves the user the one they may already have. */
        if (by_email) {
            char *body_text = template_render("emails/invitation.txt",
                                               "URL", invite_url, NULL);
            char *body_html = template_render("emails/invitation.html",
                                               "URL", invite_url, NULL);

            int sent = body_text && body_html &&
                       email_send(g_config, email, "Set up your account",
                                  body_text, body_html) == 0;
            if (sent && user_void_earlier_invitations(auth.db, info.invitation_token) != 0) {
                log_error("Invitation emailed, but the account's earlier ones are still valid");
            }
            jsonbuf_appendf(jb, ",\"invitation\":{\"emailed\":%s}", sent ? "true" : "false");

            if (body_text) OPENSSL_cleanse(body_text, strlen(body_text));
            free(body_text);
            if (body_html) OPENSSL_cleanse(body_html, strlen(body_html));
            free(body_html);
        }
#endif
        /* No address, or no way to email: the resource server delivers it */
        if (!by_email) {
            jsonbuf_appendf(jb, ",\"invitation\":{\"emailed\":false,\"token\":\"");
            jsonbuf_append_escaped(jb, info.invitation_token);
            jsonbuf_appendf(jb, "\",\"url\":\"");
            jsonbuf_append_escaped(jb, invite_url);
            jsonbuf_appendf(jb, "\"}");
        }
        OPENSSL_cleanse(invite_url, sizeof(invite_url));
    }

    jsonbuf_appendf(jb, "}");

    free(username);
    free(email);
    rs_user_info_free(&info);
    return jsonbuf_to_response(jb, 200);
}

HttpResponse *rs_lookup_user_handler(const HttpRequest *req) {

    rs_auth_t auth;
    HttpResponse *err = rs_authenticate(req, "rs_lookup_user", &auth);
    if (err) return err;

    const char *body = req->body;
    HttpResponse *bad = NULL;
    char *user_id_str = read_text_field(body, "user_id", &bad);
    char *username = read_text_field(body, "username", &bad);
    char *email = read_text_field(body, "email", &bad);

    if (bad) {
        free(user_id_str); free(username); free(email);
        return bad;
    }

    unsigned char user_id[16];
    unsigned char *user_id_ptr = NULL;

    if (user_id_str) {
        if (hex_to_bytes(user_id_str, user_id, 16) != 0) {
            free(user_id_str);
            free(username);
            free(email);
            return response_json_error(400, "Invalid user_id format");
        }
        user_id_ptr = user_id;
    }
    free(user_id_str);

    if (!user_id_ptr && !username && !email) {
        return response_json_error(400, "user_id, username, and/or email required");
    }

    rs_user_info_t info = {0};
    int rc = rs_handler_lookup_user(auth.db, auth.rs_pin,
                                     user_id_ptr, username, email, &info);

    free(username);
    free(email);

    if (rc != 0) {
        rs_user_info_free(&info);
        if (rc == 1) return response_json_error(404, "User not found");
        if (rc == 2) return response_json_error(409,
            "Ambiguous match: username and email resolve to different users");
        if (rc == 3) return response_json_error(403, "User provisioning not enabled");
        return response_json_error(500, "Internal error");
    }

    JsonBuf *jb = jsonbuf_new(2048);
    append_user_json(jb, &info);
    jsonbuf_appendf(jb, "}");

    rs_user_info_free(&info);
    return jsonbuf_to_response(jb, 200);
}

HttpResponse *rs_link_client_user_handler(const HttpRequest *req) {

    rs_auth_t auth;
    HttpResponse *err = rs_authenticate(req, "rs_link_client_user", &auth);
    if (err) return err;

    const char *body = req->body;
    HttpResponse *bad = NULL;
    char *client_id_str = read_text_field(body, "client_id", &bad);
    char *user_id_str = read_text_field(body, "user_id", &bad);

    if (bad || !client_id_str || !user_id_str) {
        free(client_id_str);
        free(user_id_str);
        return bad ? bad : response_json_error(400, "client_id and user_id required");
    }

    unsigned char client_id[16], user_id[16];
    if (hex_to_bytes(client_id_str, client_id, 16) != 0) {
        free(client_id_str);
        free(user_id_str);
        return response_json_error(400, "Invalid client_id format");
    }
    free(client_id_str);

    if (hex_to_bytes(user_id_str, user_id, 16) != 0) {
        free(user_id_str);
        return response_json_error(400, "Invalid user_id format");
    }
    free(user_id_str);

    int rc = rs_handler_link_client_user(auth.db, auth.rs_pin, client_id, user_id);

    if (rc == 2) return response_json_error(404, "Client not linked to this resource server");
    if (rc == 3) return response_json_error(404, "User not found");
    if (rc != 0) return rs_error_response(rc, "link_client_user");

    return response_json_ok("{\"message\":\"User linked to client\"}");
}

HttpResponse *rs_unlink_client_user_handler(const HttpRequest *req) {

    rs_auth_t auth;
    HttpResponse *err = rs_authenticate(req, "rs_unlink_client_user", &auth);
    if (err) return err;

    const char *body = req->body;
    HttpResponse *bad = NULL;
    char *client_id_str = read_text_field(body, "client_id", &bad);
    char *user_id_str = read_text_field(body, "user_id", &bad);

    if (bad || !client_id_str || !user_id_str) {
        free(client_id_str);
        free(user_id_str);
        return bad ? bad : response_json_error(400, "client_id and user_id required");
    }

    unsigned char client_id[16], user_id[16];
    if (hex_to_bytes(client_id_str, client_id, 16) != 0) {
        free(client_id_str);
        free(user_id_str);
        return response_json_error(400, "Invalid client_id format");
    }
    free(client_id_str);

    if (hex_to_bytes(user_id_str, user_id, 16) != 0) {
        free(user_id_str);
        return response_json_error(400, "Invalid user_id format");
    }
    free(user_id_str);

    int rc = rs_handler_unlink_client_user(auth.db, auth.rs_pin, client_id, user_id);

    if (rc == 2) return response_json_error(404, "Client not linked to this resource server");
    if (rc != 0) return rs_error_response(rc, "unlink_client_user");

    return response_json_ok("{\"message\":\"User unlinked from client\"}");
}

HttpResponse *rs_list_client_users_handler(const HttpRequest *req) {

    rs_auth_t auth;
    HttpResponse *err = rs_authenticate(req, "rs_list_client_users", &auth);
    if (err) return err;

    const char *body = req->body;
    HttpResponse *bad = NULL;
    char *client_id_str = read_text_field(body, "client_id", &bad);
    int limit = 20, offset = 0;
    read_int_field(body, "limit", &limit, &bad);
    read_int_field(body, "offset", &offset, &bad);

    if (bad || !client_id_str) {
        free(client_id_str);
        return bad ? bad : response_json_error(400, "client_id required");
    }

    unsigned char client_id[16];
    if (hex_to_bytes(client_id_str, client_id, 16) != 0) {
        free(client_id_str);
        return response_json_error(400, "Invalid client_id format");
    }
    free(client_id_str);

    if (limit < 1) limit = 1;
    if (limit > 100) limit = 100;
    if (offset < 0) offset = 0;

    rs_client_user_t *users = NULL;
    int count = 0, total = 0;
    int rc = rs_handler_list_client_users(auth.db, auth.rs_pin, client_id,
                                           limit, offset, &users, &count, &total);

    if (rc == 2) return response_json_error(404, "Client not linked to this resource server");
    if (rc != 0) return rs_error_response(rc, "list_client_users");

    JsonBuf *jb = jsonbuf_new(2048 + count * 256);
    jsonbuf_appendf(jb, "{\"users\":[");

    for (int i = 0; i < count; i++) {
        char id_hex[33];
        bytes_to_hex(users[i].user_id, 16, id_hex, sizeof(id_hex));

        jsonbuf_appendf(jb, "%s{\"user_id\":\"%s\",\"username\":\"",
                        i > 0 ? "," : "", id_hex);
        jsonbuf_append_escaped(jb, users[i].username);
        jsonbuf_appendf(jb, "\",\"is_active\":%s}",
                        users[i].is_active ? "true" : "false");
    }

    jsonbuf_appendf(jb, "],\"pagination\":{\"limit\":%d,\"offset\":%d,"
                        "\"count\":%d,\"total\":%d}}",
                    limit, offset, count, total);

    free(users);
    return jsonbuf_to_response(jb, 200);
}
