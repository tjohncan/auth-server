/* Define POSIX features before including headers */
#define _POSIX_C_SOURCE 200809L

#include "handlers.h"
#include "handlers/session.h"
#include "handlers/oauth.h"
#include "handlers/client_document.h"
#include "db/db.h"
#include "db/db_pool.h"
#include "db/queries/user.h"
#include "db/queries/oauth.h"
#include "db/queries/client_document.h"
#include "db/queries/mfa.h"
#include "crypto/password.h"
#include "crypto/random.h"
#include "crypto/sha256.h"
#include "util/data.h"
#include "util/log.h"
#include "util/str.h"
#include "util/json.h"
#include "util/validation.h"
#include "util/template.h"
#ifdef EMAIL_SUPPORT
#include "util/email.h"
#endif
#include <openssl/crypto.h>
#include <stdarg.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

/* Cleanse and free a heap-allocated sensitive string */
static void cleanse_free(char *s) {
    if (s) {
        OPENSSL_cleanse(s, strlen(s));
        free(s);
    }
}

/* Simple HTML error response with CSP meta tag */
static HttpResponse *response_html_error(int status_code, const char *message) {
    HttpResponse *resp = http_response_new(status_code);
    if (!resp) return NULL;
    char body[512];
    snprintf(body, sizeof(body),
        "<!DOCTYPE html><html lang=\"en\"><head>"
        "<meta charset=\"UTF-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">"
        "<meta name=\"color-scheme\" content=\"dark\">"
        "<meta http-equiv=\"Content-Security-Policy\" "
        "content=\"default-src 'none'; style-src 'self';\">"
        "</head><body><p>%s</p></body></html>", message);
    http_response_set(resp, CONTENT_TYPE_HTML, body);
    /* As response_template's pages: it answers the same links */
    http_response_set_header(resp, "Cache-Control", "no-store");
    return resp;
}

/*
 * A one-time link's page when the query behind it failed: that says nothing about
 * the link, so the page doesn't call it invalid, and a retry can still use it.
 */
static HttpResponse *link_check_failed(void) {
    return response_html_error(500, "Something went wrong on our side, so this link "
                                    "wasn't used. Try it again in a moment.");
}

/*
 * A form's password, URL-decoded into a new buffer (cleanse_free it). The
 * buffer is as long as the encoded value, so decoding never truncates, and the
 * limit is PASSWORD_MAX_LENGTH, as for every JSON endpoint that takes one.
 *
 * Returns: 0, 1 if it's longer than a password may be, -1 if it can't be
 * decoded (an encoded NUL), -2 if out of memory
 */
static int form_password(const char *encoded, char **out_password) {
    size_t size = strlen(encoded) + 1;
    char *password = malloc(size);
    if (!password) return -2;

    int len = str_url_decode(password, size, encoded);
    if (len < 0 || len > PASSWORD_MAX_LENGTH) {
        OPENSSL_cleanse(password, size);
        free(password);
        return len < 0 ? -1 : 1;
    }

    *out_password = password;
    return 0;
}

/* The one type the one-time link forms take. The router checks a form body's text by this
 * type, and these handlers read a body as a form whatever its type, so one sent as another
 * type would reach them unchecked: a password no sign-in can send, for one. */
#define FORM_CONTENT_TYPE "application/x-www-form-urlencoded"

/* The answer to a request for an emailed link whose query failed */
#define EMAIL_NOT_SENT "Something went wrong on our side, so no email was sent. Try it again in a moment."

/* Session token size: 32 bytes (256 bits) — matches session.c */
#define SESSION_TOKEN_BYTES 32

/* ============================================================================
 * Auth Helper
 * ========================================================================== */

/* Declared in handlers.h, with the policies */
int session_authenticate(const HttpRequest *req, db_handle_t *db,
                         session_mfa_policy_t policy, oauth_session_info_t *out_session) {
    const char *cookie_header = http_request_get_header(req, "Cookie");
    char *session_token = cookie_header
        ? http_cookie_get_value(cookie_header, SESSION_COOKIE_NAME) : NULL;
    if (!session_token) {
        return 1;
    }

    int found = oauth_session_get_by_token(db, session_token, out_session);
    cleanse_free(session_token);
    if (found < 0) {
        return 4;
    }
    if (found != 0) {
        return 2;
    }

    int owes_factor = 0;
    switch (policy) {
        case SESSION_MFA_IF_ENROLLED: owes_factor = out_session->user_has_mfa; break;
        case SESSION_MFA_IF_REQUIRED: owes_factor = out_session->user_requires_mfa; break;
        case SESSION_MFA_NONE: break;
    }
    return owes_factor && !out_session->mfa_completed ? 3 : 0;
}

HttpResponse *session_require(const HttpRequest *req, db_handle_t *db,
                              session_mfa_policy_t policy, oauth_session_info_t *out_session) {
    switch (session_authenticate(req, db, policy, out_session)) {
        case 0:  return NULL;
        case 1:  return response_json_error(401, "Authentication required");
        case 2:  return response_json_error(401, "Invalid or expired session");
        case 4:  return response_json_error(500, "Internal server error");
        default: return response_json_error(403, "MFA verification required");
    }
}

/* The session a sign-in replaces: the one whose cookie its request carried, if any. A browser
 * keeps one, for all its tabs, and is about to be given another, so nothing would close this
 * one until it expired, and a copy of its cookie would outlive the user's Log Out. Sessions in
 * other browsers stay, and so do the tokens apps hold, which don't rest on a session. If
 * closing it fails, the sign-in still stands (logged). */
static void close_replaced_session(db_handle_t *db, const HttpRequest *req) {
    const char *cookies = http_request_get_header(req, "Cookie");
    char *replaced = cookies ? http_cookie_get_value(cookies, SESSION_COOKIE_NAME) : NULL;
    if (replaced) oauth_session_close(db, replaced);
    cleanse_free(replaced);
}

/* ============================================================================
 * Login Handler
 * ========================================================================== */

/*
 * POST /login
 *
 * Request body:
 *   {"username":"alice","password":"secret"}
 *
 * Response (success):
 *   200 OK
 *   Set-Cookie: __Host-session=<token>; HttpOnly; Secure; SameSite=Lax; Max-Age=604800
 *   {"message":"Login successful"}
 *
 * Response (failure):
 *   401 Unauthorized
 *   {"error":"Invalid credentials"}
 */
HttpResponse *login_handler(const HttpRequest *req) {
    HttpResponse *ct_err = require_content_type(req, "application/json");
    if (ct_err) return ct_err;

    /* Get database connection */
    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection");
        return response_json_error(500, "Internal server error");
    }

    /* Parse JSON request body */
    const char *body = req->body;
    if (!body) {
        return response_json_error(400, "Request body required");
    }

    char *username = json_get_string(body, "username");
    char *password = json_get_string(body, "password");

    if (!username || !password) {
        free(username);
        cleanse_free(password);
        return response_json_error(400, "username and password required");
    }

    /* Authenticate and create session */
    char *session_token = NULL;
    long long user_pin = 0;
    int require_mfa = 0;

    int rc = session_authenticate_and_create(
        db, username, password,
        http_request_get_client_ip(req),  /* source_ip */
        http_request_get_user_agent(req),  /* user_agent */
        g_config->session_ttl_seconds,
        &session_token,
        &user_pin,
        &require_mfa
    );

    free(username);
    cleanse_free(password);

    if (rc == -2) {
        /* The server failed: "Invalid credentials" would tell the user a right
           password is wrong */
        return response_json_error(500, "Internal server error");
    }
    if (rc != 0) {
        return response_json_error(401, "Invalid credentials");
    }

    /* Build Set-Cookie header */
    char cookie_header[512];
    snprintf(cookie_header, sizeof(cookie_header),
             "%s=%s; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=%d",
             SESSION_COOKIE_NAME, session_token, g_config->session_ttl_seconds);

    /* The methods to choose from, read only when a second factor is required: anyone
       else is signed in already, enrolled or not, and their TOTP secrets needn't leave
       the database */
    mfa_method_t *mfa_methods = NULL;
    int mfa_count = 0;
    if (require_mfa && mfa_method_list(db, user_pin, 1, &mfa_methods, &mfa_count) != 0) {
        cleanse_free(session_token);
        OPENSSL_cleanse(cookie_header, sizeof(cookie_header));
        return response_json_error(500, "Failed to retrieve MFA methods");
    }

    /* Build JSON response body */
    HttpResponse *resp;
    if (mfa_count > 0) {
        JsonBuf *jb = jsonbuf_new(2048 + mfa_count * 256);
        jsonbuf_appendf(jb, "{\"message\":\"Login successful\","
                        "\"mfa_required\":true,\"mfa_methods\":[");
        for (int i = 0; i < mfa_count; i++) {
            char id_hex[33];
            bytes_to_hex(mfa_methods[i].id, 16, id_hex, sizeof(id_hex));
            jsonbuf_appendf(jb, "%s{\"id\":\"%s\",\"type\":\"",
                            i > 0 ? "," : "", id_hex);
            jsonbuf_append_escaped(jb, mfa_methods[i].mfa_method);
            jsonbuf_appendf(jb, "\",\"display_name\":\"");
            jsonbuf_append_escaped(jb, mfa_methods[i].display_name);
            jsonbuf_appendf(jb, "\"}");
        }
        jsonbuf_appendf(jb, "]}");
        OPENSSL_cleanse(mfa_methods, mfa_count * sizeof(*mfa_methods));
        free(mfa_methods);
        resp = jsonbuf_to_response(jb, 200);
    } else {
        free(mfa_methods);
        resp = response_json_ok("{\"message\":\"Login successful\"}");
    }

    if (!resp) {
        cleanse_free(session_token);
        OPENSSL_cleanse(cookie_header, sizeof(cookie_header));
        log_error("Failed to create HTTP response");
        return response_json_error(500, "Internal server error");
    }

    http_response_add_header(resp, "Set-Cookie", cookie_header);
    close_replaced_session(db, req);

    cleanse_free(session_token);
    OPENSSL_cleanse(cookie_header, sizeof(cookie_header));

    return resp;
}

/*
 * GET /api/user/management-setups
 *
 * Returns management UI setups that the current user can access.
 * Requires valid session cookie.
 *
 * Query parameters:
 *   callback_url - Expected callback URL (e.g., http://localhost:8080/callback)
 *   api_url      - Expected API URL (e.g., http://localhost:8080/api)
 *
 * Response (success):
 *   200 OK
 *   {
 *     "setups": [
 *       {
 *         "org_code_name": "testorg",
 *         "org_display_name": "Test Organization",
 *         "client_id": "abc123...",
 *         "client_code_name": "management_ui",
 *         "client_display_name": "Management UI",
 *         "resource_server_address": "http://localhost:8080/api"
 *       }
 *     ]
 *   }
 */
HttpResponse *management_setups_handler(const HttpRequest *req) {

    /* Get database connection */
    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection");
        return response_json_error(500, "Internal server error");
    }

    /* Parse query parameters */
    const char *query_string = req->query_string;
    if (!query_string) {
        return response_json_error(400, "callback_url and api_url query parameters required");
    }

    char *callback_url_encoded = http_query_get_param(query_string, "callback_url");
    char *api_url_encoded = http_query_get_param(query_string, "api_url");

    if (!callback_url_encoded || !api_url_encoded) {
        free(callback_url_encoded);
        free(api_url_encoded);
        return response_json_error(400, "callback_url and api_url query parameters required");
    }

    /* URL-decode the parameters */
    char callback_url[512];
    char api_url[256];

    if (str_url_decode(callback_url, sizeof(callback_url), callback_url_encoded) < 0 ||
        str_url_decode(api_url, sizeof(api_url), api_url_encoded) < 0) {
        free(callback_url_encoded);
        free(api_url_encoded);
        return response_json_error(400, "callback_url or api_url is too long");
    }

    free(callback_url_encoded);
    free(api_url_encoded);

    /* Same gate as every other /api/user endpoint: a user who requires MFA and
     * has only passed the password gets 403 here, not their org/client topology.
     * The console's picker sends that 403 to the MFA step. */
    oauth_session_info_t session;
    HttpResponse *auth_err = session_require(req, db, SESSION_MFA_IF_REQUIRED, &session);
    if (auth_err) return auth_err;

    /* Get management UI setups */
    management_ui_setup_t *setups = NULL;
    int count = 0;
    if (user_get_management_ui_setups(db, session.user_account_pin, callback_url, api_url, 50, 0, &setups, &count) != 0) {
        return response_json_error(500, "Failed to get management UI setups");
    }

    /* Build JSON response */
    JsonBuf *jb = jsonbuf_new(4096 + count * 512);
    jsonbuf_appendf(jb, "{\"setups\":[");

    for (int i = 0; i < count; i++) {
        char client_id_hex[33];
        bytes_to_hex(setups[i].client_id, 16, client_id_hex, sizeof(client_id_hex));

        jsonbuf_appendf(jb, "%s{\"org_code_name\":\"", i > 0 ? "," : "");
        jsonbuf_append_escaped(jb, setups[i].org_code_name);
        jsonbuf_appendf(jb, "\",\"org_display_name\":\"");
        jsonbuf_append_escaped(jb, setups[i].org_display_name);
        jsonbuf_appendf(jb, "\",\"client_id\":\"%s\",\"client_code_name\":\"", client_id_hex);
        jsonbuf_append_escaped(jb, setups[i].client_code_name);
        jsonbuf_appendf(jb, "\",\"client_display_name\":\"");
        jsonbuf_append_escaped(jb, setups[i].client_display_name);
        jsonbuf_appendf(jb, "\",\"resource_server_address\":\"");
        jsonbuf_append_escaped(jb, setups[i].resource_server_address);
        jsonbuf_appendf(jb, "\"}");
    }

    jsonbuf_appendf(jb, "]}");

    free(setups);

    return jsonbuf_to_response(jb, 200);
}

/*
 * GET /api/user/profile
 *
 * Returns profile information for the authenticated user.
 * Requires valid session cookie. With client_id_documents on, it also carries
 * "client_id_documents":true, which the account page reads to offer Connected Apps; a
 * server without agents sends the response without that field.
 */
HttpResponse *profile_handler(const HttpRequest *req) {

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection");
        return response_json_error(500, "Internal server error");
    }

    oauth_session_info_t session;
    HttpResponse *auth_err = session_require(req, db, SESSION_MFA_IF_REQUIRED, &session);
    if (auth_err) return auth_err;

    /* Get user profile */
    user_profile_t profile;
    if (user_get_profile(db, session.user_account_pin, &profile) != 0) {
        return response_json_error(500, "Failed to get user profile");
    }

    /* Convert user_id to hex */
    char user_id_hex[33];
    bytes_to_hex(profile.user_id, 16, user_id_hex, sizeof(user_id_hex));

    /* Build JSON response */
    JsonBuf *jb = jsonbuf_new(2048);
    jsonbuf_appendf(jb, "{\"user_id\":\"%s\",\"username\":\"", user_id_hex);
    jsonbuf_append_escaped(jb, profile.username);
    jsonbuf_appendf(jb, "\",\"has_mfa\":%s,\"require_mfa\":%s,"
                    "\"allow_passwordless_login\":%s%s}",
                    profile.has_mfa ? "true" : "false",
                    profile.require_mfa ? "true" : "false",
                    profile.allow_passwordless_login ? "true" : "false",
                    g_config->client_id_documents ? ",\"client_id_documents\":true" : "");

    return jsonbuf_to_response(jb, 200);
}

/*
 * GET /api/user/emails
 *
 * Returns email addresses for the authenticated user.
 * Requires valid session cookie.
 */
HttpResponse *emails_handler(const HttpRequest *req) {

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection");
        return response_json_error(500, "Internal server error");
    }

    oauth_session_info_t session;
    HttpResponse *auth_err = session_require(req, db, SESSION_MFA_IF_REQUIRED, &session);
    if (auth_err) return auth_err;

    int limit = parse_query_int(req->query_string, "limit", 20, 1, 100);
    int offset = parse_query_int(req->query_string, "offset", 0, 0, 9999);

    /* Get user emails */
    user_email_t *emails = NULL;
    int count = 0;
    int total_count = 0;
    if (user_get_emails(db, session.user_account_pin, limit, offset, &emails, &count, &total_count) != 0) {
        return response_json_error(500, "Failed to get user emails");
    }

    /* Build JSON response with pagination metadata */
    JsonBuf *jb = jsonbuf_new(4096 + count * 256);
    jsonbuf_appendf(jb, "{\"emails\":[");

    for (int i = 0; i < count; i++) {
        jsonbuf_appendf(jb, "%s{\"email_address\":\"", i > 0 ? "," : "");
        jsonbuf_append_escaped(jb, emails[i].email_address);
        jsonbuf_appendf(jb, "\",\"is_primary\":%s,\"is_verified\":%s}",
                        emails[i].is_primary ? "true" : "false",
                        emails[i].is_verified ? "true" : "false");
    }

    jsonbuf_appendf(jb, "],\"pagination\":{\"limit\":%d,\"offset\":%d,\"count\":%d,\"total\":%d}}",
                    limit, offset, count, total_count);

    free(emails);

    return jsonbuf_to_response(jb, 200);
}

/*
 * POST /api/user/password
 *
 * Changes the authenticated user's password.
 * Requires valid session cookie and correct current password.
 */
HttpResponse *change_password_handler(const HttpRequest *req) {
    HttpResponse *ct_err = require_content_type(req, "application/json");
    if (ct_err) return ct_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection");
        return response_json_error(500, "Internal server error");
    }

    oauth_session_info_t session;
    HttpResponse *auth_err = session_require(req, db, SESSION_MFA_IF_REQUIRED, &session);
    if (auth_err) return auth_err;

    /* Parse JSON body */
    if (!req->body) {
        return response_json_error(400, "Request body required");
    }

    char *current_password = json_get_string(req->body, "current_password");
    char *new_password = json_get_string(req->body, "new_password");

    if (!current_password || !new_password) {
        if (current_password) OPENSSL_cleanse(current_password, strlen(current_password));
        if (new_password) OPENSSL_cleanse(new_password, strlen(new_password));
        free(current_password);
        free(new_password);
        return response_json_error(400, "current_password and new_password required");
    }

    char validation_error[256];
    if (validate_new_password(new_password, validation_error, sizeof(validation_error)) != 0) {
        OPENSSL_cleanse(current_password, strlen(current_password));
        OPENSSL_cleanse(new_password, strlen(new_password));
        free(current_password);
        free(new_password);
        return response_json_error(400, validation_error);
    }

    /* Change password */
    int result = user_change_password(db, session.user_account_pin, session.user_account_id,
                                      current_password, new_password);

    OPENSSL_cleanse(current_password, strlen(current_password));
    OPENSSL_cleanse(new_password, strlen(new_password));
    free(current_password);
    free(new_password);

    if (result == 1) {
        /* Success */
        return response_json_ok("{\"message\":\"Password changed successfully\"}");
    } else if (result == 0) {
        /* Invalid current password */
        return response_json_error(401, "Current password is incorrect");
    } else if (result == -2) {
        char msg[128];
        snprintf(msg, sizeof(msg),
                 "Password must be between %d and %d characters",
                 crypto_password_min_length(), PASSWORD_MAX_LENGTH);
        return response_json_error(400, msg);
    } else {
        /* Error */
        return response_json_error(500, "Failed to change password");
    }
}

/*
 * POST /api/user/username
 *
 * Changes the authenticated user's username.
 * Requires valid session cookie.
 */
HttpResponse *change_username_handler(const HttpRequest *req) {
    HttpResponse *ct_err = require_content_type(req, "application/json");
    if (ct_err) return ct_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection");
        return response_json_error(500, "Internal server error");
    }

    oauth_session_info_t session;
    HttpResponse *auth_err = session_require(req, db, SESSION_MFA_IF_REQUIRED, &session);
    if (auth_err) return auth_err;

    /* Parse JSON body */
    if (!req->body) {
        return response_json_error(400, "Request body required");
    }

    char *new_username = json_get_string(req->body, "new_username");
    if (!new_username) {
        return response_json_error(400, "new_username required");
    }

    char validation_error[256];
    if (validate_new_username(new_username, validation_error, sizeof(validation_error)) != 0) {
        free(new_username);
        return response_json_error(400, validation_error);
    }

    /* Change username */
    int result = user_change_username(db, session.user_account_pin, session.user_account_id,
                                      new_username);

    free(new_username);

    if (result == 1) {
        return response_json_ok("{\"message\":\"Username changed successfully\"}");
    } else if (result == 0) {
        return response_json_error(409, "Username already taken");
    } else {
        return response_json_error(500, "Failed to change username");
    }
}

/*
 * POST /api/user/emails
 *
 * Adds a new email address to the authenticated user's account.
 * The email is added as unverified and non-primary.
 */
HttpResponse *add_email_handler(const HttpRequest *req) {
    HttpResponse *ct_err = require_content_type(req, "application/json");
    if (ct_err) return ct_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection");
        return response_json_error(500, "Internal server error");
    }

    oauth_session_info_t session;
    HttpResponse *auth_err = session_require(req, db, SESSION_MFA_IF_REQUIRED, &session);
    if (auth_err) return auth_err;

    if (!req->body) {
        return response_json_error(400, "Request body required");
    }

    HttpResponse *resp = NULL;
    char *email = json_get_string(req->body, "email");
    if (!email) {
        return response_json_error(400, "email required");
    }

    char validation_error[256];
    if (validate_new_email(email, validation_error, sizeof(validation_error)) != 0) {
        resp = response_json_error(400, validation_error);
        goto cleanup;
    }

    int exists = user_email_exists(db, email, session.user_account_pin);
    if (exists < 0) {
        resp = response_json_error(500, "Failed to check email");
        goto cleanup;
    } else if (exists == 1) {
        resp = response_json_error(409, "Email already taken");
        goto cleanup;
    }

    int added = user_add_email(db, session.user_account_pin, email);
    if (added == 0) {
        resp = response_json_ok("{\"message\":\"Email added\"}");
    } else if (added == 1) {
        char msg[96];
        snprintf(msg, sizeof(msg), "An account has %d addresses at most: delete one first",
                 USER_EMAILS_MAX);
        resp = response_json_error(409, msg);
    } else {
        resp = response_json_error(500, "Failed to add email");
    }

cleanup:
    free(email);
    return resp;
}

/*
 * GET /api/user/connected-apps
 *
 * The MCP agents the user has connected: the document clients they hold a live grant of,
 * a refresh token, or an access token where the agent keeps no refresh token. Each with
 * its client ID, the URL it signed in with, its own name for itself, the resource server,
 * and when it was connected (Unix time).
 */
HttpResponse *connected_apps_handler(const HttpRequest *req) {
    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection");
        return response_json_error(500, "Internal server error");
    }

    oauth_session_info_t session;
    HttpResponse *auth_err = session_require(req, db, SESSION_MFA_IF_REQUIRED, &session);
    if (auth_err) return auth_err;

    /* With client_id_documents off, no agent signs in or refreshes, so none is listed, and
       nothing is read for one. The account page doesn't ask then (profile_handler). */
    if (!g_config->client_id_documents) {
        return response_json_ok("{\"connected_apps\":[]}");
    }

    client_document_connected_t *apps = NULL;
    int count = 0;
    if (client_document_connected_apps(db, session.user_account_pin, 100, &apps, &count) != 0) {
        return response_json_error(500, "Failed to get connected apps");
    }

    JsonBuf *jb = jsonbuf_new(1024 + (size_t)count * 1024);
    jsonbuf_appendf(jb, "{\"connected_apps\":[");
    for (int i = 0; i < count; i++) {
        char id_hex[33];
        bytes_to_hex(apps[i].client_id, 16, id_hex, sizeof(id_hex));
        jsonbuf_appendf(jb, "%s{\"client_id\":\"%s\",\"url\":\"", i > 0 ? "," : "", id_hex);
        jsonbuf_append_escaped(jb, apps[i].url);
        jsonbuf_appendf(jb, "\",\"client_name\":\"");
        jsonbuf_append_escaped(jb, apps[i].client_name);
        jsonbuf_appendf(jb, "\",\"resource_server\":\"");
        jsonbuf_append_escaped(jb, apps[i].resource_name);
        jsonbuf_appendf(jb, "\",\"connected_at\":%lld}", apps[i].connected_at);
    }
    jsonbuf_appendf(jb, "]}");
    free(apps);
    return jsonbuf_to_response(jb, 200);
}

/*
 * DELETE /api/user/connected-apps
 *
 * Disconnect an agent: revoke every grant the user holds for it, its refresh tokens and
 * the access tokens issued from them, an access token no refresh token reached, and a
 * code not yet exchanged. Body: {"client_id":"<hex>"}. 404 if it isn't an
 * agent the user can disconnect (not a document client); 200 even if no grant was left.
 */
HttpResponse *delete_connected_app_handler(const HttpRequest *req) {
    HttpResponse *ct_err = require_content_type(req, "application/json");
    if (ct_err) return ct_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection");
        return response_json_error(500, "Internal server error");
    }

    oauth_session_info_t session;
    HttpResponse *auth_err = session_require(req, db, SESSION_MFA_IF_REQUIRED, &session);
    if (auth_err) return auth_err;

    char *id_hex = req->body ? json_get_string(req->body, "client_id") : NULL;
    unsigned char client_id[16];
    int parsed = id_hex && hex_to_bytes(id_hex, client_id, sizeof(client_id)) == 0;
    free(id_hex);
    if (!parsed) return response_json_error(400, "client_id required: the app's client ID");
    if (!client_documents_live()) return response_json_error(404, "No such connected app");

    long long client_pin = 0;
    int found = client_document_pin_by_client_id(db, client_id, &client_pin);
    if (found < 0) return response_json_error(500, "Internal server error");  /* logged */
    if (found > 0) return response_json_error(404, "No such connected app");

    int revoked = oauth_revoke_user_client_grants(db, session.user_account_pin, client_pin);
    if (revoked < 0) return response_json_error(500, "Failed to disconnect the app");
    return response_json_ok("{\"message\":\"App disconnected\"}");
}

/*
 * DELETE /api/user/emails
 *
 * Removes an email address from the authenticated user's account.
 * Idempotent: returns success even if the email was already gone.
 */
HttpResponse *delete_email_handler(const HttpRequest *req) {
    HttpResponse *ct_err = require_content_type(req, "application/json");
    if (ct_err) return ct_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection");
        return response_json_error(500, "Internal server error");
    }

    oauth_session_info_t session;
    HttpResponse *auth_err = session_require(req, db, SESSION_MFA_IF_REQUIRED, &session);
    if (auth_err) return auth_err;

    if (!req->body) {
        return response_json_error(400, "Request body required");
    }

    char *email = json_get_string(req->body, "email");
    if (!email) {
        return response_json_error(400, "email required");
    }

#ifdef EMAIL_SUPPORT
    /* An unverified address sent a verification email within the hour stays for the rest
       of it. Removing it removes its links, which the account's cap on those emails counts,
       so removing it and adding it again would mail any address without end. The operator's
       DELETE /api/admin/users/emails removes it regardless. A verified one goes at once. */
    int recent = user_email_verification_sent_recently(db, session.user_account_pin, email);
    if (recent != 0) {
        free(email);
        return recent < 0
            ? response_json_error(500, "Failed to delete email")
            : response_json_error(409, "A verification email went to this address within the "
                                       "hour: it can be removed once the hour is out");
    }
#endif

    int result = user_delete_email(db, session.user_account_pin, email);
    free(email);

    if (result < 0) {
        return response_json_error(500, "Failed to delete email");
    }

    return response_json_ok("{\"message\":\"Email deleted\"}");
}

/*
 * POST /api/user/emails/set-primary
 *
 * Sets an email address as the primary email for the authenticated user.
 */
HttpResponse *set_primary_email_handler(const HttpRequest *req) {
    HttpResponse *ct_err = require_content_type(req, "application/json");
    if (ct_err) return ct_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection");
        return response_json_error(500, "Internal server error");
    }

    oauth_session_info_t session;
    HttpResponse *auth_err = session_require(req, db, SESSION_MFA_IF_REQUIRED, &session);
    if (auth_err) return auth_err;

    if (!req->body) {
        return response_json_error(400, "Request body required");
    }

    /* None, or null, clears the primary. A value of another kind is refused: taken as left
       out, it would clear the one the caller meant to change. */
    HttpResponse *bad = NULL;
    char *email = read_text_field(req->body, "email", &bad);
    if (bad) return bad;

    int result = user_set_primary_email(db, session.user_account_pin, email);
    free(email);  /* safe if NULL */

    if (result == 1) {
        return response_json_error(404, "Email not found");
    } else if (result < 0) {
        return response_json_error(500, "Failed to set primary email");
    }

    return response_json_ok("{\"message\":\"Primary email updated\"}");
}

/* ============================================================================
 * Template Helper
 * ========================================================================== */

/*
 * Render a template and return it as an HTML response.
 * Takes ownership of the rendered buffer via http_response_set_body_owned.
 * Returns NULL if the template is not found.
 */
static HttpResponse *response_template(int status, const char *name, ...) {
    va_list args;
    va_start(args, name);

    const char *keys[MAX_TEMPLATE_SUBS], *vals[MAX_TEMPLATE_SUBS];
    int n = 0;
    const char *key;
    while ((key = va_arg(args, const char *)) != NULL && n < MAX_TEMPLATE_SUBS) {
        keys[n] = key;
        vals[n] = va_arg(args, const char *);
        if (!vals[n]) break;
        n++;
    }
    va_end(args);

    char *html = template_render_pairs(name, keys, vals, n);
    if (!html) return NULL;

    HttpResponse *resp = http_response_new(status);
    if (!resp) {
        /* set_body_owned() would have taken ownership of html; nothing has yet.
         * Cleansed rather than plain-freed because these pages render tokens, which
         * is what http_response_free() does for the body on the success path.
         * NULL is already this function's failure mode (see the render check above)
         * and every caller handles it. */
        cleanse_free(html);
        return NULL;
    }
    http_response_set_header(resp, "Content-Type", CONTENT_TYPE_HTML);
    /* Kept by no browser cache: every page here is a one-time link's or its answer,
       and a link's page holds its token, unspent until its form is posted */
    http_response_set_header(resp, "Cache-Control", "no-store");
    http_response_set_body_owned(resp, html, strlen(html));
    return resp;
}

#ifdef EMAIL_SUPPORT

/* The answer to anyone who asks for an emailed link, for any address, from a server with
 * nothing to send it with; NULL if it can. Asked before a link is made, which would count
 * against the hourly caps. */
static HttpResponse *email_not_configured(void) {
    return email_configured(g_config) ? NULL
        : response_json_error(503, "This server isn't set up to send email");
}

/* ============================================================================
 * Email Verification Handlers
 * ========================================================================== */

/*
 * POST /email-verification-token
 *
 * Creates a verification token and sends a verification email.
 * Requires valid session cookie.
 *
 * Request body:
 *   {"email":"user@example.com"}
 */
HttpResponse *create_email_verification_token_handler(const HttpRequest *req) {
    HttpResponse *ct_err = require_content_type(req, "application/json");
    if (ct_err) return ct_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection");
        return response_json_error(500, "Internal server error");
    }

    oauth_session_info_t session;
    HttpResponse *auth_err = session_require(req, db, SESSION_MFA_IF_REQUIRED, &session);
    if (auth_err) return auth_err;

    if (!req->body) {
        return response_json_error(400, "Request body required");
    }

    char *email = json_get_string(req->body, "email");
    if (!email) {
        return response_json_error(400, "email required");
    }

    char validation_error[256];
    if (validate_email(email, validation_error, sizeof(validation_error)) != 0) {
        free(email);
        return response_json_error(400, validation_error);
    }

    HttpResponse *no_email = email_not_configured();
    if (no_email) {
        free(email);
        return no_email;
    }

    char token[44], address[USER_EMAIL_SIZE];
    int result = user_create_email_verification_token(
        db, session.user_account_pin, email,
        g_config->email_verification_token_ttl_seconds,
        http_request_get_client_ip(req),
        token, address);
    free(email);

    if (result != 0) {
        OPENSSL_cleanse(token, sizeof(token));
        if (result == 1) {
            return response_json_error(400, "Unable to send verification email");
        }
        return response_json_error(500, "Failed to create verification token");
    }

    /* Build verification URL */
    char verify_url[512];
    snprintf(verify_url, sizeof(verify_url), "%s/verify-email?token=%s",
             g_config->public_base_url, token);
    OPENSSL_cleanse(token, sizeof(token));

    /* Send verification email */
    char *body_text = template_render("emails/verify.txt", "URL", verify_url, NULL);
    char *body_html = template_render("emails/verify.html", "URL", verify_url, NULL);
    OPENSSL_cleanse(verify_url, sizeof(verify_url));

    int sent = body_text && body_html &&
               email_send(g_config, address, "Verify your email address", body_text, body_html) == 0;

    cleanse_free(body_text);
    cleanse_free(body_html);

    if (!sent) return response_json_error(500, EMAIL_NOT_SENT);  /* logged */
    return response_json_ok("{\"message\":\"Verification email sent\"}");
}

/*
 * GET /verify-email?token=...
 *
 * Public endpoint (no auth). Renders confirmation page showing the email
 * address and username so the user can confirm before verifying.
 */
HttpResponse *verify_email_page_handler(const HttpRequest *req) {

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection");
        return response_html_error(500, "Internal server error");
    }

    char *token = http_query_get_param(req->query_string, "token");
    if (!token) {
        return response_html_error(400, "Missing token");
    }

    email_verification_result_t result;
    int rc = user_lookup_email_verification_token(db, token, &result);

    if (rc != 0) {
        cleanse_free(token);
        if (rc < 0) return link_check_failed();
        HttpResponse *resp = response_template(400, "pages/verify-email-invalid.html", NULL);
        return resp ? resp : response_json_error(400, "Invalid token");
    }

    char escaped_email[1536];
    str_html_escape(escaped_email, sizeof(escaped_email), result.email_address);

    char user_id_hex[33];
    bytes_to_hex(result.user_id, 16, user_id_hex, sizeof(user_id_hex));

    char username_display[640];
    if (result.username[0] != '\0') {
        char escaped_username[512];
        str_html_escape(escaped_username, sizeof(escaped_username), result.username);
        snprintf(username_display, sizeof(username_display),
                 "<strong>%s</strong>", escaped_username);
    } else {
        snprintf(username_display, sizeof(username_display),
                 "<em class=\"text-muted\">not set</em>");
    }

    /* Escape the token even though it has already been matched against a stored
     * SHA-256 hash and so cannot carry attacker bytes. This is uniformity, not an
     * XSS defence: template_render does not escape by default — USERNAME_DISPLAY
     * just above is deliberately raw HTML — so "is this substitution escaped?" has
     * to be answerable at each call site, and the four token pages all answer it
     * the same way.
     *
     * 128 is ample because the token is 43 characters of base64url, an alphabet
     * holding none of & < > " ' — so escaping is a straight copy. 43 characters that
     * each escaped to &quot; would need 259. The headroom comes from how tokens are
     * generated, not from 128 being a generous number. */
    char escaped_token[128];
    str_html_escape(escaped_token, sizeof(escaped_token), token);
    cleanse_free(token);

    HttpResponse *resp = response_template(200, "pages/verify-email.html",
        "EMAIL", escaped_email,
        "USERNAME_DISPLAY", username_display,
        "USER_ID", user_id_hex,
        "TOKEN", escaped_token,
        NULL);
    OPENSSL_cleanse(escaped_token, sizeof(escaped_token));
    return resp ? resp : response_json_error(500, "Template error");
}

/*
 * POST /verify-email
 *
 * Public endpoint (no auth). Consumes the token and marks the email verified.
 * Expects form-encoded body: token=...
 */
HttpResponse *verify_email_handler(const HttpRequest *req) {
    HttpResponse *ct_err = require_content_type(req, FORM_CONTENT_TYPE);
    if (ct_err) return ct_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection");
        return response_html_error(500, "Internal server error");
    }

    /* Parse token from form body */
    char *token = NULL;
    if (req->body) {
        token = http_query_get_param(req->body, "token");
    }

    if (!token) {
        return response_html_error(400, "Missing token");
    }

    email_verification_result_t result;
    int rc = user_verify_email_token(db, token, &result);
    cleanse_free(token);

    if (rc != 0) {
        if (rc < 0) return link_check_failed();
        HttpResponse *resp = response_template(400, "pages/verify-email-error.html", NULL);
        return resp ? resp : response_json_error(400, "Verification failed");
    }

    char escaped_email[1536];
    str_html_escape(escaped_email, sizeof(escaped_email), result.email_address);

    HttpResponse *resp = response_template(200, "pages/verify-email-success.html",
        "EMAIL", escaped_email, NULL);
    return resp ? resp : response_json_error(500, "Template error");
}

/*
 * GET /request-password-reset
 *
 * Renders a page with an email input form for requesting a password reset.
 */
HttpResponse *request_password_reset_page_handler(const HttpRequest *req) {
    (void)req;

    HttpResponse *resp = response_template(200, "pages/request-password-reset.html", NULL);
    return resp ? resp : response_json_error(500, "Template error");
}

/*
 * POST /request-password-reset
 *
 * Creates a password reset token and sends a reset email.
 * Always returns 200 to prevent user enumeration.
 *
 * Request body: {"email":"user@example.com"}
 */
HttpResponse *request_password_reset_handler(const HttpRequest *req) {
    HttpResponse *ct_err = require_content_type(req, "application/json");
    if (ct_err) return ct_err;
    HttpResponse *no_email = email_not_configured();
    if (no_email) return no_email;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection");
        return response_json_error(500, "Internal server error");
    }

    if (!req->body) {
        return response_json_error(400, "Request body required");
    }

    char *email = json_get_string(req->body, "email");
    if (!email) {
        return response_json_error(400, "email required");
    }

    char validation_error[256];
    if (validate_email(email, validation_error, sizeof(validation_error)) != 0) {
        free(email);
        return response_json_error(400, validation_error);
    }

    char token[44], address[USER_EMAIL_SIZE];
    int result = user_create_password_reset_token(
        db, email,
        g_config->password_reset_token_ttl_seconds,
        http_request_get_client_ip(req),
        token, address);

    if (result == 0) {
        /* Token created — send email */
        char reset_url[512];
        snprintf(reset_url, sizeof(reset_url), "%s/reset-password?token=%s",
                 g_config->public_base_url, token);
        OPENSSL_cleanse(token, sizeof(token));

        char *body_text = template_render("emails/reset.txt", "URL", reset_url, NULL);
        char *body_html = template_render("emails/reset.html", "URL", reset_url, NULL);
        OPENSSL_cleanse(reset_url, sizeof(reset_url));

        if (body_text && body_html)
            email_send(g_config, address, "Password Reset", body_text, body_html);

        cleanse_free(body_text);
        cleanse_free(body_html);
    } else {
        OPENSSL_cleanse(token, sizeof(token));
    }

    free(email);

    /* A failed query says nothing about the address, so it's answered as what it is */
    if (result < 0) {
        return response_json_error(500, EMAIL_NOT_SENT);
    }

    /* The same answer, whether or not the address has an account, to prevent enumeration */
    return response_json_ok(
        "{\"message\":\"If that email belongs to a verified account, "
        "a reset link has been sent. Check your inbox.\"}");
}

/*
 * GET /reset-password?token=...
 *
 * Public endpoint (no auth). Validates the token and renders
 * a "Set New Password" page with password input.
 */
HttpResponse *reset_password_page_handler(const HttpRequest *req) {

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection");
        return response_html_error(500, "Internal server error");
    }

    char *token = http_query_get_param(req->query_string, "token");
    if (!token) {
        return response_html_error(400, "Missing token");
    }

    int rc = user_lookup_password_reset_token(db, token);

    if (rc != 0) {
        cleanse_free(token);
        if (rc < 0) return link_check_failed();
        HttpResponse *resp = response_template(400, "pages/reset-password-invalid.html", NULL);
        return resp ? resp : response_json_error(400, "Invalid token");
    }

    /* Escaped for uniformity with the other token pages; see the note in
     * verify_email_page_handler. The token matched a stored hash before we got
     * here, so this is consistency rather than a live XSS fix. */
    char escaped_token[128];
    str_html_escape(escaped_token, sizeof(escaped_token), token);
    cleanse_free(token);

    char min_len[12];
    snprintf(min_len, sizeof(min_len), "%d", crypto_password_min_length());
    HttpResponse *resp = response_template(200, "pages/reset-password.html",
        "TOKEN", escaped_token, "MIN_LENGTH", min_len, NULL);
    OPENSSL_cleanse(escaped_token, sizeof(escaped_token));
    return resp ? resp : response_json_error(500, "Template error");
}

/*
 * POST /reset-password
 *
 * Public endpoint (no auth). Consumes the token and sets the new password.
 * Expects form-encoded body: token=...&password=...
 */
HttpResponse *reset_password_handler(const HttpRequest *req) {
    HttpResponse *ct_err = require_content_type(req, FORM_CONTENT_TYPE);
    if (ct_err) return ct_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection");
        return response_html_error(500, "Internal server error");
    }

    char *token = NULL;
    char *password_enc = NULL;
    if (req->body) {
        token = http_query_get_param(req->body, "token");
        password_enc = http_query_get_param(req->body, "password");
    }

    if (!token || !password_enc) {
        cleanse_free(token);
        cleanse_free(password_enc);
        return response_html_error(400, "Missing token or password");
    }

    char *password = NULL;
    int decoded = form_password(password_enc, &password);
    cleanse_free(password_enc);
    if (decoded != 0) {
        cleanse_free(token);
        if (decoded == 1) {
            char msg[128];
            snprintf(msg, sizeof(msg), "Password must be at most %d characters.",
                     PASSWORD_MAX_LENGTH);
            HttpResponse *resp = response_template(400, "pages/reset-password-error.html",
                "MESSAGE", msg, NULL);
            return resp ? resp : response_json_error(400, msg);
        }
        return decoded == -2 ? response_html_error(500, "Internal server error")
                             : response_html_error(400, "Invalid request");
    }

    /* Checked before the link is spent, so a refused password can be retried */
    char validation_error[256];
    if (validate_new_password(password, validation_error, sizeof(validation_error)) != 0) {
        cleanse_free(password);
        cleanse_free(token);
        HttpResponse *resp = response_template(400, "pages/reset-password-error.html",
            "MESSAGE", validation_error, NULL);
        return resp ? resp : response_json_error(400, validation_error);
    }

    int rc = user_consume_password_reset_token(db, token, password);
    cleanse_free(password);
    cleanse_free(token);

    if (rc == -2) {
        char msg[128];
        snprintf(msg, sizeof(msg),
                 "Password must be at least %d characters.", crypto_password_min_length());
        HttpResponse *resp = response_template(400, "pages/reset-password-error.html",
            "MESSAGE", msg, NULL);
        return resp ? resp : response_json_error(400, msg);
    }
    if (rc != 0) {
        if (rc < 0) return link_check_failed();
        HttpResponse *resp = response_template(400, "pages/reset-password-error.html",
            "MESSAGE", "This password reset link is invalid, expired, or has already been used.",
            NULL);
        return resp ? resp : response_json_error(400, "Reset failed");
    }

    HttpResponse *resp = response_template(200, "pages/reset-password-success.html", NULL);
    return resp ? resp : response_json_error(500, "Template error");
}

#endif /* EMAIL_SUPPORT */

/* ============================================================================
 * Invitation Handlers
 * ========================================================================== */

/*
 * GET /accept-invitation?token=...
 *
 * Public endpoint (no auth). Validates invitation token and renders
 * password-set form showing username and/or email.
 */
HttpResponse *accept_invitation_page_handler(const HttpRequest *req) {

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection");
        return response_html_error(500, "Internal server error");
    }

    char *token = http_query_get_param(req->query_string, "token");
    if (!token) {
        return response_html_error(400, "Missing token");
    }

    /* Look up token */
    invitation_token_lookup_t result;
    int rc = user_lookup_invitation_token(db, token, &result);

    if (rc != 0) {
        cleanse_free(token);
        if (rc < 0) return link_check_failed();
        HttpResponse *resp = response_template(400, "pages/accept-invitation-invalid.html", NULL);
        return resp ? resp : response_json_error(400, "Invalid token");
    }

    /* Build account info HTML.
     *
     * Unlike the SQL builders, a short result here is cosmetic rather than wrong: the
     * page renders with less detail. str_appendf discards a partial write, so what
     * lands is always a whole number of <p> elements — never a half-open tag — which
     * is what makes continuing on failure safe for something rendered as raw HTML. */
    char account_info[2560];
    account_info[0] = '\0';
    size_t pos = 0;
    int build_rc = 0;

    if (result.username[0]) {
        char escaped[512];
        str_html_escape(escaped, sizeof(escaped), result.username);
        build_rc |= str_appendf(account_info, sizeof(account_info), &pos,
                        "<p>Username: <strong>%s</strong></p>", escaped);
    }

    if (result.email_address[0]) {
        char escaped[1536];
        str_html_escape(escaped, sizeof(escaped), result.email_address);
        build_rc |= str_appendf(account_info, sizeof(account_info), &pos,
                        "<p>Email: <strong>%s</strong></p>", escaped);
    }

    if (build_rc != 0) {
        log_warn("Invitation page account info truncated to fit its %zu-byte buffer",
                 sizeof(account_info));
    }

    /* Escaped for uniformity with the other token pages; see the note in
     * verify_email_page_handler. ACCOUNT_INFO just below stays raw by design — its
     * components are escaped individually as they are appended. */
    char escaped_token[128];
    str_html_escape(escaped_token, sizeof(escaped_token), token);
    cleanse_free(token);

    char min_len[12];
    snprintf(min_len, sizeof(min_len), "%d", crypto_password_min_length());
    HttpResponse *resp = response_template(200, "pages/accept-invitation.html",
        "TOKEN", escaped_token,
        "ACCOUNT_INFO", account_info,
        "MIN_LENGTH", min_len,
        NULL);
    OPENSSL_cleanse(escaped_token, sizeof(escaped_token));
    return resp ? resp : response_json_error(500, "Template error");
}

/*
 * POST /accept-invitation
 *
 * Public endpoint (no auth). Consumes the invitation token and sets password.
 * Expects form-encoded body: token=...&password=...
 */
HttpResponse *accept_invitation_handler(const HttpRequest *req) {
    HttpResponse *ct_err = require_content_type(req, FORM_CONTENT_TYPE);
    if (ct_err) return ct_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection");
        return response_html_error(500, "Internal server error");
    }

    char *token = NULL;
    char *password_enc = NULL;
    if (req->body) {
        token = http_query_get_param(req->body, "token");
        password_enc = http_query_get_param(req->body, "password");
    }

    if (!token || !password_enc) {
        cleanse_free(token);
        cleanse_free(password_enc);
        return response_html_error(400, "Missing token or password");
    }

    char *password = NULL;
    int decoded = form_password(password_enc, &password);
    cleanse_free(password_enc);
    if (decoded != 0) {
        cleanse_free(token);
        if (decoded == 1) {
            char msg[128];
            snprintf(msg, sizeof(msg), "Password must be at most %d characters.",
                     PASSWORD_MAX_LENGTH);
            HttpResponse *resp = response_template(400, "pages/accept-invitation-error.html",
                "MESSAGE", msg, NULL);
            return resp ? resp : response_json_error(400, msg);
        }
        return decoded == -2 ? response_html_error(500, "Internal server error")
                             : response_html_error(400, "Invalid request");
    }

    /* Checked before the invitation is spent, so a refused password can be retried */
    char validation_error[256];
    if (validate_new_password(password, validation_error, sizeof(validation_error)) != 0) {
        cleanse_free(password);
        cleanse_free(token);
        HttpResponse *resp = response_template(400, "pages/accept-invitation-error.html",
            "MESSAGE", validation_error, NULL);
        return resp ? resp : response_json_error(400, validation_error);
    }

    int rc = user_consume_invitation_token(db, token, password);
    cleanse_free(password);
    cleanse_free(token);

    if (rc == -2) {
        char msg[128];
        snprintf(msg, sizeof(msg),
                 "Password must be at least %d characters.", crypto_password_min_length());
        HttpResponse *resp = response_template(400, "pages/accept-invitation-error.html",
            "MESSAGE", msg, NULL);
        return resp ? resp : response_json_error(400, msg);
    }

    if (rc == 2) {
        HttpResponse *resp = response_template(400, "pages/accept-invitation-error.html",
            "MESSAGE", "This email address is already verified by another account. "
                       "You may already have an account — try logging in.",
            NULL);
        return resp ? resp : response_json_error(400, "Email conflict");
    }

    if (rc != 0) {
        if (rc < 0) return link_check_failed();
        HttpResponse *resp = response_template(400, "pages/accept-invitation-invalid.html", NULL);
        return resp ? resp : response_json_error(400, "Invalid invitation");
    }

    HttpResponse *resp = response_template(200, "pages/accept-invitation-success.html", NULL);
    return resp ? resp : response_json_error(500, "Template error");
}

#ifdef EMAIL_SUPPORT

/* ============================================================================
 * Passwordless Login Handlers
 * ========================================================================== */

/* Anyone can ask for a sign-in link to someone's address, with a return_to of their own
   choosing: an authorization request for their client, under their PKCE challenge. So a
   link continues the sign-in it was asked for only in the browser that asked, which this
   cookie marks with the return_to's SHA-256. Elsewhere the link signs in and stops. */
#define RETURN_COOKIE_NAME "__Host-passwordless-return"

/* What a confirmed link answers: a page that goes on to its one URL, given twice */
#define CONTINUE_PAGE "<!DOCTYPE html><html lang=\"en\"><head>" \
    "<meta charset=\"UTF-8\">" \
    "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">" \
    "<meta name=\"color-scheme\" content=\"dark\">" \
    "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'self';\">" \
    "<meta http-equiv=\"refresh\" content=\"0;url=%s\">" \
    "</head><body><p><a href=\"%s\">Continue</a></p></body></html>"

/*
 * GET /request-passwordless-login
 *
 * Renders a page with an email input form for requesting a passwordless login link.
 * Carries return_to from query param into a hidden form field.
 */
HttpResponse *request_passwordless_login_page_handler(const HttpRequest *req) {

    /* return_to: the authorize query, which the login page sends URL-encoded as this one
       parameter. Decoded once, it's that query again, for the form to post and the
       confirmed link to go on to; left encoded, /authorize would find nothing in it.
       One that doesn't decode is dropped, and the link then only signs in. */
    char *return_to = NULL;
    if (req->query_string)
        return_to = http_query_get_param(req->query_string, "return_to");

    char decoded[2048] = "";
    if (return_to && str_url_decode(decoded, sizeof(decoded), return_to) < 0) {
        decoded[0] = '\0';
    }
    free(return_to);

    size_t escaped_size = strlen(decoded) * 6 + 1;
    char *escaped_return_to = malloc(escaped_size);
    if (!escaped_return_to) {
        log_error("Failed to allocate the passwordless request page's return_to");
        return response_html_error(500, "Internal server error");
    }
    escaped_return_to[0] = '\0';
    if (decoded[0]) {
        str_html_escape(escaped_return_to, escaped_size, decoded);
    }

    HttpResponse *resp = response_template(200, "pages/request-passwordless-login.html",
        "RETURN_TO", escaped_return_to, NULL);
    free(escaped_return_to);
    return resp ? resp : response_json_error(500, "Template error");
}

/*
 * POST /request-passwordless-login
 *
 * Creates a passwordless login token and sends a login email.
 * Always returns 200 to prevent user enumeration.
 *
 * Request body: {"email":"user@example.com","return_to":"client_id=...&..."}
 */
HttpResponse *request_passwordless_login_handler(const HttpRequest *req) {
    HttpResponse *ct_err = require_content_type(req, "application/json");
    if (ct_err) return ct_err;
    HttpResponse *no_email = email_not_configured();
    if (no_email) return no_email;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection");
        return response_json_error(500, "Internal server error");
    }

    if (!req->body) {
        return response_json_error(400, "Request body required");
    }

    char *email = json_get_string(req->body, "email");
    if (!email) {
        return response_json_error(400, "email required");
    }

    char validation_error[256];
    if (validate_email(email, validation_error, sizeof(validation_error)) != 0) {
        free(email);
        return response_json_error(400, validation_error);
    }

    /* Extract and validate return_to (authorize query string, no path) */
    char *return_to = json_get_string(req->body, "return_to");
    if (return_to) {
        /* Reject if it contains newlines or is unreasonably long */
        if (strlen(return_to) > 2000 || strchr(return_to, '\n') || strchr(return_to, '\r')) {
            free(return_to);
            return_to = NULL;
        }
    }

    /* This browser's mark for the return_to, whether or not an account has the address,
       so the answer says nothing about one */
    char return_cookie[192] = "";
    char return_hash[SHA256_HEX_LENGTH];
    if (return_to && crypto_sha256_hex(return_to, strlen(return_to), return_hash,
                                       sizeof(return_hash)) == 0) {
        snprintf(return_cookie, sizeof(return_cookie),
                 RETURN_COOKIE_NAME "=%s; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=%d",
                 return_hash, g_config->passwordless_login_token_ttl_seconds);
    }

    char token[44], address[USER_EMAIL_SIZE];
    int result = user_create_passwordless_login_token(
        db, email,
        g_config->passwordless_login_token_ttl_seconds,
        http_request_get_client_ip(req),
        return_to, token, address);

    if (result == 0) {
        char login_url[512];
        snprintf(login_url, sizeof(login_url), "%s/passwordless-login?token=%s",
                 g_config->public_base_url, token);
        OPENSSL_cleanse(token, sizeof(token));

        char *body_text = template_render("emails/passwordless.txt", "URL", login_url, NULL);
        char *body_html = template_render("emails/passwordless.html", "URL", login_url, NULL);
        OPENSSL_cleanse(login_url, sizeof(login_url));

        if (body_text && body_html)
            email_send(g_config, address, "Temporary Access Link", body_text, body_html);

        cleanse_free(body_text);
        cleanse_free(body_html);
    } else {
        OPENSSL_cleanse(token, sizeof(token));
    }

    free(email);
    free(return_to);

    /* A failed query says nothing about the address, so it's answered as what it is */
    if (result < 0) {
        return response_json_error(500, EMAIL_NOT_SENT);
    }

    HttpResponse *resp = response_json_ok(
        "{\"message\":\"If that email belongs to a verified account "
        "with passwordless login enabled, a login link has been sent. "
        "Check your inbox.\"}");
    if (resp && return_cookie[0]) {
        http_response_add_header(resp, "Set-Cookie", return_cookie);
    }
    return resp;
}

/*
 * GET /passwordless-login?token=...
 *
 * Public endpoint (no auth). Validates the token and renders
 * a confirmation page: "Log in as user@example.com?"
 */
HttpResponse *passwordless_login_page_handler(const HttpRequest *req) {

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection");
        return response_html_error(500, "Internal server error");
    }

    char *token = http_query_get_param(req->query_string, "token");
    if (!token) {
        return response_html_error(400, "Missing token");
    }

    passwordless_login_lookup_t lookup;
    int rc = user_lookup_passwordless_login_token(db, token, &lookup);

    if (rc != 0) {
        cleanse_free(token);
        if (rc < 0) return link_check_failed();
        HttpResponse *resp = response_template(400, "pages/passwordless-login-invalid.html", NULL);
        return resp ? resp : response_json_error(400, "Invalid token");
    }

    char escaped_email[1536];
    char escaped_username[512];
    char escaped_token[128];
    str_html_escape(escaped_email, sizeof(escaped_email), lookup.email_address);
    str_html_escape(escaped_username, sizeof(escaped_username), lookup.username);
    str_html_escape(escaped_token, sizeof(escaped_token), token);
    cleanse_free(token);

    char display_info[2560];
    if (escaped_username[0]) {
        snprintf(display_info, sizeof(display_info),
                 "<p class=\"display-email\">%s</p>"
                 "<p class=\"text-muted\">%s</p>",
                 escaped_email, escaped_username);
    } else {
        snprintf(display_info, sizeof(display_info),
                 "<p class=\"display-email\">%s</p>",
                 escaped_email);
    }

    HttpResponse *resp = response_template(200, "pages/passwordless-login.html",
        "DISPLAY_INFO", display_info,
        "TOKEN", escaped_token,
        NULL);
    OPENSSL_cleanse(escaped_token, sizeof(escaped_token));
    return resp ? resp : response_json_error(500, "Template error");
}

/*
 * POST /passwordless-login
 *
 * Public endpoint (no auth). Consumes the token, creates a session,
 * sets the session cookie, and goes on to return_to, in the browser that
 * asked for the link, or to /.
 * Expects form-encoded body: token=...
 */
HttpResponse *passwordless_login_handler(const HttpRequest *req) {

    /* The confirmation page is the one legitimate sender, and it is same-origin.
     * Another site posting here would be posting its own token, to sign this
     * browser into its own account (login CSRF). */
    if (http_request_is_cross_origin(req)) {
        return response_html_error(403, "Cross-site request refused");
    }

    HttpResponse *ct_err = require_content_type(req, FORM_CONTENT_TYPE);
    if (ct_err) return ct_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection");
        return response_html_error(500, "Internal server error");
    }

    char *token = NULL;
    if (req->body)
        token = http_query_get_param(req->body, "token");

    if (!token) {
        return response_html_error(400, "Missing token");
    }

    /* Generate session token */
    size_t token_buf_size = crypto_token_encoded_size(SESSION_TOKEN_BYTES);
    char *session_token = malloc(token_buf_size);
    if (!session_token) {
        log_error("Failed to allocate session token");
        cleanse_free(token);
        return link_check_failed();
    }

    if (crypto_random_token(session_token, token_buf_size, SESSION_TOKEN_BYTES) <= 0) {
        log_error("Failed to generate session token");
        cleanse_free(token);
        OPENSSL_cleanse(session_token, token_buf_size);
        free(session_token);
        return link_check_failed();
    }

    char return_to[2048];
    int rc = user_consume_passwordless_login_token(db, token, session_token,
                                                    http_request_get_client_ip(req),
                                                    http_request_get_user_agent(req),
                                                    g_config->session_ttl_seconds,
                                                    return_to, sizeof(return_to));
    cleanse_free(token);

    if (rc != 0) {
        OPENSSL_cleanse(session_token, token_buf_size);
        free(session_token);
        if (rc < 0) return link_check_failed();
        HttpResponse *resp = response_template(400, "pages/passwordless-login-invalid.html", NULL);
        return resp ? resp : response_html_error(400, "Invalid login link");
    }

    /* Build Set-Cookie header */
    char cookie_header[512];
    snprintf(cookie_header, sizeof(cookie_header),
             "%s=%s; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=%d",
             SESSION_COOKIE_NAME, session_token, g_config->session_ttl_seconds);
    OPENSSL_cleanse(session_token, token_buf_size);
    free(session_token);

    /* Where it goes on: the sign-in the link was asked for, in the browser that asked for
       it, or else the account */
    const char *cookie_in = http_request_get_header(req, "Cookie");
    char *marked = cookie_in ? http_cookie_get_value(cookie_in, RETURN_COOKIE_NAME) : NULL;
    char return_hash[SHA256_HEX_LENGTH];
    int continues = return_to[0] && marked &&
                    crypto_sha256_hex(return_to, strlen(return_to), return_hash,
                                      sizeof(return_hash)) == 0 &&
                    strcmp(marked, return_hash) == 0;
    int had_mark = marked != NULL;
    free(marked);

    char location[2560];
    if (continues) {
        snprintf(location, sizeof(location), "/authorize?%s", return_to);
    } else {
        str_copy(location, sizeof(location), "/");
    }

    /* A page that goes on by itself, not a redirect. A browser checks every hop of the
       redirects that answer a form against the form's form-action, and Chrome and Edge
       refuse the hop from /authorize to a client on another origin under the confirmation
       page's form-action 'self', so the sign-in never got back to the app. A refresh is a
       navigation of its own, which form-action doesn't govern. */
    size_t escaped_size = strlen(location) * 6 + 1;
    char *escaped = malloc(escaped_size), *page = NULL;
    if (escaped && str_html_escape(escaped, escaped_size, location) > 0) {
        int n = snprintf(NULL, 0, CONTINUE_PAGE, escaped, escaped);
        page = n > 0 ? malloc((size_t)n + 1) : NULL;
        if (page) snprintf(page, (size_t)n + 1, CONTINUE_PAGE, escaped, escaped);
    }
    free(escaped);

    HttpResponse *resp = page ? http_response_new(200) : NULL;
    if (!resp) {
        /* Not a clean unwind: the session row is already committed, so this leaves one
         * behind that no cookie ever reached. It ages out on its own TTL, and the
         * alternative is dereferencing NULL. */
        log_error("Failed to allocate response for passwordless login");
        free(page);
        OPENSSL_cleanse(cookie_header, sizeof(cookie_header));
        return response_json_error(500, "Internal server error");
    }
    http_response_add_header(resp, "Set-Cookie", cookie_header);
    OPENSSL_cleanse(cookie_header, sizeof(cookie_header));
    close_replaced_session(db, req);
    if (had_mark) {
        http_response_add_header(resp, "Set-Cookie", RETURN_COOKIE_NAME
                                 "=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0");
    }
    http_response_set(resp, CONTENT_TYPE_HTML, page);
    free(page);
    return resp;
}

/*
 * POST /api/user/passwordless-login
 *
 * Toggles allow_passwordless_login for the authenticated user.
 * Requires at least one verified email to enable.
 */
HttpResponse *passwordless_login_toggle_handler(const HttpRequest *req) {
    HttpResponse *ct_err = require_content_type(req, "application/json");
    if (ct_err) return ct_err;

    db_handle_t *db = db_pool_get_connection();
    if (!db) {
        log_error("Failed to get database connection");
        return response_json_error(500, "Internal server error");
    }

    oauth_session_info_t session;
    HttpResponse *auth_err = session_require(req, db, SESSION_MFA_IF_REQUIRED, &session);
    if (auth_err) return auth_err;

    if (!req->body) {
        return response_json_error(400, "Request body required");
    }

    int enabled = 0;
    if (json_get_bool(req->body, "enabled", &enabled) != 0) {
        return response_json_error(400, "enabled field required (true or false)");
    }

    /* Can only enable if user has at least one verified email */
    if (enabled) {
        int has_verified = 0;
        if (user_has_verified_email(db, session.user_account_pin, &has_verified) != 0) {
            return response_json_error(500, "Failed to check email status");
        }
        if (!has_verified) {
            return response_json_error(400,
                "Cannot enable passwordless login without a verified email address");
        }
    }

    if (user_update_allow_passwordless_login(db, session.user_account_pin, enabled) != 0) {
        return response_json_error(500, "Failed to update passwordless login setting");
    }

    return response_json_ok(
        enabled ? "{\"message\":\"Passwordless login enabled\"}"
                : "{\"message\":\"Passwordless login disabled\"}");
}

#endif /* EMAIL_SUPPORT */

HttpResponse *logout_handler(const HttpRequest *req) {

    /* A sign-out from another origin is refused. The session cookie is SameSite=Lax,
       which a form on a sibling subdomain still carries, and this endpoint takes a
       request a form can send, so nothing else would stop a page there from signing
       the user out. The console logs out from this origin. */
    if (http_request_is_cross_origin(req)) {
        return response_json_error(403, "Cross-site request refused");
    }

    /* Get session cookie */
    char *session_token = NULL;
    const char *cookie_header = http_request_get_header(req, "Cookie");
    if (cookie_header) {
        session_token = http_cookie_get_value(cookie_header, SESSION_COOKIE_NAME);
    }

    if (!session_token) {
        return response_json_error(401, "No session to logout");
    }

    /* Close session in database: 0 closed it, 1 found none open, -1 failed,
     * no connection included (db_pool_get_connection logs that) */
    db_handle_t *db = db_pool_get_connection();
    int result = db ? oauth_session_close(db, session_token) : -1;
    cleanse_free(session_token);

    /* The cookie is cleared with the 500 too. Keeping it on a failure would
     * allow a retry, but the console doesn't retry, and the browser would be
     * left holding a live session after the user logged out. A session that
     * couldn't be closed stays open until it expires; the 500 reports that. */
    HttpResponse *response = result < 0
        ? response_json_error(500, "Failed to close session")
        : response_json_ok("{\"message\":\"Logged out successfully\"}");

    if (response) {
        char clear_cookie[256];
        snprintf(clear_cookie, sizeof(clear_cookie),
                 "%s=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0",
                 SESSION_COOKIE_NAME);
        http_response_add_header(response, "Set-Cookie", clear_cookie);
    }

    return response;
}
