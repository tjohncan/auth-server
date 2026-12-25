#include "handlers.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/*
 * Common response helpers for handlers
 *
 * These provide application-specific shortcuts (assuming JSON responses)
 * while keeping the HTTP layer generic.
 */

HttpResponse *require_content_type(const HttpRequest *req, const char *expected) {
    const char *ct = http_request_get_header(req, "Content-Type");
    size_t len = strlen(expected);
    /* A media type has no case (RFC 9110 Section 8.3.1), and ends here: with parameters
       (";"), or not. application/jsonp isn't application/json. */
    if (!ct || strncasecmp(ct, expected, len) != 0 || (ct[len] && !strchr("; \t", ct[len]))) {
        return response_json_error(415, "Unsupported Media Type");
    }
    return NULL;
}

HttpResponse *response_json_ok(const char *json) {
    HttpResponse *resp = http_response_new(200);
    if (resp) {
        http_response_set(resp, CONTENT_TYPE_JSON, json);
        http_response_set_header(resp, "Cache-Control", "no-store");
        http_response_set_header(resp, "Pragma", "no-cache");
    }
    return resp;
}

static HttpResponse *field_kind_error(const char *field, const char *kind) {
    char message[128];
    snprintf(message, sizeof(message), "%s must be %s", field, kind);
    return response_json_error(400, message);
}

int read_int_field(const char *body, const char *field, int *out, HttpResponse **bad) {
    int rc = json_get_int(body, field, out);
    if (rc < 0 && !*bad) *bad = field_kind_error(field, "a whole number");
    return rc == 0;
}

int read_bool_field(const char *body, const char *field, int *out, HttpResponse **bad) {
    int rc = json_get_bool(body, field, out);
    if (rc < 0 && !*bad) *bad = field_kind_error(field, "true or false");
    return rc == 0;
}

char *read_text_field(const char *body, const char *field, HttpResponse **bad) {
    char *text = NULL;
    if (json_get_text(body, field, &text) < 0 && !*bad) *bad = field_kind_error(field, "text");
    return text;
}

HttpResponse *response_json_error(int status_code, const char *message) {
    HttpResponse *resp = http_response_new(status_code);
    if (resp) {
        char escaped[256];
        char json[512];

        /* Escape the message to prevent JSON injection */
        json_escape(escaped, sizeof(escaped), message);

        snprintf(json, sizeof(json), "{\"error\":\"%s\"}", escaped);
        http_response_set(resp, CONTENT_TYPE_JSON, json);
        http_response_set_header(resp, "Cache-Control", "no-store");
        http_response_set_header(resp, "Pragma", "no-cache");
    }
    return resp;
}

HttpResponse *response_method_not_allowed(const char *allowed) {
    HttpResponse *resp = response_json_error(405, "Method not allowed");
    if (resp) {
        http_response_set_header(resp, "Allow", allowed);
    }
    return resp;
}

HttpResponse *response_oauth_error(int status_code, const char *error_code,
                                    const char *description) {
    HttpResponse *resp = http_response_new(status_code);
    if (resp) {
        char escaped_code[64];
        char escaped_desc[256];
        char json[512];

        json_escape(escaped_code, sizeof(escaped_code), error_code);
        json_escape(escaped_desc, sizeof(escaped_desc), description);

        snprintf(json, sizeof(json),
                 "{\"error\":\"%s\",\"error_description\":\"%s\"}",
                 escaped_code, escaped_desc);
        http_response_set(resp, CONTENT_TYPE_JSON, json);
        http_response_set_header(resp, "Cache-Control", "no-store");
        http_response_set_header(resp, "Pragma", "no-cache");
    }
    return resp;
}

char *http_query_get_param(const char *query_string, const char *key) {
    if (!query_string || !key) return NULL;

    size_t key_len = strlen(key);
    const char *p = query_string;

    /* Scan through query string looking for exact key matches */
    while (*p) {
        /* Check if current position matches key followed by '=' */
        if (strncmp(p, key, key_len) == 0 && p[key_len] == '=') {
            /* Verify we're at start or after '&' (exact parameter boundary) */
            if (p == query_string || *(p - 1) == '&') {
                /* Found exact match - extract value */
                const char *value_start = p + key_len + 1;  /* +1 to skip '=' */
                const char *value_end = strchr(value_start, '&');

                size_t len = value_end ? (size_t)(value_end - value_start) : strlen(value_start);

                char *value = malloc(len + 1);
                if (!value) return NULL;

                memcpy(value, value_start, len);
                value[len] = '\0';
                return value;
            }
        }

        /* Move to next parameter */
        p = strchr(p, '&');
        if (!p) break;
        p++;  /* Skip the '&' */
    }

    return NULL;
}

char *http_cookie_get_value(const char *cookie_header, const char *name) {
    if (!cookie_header || !name) return NULL;

    char search[128];
    snprintf(search, sizeof(search), "%s=", name);
    size_t search_len = strlen(search);

    const char *p = cookie_header;
    const char *cookie = NULL;

    /* Find exact cookie name match (not substring of another cookie name) */
    while ((p = strstr(p, search)) != NULL) {
        /* Verify we're at start of header or after "; " separator */
        if (p == cookie_header || (*(p - 1) == ' ' && p >= cookie_header + 2 && *(p - 2) == ';') || (*(p - 1) == ';')) {
            cookie = p;
            break;
        }
        p += search_len;
    }

    if (!cookie) return NULL;

    const char *value_start = cookie + search_len;
    const char *value_end = strchr(value_start, ';');

    size_t len;
    if (value_end) {
        len = value_end - value_start;
    } else {
        len = strlen(value_start);
    }

    char *value = malloc(len + 1);
    if (!value) return NULL;

    memcpy(value, value_start, len);
    value[len] = '\0';

    return value;
}

int parse_query_int(const char *query_string, const char *param_name,
                   int default_value, int min_value, int max_value) {
    if (!query_string) return default_value;

    char *param_value = http_query_get_param(query_string, param_name);
    if (!param_value) return default_value;

    char *endptr;
    long parsed = strtol(param_value, &endptr, 10);
    int no_digits = (endptr == param_value);
    free(param_value);

    if (no_digits) return default_value;
    if (parsed < min_value) return min_value;
    if (parsed > max_value) return max_value;
    return (int)parsed;
}

int parse_query_bool(const char *query_string, const char *param_name, int *out_value) {
    if (!query_string) return -1;

    char *param_value = http_query_get_param(query_string, param_name);
    if (!param_value) return -1;

    if (strcmp(param_value, "true") == 0 || strcmp(param_value, "1") == 0) {
        *out_value = 1;
    } else if (strcmp(param_value, "false") == 0 || strcmp(param_value, "0") == 0) {
        *out_value = 0;
    } else {
        free(param_value);
        return -1;
    }

    free(param_value);
    return 0;
}
