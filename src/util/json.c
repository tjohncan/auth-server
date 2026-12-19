#include "util/json.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdbool.h>
#include <limits.h>

/* Parse exactly four hex digits. The caller guarantees p[0..3] are not NUL. */
static int json_hex4(const char *p, unsigned int *out) {
    unsigned int v = 0;
    for (int i = 0; i < 4; i++) {
        char c = p[i];
        if (c >= '0' && c <= '9')      v = (v << 4) | (unsigned int)(c - '0');
        else if (c >= 'a' && c <= 'f') v = (v << 4) | (unsigned int)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v = (v << 4) | (unsigned int)(c - 'A' + 10);
        else return 0;
    }
    *out = v;
    return 1;
}

/* Encode a Unicode scalar value (never a surrogate, never 0) as UTF-8. */
static int json_utf8_encode(unsigned int cp, char *out) {
    if (cp < 0x80) {
        out[0] = (char)cp;
        return 1;
    }
    if (cp < 0x800) {
        out[0] = (char)(0xC0 | (cp >> 6));
        out[1] = (char)(0x80 | (cp & 0x3F));
        return 2;
    }
    if (cp < 0x10000) {
        out[0] = (char)(0xE0 | (cp >> 12));
        out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    }
    out[0] = (char)(0xF0 | (cp >> 18));
    out[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
    out[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
    out[3] = (char)(0x80 | (cp & 0x3F));
    return 4;
}

int json_unescape(char *str) {
    if (!str) return 0;

    const char *read = str;
    char *write = str;

    while (*read) {
        if (*read == '\\' && *(read + 1)) {
            /* Process escape sequence */
            read++;  /* Skip backslash */
            switch (*read) {
                case '"':  *write++ = '"';  break;
                case '\\': *write++ = '\\'; break;
                case '/':  *write++ = '/';  break;  /* PHP's json_encode escapes '/' by default */
                case 't':  *write++ = '\t'; break;
                case 'n':  *write++ = '\n'; break;
                case 'r':  *write++ = '\r'; break;
                case 'b':  *write++ = '\b'; break;
                case 'f':  *write++ = '\f'; break;
                case 'u': {
                    /* Decode \uXXXX to UTF-8, joining surrogate pairs.
                     *
                     * This is not a corner case: Python's json.dumps (and so
                     * requests' json=), PHP's json_encode and .NET's
                     * System.Text.Json all escape non-ASCII this way by default,
                     * and the fields that arrive like this include passwords.
                     *
                     * Refused, not decoded: \u0000 (it would truncate every
                     * C-string consumer), a lone or mismatched surrogate (no UTF-8
                     * form), and a truncated or non-hex escape. RFC 8259 makes the
                     * malformed ones invalid JSON. Dropping any of them and carrying
                     * on would hand the caller a value the client never sent --
                     * "hunter\u00002" becoming the password "hunter2".
                     *
                     * In place is safe: a 6-byte escape yields at most 3 bytes
                     * and a 12-byte pair yields 4, so write never passes read. */
                    if (!read[1] || !read[2] || !read[3] || !read[4]) {
                        *write = '\0';
                        return -1;  /* Truncated \uXXXX */
                    }
                    unsigned int cp = 0;
                    if (!json_hex4(read + 1, &cp)) {
                        *write = '\0';
                        return -1;  /* Non-hex digits */
                    }
                    read += 4;  /* Skip the 4 hex digits */

                    if (cp >= 0xD800 && cp <= 0xDBFF) {
                        /* High surrogate: needs a \uDC00-\uDFFF right behind it.
                           Checked left to right so a NUL stops the scan. */
                        unsigned int lo = 0;
                        if (read[1] == '\\' && read[2] == 'u' &&
                            read[3] && read[4] && read[5] && read[6] &&
                            json_hex4(read + 3, &lo) && lo >= 0xDC00 && lo <= 0xDFFF) {
                            cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                            read += 6;  /* Consume the low half */
                        } else {
                            *write = '\0';
                            return -1;  /* Lone high surrogate */
                        }
                    } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                        *write = '\0';
                        return -1;  /* Lone low surrogate */
                    }

                    if (cp == 0) {
                        *write = '\0';
                        return -1;  /* \u0000 */
                    }

                    write += json_utf8_encode(cp, write);
                    break;
                }
                default:
                    /* Not a JSON escape. No conforming encoder emits one, and
                       keeping or dropping the backslash would both be a guess. */
                    *write = '\0';
                    return -1;
            }
            read++;
        } else {
            /* Regular character */
            *write++ = *read++;
        }
    }
    *write = '\0';
    return 0;
}

/*
 * Skip past a JSON string starting at the opening quote.
 * Correctly handles escaped quotes including \\\".
 * Returns pointer to character AFTER the closing quote, or NULL on error.
 */
static const char *skip_json_string(const char *p) {
    if (*p != '"') return NULL;
    p++;  /* Skip opening quote */

    while (*p) {
        if (*p == '\\') {
            if (!*(p + 1)) return NULL;  /* Trailing backslash, malformed */
            p += 2;  /* Skip escape sequence */
            continue;
        }
        if (*p == '"') return p + 1;  /* Past closing quote */
        p++;
    }
    return NULL;  /* Unterminated string */
}

/*
 * Find a JSON key at the top-level object only (depth 1).
 * Tracks brace/bracket depth so nested keys are ignored.
 * Returns pointer to the opening quote of the matched key, or NULL.
 */
static const char *find_json_key(const char *json, const char *key) {
    size_t key_len = strlen(key);
    const char *p = json;
    int depth = 0;

    while (*p) {
        if (*p == '"') {
            /* Only match keys at depth 1 (inside the top-level object) */
            if (depth == 1 &&
                strncmp(p + 1, key, key_len) == 0 && p[1 + key_len] == '"') {
                /* Verify a colon follows (skip whitespace) */
                const char *after = p + 1 + key_len + 1;
                while (*after == ' ' || *after == '\t' || *after == '\n' || *after == '\r') after++;
                if (*after == ':') return p;
            }
            /* Skip past this string (whether it matched or not) */
            p = skip_json_string(p);
            if (!p) return NULL;
        } else if (*p == '{' || *p == '[') {
            depth++;
            p++;
        } else if (*p == '}' || *p == ']') {
            depth--;
            p++;
        } else {
            p++;
        }
    }
    return NULL;
}

/*
 * Find end of a JSON string value starting at the opening quote.
 * Returns pointer to the closing quote, correctly handling escaped quotes.
 */
static const char *find_string_end(const char *start) {
    const char *p = start;
    while (*p) {
        if (*p == '\\') {
            if (!*(p + 1)) return NULL;  /* Trailing backslash, malformed */
            p += 2;  /* Skip escape sequence */
            continue;
        }
        if (*p == '"') return p;
        p++;
    }
    return NULL;
}

char *json_get_string(const char *json, const char *key) {
    if (!json || !key) return NULL;

    const char *key_pos = find_json_key(json, key);
    if (!key_pos) return NULL;

    /* Find the colon after the key */
    const char *colon = strchr(key_pos, ':');
    if (!colon) return NULL;

    /* Skip whitespace after colon */
    const char *value_start = colon + 1;
    while (*value_start == ' ' || *value_start == '\t' || *value_start == '\n' || *value_start == '\r') {
        value_start++;
    }

    /* Check if value is a string (starts with ") */
    if (*value_start != '"') return NULL;
    value_start++;  /* Skip opening quote */

    /* Find closing quote (correctly handles escaped quotes) */
    const char *value_end = find_string_end(value_start);
    if (!value_end) return NULL;

    /* Extract the value */
    size_t len = value_end - value_start;
    char *value = malloc(len + 1);
    if (!value) return NULL;

    memcpy(value, value_start, len);
    value[len] = '\0';

    /* Unescape JSON escape sequences. An invalid escape rejects the whole value:
       callers see the field as absent and answer 400, rather than acting on a
       string the client did not send. */
    if (json_unescape(value) != 0) {
        /* The value may be a password: wipe before freeing */
        volatile char *wipe = value;
        for (size_t i = 0; i <= len; i++) wipe[i] = 0;
        free(value);
        return NULL;
    }

    return value;
}

int json_escapes_valid(const char *json) {
    if (!json) return 1;

    const char *p = json;
    while (*p) {
        if (*p != '"') {
            p++;
            continue;
        }

        const char *start = p + 1;
        const char *end = find_string_end(start);
        if (!end) return 1;  /* Unterminated: not an escape problem; field reads fail on their own */

        size_t len = (size_t)(end - start);
        if (memchr(start, '\\', len)) {
            char *copy = malloc(len + 1);
            if (!copy) return 0;
            memcpy(copy, start, len);
            copy[len] = '\0';
            int rc = json_unescape(copy);
            volatile char *wipe = copy;  /* may be a password */
            for (size_t i = 0; i <= len; i++) wipe[i] = 0;
            free(copy);
            if (rc != 0) return 0;
        }
        p = end + 1;
    }
    return 1;
}

int json_utf8_valid(const char *text, size_t len) {
    const unsigned char *s = (const unsigned char *)text;
    size_t i = 0;

    while (i < len) {
        unsigned char c = s[i];
        if (c < 0x80) {
            i++;
            continue;
        }

        /* The lead byte fixes how many continuation bytes follow, and the range
           the first of them may take: that range is what rules out overlong
           forms (E0, F0), surrogates (ED) and anything past U+10FFFF (F4). */
        size_t n;
        unsigned char lo = 0x80, hi = 0xBF;
        if (c >= 0xC2 && c <= 0xDF)      { n = 1; }
        else if (c == 0xE0)              { n = 2; lo = 0xA0; }
        else if (c >= 0xE1 && c <= 0xEC) { n = 2; }
        else if (c == 0xED)              { n = 2; hi = 0x9F; }
        else if (c >= 0xEE && c <= 0xEF) { n = 2; }
        else if (c == 0xF0)              { n = 3; lo = 0x90; }
        else if (c >= 0xF1 && c <= 0xF3) { n = 3; }
        else if (c == 0xF4)              { n = 3; hi = 0x8F; }
        else return 0;  /* 80..C1 and F5..FF never start a character */

        if (len - i <= n) return 0;  /* truncated */
        if (s[i + 1] < lo || s[i + 1] > hi) return 0;
        for (size_t k = 2; k <= n; k++) {
            if (s[i + k] < 0x80 || s[i + k] > 0xBF) return 0;
        }
        i += n + 1;
    }
    return 1;
}

/* A JSON keyword (true, false, null) or number ends at one of these */
#define IS_JSON_DELIM(c) ((c) == ',' || (c) == '}' || (c) == ']' || \
                          (c) == ' ' || (c) == '\t' || (c) == '\n' || \
                          (c) == '\r' || (c) == '\0')

int json_get_int(const char *json, const char *key, int *out_value) {
    if (!json || !key || !out_value) return -1;

    const char *key_pos = find_json_key(json, key);
    if (!key_pos) return 1;  /* left out */

    /* Find the colon after the key */
    const char *colon = strchr(key_pos, ':');
    if (!colon) return -1;

    /* Skip whitespace after colon */
    const char *value_start = colon + 1;
    while (*value_start == ' ' || *value_start == '\t' || *value_start == '\n' || *value_start == '\r') {
        value_start++;
    }

    /* null reads as left out */
    if (strncmp(value_start, "null", 4) == 0 && IS_JSON_DELIM(value_start[4])) return 1;

    /* Parse integer */
    char *endptr;
    long val = strtol(value_start, &endptr, 10);
    if (endptr == value_start) return -1;  /* No digits found */

    /* Verify delimiter after number (reject "123abc", 1.5, 1e3) */
    if (!IS_JSON_DELIM(*endptr)) return -1;

    if (val < INT_MIN || val > INT_MAX) return -1;  /* Overflow */
    *out_value = (int)val;
    return 0;
}

int json_get_bool(const char *json, const char *key, int *out_value) {
    if (!json || !key || !out_value) return -1;

    const char *key_pos = find_json_key(json, key);
    if (!key_pos) return 1;  /* left out */

    /* Find the colon after the key */
    const char *colon = strchr(key_pos, ':');
    if (!colon) return -1;

    /* Skip whitespace after colon */
    const char *value_start = colon + 1;
    while (*value_start == ' ' || *value_start == '\t' || *value_start == '\n' || *value_start == '\r') {
        value_start++;
    }

    /* Parse boolean value */
    if (strncmp(value_start, "true", 4) == 0 && IS_JSON_DELIM(value_start[4])) {
        *out_value = 1;
        return 0;
    } else if (strncmp(value_start, "false", 5) == 0 && IS_JSON_DELIM(value_start[5])) {
        *out_value = 0;
        return 0;
    } else if (strncmp(value_start, "null", 4) == 0 && IS_JSON_DELIM(value_start[4])) {
        return 1;  /* null reads as left out, not false */
    }

    return -1;  /* Not a valid boolean */
}

int json_get_text(const char *json, const char *key, char **out_value) {
    if (!json || !key || !out_value) return -1;
    *out_value = NULL;

    const char *key_pos = find_json_key(json, key);
    if (!key_pos) return 1;  /* left out */

    /* Find the colon after the key */
    const char *colon = strchr(key_pos, ':');
    if (!colon) return -1;

    /* Skip whitespace after colon */
    const char *value_start = colon + 1;
    while (*value_start == ' ' || *value_start == '\t' || *value_start == '\n' || *value_start == '\r') {
        value_start++;
    }

    /* null reads as left out; anything else but a string is another kind */
    if (strncmp(value_start, "null", 4) == 0 && IS_JSON_DELIM(value_start[4])) return 1;
    if (*value_start != '"') return -1;

    /* It starts as a string, so NULL means one it can't read: unterminated, or a refused
       escape */
    *out_value = json_get_string(json, key);
    return *out_value ? 0 : -1;
}

/*
 * An array of strings at a top-level key: ["a", "b"], each unescaped. Returns 0 with
 * the strings (the caller frees them with json_free_string_array), 1 if the key isn't
 * there or is null, -1 if its value is anything else, holds more than max strings, or
 * holds one json_unescape refuses.
 */
int json_get_string_array(const char *json, const char *key, int max,
                          char ***out_values, int *out_count) {
    if (!json || !key || !out_values || !out_count || max < 0) return -1;
    *out_values = NULL;
    *out_count = 0;

    const char *key_pos = find_json_key(json, key);
    if (!key_pos) return 1;  /* left out */

    const char *p = strchr(key_pos, ':');
    if (!p) return -1;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (strncmp(p, "null", 4) == 0 && IS_JSON_DELIM(p[4])) return 1;
    if (*p != '[') return -1;
    p++;

    char **values = max > 0 ? calloc((size_t)max, sizeof(char *)) : NULL;
    if (max > 0 && !values) return -1;
    int count = 0;

    for (;;) {
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
        if (*p == ']' && count == 0) break;
        if (*p != '"' || count == max) goto refuse;
        const char *start = p + 1;
        const char *end = find_string_end(start);
        if (!end) goto refuse;
        size_t len = (size_t)(end - start);
        char *value = malloc(len + 1);
        if (!value) goto refuse;
        memcpy(value, start, len);
        value[len] = '\0';
        if (json_unescape(value) != 0) {
            free(value);
            goto refuse;
        }
        values[count++] = value;
        p = end + 1;
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
        if (*p == ',') {
            p++;
            continue;
        }
        if (*p == ']') break;
        goto refuse;
    }

    *out_values = values;
    *out_count = count;
    return 0;

refuse:
    json_free_string_array(values, count);
    return -1;
}

void json_free_string_array(char **values, int count) {
    if (!values) return;
    for (int i = 0; i < count; i++) free(values[i]);
    free(values);
}

#undef IS_JSON_DELIM

/* ============================================================================
 * json_object_valid - one well-formed JSON object (RFC 8259)
 * ========================================================================== */

#define JSON_MAX_DEPTH 32
#define JSON_MAX_TOP_KEYS 256

static const char *json_ws(const char *p) {
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    return p;
}

static int json_is_digit(char c) { return c >= '0' && c <= '9'; }

static int json_is_hex(char c) {
    return json_is_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

/* A string at its opening quote; past its closing quote, or NULL */
static const char *json_valid_string(const char *p) {
    p++;
    while (*p != '"') {
        unsigned char ch = (unsigned char)*p;
        if (ch == '\0' || ch < 0x20) return NULL;  /* unterminated, or a raw control */
        if (ch == '\\') {
            p++;
            if (*p == 'u') {
                for (int i = 1; i <= 4; i++) {
                    if (!json_is_hex(p[i])) return NULL;
                }
                p += 5;
                continue;
            }
            if (*p == '\0' || !strchr("\"\\/bfnrt", *p)) return NULL;
        }
        p++;
    }
    return p + 1;
}

static const char *json_valid_number(const char *p) {
    if (*p == '-') p++;
    if (*p == '0') {
        p++;
    } else if (*p >= '1' && *p <= '9') {
        while (json_is_digit(*p)) p++;
    } else {
        return NULL;
    }
    if (*p == '.') {
        p++;
        if (!json_is_digit(*p)) return NULL;
        while (json_is_digit(*p)) p++;
    }
    if (*p == 'e' || *p == 'E') {
        p++;
        if (*p == '+' || *p == '-') p++;
        if (!json_is_digit(*p)) return NULL;
        while (json_is_digit(*p)) p++;
    }
    return p;
}

/* The top-level object's own keys, so each can be checked against the ones before */
typedef struct {
    const char *at[JSON_MAX_TOP_KEYS];
    size_t len[JSON_MAX_TOP_KEYS];
    int count;
} json_keys_t;

static const char *json_valid_value(const char *p, int depth);

/* An object or array at its opening bracket; past its closing one, or NULL. keys is
   the top-level object's only: there, keys must be unique and written without
   escapes, so every reader of the document finds the same one value under each name. */
static const char *json_valid_container(const char *p, int depth, json_keys_t *keys) {
    if (depth > JSON_MAX_DEPTH) return NULL;
    int object = *p == '{';
    char close = object ? '}' : ']';

    p = json_ws(p + 1);
    if (*p == close) return p + 1;
    for (;;) {
        if (object) {
            if (*p != '"') return NULL;
            const char *key = p + 1;
            const char *after = json_valid_string(p);
            if (!after) return NULL;
            if (keys) {
                size_t len = (size_t)(after - 1 - key);
                if (memchr(key, '\\', len) || keys->count == JSON_MAX_TOP_KEYS) return NULL;
                for (int i = 0; i < keys->count; i++) {
                    if (keys->len[i] == len && memcmp(keys->at[i], key, len) == 0) return NULL;
                }
                keys->at[keys->count] = key;
                keys->len[keys->count++] = len;
            }
            p = json_ws(after);
            if (*p != ':') return NULL;
            p = json_ws(p + 1);
        }
        p = json_valid_value(p, depth);
        if (!p) return NULL;
        p = json_ws(p);
        if (*p == ',') {
            p = json_ws(p + 1);
            continue;
        }
        return *p == close ? p + 1 : NULL;
    }
}

static const char *json_valid_value(const char *p, int depth) {
    switch (*p) {
        case '{': case '[': return json_valid_container(p, depth + 1, NULL);
        case '"': return json_valid_string(p);
        case 't': return strncmp(p, "true", 4) == 0 ? p + 4 : NULL;
        case 'f': return strncmp(p, "false", 5) == 0 ? p + 5 : NULL;
        case 'n': return strncmp(p, "null", 4) == 0 ? p + 4 : NULL;
        default: return json_valid_number(p);
    }
}

int json_object_valid(const char *json) {
    if (!json) return 0;
    const char *p = json_ws(json);
    if (*p != '{') return 0;
    json_keys_t *keys = calloc(1, sizeof(*keys));
    if (!keys) return 0;
    p = json_valid_container(p, 1, keys);
    free(keys);
    return p && *json_ws(p) == '\0';
}

/* ============================================================================
 * json_escape - Escape string for JSON output
 *
 * Escapes: " \ and control characters (0x00-0x1F) per RFC 8259
 * Returns: Number of bytes written (excluding null terminator)
 * ============================================================================ */

/* Lookup table: maps byte -> escape sequence + length */
typedef struct {
    const char *seq;
    unsigned char len;
} EscapeEntry;

static const EscapeEntry JSON_ESCAPE_TABLE[256] = {
    [0x00] = {"\\u0000", 6}, [0x01] = {"\\u0001", 6}, [0x02] = {"\\u0002", 6},
    [0x03] = {"\\u0003", 6}, [0x04] = {"\\u0004", 6}, [0x05] = {"\\u0005", 6},
    [0x06] = {"\\u0006", 6}, [0x07] = {"\\u0007", 6}, [0x08] = {"\\b", 2},
    [0x09] = {"\\t", 2},     [0x0A] = {"\\n", 2},     [0x0B] = {"\\u000b", 6},
    [0x0C] = {"\\f", 2},     [0x0D] = {"\\r", 2},     [0x0E] = {"\\u000e", 6},
    [0x0F] = {"\\u000f", 6}, [0x10] = {"\\u0010", 6}, [0x11] = {"\\u0011", 6},
    [0x12] = {"\\u0012", 6}, [0x13] = {"\\u0013", 6}, [0x14] = {"\\u0014", 6},
    [0x15] = {"\\u0015", 6}, [0x16] = {"\\u0016", 6}, [0x17] = {"\\u0017", 6},
    [0x18] = {"\\u0018", 6}, [0x19] = {"\\u0019", 6}, [0x1A] = {"\\u001a", 6},
    [0x1B] = {"\\u001b", 6}, [0x1C] = {"\\u001c", 6}, [0x1D] = {"\\u001d", 6},
    [0x1E] = {"\\u001e", 6}, [0x1F] = {"\\u001f", 6},
    ['"']  = {"\\\"", 2},
    ['\\'] = {"\\\\", 2},
};

size_t json_escape(char *dst, size_t dst_size, const char *src) {
    if (dst_size == 0) return 0;

    const unsigned char *p = (const unsigned char *)src;
    size_t src_len = strlen(src);

    /* Check if escaping needed */
    bool needs_escape = false;
    for (size_t i = 0; i < src_len; i++) {
        if (JSON_ESCAPE_TABLE[p[i]].seq != NULL) {
            needs_escape = true;
            break;
        }
    }

    if (!needs_escape) {
        /* No escaping - direct copy */
        if (src_len + 1 <= dst_size) {
            memcpy(dst, src, src_len + 1);
            return src_len;
        }
        memcpy(dst, src, dst_size - 1);
        dst[dst_size - 1] = '\0';
        return dst_size - 1;
    }

    /* Escape using lookup table */
    size_t written = 0;
    dst_size--;

    while (*p && written < dst_size) {
        const EscapeEntry *entry = &JSON_ESCAPE_TABLE[*p];

        if (entry->seq) {
            if (written + entry->len > dst_size) break;
            memcpy(dst + written, entry->seq, entry->len);
            written += entry->len;
        } else {
            dst[written++] = *p;
        }
        p++;
    }

    dst[written] = '\0';
    return written;
}

size_t json_escaped_len(const char *src) {
    if (!src) return 0;

    size_t len = 0;
    for (const unsigned char *p = (const unsigned char *)src; *p; p++) {
        const EscapeEntry *entry = &JSON_ESCAPE_TABLE[*p];
        len += entry->seq ? entry->len : 1;
    }

    return len;
}

/* ============================================================================
 * JsonBuf - Dynamic JSON response builder
 * ============================================================================ */

static void jsonbuf_grow(JsonBuf *jb, size_t needed) {
    if (jb->error) return;

    size_t new_cap = jb->cap;
    while (new_cap < needed) {
        if (new_cap > JSONBUF_MAX_CAP / 2) {
            jb->error = 1;
            return;
        }
        new_cap *= 2;
    }

    if (new_cap > JSONBUF_MAX_CAP) {
        jb->error = 1;
        return;
    }

    char *new_buf = realloc(jb->buf, new_cap);
    if (!new_buf) {
        jb->error = 1;
        return;
    }

    jb->buf = new_buf;
    jb->cap = new_cap;
}

JsonBuf *jsonbuf_new(size_t initial_cap) {
    if (initial_cap < 256) initial_cap = 256;
    if (initial_cap > JSONBUF_MAX_CAP) initial_cap = JSONBUF_MAX_CAP;

    JsonBuf *jb = malloc(sizeof(JsonBuf));
    if (!jb) return NULL;

    jb->buf = malloc(initial_cap);
    if (!jb->buf) {
        free(jb);
        return NULL;
    }

    jb->cap = initial_cap;
    jb->len = 0;
    jb->buf[0] = '\0';
    jb->error = 0;
    return jb;
}

void jsonbuf_appendf(JsonBuf *jb, const char *fmt, ...) {
    if (!jb || jb->error) return;

    va_list ap;
    va_start(ap, fmt);
    size_t avail = jb->cap - jb->len;
    int n = vsnprintf(jb->buf + jb->len, avail, fmt, ap);
    va_end(ap);

    if (n < 0) {
        jb->error = 1;
        return;
    }

    if ((size_t)n >= avail) {
        /* Grow and retry */
        jsonbuf_grow(jb, jb->len + (size_t)n + 1);
        if (jb->error) return;

        va_start(ap, fmt);
        vsnprintf(jb->buf + jb->len, jb->cap - jb->len, fmt, ap);
        va_end(ap);
    }

    jb->len += (size_t)n;
}

void jsonbuf_append_escaped(JsonBuf *jb, const char *src) {
    if (!jb || jb->error || !src) return;

    /* Size the growth to what the escaped form actually needs. The 6x worst case
     * (every byte becoming \uXXXX) overstates ordinary text roughly six times, and
     * could trip the JSONBUF_MAX_CAP ceiling in jsonbuf_grow() — setting jb->error
     * and dropping the response — on input that fits comfortably.
     *
     * A side effect worth relying on: this leaves cap - len >= escaped_len + 1,
     * so json_escape() below cannot truncate and its return is always the exact
     * escaped length, which is what advances jb->len. */
    size_t needed = jb->len + json_escaped_len(src) + 1;

    if (needed > jb->cap) {
        jsonbuf_grow(jb, needed);
        if (jb->error) return;
    }

    /* Write escaped content directly into buffer */
    size_t written = json_escape(jb->buf + jb->len, jb->cap - jb->len, src);
    jb->len += written;
}

void jsonbuf_free(JsonBuf *jb) {
    if (!jb) return;
    free(jb->buf);
    free(jb);
}
