#include "util/validation.h"
#include "crypto/password.h"  /* PASSWORD_MAX_LENGTH */
#include "util/json.h"
#include "util/log.h"
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <regex.h>
#include <arpa/inet.h>

/* Well-formed UTF-8, so what's stored can always be sent back as JSON */
static int utf8_ok(const char *value, const char *what, char *error_msg, size_t error_len) {
    if (json_utf8_valid(value, strlen(value))) return 1;
    if (error_msg && error_len > 0) {
        snprintf(error_msg, error_len, "%s is not valid UTF-8", what);
    }
    return 0;
}

int validate_username(const char *username, char *error_msg, size_t error_len) {
    if (!username) {
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len, "Username is NULL");
        }
        return -1;
    }

    /* Check for empty string */
    if (username[0] == '\0') {
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len, "Username cannot be empty");
        }
        return -1;
    }

    /* Check length (must fit within HTML escape buffers and encryption limit) */
    if (strlen(username) > 100) {
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len, "Username must be 100 characters or fewer");
        }
        return -1;
    }

    /* Check for spaces, @ symbol, and control characters */
    for (const char *p = username; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20 || c == 0x7F) {
            if (error_msg && error_len > 0) {
                snprintf(error_msg, error_len, "Username contains invalid control character (0x%02X)", c);
            }
            return -1;
        }
        if (*p == ' ') {
            if (error_msg && error_len > 0) {
                snprintf(error_msg, error_len, "Username cannot contain spaces");
            }
            return -1;
        }
        if (*p == '@') {
            if (error_msg && error_len > 0) {
                snprintf(error_msg, error_len, "Username cannot contain @ symbol");
            }
            return -1;
        }
    }

    if (!utf8_ok(username, "Username", error_msg, error_len)) return -1;

    return 0;  /* Valid */
}

int validate_email(const char *email, char *error_msg, size_t error_len) {
    if (!email) {
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len, "Email is NULL");
        }
        return -1;
    }

    /* Check for empty string */
    if (email[0] == '\0') {
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len, "Email cannot be empty");
        }
        return -1;
    }

    /* Check length (must fit within field encryption limit; also RFC 5321 max) */
    if (strlen(email) > 254) {
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len, "Email must be 254 characters or fewer");
        }
        return -1;
    }

    /* Find @ symbol, check for spaces and control characters */
    const char *at_pos = NULL;
    int at_count = 0;

    for (const char *p = email; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20 || c == 0x7F) {
            if (error_msg && error_len > 0) {
                snprintf(error_msg, error_len, "Email contains invalid control character (0x%02X)", c);
            }
            return -1;
        }
        if (*p == ' ') {
            if (error_msg && error_len > 0) {
                snprintf(error_msg, error_len, "Email cannot contain spaces");
            }
            return -1;
        }
        if (*p == '@') {
            at_count++;
            at_pos = p;
        }
    }

    /* Check for exactly one @ */
    if (at_count == 0) {
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len, "Email must contain @ symbol");
        }
        return -1;
    }
    if (at_count > 1) {
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len, "Email cannot contain multiple @ symbols");
        }
        return -1;
    }

    /* Check for at least one char before @ */
    if (at_pos == email) {
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len, "Email must have at least one character before @");
        }
        return -1;
    }

    /* Check for at least one char after @ */
    if (*(at_pos + 1) == '\0') {
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len, "Email must have at least one character after @");
        }
        return -1;
    }

    if (!utf8_ok(email, "Email", error_msg, error_len)) return -1;

    return 0;  /* Valid */
}

int validate_code_name(const char *code_name, char *error_msg, size_t error_len) {
    if (!code_name) {
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len, "Code name is NULL");
        }
        return -1;
    }

    /* Check for empty string */
    if (code_name[0] == '\0') {
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len, "Code name cannot be empty");
        }
        return -1;
    }

    /* Check for leading whitespace */
    if (isspace((unsigned char)code_name[0])) {
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len, "Code name cannot have leading whitespace");
        }
        return -1;
    }

    /* Check for trailing whitespace */
    size_t len = strlen(code_name);
    if (len > 0 && isspace((unsigned char)code_name[len - 1])) {
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len, "Code name cannot have trailing whitespace");
        }
        return -1;
    }

    /* Check length limit */
    if (len > 100) {
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len, "Code name cannot exceed 100 characters");
        }
        return -1;
    }

    /* Check for control characters */
    for (const char *p = code_name; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20 || c == 0x7F) {
            if (error_msg && error_len > 0) {
                snprintf(error_msg, error_len, "Code name contains invalid control character (0x%02X)", c);
            }
            return -1;
        }
    }

    if (!utf8_ok(code_name, "Code name", error_msg, error_len)) return -1;

    return 0;  /* Valid */
}

int validate_display_name(const char *display_name, char *error_msg, size_t error_len) {
    if (!display_name) {
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len, "Display name is NULL");
        }
        return -1;
    }

    if (display_name[0] == '\0') {
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len, "Display name cannot be empty");
        }
        return -1;
    }

    if (strlen(display_name) > 200) {
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len, "Display name cannot exceed 200 characters");
        }
        return -1;
    }

    /* Check for control characters */
    for (const char *p = display_name; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20 || c == 0x7F) {
            if (error_msg && error_len > 0) {
                snprintf(error_msg, error_len, "Display name contains invalid control character (0x%02X)", c);
            }
            return -1;
        }
    }

    if (!utf8_ok(display_name, "Display name", error_msg, error_len)) return -1;

    return 0;
}

int validate_note(const char *note, char *error_msg, size_t error_len) {
    if (!note) {
        return 0;  /* NULL is allowed */
    }

    if (strlen(note) > 2000) {
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len, "Note cannot exceed 2000 characters");
        }
        return -1;
    }

    /* Check for control characters (allow \n and \t in notes) */
    for (const char *p = note; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20 && c != '\n' && c != '\t') {
            if (error_msg && error_len > 0) {
                snprintf(error_msg, error_len, "Note contains invalid control character (0x%02X)", c);
            }
            return -1;
        }
        if (c == 0x7F) {
            if (error_msg && error_len > 0) {
                snprintf(error_msg, error_len, "Note contains invalid control character (0x7F)");
            }
            return -1;
        }
    }

    if (!utf8_ok(note, "Note", error_msg, error_len)) return -1;

    return 0;
}

int validate_url_field(const char *url, const char *field_name,
                       char *error_msg, size_t error_len) {
    const char *name = field_name ? field_name : "URL";

    if (!url) {
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len, "%s is required", name);
        }
        return -1;
    }

    if (url[0] == '\0') {
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len, "%s cannot be empty", name);
        }
        return -1;
    }

    if (strlen(url) > 2000) {
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len, "%s cannot exceed 2000 characters", name);
        }
        return -1;
    }

    /* Reject control characters (prevents header injection) */
    for (const char *p = url; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20 || c == 0x7F) {
            if (error_msg && error_len > 0) {
                snprintf(error_msg, error_len, "%s contains invalid control character (0x%02X)", name, c);
            }
            return -1;
        }
    }

    return 0;
}

int validate_scope(const char *scope, char *error_msg, size_t error_len) {
    if (!scope) {
        return 0;  /* NULL means "no scope requested" - allowed */
    }

    if (scope[0] == '\0') {
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len, "Scope cannot be empty string");
        }
        return -1;
    }

    size_t len = strlen(scope);
    if (len > 250) {
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len, "Scope cannot exceed 250 characters");
        }
        return -1;
    }

    /*
     * RFC 6749 Section 3.3:
     *   scope       = scope-token *( SP scope-token )
     *   scope-token = 1*NQCHAR
     *   NQCHAR      = %x21 / %x23-5B / %x5D-7E
     *
     * This explicitly excludes: space (0x20, separator only), " (0x22),
     * \ (0x5C), control characters (0x00-0x1F), and DEL/high bytes (0x7F+).
     */
    int in_token = 0;
    for (const char *p = scope; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == ' ') {
            if (!in_token) {
                /* Leading space or consecutive spaces */
                if (error_msg && error_len > 0) {
                    snprintf(error_msg, error_len,
                             "Scope has invalid whitespace (leading, trailing, or consecutive spaces)");
                }
                return -1;
            }
            in_token = 0;
        } else if (c == 0x21 || (c >= 0x23 && c <= 0x5B) || (c >= 0x5D && c <= 0x7E)) {
            /* Valid NQCHAR */
            in_token = 1;
        } else {
            if (error_msg && error_len > 0) {
                snprintf(error_msg, error_len,
                         "Scope contains invalid character (0x%02X); "
                         "only printable ASCII except double quotes and backslashes is allowed", c);
            }
            return -1;
        }
    }

    if (!in_token) {
        /* Trailing space */
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len,
                     "Scope has invalid whitespace (leading, trailing, or consecutive spaces)");
        }
        return -1;
    }

    return 0;  /* Valid */
}

int validate_redirect_uri(const char *uri, char *error_msg, size_t error_len) {
    if (validate_url_field(uri, "Redirect URI", error_msg, error_len) != 0) {
        return -1;
    }

    /* Stricter length limit than generic URLs: the redirect URI is carried inside the
     * stateless authorization code, so it must fit auth_request_claims_t.redirect_uri
     * (char[512], include/crypto/jwt.h). 500 leaves room for the NUL and a little slack.
     * The 2000-byte ck_client_redirect_uri_len constraint in the schema is a backstop
     * behind this, not the operative limit. */
    if (strlen(uri) > 500) {
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len, "Redirect URI cannot exceed 500 characters");
        }
        return -1;
    }

    if (strncasecmp(uri, "http://", 7) != 0 &&
        strncasecmp(uri, "https://", 8) != 0) {
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len,
                     "Redirect URI must use http or https scheme");
        }
        return -1;
    }

    /* RFC 6749 3.1.2: no fragment. The code is appended as a query, and after a
     * '#' it would land inside the fragment instead. */
    if (strchr(uri, '#')) {
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len, "Redirect URI must not contain a fragment (#)");
        }
        return -1;
    }

    return 0;
}

/*
 * A loopback redirect URI's parts around its port: the scheme and host, and what
 * follows the port. Strict on purpose: exactly http://, then one of the three hosts,
 * then optionally ':' and 1 to 5 digits, then '/', '?' or the end. No case folding,
 * and no other spelling of an address, so nothing that only resembles one (a longer
 * host, userinfo, an encoded dot) is loopback here: it gets the exact match only.
 *
 * Returns: 1 with host_end (the length of scheme and host) and rest (what follows
 * the port) set, or 0 if uri isn't loopback-shaped
 */
static int loopback_parts(const char *uri, size_t *host_end, const char **rest) {
    static const char *const hosts[] = { "127.0.0.1", "[::1]", "localhost" };
    if (strncmp(uri, "http://", 7) != 0) return 0;
    const char *host = uri + 7;
    for (size_t i = 0; i < sizeof(hosts) / sizeof(hosts[0]); i++) {
        size_t n = strlen(hosts[i]);
        if (strncmp(host, hosts[i], n) != 0) continue;
        const char *p = host + n;
        if (*p == ':') {
            size_t digits = strspn(p + 1, "0123456789");
            if (digits == 0 || digits > 5) return 0;
            p += 1 + digits;
        }
        if (*p != '\0' && *p != '/' && *p != '?') return 0;
        *host_end = (size_t)(host + n - uri);
        *rest = p;
        return 1;
    }
    return 0;
}

int redirect_uri_is_loopback(const char *uri) {
    size_t host_end;
    const char *rest;
    return uri && loopback_parts(uri, &host_end, &rest);
}

int redirect_uri_loopback_match(const char *presented, const char *registered) {
    size_t presented_end, registered_end;
    const char *presented_rest, *registered_rest;
    if (!presented || !registered ||
        !loopback_parts(presented, &presented_end, &presented_rest) ||
        !loopback_parts(registered, &registered_end, &registered_rest)) {
        return 0;
    }
    return presented_end == registered_end &&
           memcmp(presented, registered, presented_end) == 0 &&
           strcmp(presented_rest, registered_rest) == 0;
}

/* An IPv4 address as a browser reads a host (the WHATWG URL Standard's IPv4 parser): one
   to four numbers joined by dots, each decimal, 0x-led hex or 0-led octal, the last filling
   the bytes the others leave. So 127.1, 0x7f.1 and 2130706433 are all 127.0.0.1. 1 with
   *out set, or 0 if the host's first n bytes aren't one. */
static int browser_ipv4(const char *host, size_t n, unsigned long long *out) {
    unsigned long long part[4];
    int parts = 0;
    size_t i = 0;
    for (;;) {
        if (parts == 4) return 0;
        int base = 10;
        if (n - i >= 2 && host[i] == '0' && (host[i + 1] == 'x' || host[i + 1] == 'X')) {
            base = 16;
            i += 2;
        } else if (n - i >= 2 && host[i] == '0' && host[i + 1] != '.') {
            base = 8;
            i += 1;
        }
        unsigned long long value = 0;
        size_t digits = 0;
        for (; i < n && host[i] != '.'; i++, digits++) {
            int c = (unsigned char)host[i], digit;
            if (c >= '0' && c <= '9') digit = c - '0';
            else if (base == 16 && (c | 0x20) >= 'a' && (c | 0x20) <= 'f') digit = (c | 0x20) - 'a' + 10;
            else return 0;
            if (digit >= base) return 0;
            value = value * (unsigned)base + (unsigned)digit;
            if (value > 0xFFFFFFFFULL) return 0;
        }
        if (digits == 0 && base == 10) return 0;  /* an empty part; "0x" alone is 0 */
        part[parts++] = value;
        if (i == n) break;
        if (++i == n) return 0;  /* a dot with nothing after it */
    }
    for (int k = 0; k < parts - 1; k++) {
        if (part[k] > 255) return 0;
    }
    if (part[parts - 1] >= 1ULL << (8 * (5 - parts))) return 0;
    unsigned long long address = part[parts - 1];
    for (int k = 0; k < parts - 1; k++) address |= part[k] << (24 - 8 * k);
    *out = address;
    return 1;
}

/* Whether a host names this computer: localhost or a name under it (RFC 6761), or an IP
   address that reaches it, however it's spelled: 127.0.0.0/8 or 0.0.0.0, and in IPv6 ::1,
   ::, or one of those IPv4 addresses mapped (::ffff:127.0.0.1). A trailing dot names the
   same host. */
int host_is_this_computer(const char *host) {
    size_t n = strlen(host);
    if (n > 0 && host[n - 1] == '.') n--;
    if ((n == 9 && strncasecmp(host, "localhost", 9) == 0) ||
        (n > 10 && strncasecmp(host + n - 10, ".localhost", 10) == 0)) {
        return 1;
    }
    unsigned long long ipv4;
    if (n > 0 && browser_ipv4(host, n, &ipv4)) return (ipv4 >> 24) == 127 || ipv4 == 0;
    char literal[INET6_ADDRSTRLEN];
    unsigned char a[16];
    if (n < 2 || host[0] != '[' || host[n - 1] != ']' || n - 2 >= sizeof(literal)) return 0;
    memcpy(literal, host + 1, n - 2);
    literal[n - 2] = '\0';
    if (inet_pton(AF_INET6, literal, a) != 1) return 0;
    static const unsigned char zeros[15] = { 0 };
    static const unsigned char mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
    if (memcmp(a, zeros, 15) == 0) return a[15] <= 1;  /* :: or ::1 */
    if (memcmp(a, mapped, 12) != 0) return 0;
    return a[12] == 127 || (a[12] | a[13] | a[14] | a[15]) == 0;
}

int redirect_uri_portless_on_this_computer(const char *uri) {
    if (!uri || strncasecmp(uri, "http://", 7) != 0) return 0;
    /* The authority, as a browser reads it: after every '/' and backslash (92) that follow
       "http:", which it skips, so http:///localhost/ is localhost; ending at '/', '?', '#',
       or a backslash, which it reads as '/' in an http URL. The host follows its last '@',
       and ends at a ':' outside an IPv6 literal's brackets. */
    static const char slashes[] = { '/', 92, 0 };
    static const char stop[] = { '/', '?', '#', 92, 0 };
    const char *authority = uri + 5 + strspn(uri + 5, slashes);
    size_t len = strcspn(authority, stop);
    const char *host = authority;
    for (size_t i = 0; i < len; i++) {
        if (authority[i] == '@') host = authority + i + 1;
    }
    size_t host_len = len - (size_t)(host - authority);
    const char *close = host_len > 0 && host[0] == '[' ? memchr(host, ']', host_len) : NULL;
    const char *from = close ? close : host;
    const char *colon = memchr(from, ':', host_len - (size_t)(from - host));
    if (colon && colon + 1 < host + host_len) return 0;  /* it names a port */
    size_t name_len = colon ? (size_t)(colon - host) : host_len;

    /* Percent-decoded, as a browser decodes a host */
    char name[256];
    size_t n = 0;
    for (size_t i = 0; i < name_len; i++) {
        if (n + 1 >= sizeof(name)) return 0;
        if (host[i] == '%' && i + 2 < name_len &&
            isxdigit((unsigned char)host[i + 1]) && isxdigit((unsigned char)host[i + 2])) {
            char hex[3] = { host[i + 1], host[i + 2], 0 };
            name[n++] = (char)strtol(hex, NULL, 16);
            i += 2;
        } else {
            name[n++] = host[i];
        }
    }
    name[n] = 0;
    if (n == 0 || strlen(name) != n) return 0;  /* empty, or a NUL decoded */
    /* A browser reads a host with non-ASCII in it through IDNA, which maps many characters
       to ASCII letters and digits (fullwidth letters spell localhost). Rather than map
       them, such a host is taken to be able to name this computer: being asked costs a
       click */
    for (size_t i = 0; i < n; i++) {
        if ((unsigned char)name[i] >= 0x80) return 1;
    }
    return host_is_this_computer(name);
}

/* ============================================================================
 * Patterns, for values created or set
 * ========================================================================== */

/* The defaults when a pattern isn't set. An address takes one conservative
 * real-world shape: letters, digits and . _ + - before the @, with no dot
 * leading, trailing or doubled; then dotted labels of letters, digits and inner
 * hyphens, ending in an alphabetic or an xn-- top-level domain. A username or
 * code name takes the shape of that local part ("whatever is valid in an email,
 * except the @"). Passwords and machine secrets have none. */
#define NAME_DEFAULT "[A-Za-z0-9_+-]+(\\.[A-Za-z0-9_+-]+)*"
#define LABEL "[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?"
#define EMAIL_DEFAULT NAME_DEFAULT "@" LABEL "(\\." LABEL ")*\\.([A-Za-z]{2,}|xn--[A-Za-z0-9-]+)"

typedef enum {
    PATTERN_USERNAME, PATTERN_EMAIL, PATTERN_CODE_NAME, PATTERN_PASSWORD,
    PATTERN_MACHINE_SECRET, PATTERN_COUNT
} pattern_t;

static struct {
    const char *setting;       /* its auth.conf key */
    const char *what;          /* the value, in messages */
    const char *fallback;      /* the default pattern, or NULL for none */
    const char *fallback_rule; /* what the default asks for, when it refuses */
    regex_t re;
    int active;                /* a pattern applies */
    int is_default;            /* ... and it's the fallback */
} g_patterns[PATTERN_COUNT] = {
    [PATTERN_USERNAME] = { "username_pattern", "Username", NAME_DEFAULT,
        "Username may contain only letters, digits and . _ + -, with no dot first, last or doubled" },
    [PATTERN_EMAIL] = { "email_pattern", "Email", EMAIL_DEFAULT,
        "Email must look like name@example.com: letters, digits and . _ + - before the @, "
        "and a domain after it" },
    [PATTERN_CODE_NAME] = { "code_name_pattern", "Code name", NAME_DEFAULT,
        "Code name may contain only letters, digits and . _ + -, with no dot first, last or doubled" },
    [PATTERN_PASSWORD] = { "password_pattern", "Password", NULL, NULL },
    [PATTERN_MACHINE_SECRET] = { "machine_secret_pattern", "Secret", NULL, NULL },
};

static int g_patterns_ready = 0;
static int g_password_min_length = 0;

void validation_cleanup(void) {
    for (int i = 0; i < PATTERN_COUNT; i++) {
        if (g_patterns[i].active) regfree(&g_patterns[i].re);
        g_patterns[i].active = 0;
        g_patterns[i].is_default = 0;
    }
    g_patterns_ready = 0;
}

int validation_init(const validation_patterns_t *patterns, int password_min_length) {
    validation_cleanup();
    g_password_min_length = password_min_length;
    const char *configured[PATTERN_COUNT] = {
        patterns ? patterns->username : NULL,
        patterns ? patterns->email : NULL,
        patterns ? patterns->code_name : NULL,
        patterns ? patterns->password : NULL,
        patterns ? patterns->machine_secret : NULL,
    };

    for (int i = 0; i < PATTERN_COUNT; i++) {
        const char *pattern = configured[i] ? configured[i] : g_patterns[i].fallback;
        if (!pattern || pattern[0] == '\0') continue;  /* none */

        /* The whole value has to match, not some part of it */
        size_t size = strlen(pattern) + 5;
        char *anchored = malloc(size);
        if (!anchored) {
            log_error("Out of memory compiling %s", g_patterns[i].setting);
            validation_cleanup();
            return -1;
        }
        snprintf(anchored, size, "^(%s)$", pattern);
        int rc = regcomp(&g_patterns[i].re, anchored, REG_EXTENDED | REG_NOSUB);
        free(anchored);
        if (rc != 0) {
            char reason[128];
            regerror(rc, &g_patterns[i].re, reason, sizeof(reason));
            log_error("%s is not a valid pattern (POSIX extended): %s", g_patterns[i].setting, reason);
            validation_cleanup();
            return -1;
        }
        g_patterns[i].active = 1;
        g_patterns[i].is_default = !configured[i];
    }

    g_patterns_ready = 1;
    return 0;
}

/* The pattern for this kind of value, if one applies */
static int pattern_ok(pattern_t which, const char *value, char *error_msg, size_t error_len) {
    if (!g_patterns_ready) {
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len, "Validation patterns are not initialized");
        }
        log_error("validate_new_* called before validation_init");
        return 0;
    }
    if (!g_patterns[which].active || regexec(&g_patterns[which].re, value, 0, NULL, 0) == 0) {
        return 1;
    }
    if (error_msg && error_len > 0) {
        if (g_patterns[which].is_default) {
            snprintf(error_msg, error_len, "%s", g_patterns[which].fallback_rule);
        } else {
            snprintf(error_msg, error_len, "%s doesn't match this server's %s",
                     g_patterns[which].what, g_patterns[which].setting);
        }
    }
    return 0;
}

/* No C1 control characters (U+0080 to U+009F, C2 80 to C2 9F in UTF-8) in a
 * new value, whatever the pattern lets through: invisible, and nothing types them */
static int no_c1(const char *value, const char *what, char *error_msg, size_t error_len) {
    for (const unsigned char *p = (const unsigned char *)value; *p; p++) {
        if (p[0] == 0xC2 && p[1] >= 0x80 && p[1] <= 0x9F) {
            if (error_msg && error_len > 0) {
                snprintf(error_msg, error_len, "%s contains a control character (U+%04X)",
                         what, (unsigned)p[1]);
            }
            return 0;
        }
    }
    return 1;
}

int validate_new_username(const char *username, char *error_msg, size_t error_len) {
    if (validate_username(username, error_msg, error_len) != 0) return -1;
    if (!no_c1(username, "Username", error_msg, error_len)) return -1;
    return pattern_ok(PATTERN_USERNAME, username, error_msg, error_len) ? 0 : -1;
}

int validate_new_email(const char *email, char *error_msg, size_t error_len) {
    if (validate_email(email, error_msg, error_len) != 0) return -1;
    if (!no_c1(email, "Email", error_msg, error_len)) return -1;
    if (!pattern_ok(PATTERN_EMAIL, email, error_msg, error_len)) return -1;

    /* The default's shape stops short of RFC 5321's limit on the local part */
    if (g_patterns[PATTERN_EMAIL].is_default && strchr(email, '@') - email > 64) {
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len, "Email can have at most 64 characters before the @");
        }
        return -1;
    }
    return 0;
}

int validate_new_code_name(const char *code_name, char *error_msg, size_t error_len) {
    if (validate_code_name(code_name, error_msg, error_len) != 0) return -1;
    if (!no_c1(code_name, "Code name", error_msg, error_len)) return -1;
    return pattern_ok(PATTERN_CODE_NAME, code_name, error_msg, error_len) ? 0 : -1;
}

/* The length crypto_password_hash takes, in bytes as it counts them, so a
 * secret that passes here is never refused there */
static int secret_length_ok(const char *value, const char *what, char *error_msg,
                            size_t error_len) {
    size_t len = strlen(value);
    if (len < (size_t)g_password_min_length) {
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len, "%s must be at least %d character%s", what,
                     g_password_min_length, g_password_min_length == 1 ? "" : "s");
        }
        return 0;
    }
    if (len > PASSWORD_MAX_LENGTH) {
        if (error_msg && error_len > 0) {
            snprintf(error_msg, error_len, "%s must be at most %d characters", what,
                     PASSWORD_MAX_LENGTH);
        }
        return 0;
    }
    return 1;
}

int validate_new_password(const char *password, char *error_msg, size_t error_len) {
    if (!password) {
        if (error_msg && error_len > 0) snprintf(error_msg, error_len, "Password is required");
        return -1;
    }
    if (!secret_length_ok(password, "Password", error_msg, error_len)) return -1;
    return pattern_ok(PATTERN_PASSWORD, password, error_msg, error_len) ? 0 : -1;
}

int validate_new_machine_secret(const char *secret, char *error_msg, size_t error_len) {
    if (!secret) {
        if (error_msg && error_len > 0) snprintf(error_msg, error_len, "Secret is required");
        return -1;
    }
    if (!secret_length_ok(secret, "Secret", error_msg, error_len)) return -1;
    return pattern_ok(PATTERN_MACHINE_SECRET, secret, error_msg, error_len) ? 0 : -1;
}
