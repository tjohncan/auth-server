#include "util/str.h"
#include "util/json.h"
#include <string.h>  /* for strlen */
#include <stdlib.h>  /* for malloc, free */
#include <ctype.h>   /* for tolower */
#include <stdio.h>   /* for vsnprintf */
#include <stdarg.h>  /* for va_list */

/* ============================================================================
 * str_copy - Copy a string to already-allocated memory
 * ============================================================================

"Safely" copy the first (`dst_size`-1) characters of string `src` to `dst`.

*/
size_t str_copy(char *dst, size_t dst_size, const char *src) {
    if (dst_size == 0) { return 0; }
    if (!src) { dst[0] = '\0'; return 1; }

    /* Calculate how many bytes to copy */
    size_t src_len = strlen(src);
    size_t copy_len = (src_len >= dst_size) ? (dst_size - 1) : src_len;

    memcpy(dst, src, copy_len);  /* Copy the bytes (quickly!) */
    dst[copy_len] = '\0';  /* Terminate */
    return (copy_len + 1);
}

/* ============================================================================
 * str_appendf - Append formatted text to a fixed buffer, advancing an offset
 * ============================================================================

The safe replacement for `pos += snprintf(buf + pos, size - pos, ...)`. See the
contract in util/str.h; the load-bearing part is that *pos only ever moves on
success, so it can never come to exceed size.

*/
int str_appendf(char *buf, size_t size, size_t *pos, const char *fmt, ...) {
    if (!buf || !pos || !fmt || size == 0) { return -1; }

    /* Already full. Returning here also keeps the buf[*pos] writes below in bounds. */
    if (*pos >= size) { return -1; }

    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + *pos, size - *pos, fmt, ap);
    va_end(ap);

    if (n < 0) {              /* Encoding error */
        buf[*pos] = '\0';
        return -1;
    }

    if ((size_t)n >= size - *pos) {
        /* Truncated. Drop the partial write so the buffer holds only whole appends. */
        buf[*pos] = '\0';
        return -1;
    }

    *pos += (size_t)n;
    return 0;
}

/*
 * ============================================================================
 * str_dup - Duplicate a string (allocating new memory)
 * ============================================================================

Create and return a new pointer with data copied from `src` string.

Memory ownership: The CALLER owns the returned pointer and must free it!

*/
char *str_dup(const char *src) {
    if (!src) return NULL;
    size_t bytes_needed = strlen(src) + 1;  /* Extra byte for null terminator */

    /* Allocate memory on the heap */
    char *copy = malloc(bytes_needed);

    /* Always check if malloc succeeded! */
    if (copy == NULL) {
        return NULL;  /* Out of memory - caller should check for this */
    }

    memcpy(copy, src, bytes_needed);
    return copy;
}

/*
 * ============================================================================
 * str_split - Split string by delimiter
 * ============================================================================

Given a string `str` and a single character `delim`, return an array of substrings.

Each output array element represents a portion of `src` "between delimiters", in order.
The input/output `count` parameter is updated after execution, reflecting the number of elements.

*/
char **str_split(const char *str, char delim, int *count) {
    if (!str || !count) return NULL;

    /* Determine number of output elements */
    int num_parts = 1;  /* Always at least 1 part (even if empty string) */
    for (const char *p = str; *p != '\0'; p++) {
        if (*p == delim) {
            num_parts++;
        }
    }

    /* Allocate array of pointers (with room for NULL terminator) */
    char **result = malloc((num_parts + 1) * sizeof(char *));
    if (result == NULL) { return NULL; }  /* Out of memory */

    /* Extract each part */
    int part_index = 0;
    const char *start = str;  /* Start of current part */
    for (const char *p = str; ; p++) {
        if (*p == delim || *p == '\0') {
            size_t part_len = p - start;
            result[part_index] = malloc(part_len + 1);
            if (result[part_index] == NULL) {
                /* Out of memory! Clean up what we've allocated so far */
                for (int i = 0; i < part_index; i++) { free(result[i]); }
                free(result);
                return NULL;
            }

            memcpy(result[part_index], start, part_len);
            result[part_index][part_len] = '\0';
            part_index++;

            if (*p == '\0') { break; }

            start = p + 1;
        }
    }

    result[part_index] = NULL;  /* Null-terminate the array of pointers */
    *count = num_parts;  /* Set output parameter */

    return result;
}


/*******/

int str_url_encode(char *dst, size_t dst_size, const char *src) {
    if (!dst || dst_size == 0 || !src) {
        return -1;
    }

    size_t written = 0;
    const unsigned char *p = (const unsigned char *)src;

    while (*p && written < dst_size - 1) {
        /* Check if character is unreserved (RFC 3986: A-Z a-z 0-9 - _ . ~) */
        if ((*p >= 'A' && *p <= 'Z') ||
            (*p >= 'a' && *p <= 'z') ||
            (*p >= '0' && *p <= '9') ||
            *p == '-' || *p == '_' || *p == '.' || *p == '~') {
            /* Unreserved - copy as-is */
            dst[written++] = *p;
        } else {
            /* Reserved or special - percent-encode */
            if (written + 3 > dst_size - 1) {
                /* Not enough space for %XX */
                dst[written] = '\0';
                return -1;
            }
            dst[written++] = '%';
            dst[written++] = "0123456789ABCDEF"[*p >> 4];
            dst[written++] = "0123456789ABCDEF"[*p & 0x0F];
        }
        p++;
    }

    if (*p) {
        /* Source string didn't fit */
        dst[written] = '\0';
        return -1;
    }

    dst[written] = '\0';
    return (int)written;
}


/*******/

/* What a '%' and two hex digits at p stand for, or -1 if p doesn't start with them
   (RFC 3986 pct-encoded). Checked digit by digit rather than with strtol, which also
   takes a sign or leading whitespace, so "%-1" would decode to 0xFF and "% 9" to a
   tab. p is NUL-terminated, which ends the checks at the end of the text. */
static int url_escape_value(const char *p) {
    if (*p != '%' || !isxdigit((unsigned char)p[1]) || !isxdigit((unsigned char)p[2])) {
        return -1;
    }
    int hi = isdigit((unsigned char)p[1]) ? p[1] - '0' : tolower((unsigned char)p[1]) - 'a' + 10;
    int lo = isdigit((unsigned char)p[2]) ? p[2] - '0' : tolower((unsigned char)p[2]) - 'a' + 10;
    return hi * 16 + lo;
}

int str_url_decode(char *dst, size_t dst_size, const char *src) {
    if (!dst || dst_size == 0 || !src) {
        return -1;
    }

    size_t written = 0;
    const char *p = src;

    while (*p && written < dst_size - 1) {
        /* Anything but an escape falls through and is copied literally */
        int val = url_escape_value(p);
        if (val >= 0) {
            /* Reject NULL byte injection (%00) */
            if (val == 0) {
                dst[written] = '\0';
                return -1;
            }
            dst[written++] = (char)val;
            p += 3;
        } else if (*p == '+') {
            /* Convert '+' to space (form encoding) */
            dst[written++] = ' ';
            p++;
        } else {
            /* Copy as-is */
            dst[written++] = *p++;
        }
    }

    if (*p) {
        /* Source string didn't fit */
        dst[written] = '\0';
        return -1;
    }

    dst[written] = '\0';
    return (int)written;
}

/* The next byte of URL-encoded text, decoded as str_url_decode decodes it */
static unsigned char url_next_byte(const char *s, size_t *i) {
    int val = url_escape_value(s + *i);
    if (val >= 0) {
        *i += 3;
        return (unsigned char)val;
    }
    return (unsigned char)s[(*i)++];
}

int str_url_text_valid(const char *s, size_t len) {
    size_t i = 0;
    while (i < len) {
        unsigned char ch[4];
        ch[0] = url_next_byte(s, &i);
        if (ch[0] == 0) return 0;
        if (ch[0] < 0x80) continue;

        /* One character at a time: its lead byte says how long it is, and
           json_utf8_valid judges it, refusing a lead byte no character has */
        size_t n = ch[0] < 0xE0 ? 2 : ch[0] < 0xF0 ? 3 : 4;
        for (size_t k = 1; k < n; k++) {
            if (i >= len) return 0;
            ch[k] = url_next_byte(s, &i);
        }
        if (!json_utf8_valid((const char *)ch, n)) return 0;
    }
    return 1;
}


/*******/

void str_to_lower(char *dest, size_t dest_size, const char *src) {
    if (!dest || !src || dest_size == 0) return;
    size_t i;
    for (i = 0; src[i] && i < dest_size - 1; i++) {
        dest[i] = (char)tolower((unsigned char)src[i]);
    }
    dest[i] = '\0';
}


/*******/

size_t str_html_escape(char *dst, size_t dst_size, const char *src) {
    if (!dst || !src || dst_size == 0) return 0;
    size_t i = 0;
    for (; *src; src++) {
        const char *ent;
        switch (*src) {
            case '&':  ent = "&amp;";  break;
            case '<':  ent = "&lt;";   break;
            case '>':  ent = "&gt;";   break;
            case '"':  ent = "&quot;"; break;
            case '\'': ent = "&#39;";  break;
            default:   ent = NULL;     break;
        }
        if (ent) {
            size_t len = strlen(ent);
            if (i + len >= dst_size) { dst[i] = '\0'; return 0; }
            memcpy(dst + i, ent, len);
            i += len;
        } else {
            if (i + 1 >= dst_size) { dst[i] = '\0'; return 0; }
            dst[i++] = *src;
        }
    }
    dst[i] = '\0';
    return i;
}


/*******/

void *memmem_nocase(const void *haystack, size_t haystack_len,
                    const void *needle, size_t needle_len) {
    if (needle_len == 0) return (void *)haystack;
    if (needle_len > haystack_len) return NULL;

    const unsigned char *h = (const unsigned char *)haystack;
    const unsigned char *n = (const unsigned char *)needle;

    size_t last_start = haystack_len - needle_len;
    for (size_t i = 0; i <= last_start; i++) {
        size_t j;
        for (j = 0; j < needle_len; j++) {
            unsigned char hc = h[i + j];
            unsigned char nc = n[j];
            if (hc >= 'A' && hc <= 'Z') hc += 32;
            if (nc >= 'A' && nc <= 'Z') nc += 32;
            if (hc != nc) break;
        }
        if (j == needle_len) return (void *)(h + i);
    }
    return NULL;
}

size_t str_utf8_sanitize(char *dst, size_t dst_size, const char *src) {
    if (!dst || dst_size == 0) return 0;
    const unsigned char *s = (const unsigned char *)(src ? src : "");
    size_t out = 0;

    while (*s) {
        /* The length the lead byte claims (a stray one claims one), and whether
           that many bytes are there and form a character */
        size_t n = *s < 0xC0 ? 1 : *s < 0xE0 ? 2 : *s < 0xF0 ? 3 : 4;
        size_t have = 0;
        while (have < n && s[have]) have++;
        int whole = have == n && json_utf8_valid((const char *)s, n);
        size_t take = whole ? n : 1;

        if (out + take > dst_size - 1) break;
        if (whole) {
            memcpy(dst + out, s, n);
        } else {
            dst[out] = '?';
        }
        out += take;
        s += take;
    }
    dst[out] = '\0';
    return out;
}
