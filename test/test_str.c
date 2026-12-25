/* fileno, dup and dup2, for capturing a log record */
#define _POSIX_C_SOURCE 200809L

#include "util/str.h"
#include "util/json.h"
#include "util/log.h"
#include "util/validation.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <unistd.h>

void test_str_copy(void) {
    printf("\n=== Testing str_copy ===\n\n");

    char buffer[10];

    char *input, *output, *expected;
    size_t written;

    /* Normal copy (fits) */
    input = "Short";
    output = buffer;
    expected = "Short";
    written = str_copy(output, 10, input);
    assert(strcmp(output, expected) == 0);
    printf("Copied '%s' to buffer[10]: '%s' (%zu bytes incl. term.)\n", input, output, written);

    /* Truncation (doesn't fit) */
    input = "Too loooooong";
    output = buffer;
    expected = "Too loooo";
    written = str_copy(output, 10, input);
    assert(strcmp(output, expected) == 0);
    printf("Copied '%s' to buffer[10]: '%s' (%zu bytes incl. term.)\n", input, output, written);
}

void test_str_appendf(void) {
    printf("\n=== Testing str_appendf ===\n\n");

    char buf[16];
    size_t pos;

    /* Normal accumulation */
    pos = 0; buf[0] = '\0';
    assert(str_appendf(buf, sizeof(buf), &pos, "a=%d", 1) == 0);
    assert(str_appendf(buf, sizeof(buf), &pos, "&b=%s", "xy") == 0);
    assert(strcmp(buf, "a=1&b=xy") == 0);
    assert(pos == strlen(buf));
    printf("Accumulated '%s' (pos=%zu)\n", buf, pos);

    /* Truncation leaves pos where it was and keeps only whole appends */
    size_t before = pos;
    assert(str_appendf(buf, sizeof(buf), &pos, "&c=%s", "0123456789") == -1);
    assert(pos == before);
    assert(strcmp(buf, "a=1&b=xy") == 0);
    printf("Refused an overlong append; buffer intact: '%s' (pos=%zu)\n", buf, pos);

    /* ...so a later, smaller append still lands from the unchanged offset */
    assert(str_appendf(buf, sizeof(buf), &pos, "&c=%d", 7) == 0);
    assert(strcmp(buf, "a=1&b=xy&c=7") == 0);
    printf("Smaller append still fits: '%s'\n", buf);

    /* Exact fit: 15 bytes plus NUL into buf[16] */
    pos = 0; buf[0] = '\0';
    assert(str_appendf(buf, sizeof(buf), &pos, "%s", "123456789012345") == 0);
    assert(pos == 15 && strlen(buf) == 15);
    printf("Exact fit (15 into buf[16]): '%s'\n", buf);

    /* One byte past exact fit */
    pos = 0; buf[0] = '\0';
    assert(str_appendf(buf, sizeof(buf), &pos, "%s", "1234567890123456") == -1);
    assert(pos == 0 && buf[0] == '\0');
    printf("One byte over refused; buffer emptied\n");

    /* The whole point. `pos += snprintf(buf + pos, sizeof(buf) - pos, ...)` would put
     * pos far past sizeof(buf) on the first of these, and the second would then form
     * buf + pos out of bounds with sizeof(buf) - pos underflowed to a huge size_t.
     * Here pos cannot move at all, so a hundred of them are still harmless. */
    pos = 0; buf[0] = '\0';
    for (int i = 0; i < 100; i++) {
        str_appendf(buf, sizeof(buf), &pos, "%s", "aaaaaaaaaaaaaaaaaaaaaaaa");
    }
    assert(pos == 0);
    assert(pos < sizeof(buf));
    printf("100 overlong appends: pos still %zu, never past %zu\n", pos, sizeof(buf));

    /* Entry guard: a caller that advanced pos itself still cannot make us write out
     * of bounds. str_appendf's own invariant keeps pos < size, so this is unreachable
     * from the calls above — which is exactly why it is worth pinning, since it is
     * what makes the header's "cannot walk off the end" promise true for a caller
     * that manipulates pos directly. */
    pos = sizeof(buf);
    assert(str_appendf(buf, sizeof(buf), &pos, "x") == -1);
    assert(pos == sizeof(buf));
    pos = sizeof(buf) + 100;
    assert(str_appendf(buf, sizeof(buf), &pos, "x") == -1);
    assert(pos == sizeof(buf) + 100);
    printf("Entry guard holds for pos at and past the end of the buffer\n");

    /* Bad arguments */
    pos = 0;
    assert(str_appendf(NULL, sizeof(buf), &pos, "x") == -1);
    assert(str_appendf(buf, 0, &pos, "x") == -1);
    assert(str_appendf(buf, sizeof(buf), NULL, "x") == -1);
    printf("NULL and zero-size arguments refused\n");
}

void test_str_dup(void) {
    printf("\n=== Testing str_dup ===\n\n");

    char *copy = str_dup("Copy this");
    assert(copy != NULL);
    printf("At %p (%zu bytes): '%s' (from literal)\n", (void*)copy, strlen(copy) + 1, copy);
    free(copy);

    const char *original = "Copy that";
    char *second = str_dup(original);
    assert(second != NULL);
    assert(strcmp(original, second) == 0);
    printf("At %p (%zu bytes): '%s' (from %p)\n", (void*)second, strlen(second) + 1, second, (void*)original);
    free(second);
}

void test_str_split(void) {
    printf("\n=== Testing str_split ===\n\n");

    char *to_split = "typical,csv,header,row";
    char splitter = ',';

    printf("Split '%s' by '%c' ->\n", to_split, splitter);

    int count;
    char **parts = str_split(to_split, splitter, &count);
    assert(parts != NULL);
    printf("At %p (%d parts):\n", (void*)parts, count);
    for (int i = 0; i < count; i++) {
        printf("  part %d: '%s' (at %p)\n", i, parts[i], (void*)parts[i]);
        free(parts[i]);  // Free each part
    }
    free(parts);  // Free the array of parts

    /* Test edge cases */
    printf("\n--- Edge cases ---\n");

    /* Empty parts */
    to_split = "1||3"; splitter = '|';
    parts = str_split(to_split, splitter, &count);
    printf("Split '%s' by '%c' -> %d parts: ", to_split, splitter, count);
    for (int i = 0; i < count; i++) {
        printf("'%s'%s", parts[i], (i < count - 1) ? ", " : "\n");
        free(parts[i]);
    }
    free(parts);

    /* No delimiter */
    to_split = "whole"; splitter = '?';
    parts = str_split(to_split, splitter, &count);
    printf("Split '%s' by '%c' -> %d parts: ", to_split, splitter, count);
    for (int i = 0; i < count; i++) {
        printf("'%s'%s", parts[i], (i < count - 1) ? ", " : "\n");
        free(parts[i]);
    }
    free(parts);
}

void test_memmem_nocase(void) {
    printf("\n=== Testing memmem_nocase ===\n\n");

    const char *req = "POST /api HTTP/1.1\r\nHost: localhost\r\ntransfer-encOding: chunked\r\n\r\n";
    void *pos = memmem_nocase(req, strlen(req), "\r\nTransfer-Encoding", 19);
    assert(pos != NULL);
    printf("Case-insensitive match for '\\r\\nTransfer-Encoding' found at offset %td\n", (char *)pos - req);
}

void test_str_url_encode_decode(void) {
    printf("\n=== Testing str_url_encode / str_url_decode ===\n\n");

    char encoded[256];
    char decoded[256];

    /* Encode: reserved symbols become %XX, unreserved (A-Z a-z 0-9 - _ . ~) pass through */
    const char *input = "a=1&b=2 c+d@e:f/g?h#i";
    int enc_len = str_url_encode(encoded, sizeof(encoded), input);
    assert(enc_len > 0);
    printf("Encode '%s' -> '%s' (%d bytes)\n", input, encoded, enc_len);

    /* Decode: round-trip back to original */
    int dec_len = str_url_decode(decoded, sizeof(decoded), encoded);
    assert(dec_len > 0);
    assert(strcmp(decoded, input) == 0);
    printf("Decode '%s' -> '%s' (%d bytes)\n", encoded, decoded, dec_len);

    /* Only '%' and two hex digits is an escape. A sign or whitespace in their place
       is not, so it can't smuggle in a byte the client never encoded: "%-1" isn't
       0xFF, nor "% 9" a tab. A malformed escape is copied as it came. */
    const struct { const char *in, *out; } escapes[] = {
        { "%41%4a%4A", "AJJ" },
        { "%-1",  "%-1" },
        { "%+f",  "% f" },   /* the '+' after a literal '%' is still form-encoding's space */
        { "% 9",  "% 9" },
        { "%\t9", "%\t9" },
        { "%zz",  "%zz" },
        { "100%", "100%" },
        { "%4",   "%4" },
    };
    for (size_t i = 0; i < sizeof(escapes) / sizeof(escapes[0]); i++) {
        assert(str_url_decode(decoded, sizeof(decoded), escapes[i].in) >= 0);
        assert(strcmp(decoded, escapes[i].out) == 0);
    }
    /* A refused %00 still leaves dst terminated, so a caller that reads or cleanses the
       buffer by its length stays inside it */
    memset(decoded, 'X', sizeof(decoded));
    assert(str_url_decode(decoded, sizeof(decoded), "a%00b") == -1);
    assert(memchr(decoded, '\0', sizeof(decoded)) == decoded + 1);
    printf("Only %%XX with two hex digits decodes; malformed escapes copy literally; %%00 refused\n");

    /* What the router asks of a query string or form body. A character may arrive
       encoded, raw or a mix, and can't span two parameters. Only what really decodes
       counts: "%zz" and "%F" are literal, "%25FF" is the text "%FF". */
    static const char *text[] = {
        "", "a=1&b=two+words", "x=%C3%A9", "x=\xc3\xa9", "x=%C3\xa9", "x=%F0%9F%98%80",
        "x=%zz", "x=100%", "x=%F", "x=%25FF", "x=%2500",
    };
    for (size_t i = 0; i < sizeof(text) / sizeof(text[0]); i++) {
        assert(str_url_text_valid(text[i], strlen(text[i])) == 1);
    }
    static const char *not_text[] = {
        "x=%FF", "x=\xff", "x=%00", "x=%C3", "x=%C3&y=%A9", "x=%C0%80", "x=%ED%A0%80",
        "x=%F4%90%80%80", "x=%E2%82", "x=%80",
    };
    for (size_t i = 0; i < sizeof(not_text) / sizeof(not_text[0]); i++) {
        assert(str_url_text_valid(not_text[i], strlen(not_text[i])) == 0);
    }
    assert(str_url_text_valid("a=1\0b=2", 7) == 0);
    printf("Text that decodes to UTF-8 passes; ill-formed bytes and NUL don't\n");
}

void test_str_html_escape(void) {
    printf("\n=== Testing str_html_escape ===\n\n");

    char buf[256];
    size_t written;

    /* All five entity escapes */
    written = str_html_escape(buf, sizeof(buf), "&<>\"'");
    assert(written > 0);
    assert(strcmp(buf, "&amp;&lt;&gt;&quot;&#39;") == 0);
    printf("Escaped '&<>\"\\'' -> '%s' (%zu bytes)\n", buf, written);

    /* Safe text passes through unchanged */
    written = str_html_escape(buf, sizeof(buf), "Hello World 123");
    assert(written > 0);
    assert(strcmp(buf, "Hello World 123") == 0);
    printf("Escaped 'Hello World 123' -> '%s'\n", buf);

    /* Mixed content */
    written = str_html_escape(buf, sizeof(buf), "<script>alert('xss')</script>");
    assert(written > 0);
    assert(strcmp(buf, "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;") == 0);
    printf("Escaped XSS payload -> '%s'\n", buf);

    /* Buffer too small returns 0 and null-terminates */
    written = str_html_escape(buf, 5, "&<>");
    assert(written == 0);
    assert(buf[0] == '\0');
    printf("Buffer too small (first char): returned %zu, null-terminated\n", written);

    /* Partial write then truncation: 'a' fits, '&' doesn't */
    written = str_html_escape(buf, 4, "a&b");
    assert(written == 0);
    assert(buf[0] == 'a');
    assert(buf[1] == '\0');
    printf("Buffer too small (mid-string): partial 'a' + null-terminated\n");

    /* Empty string */
    written = str_html_escape(buf, sizeof(buf), "");
    assert(strcmp(buf, "") == 0);
    printf("Empty string: '%s' (%zu bytes)\n", buf, written);
}

void test_str_utf8_sanitize(void) {
    printf("\n=== Testing str_utf8_sanitize ===\n\n");
    char buf[64];

    /* Well-formed text passes as it is, four-byte characters included */
    const char *fine = "Mozilla/5.0 caf\xc3\xa9 \xf0\x9f\x98\x80";
    assert(str_utf8_sanitize(buf, sizeof(buf), fine) == strlen(fine) && strcmp(buf, fine) == 0);

    /* Each byte that isn't part of a character becomes '?': a stray byte, an
       overlong form, a surrogate, a stray continuation, a sequence cut short */
    str_utf8_sanitize(buf, sizeof(buf), "x\xff" "y");
    assert(strcmp(buf, "x?y") == 0);
    str_utf8_sanitize(buf, sizeof(buf), "\xc0\x80");
    assert(strcmp(buf, "??") == 0);
    str_utf8_sanitize(buf, sizeof(buf), "\xed\xa0\x80");
    assert(strcmp(buf, "???") == 0);
    str_utf8_sanitize(buf, sizeof(buf), "\x80" "a");
    assert(strcmp(buf, "?a") == 0);
    str_utf8_sanitize(buf, sizeof(buf), "\xe2" "A" "\xe2\x82");
    assert(strcmp(buf, "?A??") == 0);
    printf("✓ ill-formed bytes become '?', well-formed text is kept\n");

    /* The copy ends at the last whole character that fits */
    assert(str_utf8_sanitize(buf, 4, "ab\xc3\xa9") == 2 && strcmp(buf, "ab") == 0);
    assert(str_utf8_sanitize(buf, 5, "ab\xc3\xa9") == 4 && strcmp(buf, "ab\xc3\xa9") == 0);
    assert(str_utf8_sanitize(buf, sizeof(buf), NULL) == 0 && buf[0] == '\0');
    printf("✓ cut on a character boundary; NULL gives empty\n");
}

void test_json_escape(void) {
    printf("\n=== Testing json_escape ===\n\n");

    char buf[256];
    size_t written;

    /* Quotes and backslash */
    written = json_escape(buf, sizeof(buf), "say \"hello\\world\"");
    assert(written > 0);
    assert(strcmp(buf, "say \\\"hello\\\\world\\\"") == 0);
    printf("Escaped quotes/backslash -> '%s'\n", buf);

    /* Control characters */
    written = json_escape(buf, sizeof(buf), "line1\tline2\nline3");
    assert(written > 0);
    assert(strcmp(buf, "line1\\tline2\\nline3") == 0);
    printf("Escaped control chars -> '%s'\n", buf);

    /* Low control char (0x01) gets \u0001 */
    written = json_escape(buf, sizeof(buf), "\x01");
    assert(written > 0);
    assert(strcmp(buf, "\\u0001") == 0);
    printf("Escaped 0x01 -> '%s'\n", buf);

    /* Safe text passes through */
    written = json_escape(buf, sizeof(buf), "abc 123");
    assert(written > 0);
    assert(strcmp(buf, "abc 123") == 0);
    printf("Safe text unchanged: '%s'\n", buf);
}

void test_json_escaped_len(void) {
    printf("\n=== Testing json_escaped_len ===\n\n");

    char buf[256];
    size_t written, need;

    assert(json_escaped_len("") == 0);
    assert(json_escaped_len(NULL) == 0);
    assert(json_escaped_len("abc 123") == 7);       /* nothing escapes */
    assert(json_escaped_len("say \"hi\"") == 10);   /* two quotes, +1 each */
    assert(json_escaped_len("\t") == 2);            /* \t */
    assert(json_escaped_len("\x01") == 6);          /* escapes to six bytes */
    printf("Measured plain, quoted, \\t and \\u0001 forms\n");

    /* Agreement with json_escape() given room to work */
    const char *mixed = "line\t\"one\"\x01";
    need = json_escaped_len(mixed);
    written = json_escape(buf, sizeof(buf), mixed);
    assert(need == written);
    printf("Measured %zu, json_escape wrote %zu -> '%s'\n", need, written, buf);

    /* The check json_escape() cannot make for you. Given a destination that is
     * too small it truncates, yet still reports a count below dst_size — so the
     * natural-looking `written < dst_size` test is true for every input, which is
     * exactly why the guard in jwt.c's json_escape_string() never fired. */
    const char *needs_room = "\x01\x01\x01";        /* three six-byte escapes = 18 bytes */
    char small[8];
    need = json_escaped_len(needs_room);
    written = json_escape(small, sizeof(small), needs_room);
    assert(need == 18);
    assert(written < sizeof(small));                /* old test: reports success */
    assert(need >= sizeof(small));                  /* truth: it did not fit */
    printf("Truncated into buf[%zu]: wrote %zu, actually needed %zu\n",
           sizeof(small), written, need);

    /* Exact fit: json_escaped_len() + 1 is enough, and not a byte more */
    char exact[19];
    written = json_escape(exact, sizeof(exact), needs_room);
    assert(written == 18);
    assert(strcmp(exact, "\\u0001\\u0001\\u0001") == 0);
    printf("Exact fit into buf[%zu]: '%s'\n", sizeof(exact), exact);
}

void test_json_unescape(void) {
    printf("\n=== Testing json_unescape ===\n\n");

    char buf[256];

    /* Standard escapes */
    strcpy(buf, "say \\\"hello\\\\world\\\"");
    json_unescape(buf);
    assert(strcmp(buf, "say \"hello\\world\"") == 0);
    printf("Unescaped quotes/backslash -> '%s'\n", buf);

    /* Tab and newline */
    strcpy(buf, "col1\\tcol2\\nrow2");
    json_unescape(buf);
    assert(strcmp(buf, "col1\tcol2\nrow2") == 0);
    printf("Unescaped \\t and \\n -> (contains tab and newline)\n");

    /* \\uXXXX for printable ASCII */
    strcpy(buf, "\\u003Cscript\\u003E");
    json_unescape(buf);
    assert(strcmp(buf, "<script>") == 0);
    printf("Unescaped \\u003C/\\u003E -> '%s'\n", buf);

    /* \\uXXXX beyond ASCII decodes to UTF-8. These are what Python/PHP/.NET send
       for non-ASCII by default; dropping them would rewrite usernames, emails
       and passwords without a word. */
    strcpy(buf, "Jos\\u00e9");
    json_unescape(buf);
    assert(strcmp(buf, "Jos\xc3\xa9") == 0);                         /* José, 2-byte */
    strcpy(buf, "\\u0418\\u0432\\u0430\\u043d");
    json_unescape(buf);
    assert(strcmp(buf, "\xd0\x98\xd0\xb2\xd0\xb0\xd0\xbd") == 0);   /* Иван */
    strcpy(buf, "\\u5c71\\u7530");
    json_unescape(buf);
    assert(strcmp(buf, "\xe5\xb1\xb1\xe7\x94\xb0") == 0);           /* 山田, 3-byte */
    strcpy(buf, "a\\ud83d\\ude00b");
    json_unescape(buf);
    assert(strcmp(buf, "a\xf0\x9f\x98\x80" "b") == 0);              /* U+1F600 pair, 4-byte */
    strcpy(buf, "\\u041f\\u0430\\u0440\\u043e\\u043b\\u044c1");
    json_unescape(buf);
    assert(strcmp(buf, "\xd0\x9f\xd0\xb0\xd1\x80\xd0\xbe\xd0\xbb\xd1\x8c" "1") == 0);  /* Пароль1, not "1" */
    printf("Unescaped non-ASCII \\uXXXX (2/3/4-byte UTF-8, surrogate pair) OK\n");

    /* Same through json_get_string, the path every request field takes */
    char *email = json_get_string("{\"email\":\"jos\\u00e9@ex\\u00e4mple.com\"}", "email");
    assert(email && strcmp(email, "jos\xc3\xa9@ex\xc3\xa4mple.com") == 0);
    free(email);

    /* Refused, never dropped: dropping hands the caller a value the client did
       not send ("hunter\u00002" as the password "hunter2"). */
    const char *refused[] = {
        "hunter\\u00002",      /* NUL (would truncate) */
        "a\\ud83db",           /* lone high surrogate */
        "a\\ude00b",           /* lone low surrogate */
        "a\\ud83d\\u0041b",    /* high surrogate followed by a non-low escape */
        "x\\uzz12y",           /* non-hex digits */
        "a\\ud83d\\u",         /* high, then a truncated escape */
        "ab\\u12",             /* truncated escape */
        "a\\qb",               /* not a JSON escape at all */
    };
    for (size_t i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
        strcpy(buf, refused[i]);
        assert(json_unescape(buf) == -1);
    }
    strcpy(buf, "fine\\u00e9");
    assert(json_unescape(buf) == 0);

    /* And json_get_string, the path every request field takes, refuses the
       whole value -- the caller sees the field as absent and answers 400 */
    assert(json_get_string("{\"password\":\"hunter\\u00002\"}", "password") == NULL);
    assert(json_get_string("{\"email\":\"a\\ud83d@b.example\"}", "email") == NULL);
    printf("NUL, lone surrogates, malformed and unknown escapes refused OK\n");

    /* Whole-body check: one bad string anywhere -- an optional field, a key --
       fails the body, which is what stops a refused optional field from being
       mistaken for an omitted one */
    assert(json_escapes_valid("{\"display_name\":\"X\",\"note\":\"a\\ud800\"}") == 0);
    assert(json_escapes_valid("{\"bad\\qkey\":1}") == 0);
    assert(json_escapes_valid("{\"a\":\"Jos\\u00e9\",\"b\":\"https:\\/\\/x\"}") == 1);
    assert(json_escapes_valid("{\"a\":1,\"b\":true}") == 1);
    assert(json_escapes_valid("") == 1);
    printf("Whole-body escape check OK\n");

    /* \\/ is what PHP's json_encode sends for every '/' unless told otherwise:
       URLs, redirect URIs, and any password containing a slash */
    char *uri = json_get_string("{\"redirect_uri\":\"https:\\/\\/x.example\\/cb\"}", "redirect_uri");
    assert(uri && strcmp(uri, "https://x.example/cb") == 0);
    free(uri);
    strcpy(buf, "pa\\/ss");
    json_unescape(buf);
    assert(strcmp(buf, "pa/ss") == 0);
    printf("Unescaped \\/ (PHP default) OK\n");

    /* Round-trip: escape then unescape */
    char escaped[256];
    json_escape(escaped, sizeof(escaped), "He said \"hi\" & <bye>");
    strcpy(buf, escaped);
    json_unescape(buf);
    assert(strcmp(buf, "He said \"hi\" & <bye>") == 0);
    printf("Round-trip: '%s' -> escape -> unescape -> '%s'\n",
           "He said \"hi\" & <bye>", buf);
}

void test_json_utf8_valid(void) {
    printf("\n=== Testing json_utf8_valid ===\n\n");

    /* Well-formed: ASCII, each sequence length, and the edges of the ranges
       the lead bytes allow */
    const char *good[] = {
        "",
        "plain ASCII",
        "Jos\xc3\xa9",              /* U+00E9, two bytes */
        "\xe2\x82\xac",             /* U+20AC, three bytes */
        "\xed\x9f\xbf",             /* U+D7FF, the last before the surrogates */
        "\xee\x80\x80",             /* U+E000, the first after them */
        "\xf0\x9f\x98\x80",         /* U+1F600, four bytes */
        "\xf4\x8f\xbf\xbf",         /* U+10FFFF, the last code point */
    };
    for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
        assert(json_utf8_valid(good[i], strlen(good[i])) == 1);
    }

    const char *bad[] = {
        "\x80",                     /* a continuation byte with no lead */
        "a\xbfz",                   /* the same, mid-string */
        "\xc0\x80",                 /* overlong NUL */
        "\xc1\xbf",                 /* overlong U+007F */
        "\xe0\x80\x80",             /* overlong three-byte form */
        "\xf0\x80\x80\x80",         /* overlong four-byte form */
        "\xed\xa0\x80",             /* U+D800, a surrogate */
        "\xed\xbf\xbf",             /* U+DFFF, a surrogate */
        "\xf4\x90\x80\x80",         /* U+110000, past the last code point */
        "\xf5\x80\x80\x80",         /* a lead byte that never occurs */
        "\xff",
        "\xc3",                     /* truncated two-byte */
        "\xe2\x82",                 /* truncated three-byte */
        "\xf0\x9f\x98",             /* truncated four-byte */
        "\xc3(",                    /* a lead byte, then no continuation */
        "\xe2\x28\xa1",             /* the same in the second position */
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        assert(json_utf8_valid(bad[i], strlen(bad[i])) == 0);
    }

    /* The length decides, not a NUL: U+0000 is well-formed, and a character
       cut short by the length is not */
    assert(json_utf8_valid("a\0b", 3) == 1);
    assert(json_utf8_valid("\xc3\xa9", 1) == 0);
    printf("Well-formed UTF-8 accepted; overlong, surrogate, out-of-range and truncated refused OK\n");
}

/* Usernames, addresses and code names: the fixed rules every arrival passes, and
 * the patterns only new values meet, with their defaults */
void test_validation_patterns(void) {
    printf("\n=== Testing validation patterns ===\n\n");
    char err[256];

    /* Before validation_init, a new value is refused rather than let through */
    assert(validate_new_username("alice", err, sizeof(err)) == -1);

    validation_patterns_t defaults = {0};
    assert(validation_init(&defaults, 1) == 0);

    static const char *const good_names[] = { "alice", "Alice.Smith", "a_b+c-d", "x1" };
    static const char *const bad_names[] = {
        "a!b", ".alice", "alice.", "al..ice", "o'brien", "jos\xc3\xa9",
        "admin\xc2\xa0", "ad\xe2\x80\x8bmin", "\xd0\xb0" "dmin",
    };
    for (size_t i = 0; i < sizeof(good_names) / sizeof(good_names[0]); i++) {
        assert(validate_new_username(good_names[i], err, sizeof(err)) == 0);
        assert(validate_new_code_name(good_names[i], err, sizeof(err)) == 0);
    }
    for (size_t i = 0; i < sizeof(bad_names) / sizeof(bad_names[0]); i++) {
        assert(validate_new_username(bad_names[i], err, sizeof(err)) == -1);
        assert(validate_new_code_name(bad_names[i], err, sizeof(err)) == -1);
    }
    /* The fixed rules still take what was stored before a pattern was set: an
       accent, an apostrophe, NBSP, a zero-width space, a Cyrillic a */
    for (size_t i = 3; i < sizeof(bad_names) / sizeof(bad_names[0]); i++) {
        assert(validate_username(bad_names[i], err, sizeof(err)) == 0);
    }
    printf("Default name rule: letters, digits, . _ + -; NBSP, zero-width and homoglyphs refused OK\n");

    static const char *const good_emails[] = {
        "alice@example.com", "a.b+tag@mail.example.co.uk", "x_y@sub-domain.example.org",
        "user@xn--bcher-kva.example", "u@example.xn--p1ai",
    };
    static const char *const bad_emails[] = {
        "o'brien@example.com", "x@localhost", "a..b@example.com", ".a@example.com",
        "a@-example.com", "a@example-.com", "a@example.c", "a@example.123",
        "jos\xc3\xa9@example.com", "a@ex\xc2\xa0mple.com",
    };
    for (size_t i = 0; i < sizeof(good_emails) / sizeof(good_emails[0]); i++) {
        assert(validate_new_email(good_emails[i], err, sizeof(err)) == 0);
    }
    for (size_t i = 0; i < sizeof(bad_emails) / sizeof(bad_emails[0]); i++) {
        assert(validate_new_email(bad_emails[i], err, sizeof(err)) == -1);
        assert(validate_email(bad_emails[i], err, sizeof(err)) == 0);  /* found, if stored */
    }
    char long_local[80];
    memset(long_local, 'a', 65);
    strcpy(long_local + 65, "@example.com");
    assert(validate_new_email(long_local, err, sizeof(err)) == -1);
    assert(strstr(err, "64") != NULL);
    long_local[64] = '\0';
    strcat(long_local, "@example.com");
    assert(validate_new_email(long_local, err, sizeof(err)) == 0);
    printf("Default address rule: one real-world shape, 64 bytes before the @; stored ones still found OK\n");

    /* Fixed rules, for every arrival: invalid UTF-8 and C0 controls are refused;
       C1 controls only in a new value */
    assert(validate_username("bad\xff", err, sizeof(err)) == -1);
    assert(validate_email("a\xc3@example.com", err, sizeof(err)) == -1);
    assert(validate_code_name("x\xed\xa0\x80", err, sizeof(err)) == -1);
    assert(validate_display_name("Caf\xc3", err, sizeof(err)) == -1);
    assert(validate_note("ok\nfine", err, sizeof(err)) == 0);
    assert(validate_note("bad\xc0\xaf", err, sizeof(err)) == -1);
    assert(validate_username("c1\xc2\x85", err, sizeof(err)) == 0);
    printf("Invalid UTF-8 refused for every value; display names and notes too OK\n");

    /* Configured patterns, matched against the whole value; none for secrets by
       default; an empty one means none */
    validation_patterns_t custom = {
        .username = "[a-z]+", .email = "", .code_name = "[A-Z]{3}",
        .password = "^.{12,}$", .machine_secret = ".{32,}",
    };
    assert(validation_init(&custom, 1) == 0);
    assert(validate_new_username("alice", err, sizeof(err)) == 0);
    assert(validate_new_username("alice9", err, sizeof(err)) == -1);   /* whole value */
    assert(strstr(err, "username_pattern") != NULL);
    assert(validate_new_email("x@localhost", err, sizeof(err)) == 0);  /* no pattern */
    assert(validate_new_code_name("ABC", err, sizeof(err)) == 0);
    assert(validate_new_code_name("ABCD", err, sizeof(err)) == -1);
    assert(validate_new_password("twelve chars", err, sizeof(err)) == 0);
    assert(validate_new_password("eleven char", err, sizeof(err)) == -1);
    assert(validate_new_machine_secret("short", err, sizeof(err)) == -1);
    assert(validate_new_email("x\xc2\x85y@example.com", err, sizeof(err)) == -1);  /* C1, even here */
    assert(validate_email("x\xc2\x85y@example.com", err, sizeof(err)) == 0);      /* stored, found */
    printf("Configured patterns match whole values; empty means none OK\n");

    /* A pattern that won't compile is refused, naming the setting */
    validation_patterns_t broken = { .email = "[a-" };
    assert(validation_init(&broken, 1) == -1);
    assert(validate_new_email("alice@example.com", err, sizeof(err)) == -1);   /* not ready */
    assert(validation_init(&defaults, 1) == 0);
    assert(validate_new_password("x", err, sizeof(err)) == 0);
    assert(validate_new_machine_secret("x", err, sizeof(err)) == 0);
    validation_cleanup();
    printf("A bad pattern is refused; secrets have no default pattern OK\n");
}

/* The write system calls this process has made, or -1 where /proc doesn't say */
static long long write_calls(void) {
    FILE *io = fopen("/proc/self/io", "r");
    if (!io) return -1;
    char line[64];
    long long calls = -1;
    while (fgets(line, sizeof(line), io)) sscanf(line, "syscw: %lld", &calls);
    fclose(io);
    return calls;
}

/*
 * A log record is one line of printable ASCII whatever its message holds: a line
 * feed from a request (decoded from %0A, say) would otherwise start a forged
 * record, and so would NEL or U+2028 to a reader that splits lines on them. And
 * it's one write: each request logs several, and stderr buffers nothing.
 */
void test_log_one_line(void) {
    printf("\n=== Test: Log records are one line ===\n");

    FILE *capture = tmpfile();
    assert(capture);
    fflush(stderr);
    int saved = dup(fileno(stderr));
    assert(saved >= 0 && dup2(fileno(capture), fileno(stderr)) >= 0);
    long long before = write_calls();
    log_error("method %s", "x\nERROR: forged\r\x1b[0m\tend\xc2\x85nel\xe2\x80\xa8ls");
    long long after = write_calls();
    fflush(stderr);
    assert(dup2(saved, fileno(stderr)) >= 0);
    close(saved);

    char record[256];
    rewind(capture);
    size_t n = fread(record, 1, sizeof(record) - 1, capture);
    record[n] = '\0';
    fclose(capture);
    assert(strstr(record, "ERROR: method x\\x0aERROR: forged\\x0d\\x1b[0m\tend"
                          "\\xc2\\x85nel\\xe2\\x80\\xa8ls\n") != NULL);
    assert(n > 0 && strchr(record, '\n') == record + n - 1);
    assert(before < 0 || after - before == 1);
    printf("✓ a line feed, CR, escape, NEL and U+2028 in a message are written as \\xNN, "
           "a tab as it is\n");
}

/*
 * A client's document is read whole or not at all: exactly one well-formed object,
 * whose own keys are unique and plainly spelled, so no reader of it finds another
 * value under a name than the one registration read. Its arrays of strings come out
 * unescaped, and anything else where one belongs is refused, never taken as absent.
 */
void test_json_documents(void) {
    printf("\n=== Test: JSON documents ===\n");

    assert(json_object_valid(" {\"a\":[1,-0.5e+3,true,null,\"\\u00e9\",{\"b\":[]}]} "));
    assert(json_object_valid("{\"a\":{\"k\":1},\"b\":{\"k\":2}}"));   /* nested keys may repeat */
    static const char *const refused[] = {
        "", "[]", "{\"a\":1", "{\"a\":1}}", "{\"a\":1} x", "{\"a\":1,}", "{\"a\":01}",
        "{\"a\":\"\x01\"}", "{\"a\":\"\\x\"}", "{a:1}",
        "{\"client_id\":\"x\",\"client_id\":\"y\"}",          /* twice: which one counts? */
        "{\"client\\u005fid\":\"y\"}",                         /* the same name, spelled otherwise */
    };
    for (size_t i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
        assert(!json_object_valid(refused[i]));
    }
    /* 32 levels deep, the object itself one of them, and no deeper */
    for (int arrays = 31; arrays <= 32; arrays++) {
        char deep[128] = "{\"a\":";
        for (int i = 0; i < arrays; i++) strcat(deep, "[");
        for (int i = 0; i < arrays; i++) strcat(deep, "]");
        strcat(deep, "}");
        assert(json_object_valid(deep) == (arrays == 31));
    }

    char **v;
    int n;
    assert(json_get_string_array("{\"u\":[\"a\", \"b\\/c\"]}", "u", 4, &v, &n) == 0 && n == 2 &&
           strcmp(v[0], "a") == 0 && strcmp(v[1], "b/c") == 0);
    json_free_string_array(v, n);
    assert(json_get_string_array("{\"u\":[]}", "u", 4, &v, &n) == 0 && n == 0);
    json_free_string_array(v, n);
    assert(json_get_string_array("{\"u\":null}", "u", 4, &v, &n) == 1 && !v);
    assert(json_get_string_array("{\"o\":{\"u\":[\"x\"]}}", "u", 4, &v, &n) == 1);  /* not its own */
    assert(json_get_string_array("{\"u\":\"a\"}", "u", 4, &v, &n) == -1 && !v);
    assert(json_get_string_array("{\"u\":[\"a\",1]}", "u", 4, &v, &n) == -1);
    assert(json_get_string_array("{\"u\":[\"a\",\"b\",\"c\"]}", "u", 2, &v, &n) == -1);
    printf("✓ one well-formed object with unique plain keys, 32 deep at most; its string arrays\n");
}

/*
 * A loopback redirect URI matches one registered with any port, or none, and
 * nothing else may differ. Nothing that only resembles a loopback address gets the
 * port leniency: a host with more after it, userinfo, another spelling of 127.0.0.1,
 * an encoded dot, a capital letter.
 */
void test_loopback_redirects(void) {
    printf("\n=== Test: Loopback redirect URIs ===\n");

    assert(redirect_uri_loopback_match("http://127.0.0.1:54321/callback", "http://127.0.0.1/callback"));
    assert(redirect_uri_loopback_match("http://127.0.0.1/callback", "http://127.0.0.1:33418/callback"));
    assert(redirect_uri_loopback_match("http://127.0.0.1:40000/", "http://127.0.0.1:33418/"));
    assert(redirect_uri_loopback_match("http://[::1]:8080/cb?x=1", "http://[::1]/cb?x=1"));
    assert(redirect_uri_loopback_match("http://localhost:5000/callback", "http://localhost/callback"));
    assert(redirect_uri_loopback_match("http://localhost:5000", "http://localhost"));

    /* The host, path and query stay exact, and https isn't loopback */
    assert(!redirect_uri_loopback_match("http://localhost:5000/callback", "http://127.0.0.1/callback"));
    assert(!redirect_uri_loopback_match("http://127.0.0.1:5000/callback/", "http://127.0.0.1/callback"));
    assert(!redirect_uri_loopback_match("http://127.0.0.1:5000/Callback", "http://127.0.0.1/callback"));
    assert(!redirect_uri_loopback_match("http://127.0.0.1:5000/cb?x=2", "http://127.0.0.1/cb?x=1"));
    assert(!redirect_uri_loopback_match("https://127.0.0.1:5000/cb", "https://127.0.0.1/cb"));
    assert(!redirect_uri_loopback_match("http://127.0.0.1:5000/cb", "https://app.example/cb"));

    static const char *const lookalikes[] = {
        "http://127.0.0.1.evil.example/callback",
        "http://127.0.0.1@evil.example/callback",
        "http://127.0.0.1:5000@evil.example/callback",
        "http://127.0.0.1\\@evil.example/callback",
        "http://user@127.0.0.1/callback",
        "http://localhost.evil.example/callback",
        "http://localhost./callback",
        "http://::1:5000/callback",
        "http://0x7f.1/callback",
        "http://127.1/callback",
        "http://2130706433/callback",
        "http://127%2E0%2E0%2E1/callback",
        "http://LOCALHOST:5000/callback",
        "HTTP://127.0.0.1:5000/callback",
        "http://127.0.0.1:/callback",
        "http://127.0.0.1:123456/callback",
        "http://127.0.0.1#/callback",
    };
    for (size_t i = 0; i < sizeof(lookalikes) / sizeof(lookalikes[0]); i++) {
        assert(!redirect_uri_is_loopback(lookalikes[i]));
        assert(!redirect_uri_loopback_match(lookalikes[i], "http://127.0.0.1/callback"));
    }
    printf("✓ any port on a loopback redirect URI, nothing else, and no lookalike counts\n");

    /* Whether a sign-in is asked is another question: an http URI with no port goes to port
       80, and on this computer, in any spelling a browser reads so, anything could be
       listening there. An explicit port names its port, :80 included, and other hosts don't
       count */
    static const char *const portless_here[] = {
        "http://localhost/callback", "http://127.0.0.1", "http://[::1]?x=1",
        "http://LOCALHOST/callback", "http://localhost./callback", "http://app.localhost/cb",
        "http://127.1/callback", "http://0x7f000001/callback", "http://2130706433/cb",
        "http://0177.0.0.1/cb", "http://0.0.0.0/cb", "http://[0:0:0:0:0:0:0:1]/cb",
        "http://[::ffff:127.0.0.1]/cb", "http://[::]/cb", "HTTP://localhost/cb",
        "http://user@127.0.0.1/cb", "http://127%2E0%2E0%2E1/cb", "http://localhost:/cb",
        "http://localhost%2E/cb",
        /* A browser skips every slash after "http:" */
        "http:///localhost/callback", "http:////127.1/callback",
    };
    for (size_t i = 0; i < sizeof(portless_here) / sizeof(portless_here[0]); i++) {
        assert(redirect_uri_portless_on_this_computer(portless_here[i]));
    }
    /* A backslash ends the authority, as a browser reads an http URL, and one after the
       slashes is skipped with them */
    assert(redirect_uri_portless_on_this_computer(lookalikes[3]));
    static const char skipped_backslash[] = { 'h', 't', 't', 'p', ':', '/', '/', 92, 'l', 'o',
        'c', 'a', 'l', 'h', 'o', 's', 't', '/', 'c', 'b', 0 };
    assert(redirect_uri_portless_on_this_computer(skipped_backslash));
    static const char *const not_portless_here[] = {
        "http://localhost:80/callback", "http://127.0.0.1:5000/callback", "http://[::1]:8080/cb",
        "https://localhost/callback", "http://app.example/callback", "http://128.0.0.1/cb",
        "http://127.0.0.1.evil.example/cb", "http://127.0.0.1@evil.example/cb",
        "http://localhost.evil.example/cb", "http://[::2]/cb", "http://%00localhost/cb",
        "http:///cb", "localhost/cb", "http://127.0.0.0.1/cb", "http://256.0.0.1/cb",
    };
    for (size_t i = 0; i < sizeof(not_portless_here) / sizeof(not_portless_here[0]); i++) {
        assert(!redirect_uri_portless_on_this_computer(not_portless_here[i]));
    }
    /* A host with non-ASCII in it may be IDNA for localhost: asked */
    assert(redirect_uri_portless_on_this_computer("http://\xef\xbd\x8clocalhost/cb"));
    printf("✓ port 80 on this computer, however a browser spells it, is told apart from a named port\n");
}

int main(void) {
    log_init(LOG_INFO);
    log_info("TESTING - String Utilities");

    test_str_copy();
    test_str_appendf();
    test_str_dup();
    test_str_split();
    test_str_url_encode_decode();
    test_memmem_nocase();
    test_str_html_escape();
    test_str_utf8_sanitize();
    test_json_escape();
    test_json_escaped_len();
    test_json_unescape();
    test_json_utf8_valid();
    test_validation_patterns();
    test_json_documents();
    test_loopback_redirects();
    test_log_one_line();

    printf("\n=== All tests complete ===\n");

    return 0;
}
