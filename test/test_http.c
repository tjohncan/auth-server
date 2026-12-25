#include "server/http.h"
#include "handlers.h"
#include "util/log.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

void test_request_parsing(void) {
    printf("\n=== Testing HTTP Request Parsing ===\n\n");

    /* Test 1: Simple GET request */
    char req1[] =
        "GET /health HTTP/1.0\r\n"
        "Host: localhost:8080\r\n"
        "User-Agent: curl/7.68.0\r\n"
        "\r\n";

    HttpRequest parsed1 = http_request_parse(req1, strlen(req1));

    assert(parsed1.method == HTTP_GET);
    assert(strcmp(parsed1.method_str, "GET") == 0);
    assert(strcmp(parsed1.path, "/health") == 0);
    assert(parsed1.query_string == NULL);
    assert(parsed1.header_count == 2);
    assert(strcmp(http_request_get_header(&parsed1, "Host"), "localhost:8080") == 0);
    assert(strcmp(http_request_get_header(&parsed1, "User-Agent"), "curl/7.68.0") == 0);
    assert(parsed1.body == NULL);
    assert(parsed1.body_length == 0);

    printf("✓ Simple GET request parsed correctly\n");
    http_request_cleanup(&parsed1);

    /* Test 2: GET with query string */
    char req2[] =
        "GET /users?id=123&name=test HTTP/1.0\r\n"
        "Host: example.com\r\n"
        "\r\n";

    HttpRequest parsed2 = http_request_parse(req2, strlen(req2));

    assert(parsed2.method == HTTP_GET);
    assert(strcmp(parsed2.path, "/users") == 0);
    assert(strcmp(parsed2.query_string, "id=123&name=test") == 0);

    printf("✓ GET with query string parsed correctly\n");
    http_request_cleanup(&parsed2);

    /* Test 3: POST with body */
    char req3[] =
        "POST /api/login HTTP/1.0\r\n"
        "Host: localhost\r\n"
        "Content-Type: \t application/json \t\r\n"  /* the whitespace isn't the value's */
        "Content-Length: 28\r\n"
        "\r\n"
        "{\"user\":\"test\",\"pass\":\"123\"}";

    HttpRequest parsed3 = http_request_parse(req3, strlen(req3));

    assert(parsed3.method == HTTP_POST);
    assert(strcmp(parsed3.path, "/api/login") == 0);
    assert(parsed3.body != NULL);
    assert(parsed3.body_length == 28);
    assert(strncmp(parsed3.body, "{\"user\":\"test\"", 14) == 0);
    /* Exact fit, the ordinary production case: Content-Length equals the actual body,
     * so the terminator lands on raw[length] — the caller's own NUL, and the tightest
     * point of the bounds argument in http_request_parse. Test 6 owns the truncating
     * case; without this one, both body tests were truncation tests. */
    assert(strlen(parsed3.body) == 28);
    assert(strcmp(parsed3.body, "{\"user\":\"test\",\"pass\":\"123\"}") == 0);
    assert(strcmp(http_request_get_header(&parsed3, "Content-Type"), "application/json") == 0);

    printf("✓ POST with JSON body parsed correctly\n");

    /* Test 4: Case-insensitive header lookup (before cleanup!) */
    assert(strcmp(http_request_get_header(&parsed3, "content-type"), "application/json") == 0);
    assert(strcmp(http_request_get_header(&parsed3, "CONTENT-TYPE"), "application/json") == 0);

    printf("✓ Case-insensitive header lookup works\n");

    http_request_cleanup(&parsed3);
}

void test_response_building(void) {
    printf("\n=== Testing HTTP Response Building ===\n\n");

    /* Test 1: Simple JSON response */
    HttpResponse *resp1 = response_json_ok("{\"status\":\"ok\"}");
    assert(resp1 != NULL);
    assert(resp1->status_code == 200);
    assert(strcmp(resp1->status_text, "OK") == 0);

    size_t len1;
    char *serialized1 = http_response_serialize(resp1, &len1);
    assert(serialized1 != NULL);

    printf("Response 1 (%zu bytes):\n%.*s\n", len1, (int)len1, serialized1);

    /* Verify it contains expected parts */
    assert(strstr(serialized1, "HTTP/1.0 200 OK") != NULL);
    assert(strstr(serialized1, "Content-Type: application/json") != NULL);
    assert(strstr(serialized1, "Content-Length: 15") != NULL);
    assert(strstr(serialized1, "{\"status\":\"ok\"}") != NULL);

    printf("✓ JSON response built correctly\n");

    free(serialized1);
    http_response_free(resp1);

    /* Test 2: Error response */
    HttpResponse *resp2 = response_json_error(404, "Not Found");
    assert(resp2->status_code == 404);
    assert(strcmp(resp2->status_text, "Not Found") == 0);

    size_t len2;
    char *serialized2 = http_response_serialize(resp2, &len2);

    printf("\nResponse 2 (%zu bytes):\n%.*s\n", len2, (int)len2, serialized2);

    assert(strstr(serialized2, "HTTP/1.0 404 Not Found") != NULL);
    assert(strstr(serialized2, "{\"error\":\"Not Found\"}") != NULL);

    printf("✓ Error response built correctly\n");

    free(serialized2);
    http_response_free(resp2);

    /* Test 3: Custom headers */
    HttpResponse *resp3 = http_response_new(200);
    http_response_set_header(resp3, "X-Custom-Header", "test-value");
    http_response_set_header(resp3, "X-Another", "foo");
    http_response_set_body_str(resp3, "Hello World");

    size_t len3;
    char *serialized3 = http_response_serialize(resp3, &len3);

    printf("\nResponse 3 (%zu bytes):\n%.*s\n", len3, (int)len3, serialized3);

    assert(strstr(serialized3, "X-Custom-Header: test-value") != NULL);
    assert(strstr(serialized3, "X-Another: foo") != NULL);
    assert(strstr(serialized3, "Hello World") != NULL);

    printf("✓ Custom headers work correctly\n");

    free(serialized3);
    http_response_free(resp3);

    /* Test 4: CR or LF in a header field is refused, not serialized
     *
     * A value carrying "\r\n" would close its header line early and let the remainder
     * be read as further headers or as the body — response splitting. Nothing reaches
     * these setters carrying one (redirect URIs are control-character validated,
     * query parameters are percent-encoded), but that is a property of a few call sites
     * rather than of this layer.
     *
     * add_header and set_header carry separate, duplicated guard blocks — set_header's
     * replace path never funnels through add_header — so each is exercised for an
     * unsafe name, an unsafe value, and NULL. A copy-paste slip in one copy (checking
     * value twice instead of name then value, say) would otherwise pass the suite.
     *
     * The refusals log an error by design; that output is expected. */
    HttpResponse *resp4 = http_response_new(302);
    http_response_set_header(resp4, "Location", "https://example.com/ok");
    /* unsafe values: add, set-append, and set-replace over a good value */
    http_response_add_header(resp4, "X-Split", "a\r\nX-Injected: yes");
    http_response_set_header(resp4, "X-New", "b\r\nX-Injected: yes");
    http_response_set_header(resp4, "Location", "https://evil.test/\r\nSet-Cookie: x=1");
    /* unsafe names, both doors */
    http_response_add_header(resp4, "X-Bad-Add\r\nName", "harmless");
    http_response_set_header(resp4, "X-Bad-Set\r\nName", "harmless");
    /* NULL, both doors: refused before str_dup sees it */
    http_response_add_header(resp4, "X-Null-Add", NULL);
    http_response_set_header(resp4, "X-Null-Set", NULL);

    size_t len4;
    char *serialized4 = http_response_serialize(resp4, &len4);
    assert(serialized4 != NULL);

    printf("\nResponse 4 (%zu bytes):\n%.*s\n", len4, (int)len4, serialized4);

    /* The good header survives, the unsafe replace left it intact, and nothing
     * injected made it into the output. */
    assert(strstr(serialized4, "Location: https://example.com/ok\r\n") != NULL);
    assert(strstr(serialized4, "X-Injected") == NULL);
    assert(strstr(serialized4, "Set-Cookie") == NULL);
    assert(strstr(serialized4, "evil.test") == NULL);
    assert(strstr(serialized4, "X-Split") == NULL);
    assert(strstr(serialized4, "X-New") == NULL);
    assert(strstr(serialized4, "X-Bad-Add") == NULL);
    assert(strstr(serialized4, "X-Bad-Set") == NULL);
    assert(strstr(serialized4, "X-Null-Add") == NULL);
    assert(strstr(serialized4, "X-Null-Set") == NULL);
    /* Nothing split a name across lines either: no bare "Name:" line appeared */
    assert(strstr(serialized4, "Name: harmless") == NULL);

    printf("✓ CR/LF in header fields refused (no response splitting)\n");

    free(serialized4);
    http_response_free(resp4);
}

void test_real_world_request(void) {
    printf("\n=== Testing Real-World Request (from curl) ===\n\n");

    /* We accept both HTTP/1.0 and HTTP/1.1, but respond with HTTP/1.0 */
    char real_request[] =
        "GET /health HTTP/1.1\r\n"
        "Host: localhost:8080\r\n"
        "User-Agent: curl/8.8.0\r\n"
        "Accept: */*\r\n"
        "\r\n";

    printf("Parsing:\n%s", real_request);

    HttpRequest req = http_request_parse(real_request, strlen(real_request));

    assert(req.method == HTTP_GET);
    printf("✓ Method: %s\n", req.method_str);
    printf("✓ Path: %s\n", req.path);
    printf("✓ Headers (%d):\n", req.header_count);

    for (int i = 0; i < req.header_count; i++) {
        printf("    %s: %s\n", req.headers[i].name, req.headers[i].value);
    }

    http_request_cleanup(&req);
}

void test_malformed_requests(void) {
    printf("\n=== Testing Malformed Request Handling ===\n\n");

    /* Test 1: Empty input */
    {
        char req[] = "";
        HttpRequest parsed = http_request_parse(req, 0);
        assert(parsed.method == HTTP_UNKNOWN);
        http_request_cleanup(&parsed);
        printf("✓ Empty input rejected\n");
    }

    /* Test 2: No header terminator (missing \r\n\r\n) */
    {
        char req[] = "GET /health HTTP/1.0\r\nHost: localhost\r\n";
        HttpRequest parsed = http_request_parse(req, strlen(req));
        assert(parsed.method == HTTP_UNKNOWN);
        http_request_cleanup(&parsed);
        printf("✓ Missing header terminator rejected\n");
    }

    /* Test 3: Incomplete request line (no version) */
    {
        char req[] = "GET /health\r\n\r\n";
        HttpRequest parsed = http_request_parse(req, strlen(req));
        assert(parsed.method == HTTP_UNKNOWN);
        http_request_cleanup(&parsed);
        printf("✓ Incomplete request line rejected\n");
    }

    /* Test 4: Unsupported HTTP version */
    {
        char req[] = "GET /health HTTP/2.0\r\n\r\n";
        HttpRequest parsed = http_request_parse(req, strlen(req));
        assert(parsed.method == HTTP_UNKNOWN);
        http_request_cleanup(&parsed);
        printf("✓ Unsupported HTTP version rejected\n");
    }

    /* Test 4b: Control characters in the target, which the request log line
       would print: a bare LF starting a forged line, a tab, ESC, DEL. Encoded,
       the same bytes are fine */
    {
        const char *bad[] = {
            "GET /x\n[2026-10-05\t12:00:00]\tWARN\t:\tRefresh\ttoken\treplay HTTP/1.0\r\n\r\n",
            "GET /x\ty HTTP/1.0\r\n\r\n",
            "GET /x?q=\x1b[2J HTTP/1.0\r\n\r\n",
            "GET /x\x7f HTTP/1.0\r\n\r\n",
        };
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            char req[128];
            snprintf(req, sizeof(req), "%s", bad[i]);
            HttpRequest parsed = http_request_parse(req, strlen(req));
            assert(parsed.method == HTTP_UNKNOWN);
            http_request_cleanup(&parsed);
        }
        char ok[] = "GET /x?q=%0A%09%1B HTTP/1.0\r\n\r\n";
        HttpRequest parsed = http_request_parse(ok, strlen(ok));
        assert(parsed.method == HTTP_GET);
        assert(strcmp(parsed.query_string, "q=%0A%09%1B") == 0);
        http_request_cleanup(&parsed);
        printf("✓ Control characters in the target rejected; percent-encoded, accepted\n");
    }

    /* Test 5: Excessive headers (over 50 limit) */
    {
        char req[8192];
        int pos = sprintf(req, "GET /health HTTP/1.0\r\n");
        for (int i = 0; i < 55; i++) {
            pos += sprintf(req + pos, "X-Header-%d: value%d\r\n", i, i);
        }
        pos += sprintf(req + pos, "\r\n");

        HttpRequest parsed = http_request_parse(req, pos);
        assert(parsed.method == HTTP_UNKNOWN);
        http_request_cleanup(&parsed);
        printf("✓ Excessive headers rejected\n");
    }

    /* Test 6: Body larger than Content-Length (truncated to declared) */
    {
        char req[] =
            "POST /api HTTP/1.0\r\n"
            "Content-Length: 5\r\n"
            "\r\n"
            "hello extra bytes here";

        HttpRequest parsed = http_request_parse(req, strlen(req));
        assert(parsed.method == HTTP_POST);
        assert(parsed.body_length == 5);
        assert(strncmp(parsed.body, "hello", 5) == 0);
        /* The clamp has to be visible to consumers, every one of which reads the body
         * as a C string. Without a terminator at body_length the strncmp above still
         * passes while json_get_string() goes on parsing " extra bytes here". */
        assert(strcmp(parsed.body, "hello") == 0);
        assert(strlen(parsed.body) == parsed.body_length);
        http_request_cleanup(&parsed);
        printf("✓ Body truncated to Content-Length\n");
    }

    /* No Content-Length, no body: the socket layer takes the request as complete at
     * the blank line, so bytes that came in the same read must not become one, or a
     * handler would see a body or not depending on how TCP split the request */
    {
        char req[] =
            "POST /api HTTP/1.0\r\n"
            "Content-Type: application/json\r\n"
            "\r\n"
            "{\"code_name\":\"x\"}";

        HttpRequest parsed = http_request_parse(req, strlen(req));
        assert(parsed.method == HTTP_POST);
        assert(parsed.body == NULL && parsed.body_length == 0);
        http_request_cleanup(&parsed);
        printf("✓ No Content-Length: no body, whatever arrived with the headers\n");
    }

    /* Test 7: Garbage input */
    {
        char req[] = "\x01\x02\x03\x04\x05\x06\x07\x08";
        HttpRequest parsed = http_request_parse(req, strlen(req));
        assert(parsed.method == HTTP_UNKNOWN);
        http_request_cleanup(&parsed);
        printf("✓ Garbage input rejected\n");
    }

    /* Test 8: Request line with no path */
    {
        char req[] = "GET  HTTP/1.0\r\n\r\n";
        HttpRequest parsed = http_request_parse(req, strlen(req));
        /* Parser may accept with empty path or reject — either is safe */
        http_request_cleanup(&parsed);
        printf("✓ No-path request handled without crash\n");
    }

    /* Test 9: a header line with no colon must reject the whole request, not be
     * skipped (RFC 7230 §3.2.4). Regression seed: test/fuzz/crashes/http/01. */
    {
        char req[] = "POST /token HTTP/1.0\r\nNotAHeaderLine\r\n\r\nabc";
        HttpRequest parsed = http_request_parse(req, strlen(req));
        assert(parsed.method == HTTP_UNKNOWN);
        http_request_cleanup(&parsed);
        printf("✓ Colon-less header line rejects the request\n");
    }

    /* Test 10: a request line with no version must be rejected without letting the
     * parse of that line reach into the header block. Regression seed:
     * test/fuzz/crashes/http/02. */
    {
        char req[] = "GET /p\r\nA: HTTP/1.0\r\nB: z\r\n\r\n";
        HttpRequest parsed = http_request_parse(req, strlen(req));
        assert(parsed.method == HTTP_UNKNOWN);
        http_request_cleanup(&parsed);
        printf("✓ Request line cannot scan into the header block\n");
    }

    /* Test 11: the core invariant behind both regressions above — every slot counted
     * in header_count is fully initialized, so get_header() can walk them all. */
    {
        char req[] =
            "GET /health HTTP/1.0\r\n"
            "Host: x\r\n"
            "X-Empty:\r\n"
            "Content-Length: 0\r\n"
            "\r\n";

        HttpRequest parsed = http_request_parse(req, strlen(req));
        assert(parsed.method == HTTP_GET);
        assert(parsed.header_count == 3);
        for (int i = 0; i < parsed.header_count; i++) {
            assert(parsed.headers[i].name != NULL);
            assert(parsed.headers[i].value != NULL);
        }
        assert(strcmp(http_request_get_header(&parsed, "content-length"), "0") == 0);
        assert(http_request_get_header(&parsed, "Nonexistent") == NULL);
        http_request_cleanup(&parsed);
        printf("✓ Every counted header slot is initialized\n");
    }

    /* Test 12: a colon-less line FOLLOWED by a valid header must still be rejected, and
     * the colon-less line must not absorb the next line's colon. Each header line is
     * parsed in isolation, so this rejects directly. */
    {
        char req[] =
            "GET / HTTP/1.0\r\n"
            "NotAHeaderLine\r\n"
            "Host: x\r\n"
            "\r\n";

        HttpRequest parsed = http_request_parse(req, strlen(req));
        assert(parsed.method == HTTP_UNKNOWN);
        http_request_cleanup(&parsed);
        printf("✓ Colon-less line does not absorb a later header\n");
    }
}


/*
 * Feed `raw` to http_find_header_end in `chunk` byte pieces, the way handle_read
 * receives it, and return the total length at which the delimiter was reported.
 * 0 means never found.
 */
static size_t feed_in_chunks(const char *raw, size_t len, size_t chunk) {
    size_t have = 0;
    size_t scanned = 0;

    while (have < len) {
        size_t take = (len - have < chunk) ? len - have : chunk;
        have += take;

        size_t end = http_find_header_end(raw, have, scanned);
        if (end) {
            /* The offset must be the true one, not merely non-zero. */
            assert(end == (size_t)(strstr(raw, "\r\n\r\n") - raw) + 4);
            return have;
        }
        scanned = have;
    }

    return 0;
}

void test_header_end_scan(void) {
    printf("\n=== Test: Resumable header-end scan ===\n");

    const char *raw =
        "POST /token HTTP/1.1\r\n"
        "Host: auth.example.test\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n"
        "Content-Length: 5\r\n"
        "\r\n"
        "grant";
    size_t len = strlen(raw);
    size_t true_end = (size_t)(strstr(raw, "\r\n\r\n") - raw) + 4;

    /* One shot */
    assert(http_find_header_end(raw, len, 0) == true_end);

    /* Not there yet: any prefix that stops inside the header block. */
    assert(http_find_header_end(raw, true_end - 1, 0) == 0);
    assert(http_find_header_end(raw, 4, 0) == 0);
    assert(http_find_header_end(raw, 0, 0) == 0);
    assert(http_find_header_end(raw, 3, 0) == 0);   /* shorter than the delimiter */
    assert(http_find_header_end(NULL, 10, 0) == 0);

    /*
     * The one that matters. Every possible two-chunk split, including the four
     * that cut the delimiter itself. A resume offset that is even one byte too
     * far forward misses those, and the failure is silent: the request never
     * completes and never errors, it just hangs until the idle timeout.
     */
    for (size_t split = 0; split <= len; split++) {
        size_t scanned = 0;
        size_t found = 0;

        if (split > 0) {
            found = http_find_header_end(raw, split, 0);
            scanned = split;
        }
        if (!found) {
            found = http_find_header_end(raw, len, scanned);
        }
        assert(found == true_end);
    }
    printf("✓ all %zu two-chunk splits find the same offset\n", len + 1);

    /* And the pathological delivery: one byte at a time, then a few chunk sizes.
     * feed_in_chunks asserts the OFFSET is exact on every path; what is checked
     * here is when it is noticed, which cannot be later than the chunk that
     * carries the delimiter's last byte. */
    assert(feed_in_chunks(raw, len, 1) == true_end);
    for (size_t chunk = 2; chunk <= 9; chunk++) {
        size_t at = feed_in_chunks(raw, len, chunk);
        assert(at >= true_end && at < true_end + chunk);
    }
    printf("✓ byte-at-a-time reports it at exactly byte %zu, and never late\n", true_end);

    /* An unterminated block is never falsely reported, at any resume point. */
    const char *no_end = "GET / HTTP/1.1\r\nHost: a\r\nX: y\r\n";
    size_t no_end_len = strlen(no_end);
    for (size_t k = 0; k <= no_end_len; k++) {
        assert(http_find_header_end(no_end, no_end_len, k) == 0);
    }
    printf("✓ unterminated block reports 0 from every resume offset\n");

    /* A resume offset at or past the end of the buffer is a caller bug, and must
     * fall back to a full scan rather than skip past the delimiter. `len` is the
     * one that matters: it is what capturing the previous length one line too
     * late would produce. */
    assert(http_find_header_end(raw, len, len) == true_end);
    assert(http_find_header_end(raw, len, len + 1) == true_end);
    assert(http_find_header_end(raw, len, len + 4096) == true_end);
    assert(http_find_header_end(raw, len, (size_t)-1) == true_end);
    printf("✓ a resume offset at or past the end falls back to a full scan\n");

    /* Body bytes that happen to contain the delimiter must not move the answer
       once the real one has been found earlier in the buffer. */
    const char *twice =
        "POST /x HTTP/1.1\r\nA: 1\r\n\r\nbody\r\n\r\nmore";
    size_t twice_len = strlen(twice);
    size_t first = (size_t)(strstr(twice, "\r\n\r\n") - twice) + 4;
    assert(http_find_header_end(twice, twice_len, 0) == first);
    printf("✓ the FIRST delimiter wins when the body contains another\n");
}

/*
 * The socket layer's Content-Length scan runs on its read buffer, which has no
 * terminator, so each case is copied into an exactly-sized heap allocation and
 * scanned up to the header end, as handle_read does. Under ASan (make
 * test-sanitized), reading one byte past the block reads outside the allocation.
 */
static int scan_exact(const char *raw, size_t *out_length) {
    size_t len = strlen(raw);
    char *exact = malloc(len);
    assert(exact);
    memcpy(exact, raw, len);
    size_t header_end = http_find_header_end(exact, len, 0);
    assert(header_end);
    int rc = http_scan_content_length(exact, header_end, out_length);
    free(exact);
    return rc;
}

void test_content_length_scan(void) {
    printf("\n=== Test: Content-Length scan ===\n");

    static const struct {
        const char *raw;
        int rc;
        size_t length;
        const char *what;
    } cases[] = {
        { "POST / HTTP/1.0\r\nContent-Length: 42\r\n\r\n",               0, 42, "a plain value" },
        { "POST / HTTP/1.0\r\ncontent-length:7\r\n\r\n",                 0, 7,  "lower case, no space" },
        { "POST / HTTP/1.0\r\nContent-Length: \t 9 \t\r\n\r\n",          0, 9,  "spaces and tabs around the digits" },
        { "POST / HTTP/1.0\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\n", 0, 3, "two lines that agree" },
        { "POST / HTTP/1.0\r\nHost: x\r\n\r\n",                           1, 0,  "no Content-Length" },
        { "Content-Length: 5 / HTTP/1.0\r\nHost: x\r\n\r\n",             1, 0,  "the request line isn't a header" },
        { "POST / HTTP/1.0\r\nContent-Length:\r\n\r\n",                  -1, 0, "an empty value" },
        { "POST / HTTP/1.0\r\nContent-Length: +5\r\n\r\n",               -1, 0, "a sign" },
        { "POST / HTTP/1.0\r\nContent-Length: -1\r\n\r\n",               -1, 0, "a negative" },
        { "POST / HTTP/1.0\r\nContent-Length: 5x\r\n\r\n",               -1, 0, "trailing junk" },
        { "POST / HTTP/1.0\r\nContent-Length: 5 6\r\n\r\n",              -1, 0, "two numbers" },
        { "POST / HTTP/1.0\r\nContent-Length: 0x10\r\n\r\n",             -1, 0, "hex" },
        { "POST / HTTP/1.0\r\nContent-Length: 99999999999999999999999\r\n\r\n", -1, 0, "a value too big for size_t" },
        { "POST / HTTP/1.0\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\n", -2, 0, "two lines that disagree" },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        size_t length = 0;
        int rc = scan_exact(cases[i].raw, &length);
        assert(rc == cases[i].rc);
        if (rc == 0) assert(length == cases[i].length);
        printf("✓ %s: %d\n", cases[i].what, rc);
    }

    /* test/fuzz/crashes/http/03: a blank value mustn't send strtol over the CRLFCRLF
     * into the body, or past the end of the read buffer when the body's digits run
     * that far. The body here is all digits to the last byte. */
    {
        const char *head = "POST /login HTTP/1.0\r\nHost: x\r\nContent-Length: \r\n\r\n";
        size_t head_len = strlen(head);
        size_t len = head_len + 4000;
        char *exact = malloc(len);
        assert(exact);
        memcpy(exact, head, head_len);
        memset(exact + head_len, '7', len - head_len);

        size_t header_end = http_find_header_end(exact, len, 0);
        assert(header_end == head_len);
        size_t length = 0;
        assert(http_scan_content_length(exact, header_end, &length) == -1);
        free(exact);
        printf("✓ a blank value followed by a body of digits is invalid, read within the headers\n");
    }

    /* The parser applies the same rule, so the two layers can't disagree about
     * where the body ends */
    {
        char bad[] = "POST /api HTTP/1.0\r\nContent-Length: 5x\r\n\r\nhello";
        HttpRequest parsed = http_request_parse(bad, strlen(bad));
        assert(parsed.method == HTTP_UNKNOWN);
        http_request_cleanup(&parsed);

        char good[] = "POST /api HTTP/1.0\r\nContent-Length:  5 \r\n\r\nhello!";
        parsed = http_request_parse(good, strlen(good));
        assert(parsed.method == HTTP_POST);
        assert(parsed.body_length == 5 && strcmp(parsed.body, "hello") == 0);
        http_request_cleanup(&parsed);
        printf("✓ the parser refuses what the scan refuses, and reads the same length\n");
    }

    /* A NUL in the header block: the parser would stop at it, short of the
     * Content-Length (and any Origin or forwarding header) after it, so both
     * layers refuse it. A NUL in the body is the body's business. */
    {
        static const char raw[] = "POST /api HTTP/1.0\r\nFoo: a\0\r\nContent-Length: 5\r\n\r\nhello";
        size_t len = sizeof(raw) - 1;
        char *exact = malloc(len);
        assert(exact);
        memcpy(exact, raw, len);
        size_t header_end = http_find_header_end(exact, len, 0);
        assert(header_end == len - 5);
        size_t length = 0;
        assert(http_scan_content_length(exact, header_end, &length) == -3);
        free(exact);

        char copy[sizeof(raw)];
        memcpy(copy, raw, sizeof(raw));
        HttpRequest parsed = http_request_parse(copy, len);
        assert(parsed.method == HTTP_UNKNOWN);
        http_request_cleanup(&parsed);

        static const char in_body[] = "POST /api HTTP/1.0\r\nContent-Length: 3\r\n\r\na\0b";
        char body_copy[sizeof(in_body)];
        memcpy(body_copy, in_body, sizeof(in_body));
        header_end = http_find_header_end(body_copy, sizeof(in_body) - 1, 0);
        assert(http_scan_content_length(body_copy, header_end, &length) == 0 && length == 3);
        parsed = http_request_parse(body_copy, sizeof(in_body) - 1);
        assert(parsed.method == HTTP_POST && parsed.body_length == 3);
        http_request_cleanup(&parsed);
        printf("✓ a NUL in the header block is refused by the scan and the parser; in the body, not\n");
    }

    /* A CR or LF outside a CRLF: a line starting with a bare CR ended the parser's
     * walk short of a Content-Length the scan still framed the request with, so
     * both refuse such bytes. A line starting with a space or tab (obs-fold), colon
     * or not, and a name with a space, a tab or another control character in it:
     * the parser refuses them; the scan, framing by Content-Length alone, reads
     * nothing in them. */
    {
        static const struct { const char *raw; int scan; const char *what; } cases[] = {
            { "POST /api HTTP/1.0\r\n\rX: y\r\nContent-Length: 1\r\n\r\n{\"a\":1}", -4,
              "a line starting with a bare CR, before the Content-Length" },
            { "POST /api HTTP/1.0\r\nX: a\rb\r\nContent-Length: 1\r\n\r\n{", -4,
              "a bare CR in a value" },
            { "GET /health HTTP/1.0\r\nUser-Agent: a\nb\r\n\r\n", -4, "a bare LF in a value" },
            { "GET /health HTTP/1.0\r\nX-A: 1\r\n X-B: 2\r\n\r\n", 1, "a folded line with a colon" },
            { "GET /health HTTP/1.0\r\nX-A: 1\r\n Transfer-Encoding: chunked\r\n\r\n", 1,
              "a folded Transfer-Encoding" },
            { "GET /health HTTP/1.0\r\nX-A: 1\r\n\tfolded\r\n\r\n", 1, "a line folded with a tab" },
            { "POST /api HTTP/1.0\r\nContent-Length : 1\r\n\r\n{", 1,
              "a space before a Content-Length's colon" },
            { "GET /health HTTP/1.0\r\nX-A\t: 1\r\n\r\n", 1, "a tab before a colon" },
            { "GET /health HTTP/1.0\r\nX\001A: 1\r\n\r\n", 1, "a control character in a name" },
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            size_t len = strlen(cases[i].raw);
            char *exact = malloc(len);
            assert(exact);
            memcpy(exact, cases[i].raw, len);
            size_t header_end = http_find_header_end(exact, len, 0);
            size_t length = 0;
            assert(header_end > 0);
            assert(http_scan_content_length(exact, header_end, &length) == cases[i].scan);
            free(exact);

            char copy[128];
            assert(len < sizeof(copy));
            memcpy(copy, cases[i].raw, len + 1);
            HttpRequest parsed = http_request_parse(copy, len);
            assert(parsed.method == HTTP_UNKNOWN);
            http_request_cleanup(&parsed);
            printf("✓ %s: refused by %s\n", cases[i].what,
                   cases[i].scan < 0 ? "the scan and the parser" : "the parser");
        }
    }
}

void test_cross_origin(void) {
    printf("\n=== Test: Cross-origin detection ===\n");

    static const struct {
        const char *headers;
        int cross;
        const char *what;
    } cases[] = {
        { "Sec-Fetch-Site: same-origin\r\n", 0, "Sec-Fetch-Site: same-origin" },
        { "Sec-Fetch-Site: none\r\n",        0, "Sec-Fetch-Site: none (the user's own navigation)" },
        { "Sec-Fetch-Site: cross-site\r\n",  1, "Sec-Fetch-Site: cross-site" },
        { "Sec-Fetch-Site: same-site\r\n",   1, "Sec-Fetch-Site: same-site (a sibling subdomain)" },
        { "sec-fetch-site: cross-site\r\n",  1, "header name in lower case" },
        { "Sec-Fetch-Site: same-origin\r\nOrigin: https://evil.example\r\n", 0,
          "Sec-Fetch-Site decides over Origin" },
        { "Sec-Fetch-Site: cross-site\r\nOrigin: https://auth.example.test\r\n", 1,
          "Sec-Fetch-Site decides over a matching Origin" },
        { "Origin: https://auth.example.test\r\n",                 0, "Origin matching Host" },
        { "Origin: https://AUTH.Example.test\r\n",                 0, "Origin matching Host in another case" },
        { "Origin: https://evil.example\r\n",                      1, "Origin of another site" },
        { "Origin: https://auth.example.test.evil.example\r\n",    1, "Origin extending Host" },
        { "Origin: https://auth.example.tes\r\n",                  1, "Origin a prefix of Host" },
        { "Origin: https://auth.example.test:8443\r\n",            1, "Origin on another port" },
        { "Origin: null\r\n",                                      1, "opaque Origin" },
        { "",                                                      0, "neither header (not a browser)" },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char raw[512];
        snprintf(raw, sizeof(raw),
                 "POST /passwordless-login HTTP/1.1\r\n"
                 "Host: auth.example.test\r\n"
                 "%s"
                 "Content-Length: 0\r\n"
                 "\r\n", cases[i].headers);

        HttpRequest req = http_request_parse(raw, strlen(raw));
        assert(req.method == HTTP_POST);
        assert(http_request_is_cross_origin(&req) == cases[i].cross);
        http_request_cleanup(&req);
        printf("✓ %s: %s\n", cases[i].what, cases[i].cross ? "cross-origin" : "passes");
    }

    /* An Origin with no Host to hold it against */
    char no_host[] =
        "POST /passwordless-login HTTP/1.0\r\n"
        "Origin: https://auth.example.test\r\n"
        "Content-Length: 0\r\n"
        "\r\n";
    HttpRequest req = http_request_parse(no_host, strlen(no_host));
    assert(req.method == HTTP_POST);
    assert(http_request_is_cross_origin(&req) == 1);
    http_request_cleanup(&req);
    printf("✓ Origin with no Host: cross-origin\n");
}

/* The client address, from the request with these extra header lines */
static int client_ip_is(const char *headers, const char *expected) {
    char raw[512];
    snprintf(raw, sizeof(raw), "GET /x HTTP/1.0\r\n%s\r\n", headers);
    HttpRequest req = http_request_parse(raw, strlen(raw));
    assert(req.method == HTTP_GET);
    const char *ip = http_request_get_client_ip(&req);
    int same = expected ? (ip && strcmp(ip, expected) == 0) : ip == NULL;
    http_request_cleanup(&req);
    return same;
}

void test_client_ip(void) {
    printf("\n=== Test: Client address header ===\n");

    const char *both = "X-Real-IP: 1.1.1.1\r\nX-Forwarded-For: 2.2.2.2, 3.3.3.3\r\n";

    /* Default: X-Real-IP only, never the client-written first X-Forwarded-For entry */
    assert(http_set_client_ip_header(NULL) == 0);
    assert(client_ip_is(both, "1.1.1.1"));
    assert(client_ip_is("X-Forwarded-For: 2.2.2.2, 3.3.3.3\r\n", NULL));
    printf("✓ x-real-ip: X-Real-IP, and no falling back to X-Forwarded-For\n");

    /* x-forwarded-for: the last entry, the one the nearest proxy appended,
       whatever X-Real-IP says, from the last of several header lines, trimmed */
    assert(http_set_client_ip_header("X-Forwarded-For") == 0);
    assert(client_ip_is(both, "3.3.3.3"));
    assert(client_ip_is("X-Forwarded-For: 9.9.9.9\r\nX-Forwarded-For: 4.4.4.4,5.5.5.5 \r\n",
                        "5.5.5.5"));
    assert(client_ip_is("X-Forwarded-For: 2001:db8::7\r\n", "2001:db8::7"));
    assert(client_ip_is("X-Real-IP: 1.1.1.1\r\n", NULL));
    assert(client_ip_is("X-Forwarded-For: 2.2.2.2, \r\n", NULL));
    printf("✓ x-forwarded-for: the last entry of the last line, X-Real-IP ignored\n");

    assert(http_set_client_ip_header("none") == 0);
    assert(client_ip_is(both, NULL));
    printf("✓ none: no address\n");

    assert(http_set_client_ip_header("x-forwarded_for") == -1);
    assert(client_ip_is(both, NULL));  /* still none: a refused name changes nothing */
    assert(http_set_client_ip_header(NULL) == 0);
    printf("✓ an unknown name is refused and changes nothing\n");

    /* Only an address is one: anything else in the header is no address, so
       nothing a client wrote there gets stored */
    assert(client_ip_is("X-Real-IP: ::1\r\n", "::1"));
    assert(client_ip_is("X-Real-IP: not-an-address\r\n", NULL));
    assert(client_ip_is("X-Real-IP: 1.1.1.1\xff\r\n", NULL));
    assert(http_set_client_ip_header("x-forwarded-for") == 0);
    assert(client_ip_is("X-Forwarded-For: 2.2.2.2, evil\r\n", NULL));
    assert(http_set_client_ip_header(NULL) == 0);
    printf("✓ a header value that isn't an address gives none\n");
}

/* The stored User-Agent of a request with this one; NULL value for none */
static int user_agent_is(const char *value, const char *expected) {
    char raw[1200];
    if (value) {
        snprintf(raw, sizeof(raw), "GET /x HTTP/1.0\r\nUser-Agent: %s\r\n\r\n", value);
    } else {
        snprintf(raw, sizeof(raw), "GET /x HTTP/1.0\r\n\r\n");
    }
    HttpRequest req = http_request_parse(raw, strlen(raw));
    assert(req.method == HTTP_GET);
    const char *ua = http_request_get_user_agent(&req);
    int same = expected ? (ua && strcmp(ua, expected) == 0) : ua == NULL;
    http_request_cleanup(&req);
    return same;
}

void test_user_agent(void) {
    printf("\n=== Test: User-Agent, as stored ===\n");

    assert(user_agent_is("Mozilla/5.0", "Mozilla/5.0"));
    assert(user_agent_is("Mozilla/5.0 \xff", "Mozilla/5.0 ?"));
    assert(user_agent_is(NULL, NULL));

    char long_ua[700], expected[600];
    memset(long_ua, 'a', 600);
    long_ua[600] = '\0';
    memset(expected, 'a', 512);
    expected[512] = '\0';
    assert(user_agent_is(long_ua, expected));
    memset(long_ua, 'a', 511);
    memcpy(long_ua + 511, "\xc3\xa9", 3);
    expected[511] = '\0';
    assert(user_agent_is(long_ua, expected));
    printf("✓ well-formed UTF-8, at most 512 bytes, never a character split\n");
}

int main(void) {
    log_init(LOG_INFO);
    log_info("HTTP Parser Test Suite");

    test_request_parsing();
    test_response_building();
    test_real_world_request();
    test_malformed_requests();
    test_header_end_scan();
    test_content_length_scan();
    test_cross_origin();
    test_client_ip();
    test_user_agent();

    printf("\n=== All Tests Passed! ===\n\n");

    return 0;
}
