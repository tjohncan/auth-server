#include "handlers.h"
#include "crypto/sha256.h"
#include "util/log.h"
#include "util/str.h"
#include "server/router.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>  /* strncasecmp */
#include <sys/stat.h>
#include <dirent.h>
#include <stdint.h>

/* --------------------------------------------------------------------
 * In-memory static file cache
 *
 * All files under ./static/ are read into memory at startup.
 * Template replacements (login placeholder, mothership link) and the
 * versions in the pages' links (below) are applied once at load time.
 * Requests are served directly from the cached buffers — no per-request
 * file I/O.
 *
 * A page links to its scripts, stylesheets and icons with a hash of
 * their content, /js/login.js?v=0a1b2c3d4e5f, and a file asked for by
 * the version it has may be kept for good. So a browser fetches each
 * version once, and after an upgrade a page runs with the files released
 * with it. By their bare paths, each file's hour in the cache would end
 * at a time of its own, and one release's login.js would meet another's
 * totp.js.
 * -------------------------------------------------------------------- */

#define VERSION_LENGTH 12  /* hex digits of the content's SHA-256 */

typedef struct {
    char    path[256];      /* URL path, e.g. "/login.html" */
    char   *content;        /* heap-allocated file content   */
    size_t  length;         /* content length in bytes       */
    const char *mime_type;  /* static string, never freed    */
    char    version[VERSION_LENGTH + 1];  /* "" for a page   */
    int     hash_next;      /* chaining index, -1 = end      */
} StaticFile;

#define MAX_STATIC_FILES 128
#define STATIC_HASH_SIZE 64

static StaticFile static_files[MAX_STATIC_FILES];
static int static_file_count = 0;
static int static_hash_buckets[STATIC_HASH_SIZE];

/* -------------------------------------------------------------------- */

static const char *get_mime_type(const char *path) {
    const char *ext = strrchr(path, '.');
    if (!ext) return "application/octet-stream";

    ext++; /* Skip the dot */

    /* Text formats */
    if (strcmp(ext, "html") == 0 || strcmp(ext, "htm") == 0) return "text/html; charset=utf-8";
    if (strcmp(ext, "css") == 0) return "text/css; charset=utf-8";
    if (strcmp(ext, "js") == 0) return "application/javascript; charset=utf-8";
    if (strcmp(ext, "json") == 0) return "application/json; charset=utf-8";
    if (strcmp(ext, "txt") == 0) return "text/plain; charset=utf-8";
    if (strcmp(ext, "xml") == 0) return "application/xml; charset=utf-8";
    if (strcmp(ext, "webmanifest") == 0) return "application/manifest+json";

    /* Images */
    if (strcmp(ext, "png") == 0) return "image/png";
    if (strcmp(ext, "jpg") == 0 || strcmp(ext, "jpeg") == 0) return "image/jpeg";
    if (strcmp(ext, "gif") == 0) return "image/gif";
    if (strcmp(ext, "svg") == 0) return "image/svg+xml";
    if (strcmp(ext, "ico") == 0) return "image/x-icon";
    if (strcmp(ext, "webp") == 0) return "image/webp";

    /* Fonts */
    if (strcmp(ext, "woff") == 0) return "font/woff";
    if (strcmp(ext, "woff2") == 0) return "font/woff2";
    if (strcmp(ext, "ttf") == 0) return "font/ttf";
    if (strcmp(ext, "otf") == 0) return "font/otf";

    return "application/octet-stream";
}

/* -------------------------------------------------------------------- */

static uint32_t static_hash_path(const char *path) {
    uint32_t h = 2166136261u;
    while (*path) {
        h ^= (uint8_t)*path++;
        h *= 16777619;
    }
    return h % STATIC_HASH_SIZE;
}

static StaticFile *find_static_file(const char *path) {
    int idx = static_hash_buckets[static_hash_path(path)];
    while (idx >= 0) {
        if (strcmp(static_files[idx].path, path) == 0)
            return &static_files[idx];
        idx = static_files[idx].hash_next;
    }
    return NULL;
}

/*
 * Replace first occurrence of `needle` in a cached file's content.
 * Reallocates the buffer to fit the replacement.
 */
static void template_replace(StaticFile *sf,
                             const char *needle,
                             const char *replacement) {
    char *pos = strstr(sf->content, needle);
    if (!pos) return;

    size_t needle_len = strlen(needle);
    size_t replace_len = strlen(replacement);
    size_t new_len = sf->length - needle_len + replace_len;

    char *buf = malloc(new_len + 1);
    if (!buf) {
        log_error("Failed to allocate for template replacement");
        return;
    }

    size_t prefix = (size_t)(pos - sf->content);
    memcpy(buf, sf->content, prefix);
    memcpy(buf + prefix, replacement, replace_len);
    memcpy(buf + prefix + replace_len, pos + needle_len,
           sf->length - prefix - needle_len);
    buf[new_len] = '\0';

    free(sf->content);
    sf->content = buf;
    sf->length = new_len;
}

#ifndef EMAIL_SUPPORT
/*
 * Remove everything between `start` and `end` markers (inclusive).
 */
static void template_remove_section(StaticFile *sf,
                                     const char *start,
                                     const char *end) {
    char *s = strstr(sf->content, start);
    if (!s) return;
    char *e = strstr(s, end);
    if (!e) return;
    e += strlen(end);

    size_t cut = (size_t)(e - s);
    size_t new_len = sf->length - cut;

    char *buf = malloc(new_len + 1);
    if (!buf) {
        log_error("Failed to allocate for template section removal");
        return;
    }

    size_t prefix = (size_t)(s - sf->content);
    memcpy(buf, sf->content, prefix);
    memcpy(buf + prefix, e, sf->length - prefix - cut);
    buf[new_len] = '\0';

    free(sf->content);
    sf->content = buf;
    sf->length = new_len;
}
#endif

/* -------------------------------------------------------------------- */

static int is_page(const StaticFile *sf) {
    return strncmp(sf->mime_type, "text/html", 9) == 0;
}

/* What may keep a file, and for how long. A page names its files' versions, so a browser
 * asks for it each time. A file asked for by its version never changes there; by another
 * version than it has (from a page a server of another release made), it's kept by no one,
 * or it would be taken for that version from then on. By its bare path, as other sites load
 * the client library, an hour. */
static const char *cache_control(const StaticFile *sf, const char *query) {
    if (is_page(sf)) return "no-cache";
    if (query && strncmp(query, "v=", 2) == 0) {
        return sf->version[0] && strcmp(query + 2, sf->version) == 0
            ? "public, max-age=31536000, immutable" : "no-store";
    }
    return "public, max-age=3600";
}

/*
 * GET /static/...
 *
 * Serves files from the in-memory cache.
 */
HttpResponse *static_file_handler(const HttpRequest *req) {

    const char *request_path = req->path;
    if (!request_path) {
        log_error("static_file_handler: NULL request path");
        return response_json_error(400, "Bad Request");
    }

    /* Security: block directory traversal */
    if (strstr(request_path, "..") != NULL) {
        log_warn("static_file_handler: Directory traversal attempt blocked: %s", request_path);
        return response_json_error(403, "Forbidden");
    }

    StaticFile *sf = find_static_file(request_path);
    if (!sf) {
        log_debug("static_file_handler: Not cached: %s", request_path);
        return response_json_error(404, "Not Found");
    }

    HttpResponse *resp = http_response_new(200);
    if (!resp) {
        log_error("static_file_handler: Failed to create response");
        return response_json_error(500, "Internal Server Error");
    }

    http_response_set_header(resp, "Content-Type", sf->mime_type);
    http_response_set_body(resp, sf->content, sf->length);
    http_response_set_header(resp, "Cache-Control", cache_control(sf, req->query_string));

    return resp;
}

/*
 * Handler for extensionless HTML file aliases (e.g., /login -> /login.html)
 */
HttpResponse *static_html_alias_handler(const HttpRequest *req) {
    char path_with_html[512];
    snprintf(path_with_html, sizeof(path_with_html), "%s.html", req->path);

    HttpRequest modified_req = *req;  /* shallow copy — downstream usage is read-only */
    modified_req.path = path_with_html;

    return static_file_handler(&modified_req);
}

/*
 * GET /
 *
 * Serves index.html as the root page.
 */
HttpResponse *index_handler(const HttpRequest *req) {
    HttpRequest index_req = *req;
    index_req.path = "/index.html";

    return static_file_handler(&index_req);
}

/* -------------------------------------------------------------------- */

/*
 * Read a single file into the static file cache.
 * Returns 0 on success, -1 on failure.
 */
static int cache_file(const char *fs_path, const char *url_path) {
    if (static_file_count >= MAX_STATIC_FILES) {
        log_error("Static file cache full (%d files)", MAX_STATIC_FILES);
        return -1;
    }

    struct stat st;
    if (stat(fs_path, &st) != 0 || !S_ISREG(st.st_mode))
        return -1;

    FILE *file = fopen(fs_path, "rb");
    if (!file) {
        log_error("Failed to open static file: %s", fs_path);
        return -1;
    }

    char *content = malloc(st.st_size + 1);
    if (!content) {
        log_error("Failed to allocate memory for static file: %s", fs_path);
        fclose(file);
        return -1;
    }

    size_t bytes_read = fread(content, 1, st.st_size, file);
    fclose(file);

    if (bytes_read != (size_t)st.st_size) {
        log_error("Failed to read static file: %s", fs_path);
        free(content);
        return -1;
    }
    content[bytes_read] = '\0';

    int idx = static_file_count++;
    StaticFile *sf = &static_files[idx];
    str_copy(sf->path, sizeof(sf->path), url_path);
    sf->content = content;
    sf->length = bytes_read;
    sf->mime_type = get_mime_type(fs_path);
    sf->version[0] = '\0';

    uint32_t bucket = static_hash_path(url_path);
    sf->hash_next = static_hash_buckets[bucket];
    static_hash_buckets[bucket] = idx;

    return 0;
}

/*
 * Recursively scan directory, cache files, and register routes.
 * Returns number of routes registered.
 */
static int scan_and_register(Router *router, const char *dir_path, const char *url_prefix) {
    DIR *dir = opendir(dir_path);
    if (!dir) {
        log_debug("Could not open directory: %s", dir_path);
        return 0;
    }

    int count = 0;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
            continue;

        char fs_path[512];
        snprintf(fs_path, sizeof(fs_path), "%s/%s", dir_path, entry->d_name);

        char url_path[512];
        snprintf(url_path, sizeof(url_path), "%s/%s", url_prefix, entry->d_name);

        struct stat st;
        if (stat(fs_path, &st) != 0)
            continue;

        if (S_ISDIR(st.st_mode)) {
            count += scan_and_register(router, fs_path, url_path);
        } else if (S_ISREG(st.st_mode)) {
            /* Skip documentation files (kept in static/ for repo browsing, not served) */
            const char *ext = strrchr(entry->d_name, '.');
            if (ext && strcmp(ext, ".md") == 0)
                continue;

            if (cache_file(fs_path, url_path) != 0)
                continue;

            router_add(router, HTTP_GET, url_path, static_file_handler);
            log_debug("Registered static file: %s (%zu bytes)", url_path,
                      static_files[static_file_count - 1].length);
            count++;

            /* For .html files, also register extensionless alias */
            size_t url_len = strlen(url_path);
            if (url_len > 5 && strcmp(url_path + url_len - 5, ".html") == 0) {
                char alias[512];
                size_t alias_len = url_len - 5;
                memcpy(alias, url_path, alias_len);
                alias[alias_len] = '\0';
                router_add(router, HTTP_GET, alias, static_html_alias_handler);
                log_debug("Registered static file alias: %s", alias);
                count++;
            }
        }
    }

    closedir(dir);
    return count;
}

/* -------------------------------------------------------------------- */

/*
 * Apply template replacements to cached files.
 *
 * Login placeholder: controlled by build flag (compile-time).
 * Mothership link:   controlled by config (runtime).
 */
static void apply_templates(const config_t *config) {
    /* Login placeholder — replace "Email or Username" with the
       appropriate text based on build configuration */
#ifndef EMAIL_SUPPORT
    StaticFile *login = find_static_file("/login.html");
    if (login) {
        template_replace(login, "placeholder=\"Email or Username\"",
                                 "placeholder=\"Username\"");
        template_remove_section(login,
            "<!-- PASSWORD_RESET_LINK_START -->",
            "<!-- PASSWORD_RESET_LINK_END -->");
        template_remove_section(login,
            "<!-- PASSWORDLESS_LOGIN_LINK_START -->",
            "<!-- PASSWORDLESS_LOGIN_LINK_END -->");
    }

    StaticFile *admin = find_static_file("/admin.html");
    if (admin) {
        template_remove_section(admin,
            "<!-- EMAIL_SECTION_START -->",
            "<!-- EMAIL_SECTION_END -->");
        template_remove_section(admin,
            "/* EMAIL_LOAD_START */",
            "/* EMAIL_LOAD_END */");
    }
#endif

    /* Mothership link — only when configured */
    if (config->mothership_url && config->mothership_url[0] != '\0') {
        StaticFile *index = find_static_file("/index.html");
        if (index) {
            /* Strip scheme for display text */
            const char *display = config->mothership_url;
            if (strncasecmp(display, "https://", 8) == 0) display += 8;
            else if (strncasecmp(display, "http://", 7) == 0) display += 7;

            /* Strip trailing slash */
            char display_clean[256];
            str_copy(display_clean, sizeof(display_clean), display);
            size_t display_len = strlen(display_clean);
            if (display_len > 0 && display_clean[display_len - 1] == '/')
                display_clean[display_len - 1] = '\0';

            /* HTML-escape both the href and display text */
            char escaped_url[512];
            char escaped_display[512];
            str_html_escape(escaped_url, sizeof(escaped_url), config->mothership_url);
            str_html_escape(escaped_display, sizeof(escaped_display), display_clean);

            /* Build footer HTML */
            char mothership_html[1280];
            snprintf(mothership_html, sizeof(mothership_html),
                "<div class=\"mothership\">"
                "<a href=\"%s\">&#8627; %s</a></div>",
                escaped_url, escaped_display);

            template_replace(index, "<!-- MOTHERSHIP -->", mothership_html);
        }
    } else {
        /* No mothership configured — remove the comment */
        StaticFile *index = find_static_file("/index.html");
        if (index)
            template_replace(index, "<!-- MOTHERSHIP -->", "");
    }
}

/* Declared in handlers.h */
char *static_version_links(const char *html) {
    static const char attribute[] = "=\"/";  /* an href or src to this server */

    size_t links = 0;
    for (const char *p = html; (p = strstr(p, attribute)) != NULL; p++) links++;
    char *out = malloc(strlen(html) + links * (strlen("?v=") + VERSION_LENGTH) + 1);
    if (!out) {
        log_error("Failed to allocate a page's versioned links");
        return NULL;
    }

    char *w = out;
    const char *link;
    while ((link = strstr(html, attribute)) != NULL) {
        const char *path = link + 2;
        size_t len = strcspn(path, "\"");
        memcpy(w, html, (size_t)(path + len - html));
        w += path + len - html;
        html = path + len;

        char name[256];
        if (len >= sizeof(name)) continue;
        memcpy(name, path, len);
        name[len] = '\0';
        const StaticFile *sf = find_static_file(name);
        if (sf && sf->version[0]) w += sprintf(w, "?v=%s", sf->version);
    }
    strcpy(w, html);
    return out;
}

/* Each file's version, then the links to them in the pages: 0, or -1 (logged) */
static int version_files(void) {
    for (int i = 0; i < static_file_count; i++) {
        StaticFile *sf = &static_files[i];
        if (is_page(sf)) continue;
        char hash[SHA256_HEX_LENGTH];
        if (crypto_sha256_hex(sf->content, sf->length, hash, sizeof(hash)) != 0) {
            log_error("Failed to hash %s", sf->path);
            return -1;
        }
        memcpy(sf->version, hash, VERSION_LENGTH);
        sf->version[VERSION_LENGTH] = '\0';
    }
    for (int i = 0; i < static_file_count; i++) {
        StaticFile *sf = &static_files[i];
        if (!is_page(sf)) continue;
        char *versioned = static_version_links(sf->content);
        if (!versioned) return -1;
        free(sf->content);
        sf->content = versioned;
        sf->length = strlen(versioned);
    }
    return 0;
}

/* -------------------------------------------------------------------- */

/*
 * Register all static files from ./static/ directory.
 *
 * Reads every file into memory, applies template replacements,
 * and registers routes.  Files are served from memory thereafter.
 */
int register_static_files(Router *router, const config_t *config) {
    if (!router) {
        log_error("Invalid router in register_static_files");
        return -1;
    }

    memset(static_hash_buckets, -1, sizeof(static_hash_buckets));

    log_info("Scanning ./static/ for files to register...");
    int count = scan_and_register(router, "./static", "");

    /* Apply template replacements after all files are cached, then the versions of what
       they became */
    apply_templates(config);
    if (version_files() != 0) return -1;

    size_t total_bytes = 0;
    for (int i = 0; i < static_file_count; i++)
        total_bytes += static_files[i].length;

    log_info("Registered %d static file%s (%zu bytes cached)",
             count, count == 1 ? "" : "s", total_bytes);
    return 0;
}

/*
 * Free all cached static file buffers.
 */
void static_files_cleanup(void) {
    for (int i = 0; i < static_file_count; i++)
        free(static_files[i].content);
    static_file_count = 0;
    memset(static_hash_buckets, -1, sizeof(static_hash_buckets));
}
