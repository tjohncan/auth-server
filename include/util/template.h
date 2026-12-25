#ifndef UTIL_TEMPLATE_H
#define UTIL_TEMPLATE_H

/* The most placeholders a page fills: the consent page (authorize-consent.html) has seven */
#define MAX_TEMPLATE_SUBS 8

/*
 * In-memory template engine
 *
 * Loads template files from ./templates/ at startup.
 * Renders with {{PLACEHOLDER}} substitution at request time.
 * Returns heap-allocated strings — caller frees.
 */

/*
 * Load all template files from directory into memory.
 * Called once at startup before forking workers.
 *
 * Returns: 0 on success, -1 if the directory can't be read
 */
int template_init(const char *templates_dir);

/*
 * Pass every template loaded through rewrite once, at startup: what it returns, heap
 * allocated, takes the template's place.
 *
 * Returns: 0 on success, -1 if rewrite returned NULL
 */
int template_rewrite(char *(*rewrite)(const char *content));

/*
 * Whether a template was loaded, by its name under the directory
 * (e.g. "pages/verify-email.html"). For use after template_init.
 *
 * Returns: 1 if it was, 0 if not
 */
int template_exists(const char *name);

/*
 * Render a template with placeholder substitutions.
 *
 * Substitutions are key-value pairs terminated by NULL sentinel.
 * Placeholders in template files use {{KEY}} syntax.
 *
 * WARNING: Values are inserted verbatim (no escaping).
 * Callers MUST html-escape any user-influenced values before passing them
 * (e.g., via str_html_escape) to prevent XSS in rendered HTML.
 *
 * Returns: heap-allocated string (caller frees), NULL on error.
 *
 * Example:
 *   char *html = template_render("pages/verify-email.html",
 *                                "EMAIL", escaped_email,
 *                                "TOKEN", token,
 *                                NULL);
 *   // use html...
 *   free(html);
 */
char *template_render(const char *name, ...);

/*
 * Render a template with key-value arrays.
 *
 * Returns: heap-allocated string (caller frees), NULL on error.
 */
char *template_render_pairs(const char *name,
                             const char **keys, const char **vals, int count);

/*
 * Free all cached template buffers.
 */
void template_cleanup(void);

#endif /* UTIL_TEMPLATE_H */
