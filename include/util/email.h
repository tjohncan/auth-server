#ifndef EMAIL_H
#define EMAIL_H

#include "util/config.h"

/*
 * Email Delivery (Command-Based)
 *
 * Sends email by forking/exec-ing a configured external command.
 * The command receives a JSON payload on stdin and signals success
 * via exit code 0.
 *
 * The auth server is completely ignorant of email providers.
 * The command is a deployment artifact.
 */

/* Whether there's a command to send email with. Without one this build sends none. */
int email_configured(const config_t *config);

/*
 * Send an email via the configured email command.
 *
 * Forks a child process, which pipes JSON to the command's stdin, waits for it and logs
 * how it ended. The caller isn't kept waiting, so it doesn't hear that.
 *
 * Returns: 0 once the command is on its way, -1 if it can't be (no command configured, a
 *          message that can't be built, fork failed)
 */
int email_send(const config_t *config,
               const char *to,
               const char *subject,
               const char *body_text,
               const char *body_html);

#endif /* EMAIL_H */
