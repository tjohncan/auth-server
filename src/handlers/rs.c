#include "handlers/rs.h"
#include "db/db_sql.h"
#include "util/log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>

void rs_user_info_free(rs_user_info_t *info) {
    if (!info) return;
    if (info->emails) {
        free(info->emails);
        info->emails = NULL;
    }
    OPENSSL_cleanse(info->invitation_token, sizeof(info->invitation_token));
}

/* Populate rs_user_info_t from user_identity_t + fetch emails */
static int populate_user_info(db_handle_t *db, const user_identity_t *match,
                               rs_user_info_t *out) {
    memcpy(out->user_id, match->user_id, 16);
    snprintf(out->username, sizeof(out->username), "%s", match->username);
    out->is_active = match->is_active;

    if (user_get_emails(db, match->user_account_pin, 100, 0,
                         &out->emails, &out->email_count, NULL) != 0) {
        log_error("Failed to get emails for user");
        return -1;
    }

    return 0;
}

int rs_handler_provision_user(db_handle_t *db, long long rs_pin,
                               const char *username, const char *email,
                               int invitation_ttl, const char *source_ip,
                               int by_email, int creatable, rs_user_info_t *out_info) {
    if (!db || (!username && !email) || !out_info) {
        log_error("Invalid arguments to rs_handler_provision_user");
        return -1;
    }

    int allowed = resource_server_provisioning_allowed(db, rs_pin);
    if (allowed != 1) {
        if (allowed == 0) log_info("User provisioning not enabled for resource server");
        return (allowed == 0) ? 1 : -1;
    }

    memset(out_info, 0, sizeof(*out_info));

    /* Find existing user by identity */
    user_identity_t match;
    int rc = user_find_by_identity(db, username, email, &match);
    if (rc == -1) return -1;
    if (rc == 2) return 2;  /* ambiguous */

    /* A server that can't email makes no account from an address alone, and
     * finds no pending one by it. Such an account has nothing to sign in with
     * until its invitation is accepted, and once the link expires nothing
     * re-issues it (see below), so it would be stranded. By an address a
     * verified account holds, it's still found. */
    if (!username && !by_email && rc != 0) return 4;

    /* An account provisioned for this address that hasn't accepted its
     * invitation holds the address unverified, which the match above doesn't
     * look at. By email alone, that account is the person; with a username,
     * it's them if the username found it too. Either way it's found, rather
     * than a second account made for the same address.
     *
     * It's invited again only when the invitation goes to the mailbox. One
     * handed back goes to whichever resource server asked, and nothing says
     * that's the one that provisioned the account: any other could name the
     * address, take the link, and so take over an account another tenant made
     * and linked to its clients. */
    long long pending_email_pin = 0;
    int invite_again = 0;
    if (email) {
        user_identity_t pending;
        int pending_rc = user_find_pending_by_email(db, email, &pending, &pending_email_pin);
        if (pending_rc == -1) return -1;
        if (pending_rc == 0 && rc == 1 && !username) {
            match = pending;
            rc = 0;
            invite_again = by_email;
        } else if (pending_rc == 0 && rc == 0 &&
                   pending.user_account_pin == match.user_account_pin) {
            invite_again = by_email;
        }
    }

    if (rc == 0) {
        /* User found — return info, and a fresh invitation if still pending */
        out_info->was_created = 0;
        if (populate_user_info(db, &match, out_info) != 0) return -1;

        /* Not for a deactivated account: nothing a resource server does brings
           one back. A 1 is the hourly limit, and means no invitation this time. */
        if (invite_again && match.is_active &&
            user_create_invitation_token(db, match.user_account_pin, pending_email_pin,
                                         invitation_ttl, source_ip, out_info->invitation_token,
                                         out_info->invitation_email) == -1) {
            return -1;
        }
        return 0;
    }

    /* User not found — create without password, from values that pass the
       patterns for new ones */
    if (!creatable) return 5;

    /* Nor for an address mailed five invitations in the hour, whichever accounts they
       were for: each new username with it would be an account of its own, with its
       own five, mailing the address without end, and leaving an account each time */
    if (by_email) {
        int capped = user_address_invitations_capped(db, email);
        if (capped < 0) return -1;
        if (capped) return 6;
    }

    /* What the answer says of a new account is what's about to be written, made before it
       is, so that nothing can fail once the account is there */
    if (email) {
        out_info->emails = calloc(1, sizeof(*out_info->emails));
        if (!out_info->emails) {
            log_error("Failed to allocate a new user's email");
            return -1;
        }
        snprintf(out_info->emails[0].email_address, sizeof(out_info->emails[0].email_address),
                 "%s", email);
        out_info->emails[0].is_primary = 1;
        out_info->email_count = 1;
    }
    if (username)
        snprintf(out_info->username, sizeof(out_info->username), "%s", username);
    out_info->is_active = 1;
    out_info->was_created = 1;

    /* The account and its invitation, or neither. Without the invitation nobody could sign
       in, and asking again would find the account, which gets no link: only the call that
       makes one does.

       Accepting an invitation verifies the address it names, as proof of control, so only
       one that goes to the mailbox names it. One handed back to the resource server proves
       nothing about the mailbox: it sets the password, and the address stays unverified, or
       any tenant could make a verified address for a mailbox it doesn't control. */
    long long user_pin = 0, email_pin = 0;
    if (db_execute_trusted(db, BEGIN_WRITE) != 0) {
        log_error("Failed to begin creating a user for RS provisioning");
        return -1;
    }
    int made = user_create_no_password(db, username, email, &user_pin, out_info->user_id, &email_pin);
    if (made == 0) {
        made = user_create_invitation_token(db, user_pin, by_email ? email_pin : 0,
                                            invitation_ttl, source_ip, out_info->invitation_token,
                                            out_info->invitation_email);
    }
    if (made == 0 && db_execute_trusted(db, "COMMIT") != 0) made = -1;
    if (made != 0) {
        db_execute_trusted(db, "ROLLBACK");
        if (made == 1) return 6;  /* the address reached its five an hour just now */
        log_error("Failed to create a user and invitation for RS provisioning");
        return -1;
    }

    return 0;
}

int rs_handler_lookup_user(db_handle_t *db, long long rs_pin,
                            const unsigned char *user_id,
                            const char *username, const char *email,
                            rs_user_info_t *out_info) {
    if (!db || (!user_id && !username && !email) || !out_info) {
        log_error("Invalid arguments to rs_handler_lookup_user");
        return -1;
    }

    int allowed = resource_server_provisioning_allowed(db, rs_pin);
    if (allowed != 1) {
        if (allowed == 0) log_info("User provisioning not enabled for resource server");
        return (allowed == 0) ? 3 : -1;
    }

    memset(out_info, 0, sizeof(*out_info));

    user_identity_t match;

    if (user_id) {
        int rc = user_get_by_id(db, user_id, &match);
        if (rc == 1) return 1;  /* not found */
        if (rc != 0) return -1;
    } else {
        int rc = user_find_by_identity(db, username, email, &match);
        if (rc == 1) return 1;  /* not found */
        if (rc == 2) return 2;  /* ambiguous */
        if (rc != 0) return -1;
    }

    return populate_user_info(db, &match, out_info);
}

/* Shared provisioning + client scope check for client-user operations */
static int check_provisioning_and_scope(db_handle_t *db, long long rs_pin,
                                         const unsigned char *client_id,
                                         long long *out_client_pin) {
    int allowed = resource_server_provisioning_allowed(db, rs_pin);
    if (allowed != 1) {
        if (allowed == 0) log_info("User provisioning not enabled for resource server");
        return (allowed == 0) ? 1 : -1;
    }

    int rc = rs_resolve_client(db, rs_pin, client_id, out_client_pin);
    if (rc == 1) {
        log_info("Client not linked to resource server");
        return 2;
    }
    if (rc != 0) return -1;

    return 0;
}

int rs_handler_link_client_user(db_handle_t *db, long long rs_pin,
                                 const unsigned char *client_id,
                                 const unsigned char *user_id) {
    if (!db || !client_id || !user_id) {
        log_error("Invalid arguments to rs_handler_link_client_user");
        return -1;
    }

    long long client_pin;
    int rc = check_provisioning_and_scope(db, rs_pin, client_id, &client_pin);
    if (rc != 0) return rc;

    rc = rs_client_user_link(db, client_pin, user_id);
    if (rc == 1) return 3;  /* user not found */
    return rc;
}

int rs_handler_unlink_client_user(db_handle_t *db, long long rs_pin,
                                   const unsigned char *client_id,
                                   const unsigned char *user_id) {
    if (!db || !client_id || !user_id) {
        log_error("Invalid arguments to rs_handler_unlink_client_user");
        return -1;
    }

    long long client_pin;
    int rc = check_provisioning_and_scope(db, rs_pin, client_id, &client_pin);
    if (rc != 0) return rc;

    return rs_client_user_unlink(db, client_pin, user_id);
}

int rs_handler_list_client_users(db_handle_t *db, long long rs_pin,
                                  const unsigned char *client_id,
                                  int limit, int offset,
                                  rs_client_user_t **out_users,
                                  int *out_count, int *out_total) {
    if (!db || !client_id || !out_users || !out_count) {
        log_error("Invalid arguments to rs_handler_list_client_users");
        return -1;
    }

    long long client_pin;
    int rc = check_provisioning_and_scope(db, rs_pin, client_id, &client_pin);
    if (rc != 0) return rc;

    return rs_client_user_list(db, client_pin, limit, offset,
                                out_users, out_count, out_total);
}
