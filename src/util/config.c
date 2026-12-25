/* lstat */
#define _POSIX_C_SOURCE 200809L

#include "util/config.h"
#include "util/log.h"
#include "util/str.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <sys/stat.h>
#include <openssl/crypto.h>

/* Email defaults */
#ifdef EMAIL_SUPPORT
#define DEFAULT_PASSWORD_RESET_TOKEN_TTL_SECONDS 3600       /* 1 hour */
#define DEFAULT_EMAIL_VERIFICATION_TOKEN_TTL_SECONDS 86400  /* 24 hours */
#define DEFAULT_PASSWORDLESS_LOGIN_TOKEN_TTL_SECONDS 600    /* 10 minutes */
#endif

/* Invitation token default (not gated by EMAIL_SUPPORT) */
#define DEFAULT_INVITATION_TOKEN_TTL_SECONDS 259200  /* 72 hours */
#define DEFAULT_SESSION_TTL_SECONDS (7 * 24 * 3600)  /* 7 days */

/* Default values */
#define DEFAULT_HOST "localhost"
#define DEFAULT_PORT 8080
#define DEFAULT_ADMIN_SOCKET "./data/admin.sock"
#define DEFAULT_ADMIN_SOCKET_MODE 0600
#define DEFAULT_WORKERS 0  /* 0 = auto-detect */
#define DEFAULT_DB_TYPE DB_TYPE_SQLITE
#define DEFAULT_DB_PATH "./data/auth.db"
#define DEFAULT_DB_PORT 5432
#define DEFAULT_SCHEMA_DIR "./sql"
#define DEFAULT_ENABLE_HISTORY_TABLES 0  /* Disabled by default */
/* 59 days: under the 60-day ES256 rotation interval minus its 45-minute activation
 * delay, so a token issued at the maximum still verifies until exp. main.c clamps
 * any configured value above that bound. */
#define DEFAULT_MAX_ACCESS_TOKEN_TTL_SECONDS (59 * 24 * 3600)
#define DEFAULT_JWT_CLOCK_SKEW_SECONDS 0  /* Strict validation by default */
#define DEFAULT_LOG_LEVEL "info"  /* Log level: debug, info, warn, error */
#define DEFAULT_ENCRYPTION_KEY "customize_me"  /* Published: auth.conf.example has it */

/* Database cleaner defaults */
#define DEFAULT_CLEANER_ENABLED 1  /* Enabled by default */
#define DEFAULT_CLEANER_INTERVAL_SECONDS 10
#define DEFAULT_CLEANER_BATCH_SIZE 1000
#define DEFAULT_CLEANER_SQLITE_VACUUM_PAGES 100
#define DEFAULT_CLEANER_POSTGRES_VACUUM_ENABLED 1  /* Enabled by default */
#define DEFAULT_RETENTION_USAGE_LOGS_DAYS 60
#define DEFAULT_RETENTION_HISTORY_DAYS 90
#define DEFAULT_RETENTION_SESSIONS_GRACE_DAYS 8
#define DEFAULT_RETENTION_TOKENS_GRACE_DAYS 8

/* Maximum line length in config file */
#define MAX_LINE_LENGTH 1024

/*
 * Parse a log level name (debug, info, warn, error) into *out
 * Returns: 0 on success, -1 for any other name, leaving *out as it was
 */
static int parse_log_level(const char *level_str, LogLevel *out) {
    if (!level_str) return -1;

    if (strcmp(level_str, "debug") == 0) {
        *out = LOG_DEBUG;
    } else if (strcmp(level_str, "info") == 0) {
        *out = LOG_INFO;
    } else if (strcmp(level_str, "warn") == 0) {
        *out = LOG_WARN;
    } else if (strcmp(level_str, "error") == 0) {
        *out = LOG_ERROR;
    } else {
        return -1;
    }
    return 0;
}

/*
 * Safe integer parsing (replaces atoi)
 * Returns 0 on success, -1 on error (overflow, non-numeric input, empty string)
 */
static int parse_int(const char *str, int *out) {
    if (!str || !*str) return -1;
    char *endptr;
    errno = 0;
    long val = strtol(str, &endptr, 10);
    if (errno == ERANGE || val > INT_MAX || val < INT_MIN) return -1;
    if (endptr == str || *endptr != '\0') return -1;
    *out = (int)val;
    return 0;
}

/*
 * Trim whitespace from both ends of a string (in-place)
 */
static void trim(char *str) {
    if (!str) return;

    /* Trim leading whitespace */
    char *start = str;
    while (*start && isspace((unsigned char)*start)) {
        start++;
    }

    /* If string is all whitespace */
    if (*start == '\0') {
        *str = '\0';
        return;
    }

    /* Trim trailing whitespace */
    char *end = start + strlen(start) - 1;
    while (end > start && isspace((unsigned char)*end)) {
        end--;
    }
    *(end + 1) = '\0';

    /* Move trimmed string to start if needed */
    if (start != str) {
        memmove(str, start, strlen(start) + 1);
    }
}

/*
 * Parse a line and extract key=value
 * Returns: 0 on success, -1 if not a key=value line
 */
static int parse_key_value(const char *line, char *key, size_t key_size,
                          char *value, size_t value_size) {
    const char *equals = strchr(line, '=');
    if (!equals) {
        return -1;
    }

    /* Extract key */
    size_t key_len = equals - line;
    if (key_len >= key_size) {
        log_warn("Config key too long (max %zu bytes)", key_size - 1);
        return -1;
    }
    memcpy(key, line, key_len);
    key[key_len] = '\0';
    trim(key);

    /* Check for empty key after trimming */
    if (key[0] == '\0') {
        return -1;
    }

    /* Extract value */
    str_copy(value, value_size, equals + 1);
    trim(value);

    return 0;
}

/*
 * Set configuration value based on key
 */
static void set_config_value(config_t *config, const char *key, const char *value) {
    char *new_value;

    /* Server settings */
    if (strcmp(key, "server_host") == 0) {
        new_value = str_dup(value);
        if (new_value) {
            free(config->host);
            config->host = new_value;
        } else {
            log_error("Failed to allocate memory for server_host");
        }
    } else if (strcmp(key, "server_port") == 0) {
        int port = 0;
        if (parse_int(value, &port) != 0 || port < 1 || port > 65535) {
            log_warn("Invalid port value '%s', must be 1-65535. Keeping current: %d", value, config->port);
        } else {
            config->port = port;
        }
    } else if (strcmp(key, "admin_port") == 0) {
        int port = 0;
        if (parse_int(value, &port) != 0 || port < 0 || port > 65535) {
            log_warn("Invalid admin_port value '%s', must be 1-65535 (0: none). Keeping current: %d",
                     value, config->admin_port);
        } else {
            config->admin_port = port;
        }
    } else if (strcmp(key, "admin_socket") == 0) {
        new_value = str_dup(value);
        if (new_value) {
            free(config->admin_socket);
            config->admin_socket = new_value;
        } else {
            log_error("Failed to allocate memory for admin_socket");
        }
    } else if (strcmp(key, "admin_socket_mode") == 0) {
        char *end = NULL;
        long mode = strtol(value, &end, 8);
        if (!*value || *end || mode < 0 || mode > 0777) {
            log_warn("Invalid admin_socket_mode '%s', must be octal like 0600 or 0660. Keeping "
                     "current: %04o", value, config->admin_socket_mode);
        } else {
            config->admin_socket_mode = (int)mode;
        }
    } else if (strcmp(key, "server_workers") == 0) {
        int workers = -1;
        if (parse_int(value, &workers) != 0 || workers < 0) {
            log_warn("Invalid workers value '%s', must be >= 0. Keeping current: %d", value, config->workers);
        } else {
            config->workers = workers;
        }
    } else if (strcmp(key, "server_host_env") == 0) {
        new_value = str_dup(value);
        if (new_value) {
            free(config->server_host_env);
            config->server_host_env = new_value;
        } else {
            log_error("Failed to allocate memory for server_host_env");
        }
    } else if (strcmp(key, "server_port_env") == 0) {
        new_value = str_dup(value);
        if (new_value) {
            free(config->server_port_env);
            config->server_port_env = new_value;
        } else {
            log_error("Failed to allocate memory for server_port_env");
        }
    } else if (strcmp(key, "admin_port_env") == 0) {
        new_value = str_dup(value);
        if (new_value) {
            free(config->admin_port_env);
            config->admin_port_env = new_value;
        } else {
            log_error("Failed to allocate memory for admin_port_env");
        }
    } else if (strcmp(key, "admin_socket_env") == 0) {
        new_value = str_dup(value);
        if (new_value) {
            free(config->admin_socket_env);
            config->admin_socket_env = new_value;
        } else {
            log_error("Failed to allocate memory for admin_socket_env");
        }
    } else if (strcmp(key, "mothership_url") == 0) {
        new_value = str_dup(value);
        if (new_value) {
            free(config->mothership_url);
            config->mothership_url = new_value;
        } else {
            log_error("Failed to allocate memory for mothership_url");
        }
    } else if (strcmp(key, "mothership_url_env") == 0) {
        new_value = str_dup(value);
        if (new_value) {
            free(config->mothership_url_env);
            config->mothership_url_env = new_value;
        } else {
            log_error("Failed to allocate memory for mothership_url_env");
        }
    } else if (strcmp(key, "client_ip_header") == 0) {
        /* Checked at startup by http_set_client_ip_header, which refuses a typo */
        new_value = str_dup(value);
        if (new_value) {
            free(config->client_ip_header);
            config->client_ip_header = new_value;
        } else {
            log_error("Failed to allocate memory for client_ip_header");
        }
    } else if (strcmp(key, "username_pattern") == 0 || strcmp(key, "email_pattern") == 0 ||
               strcmp(key, "code_name_pattern") == 0 || strcmp(key, "password_pattern") == 0 ||
               strcmp(key, "machine_secret_pattern") == 0) {
        /* Compiled at startup by validation_init, which refuses one that won't;
           an empty value means none */
        char **slot = key[0] == 'u' ? &config->username_pattern
                    : key[0] == 'e' ? &config->email_pattern
                    : key[0] == 'c' ? &config->code_name_pattern
                    : key[0] == 'p' ? &config->password_pattern
                    : &config->machine_secret_pattern;
        new_value = str_dup(value);
        if (new_value) {
            free(*slot);
            *slot = new_value;
        } else {
            log_error("Failed to allocate memory for %s", key);
        }
    }
    /* Database settings */
    else if (strcmp(key, "db_type") == 0) {
        if (strcmp(value, "sqlite") == 0) {
            config->db_type = DB_TYPE_SQLITE;
        } else if (strcmp(value, "postgresql") == 0) {
            config->db_type = DB_TYPE_POSTGRESQL;
        } else {
            log_warn("Unknown db_type '%s', keeping current value", value);
        }
    } else if (strcmp(key, "db_path") == 0) {
        /* Taken as written, relative or absolute, ".." included. auth.conf is the
           operator's own file, so refusing ".." would guard against nothing, and
           falling back to the default would start the server on another database */
        new_value = str_dup(value);
        if (new_value) {
            free(config->db_path);
            config->db_path = new_value;
        } else {
            log_error("Failed to allocate memory for db_path");
        }
    } else if (strcmp(key, "db_host") == 0) {
        new_value = str_dup(value);
        if (new_value) {
            free(config->db_host);
            config->db_host = new_value;
        } else {
            log_error("Failed to allocate memory for db_host");
        }
    } else if (strcmp(key, "db_port") == 0) {
        int port = 0;
        if (parse_int(value, &port) != 0 || port < 1 || port > 65535) {
            log_warn("Invalid db_port value '%s', must be 1-65535. Keeping current: %d", value, config->db_port);
        } else {
            config->db_port = port;
        }
    } else if (strcmp(key, "db_name") == 0) {
        new_value = str_dup(value);
        if (new_value) {
            free(config->db_name);
            config->db_name = new_value;
        } else {
            log_error("Failed to allocate memory for db_name");
        }
    } else if (strcmp(key, "db_user") == 0) {
        new_value = str_dup(value);
        if (new_value) {
            free(config->db_user);
            config->db_user = new_value;
        } else {
            log_error("Failed to allocate memory for db_user");
        }
    } else if (strcmp(key, "db_password") == 0) {
        new_value = str_dup(value);
        if (new_value) {
            if (config->db_password) OPENSSL_cleanse(config->db_password, strlen(config->db_password));
            free(config->db_password);
            config->db_password = new_value;
        } else {
            log_error("Failed to allocate memory for db_password");
        }
    } else if (strcmp(key, "db_owner_role") == 0) {
        if (strlen(value) > 32) {
            log_warn("db_owner_role too long (max 32 characters): '%s'", value);
        } else {
            new_value = str_dup(value);
            if (new_value) {
                free(config->db_owner_role);
                config->db_owner_role = new_value;
            } else {
                log_error("Failed to allocate memory for db_owner_role");
            }
        }
    }
    /* Environment variable name overrides */
    else if (strcmp(key, "db_type_env") == 0) {
        new_value = str_dup(value);
        if (new_value) {
            free(config->db_type_env);
            config->db_type_env = new_value;
        } else {
            log_error("Failed to allocate memory for db_type_env");
        }
    } else if (strcmp(key, "db_host_env") == 0) {
        new_value = str_dup(value);
        if (new_value) {
            free(config->db_host_env);
            config->db_host_env = new_value;
        } else {
            log_error("Failed to allocate memory for db_host_env");
        }
    } else if (strcmp(key, "db_port_env") == 0) {
        new_value = str_dup(value);
        if (new_value) {
            free(config->db_port_env);
            config->db_port_env = new_value;
        } else {
            log_error("Failed to allocate memory for db_port_env");
        }
    } else if (strcmp(key, "db_name_env") == 0) {
        new_value = str_dup(value);
        if (new_value) {
            free(config->db_name_env);
            config->db_name_env = new_value;
        } else {
            log_error("Failed to allocate memory for db_name_env");
        }
    } else if (strcmp(key, "db_user_env") == 0) {
        new_value = str_dup(value);
        if (new_value) {
            free(config->db_user_env);
            config->db_user_env = new_value;
        } else {
            log_error("Failed to allocate memory for db_user_env");
        }
    } else if (strcmp(key, "db_password_env") == 0) {
        new_value = str_dup(value);
        if (new_value) {
            free(config->db_password_env);
            config->db_password_env = new_value;
        } else {
            log_error("Failed to allocate memory for db_password_env");
        }
    } else if (strcmp(key, "db_owner_role_env") == 0) {
        new_value = str_dup(value);
        if (new_value) {
            free(config->db_owner_role_env);
            config->db_owner_role_env = new_value;
        } else {
            log_error("Failed to allocate memory for db_owner_role_env");
        }
    }
    /* Paths */
    else if (strcmp(key, "schema_dir") == 0) {
        /* Taken as written: db_init's validate_schema_dir refuses an absolute path or
           one with "..", at every start. Refusing it here as well would only fall back
           to the default without a word */
        new_value = str_dup(value);
        if (new_value) {
            free(config->schema_dir);
            config->schema_dir = new_value;
        } else {
            log_error("Failed to allocate memory for schema_dir");
        }
    }
    /* Database features */
    else if (strcmp(key, "enable_history_tables") == 0) {
        if (strcmp(value, "true") == 0 || strcmp(value, "1") == 0) {
            config->enable_history_tables = 1;
        } else if (strcmp(value, "false") == 0 || strcmp(value, "0") == 0) {
            config->enable_history_tables = 0;
        } else {
            log_warn("Invalid enable_history_tables value '%s', must be true/false or 1/0. Keeping current: %d",
                    value, config->enable_history_tables);
        }
    }
    /* Password hashing settings */
    else if (strcmp(key, "secret_hashing_algorithm") == 0) {
        if (strcmp(value, "argon2id") == 0) {
            config->secret_hashing_algorithm = PASSWORD_HASH_ARGON2ID;
        } else if (strcmp(value, "pbkdf2-sha256") == 0) {
            config->secret_hashing_algorithm = PASSWORD_HASH_PBKDF2_SHA256;
        } else {
            log_warn("Unknown secret_hashing_algorithm '%s', keeping current value", value);
        }
    } else if (strcmp(key, "secret_hash_min_iterations") == 0) {
        int iterations = 0;
        if (parse_int(value, &iterations) != 0 || iterations < 1) {
            log_warn("Invalid secret_hash_min_iterations '%s', must be >= 1. Keeping current: %d",
                    value, config->secret_hash_min_iterations);
        } else {
            config->secret_hash_min_iterations = iterations;
        }
    } else if (strcmp(key, "secret_hash_max_iterations") == 0) {
        int iterations = 0;
        if (parse_int(value, &iterations) != 0 || iterations < 1) {
            log_warn("Invalid secret_hash_max_iterations '%s', must be >= 1. Keeping current: %d",
                    value, config->secret_hash_max_iterations);
        } else {
            config->secret_hash_max_iterations = iterations;
        }
    } else if (strcmp(key, "machine_secret_hashing_algorithm") == 0) {
        if (strcmp(value, "argon2id") == 0) {
            config->machine_secret_hashing_algorithm = PASSWORD_HASH_ARGON2ID;
        } else if (strcmp(value, "pbkdf2-sha256") == 0) {
            config->machine_secret_hashing_algorithm = PASSWORD_HASH_PBKDF2_SHA256;
        } else {
            log_warn("Unknown machine_secret_hashing_algorithm '%s', keeping current value", value);
        }
    } else if (strcmp(key, "machine_secret_hash_min_iterations") == 0) {
        int iterations = 0;
        if (parse_int(value, &iterations) != 0 || iterations < 1) {
            log_warn("Invalid machine_secret_hash_min_iterations '%s', must be >= 1", value);
        } else {
            config->machine_secret_hash_min_iterations = iterations;
        }
    } else if (strcmp(key, "machine_secret_hash_max_iterations") == 0) {
        int iterations = 0;
        if (parse_int(value, &iterations) != 0 || iterations < 1) {
            log_warn("Invalid machine_secret_hash_max_iterations '%s', must be >= 1", value);
        } else {
            config->machine_secret_hash_max_iterations = iterations;
        }
    }

    /* Password policy */
    else if (strcmp(key, "password_min_length") == 0) {
        int len = 0;
        if (parse_int(value, &len) != 0 || len < 1) {
            log_warn("Invalid password_min_length '%s', must be >= 1. Keeping current: %d",
                    value, config->password_min_length);
        } else {
            config->password_min_length = len;
        }
    } else if (strcmp(key, "strict") == 0) {
        /* A value it can't read isn't kept at the current one, as other settings'
         * are: strict is there to stop a start on unsafe defaults, so a typo mustn't
         * leave it quietly off. -1 marks it, and config_load refuses the start
         * unless AUTH_STRICT (or the variable strict_env names), which wins over the
         * file, can be read. */
        if (strcmp(value, "true") == 0 || strcmp(value, "1") == 0) {
            config->strict = 1;
        } else if (strcmp(value, "false") == 0 || strcmp(value, "0") == 0) {
            config->strict = 0;
        } else {
            log_warn("Invalid strict value '%s', must be true/false or 1/0", value);
            config->strict = -1;
        }
    }

    /* OAuth2 token limits */
    else if (strcmp(key, "max_access_token_ttl_seconds") == 0) {
        int ttl = 0;
        if (parse_int(value, &ttl) != 0 || ttl < 1) {
            log_warn("Invalid max_access_token_ttl_seconds '%s', must be >= 1. Keeping current: %d",
                    value, config->max_access_token_ttl_seconds);
        } else {
            config->max_access_token_ttl_seconds = ttl;
        }
    }

    /* JWT settings */
    else if (strcmp(key, "jwt_clock_skew_seconds") == 0) {
        int skew = -1;
        if (parse_int(value, &skew) != 0 || skew < 0) {
            log_warn("Invalid jwt_clock_skew_seconds '%s', must be >= 0. Keeping current: %d",
                    value, config->jwt_clock_skew_seconds);
        } else {
            config->jwt_clock_skew_seconds = skew;
        }
    }

    /* Invitation token TTL */
    else if (strcmp(key, "invitation_token_ttl_seconds") == 0) {
        int ttl = 0;
        if (parse_int(value, &ttl) != 0 || ttl < 60) {
            log_warn("Invalid invitation_token_ttl_seconds '%s', must be >= 60. Keeping current: %d",
                    value, config->invitation_token_ttl_seconds);
        } else {
            config->invitation_token_ttl_seconds = ttl;
        }
    }

    /* Browser session TTL */
    else if (strcmp(key, "session_ttl_seconds") == 0) {
        int ttl = 0;
        if (parse_int(value, &ttl) != 0 || ttl < 60) {
            log_warn("Invalid session_ttl_seconds '%s', must be >= 60. Keeping current: %d",
                    value, config->session_ttl_seconds);
        } else {
            config->session_ttl_seconds = ttl;
        }
    }

    else if (strcmp(key, "client_id_documents") == 0) {
        if (strcmp(value, "true") == 0 || strcmp(value, "1") == 0) {
            config->client_id_documents = 1;
        } else if (strcmp(value, "false") == 0 || strcmp(value, "0") == 0) {
            config->client_id_documents = 0;
        } else {
            log_warn("Invalid client_id_documents value '%s', must be true/false or 1/0. Keeping current: %d",
                    value, config->client_id_documents);
        }
    }

    /* Database cleaner settings */
    else if (strcmp(key, "cleaner_enabled") == 0) {
        if (strcmp(value, "true") == 0 || strcmp(value, "1") == 0) {
            config->cleaner_enabled = 1;
        } else if (strcmp(value, "false") == 0 || strcmp(value, "0") == 0) {
            config->cleaner_enabled = 0;
        } else {
            log_warn("Invalid cleaner_enabled value '%s', must be true/false or 1/0. Keeping current: %d",
                    value, config->cleaner_enabled);
        }
    } else if (strcmp(key, "cleaner_interval_seconds") == 0) {
        int interval = 0;
        if (parse_int(value, &interval) != 0 || interval < 1) {
            log_warn("Invalid cleaner_interval_seconds '%s', must be >= 1. Keeping current: %d",
                    value, config->cleaner_interval_seconds);
        } else {
            config->cleaner_interval_seconds = interval;
        }
    } else if (strcmp(key, "cleaner_batch_size") == 0) {
        int batch = 0;
        if (parse_int(value, &batch) != 0 || batch < 1) {
            log_warn("Invalid cleaner_batch_size '%s', must be >= 1. Keeping current: %d",
                    value, config->cleaner_batch_size);
        } else {
            config->cleaner_batch_size = batch;
        }
    } else if (strcmp(key, "cleaner_sqlite_vacuum_pages") == 0) {
        int pages = 0;
        if (parse_int(value, &pages) != 0 || pages < 1) {
            log_warn("Invalid cleaner_sqlite_vacuum_pages '%s', must be >= 1. Keeping current: %d",
                    value, config->cleaner_sqlite_vacuum_pages);
        } else {
            config->cleaner_sqlite_vacuum_pages = pages;
        }
    } else if (strcmp(key, "cleaner_postgres_vacuum_enabled") == 0) {
        if (strcmp(value, "true") == 0 || strcmp(value, "1") == 0) {
            config->cleaner_postgres_vacuum_enabled = 1;
        } else if (strcmp(value, "false") == 0 || strcmp(value, "0") == 0) {
            config->cleaner_postgres_vacuum_enabled = 0;
        } else {
            log_warn("Invalid cleaner_postgres_vacuum_enabled value '%s', must be true/false or 1/0. Keeping current: %d",
                    value, config->cleaner_postgres_vacuum_enabled);
        }
    } else if (strcmp(key, "retention_usage_logs_days") == 0) {
        int days = 0;
        if (parse_int(value, &days) != 0 || days < 1) {
            log_warn("Invalid retention_usage_logs_days '%s', must be >= 1. Keeping current: %d",
                    value, config->retention_usage_logs_days);
        } else {
            config->retention_usage_logs_days = days;
        }
    } else if (strcmp(key, "retention_history_days") == 0) {
        int days = 0;
        if (parse_int(value, &days) != 0 || days < 1) {
            log_warn("Invalid retention_history_days '%s', must be >= 1. Keeping current: %d",
                    value, config->retention_history_days);
        } else {
            config->retention_history_days = days;
        }
    } else if (strcmp(key, "retention_sessions_grace_days") == 0) {
        int days = 0;
        if (parse_int(value, &days) != 0 || days < 1) {
            log_warn("Invalid retention_sessions_grace_days '%s', must be >= 1. Keeping current: %d",
                    value, config->retention_sessions_grace_days);
        } else {
            config->retention_sessions_grace_days = days;
        }
    } else if (strcmp(key, "retention_tokens_grace_days") == 0) {
        int days = 0;
        if (parse_int(value, &days) != 0 || days < 1) {
            log_warn("Invalid retention_tokens_grace_days '%s', must be >= 1. Keeping current: %d",
                    value, config->retention_tokens_grace_days);
        } else {
            config->retention_tokens_grace_days = days;
        }
    }

    /* Encryption */
    else if (strcmp(key, "encryption_key") == 0) {
        new_value = str_dup(value);
        if (new_value) {
            if (config->encryption_key) OPENSSL_cleanse(config->encryption_key, strlen(config->encryption_key));
            free(config->encryption_key);
            config->encryption_key = new_value;
        } else {
            log_error("Failed to allocate memory for encryption_key");
        }
    } else if (strcmp(key, "encryption_key_env") == 0) {
        new_value = str_dup(value);
        if (new_value) {
            free(config->encryption_key_env);
            config->encryption_key_env = new_value;
        } else {
            log_error("Failed to allocate memory for encryption_key_env");
        }
    } else if (strcmp(key, "encryption_key_previous") == 0) {
        new_value = str_dup(value);
        if (new_value) {
            if (config->encryption_key_previous) {
                OPENSSL_cleanse(config->encryption_key_previous, strlen(config->encryption_key_previous));
            }
            free(config->encryption_key_previous);
            config->encryption_key_previous = new_value;
        } else {
            log_error("Failed to allocate memory for encryption_key_previous");
        }
    } else if (strcmp(key, "encryption_key_previous_env") == 0) {
        new_value = str_dup(value);
        if (new_value) {
            free(config->encryption_key_previous_env);
            config->encryption_key_previous_env = new_value;
        } else {
            log_error("Failed to allocate memory for encryption_key_previous_env");
        }
    }

    /* Logging settings */
    else if (strcmp(key, "log_level") == 0) {
        /* Parse string to enum immediately, don't store string */
        if (parse_log_level(value, &config->log_level) != 0) {
            log_warn("Unknown log_level '%s', keeping current value", value);
        }
    } else if (strcmp(key, "log_level_env") == 0) {
        new_value = str_dup(value);
        if (new_value) {
            free(config->log_level_env);
            config->log_level_env = new_value;
        } else {
            log_error("Failed to allocate memory for log_level_env");
        }
    } else if (strcmp(key, "strict_env") == 0) {
        new_value = str_dup(value);
        if (new_value) {
            free(config->strict_env);
            config->strict_env = new_value;
        } else {
            log_error("Failed to allocate memory for strict_env");
        }
    }
#ifdef EMAIL_SUPPORT
    /* Email delivery settings */
    else if (strcmp(key, "email_command") == 0) {
        new_value = str_dup(value);
        if (new_value) {
            free(config->email_command);
            config->email_command = new_value;
        } else {
            log_error("Failed to allocate memory for email_command");
        }
    } else if (strcmp(key, "email_from") == 0) {
        new_value = str_dup(value);
        if (new_value) {
            free(config->email_from);
            config->email_from = new_value;
        } else {
            log_error("Failed to allocate memory for email_from");
        }
    } else if (strcmp(key, "email_from_name") == 0) {
        new_value = str_dup(value);
        if (new_value) {
            free(config->email_from_name);
            config->email_from_name = new_value;
        } else {
            log_error("Failed to allocate memory for email_from_name");
        }
    } else if (strcmp(key, "password_reset_token_ttl_seconds") == 0) {
        int ttl = 0;
        if (parse_int(value, &ttl) != 0 || ttl < 60) {
            log_warn("Invalid password_reset_token_ttl_seconds '%s', must be >= 60. Keeping current: %d",
                    value, config->password_reset_token_ttl_seconds);
        } else {
            config->password_reset_token_ttl_seconds = ttl;
        }
    } else if (strcmp(key, "email_verification_token_ttl_seconds") == 0) {
        int ttl = 0;
        if (parse_int(value, &ttl) != 0 || ttl < 60) {
            log_warn("Invalid email_verification_token_ttl_seconds '%s', must be >= 60. Keeping current: %d",
                    value, config->email_verification_token_ttl_seconds);
        } else {
            config->email_verification_token_ttl_seconds = ttl;
        }
    } else if (strcmp(key, "passwordless_login_token_ttl_seconds") == 0) {
        int ttl = 0;
        if (parse_int(value, &ttl) != 0 || ttl < 60) {
            log_warn("Invalid passwordless_login_token_ttl_seconds '%s', must be >= 60. Keeping current: %d",
                    value, config->passwordless_login_token_ttl_seconds);
        } else {
            config->passwordless_login_token_ttl_seconds = ttl;
        }
    } else if (strcmp(key, "email_command_env") == 0) {
        new_value = str_dup(value);
        if (new_value) {
            free(config->email_command_env);
            config->email_command_env = new_value;
        } else {
            log_error("Failed to allocate memory for email_command_env");
        }
    } else if (strcmp(key, "email_from_env") == 0) {
        new_value = str_dup(value);
        if (new_value) {
            free(config->email_from_env);
            config->email_from_env = new_value;
        } else {
            log_error("Failed to allocate memory for email_from_env");
        }
    } else if (strcmp(key, "email_from_name_env") == 0) {
        new_value = str_dup(value);
        if (new_value) {
            free(config->email_from_name_env);
            config->email_from_name_env = new_value;
        } else {
            log_error("Failed to allocate memory for email_from_name_env");
        }
    }
#endif
    else {
        log_warn("Unknown config key: '%s'", key);
    }
}

/*
 * Apply environment variable overrides
 *
 * A variable wins over the file, and is read by the file's rules: a value it
 * can't read is warned about, and the setting keeps its value (strict refuses
 * the start instead; see set_config_value). Set but empty counts as unset where
 * empty can't be a value, as for a number, true/false or a choice:
 * docker-compose's ${VAR:-} passes a host variable that isn't set as exactly
 * that. A text setting takes empty as its value, as in the file (an empty
 * admin_socket is none); an empty server_host, from either, then refuses the
 * start (set_public_base_url).
 */
static void apply_env_overrides(config_t *config) {
    char *env_value;
    const char *env_var_name;

    /* SERVER_HOST */
    env_var_name = config->server_host_env ? config->server_host_env : "AUTH_SERVER_HOST";
    env_value = getenv(env_var_name);
    if (env_value) {
        char *new_value = str_dup(env_value);
        if (new_value) {
            /* Trimmed, as the file's value is: a host name has no spaces, so one
               of only spaces is empty, and refused (set_public_base_url), and a
               trailing one would end up in every URL built from it. The other
               text variables keep theirs, as a secret's spaces are its own. */
            trim(new_value);
            free(config->host);
            config->host = new_value;
            log_info("Config override from %s", env_var_name);
        } else {
            log_error("Failed to allocate memory for %s override", env_var_name);
        }
    }

    /* SERVER_PORT */
    env_var_name = config->server_port_env ? config->server_port_env : "AUTH_SERVER_PORT";
    env_value = getenv(env_var_name);
    if (env_value && *env_value) {
        int port = 0;
        parse_int(env_value, &port);
        if (port > 0 && port <= 65535) {
            config->port = port;
            log_info("Config override from %s: %d", env_var_name, port);
        } else {
            log_warn("Invalid port in %s: %s", env_var_name, env_value);
        }
    }

    /* ADMIN_PORT */
    env_var_name = config->admin_port_env ? config->admin_port_env : "AUTH_ADMIN_PORT";
    env_value = getenv(env_var_name);
    if (env_value && *env_value) {
        int port = -1;
        parse_int(env_value, &port);
        if (port >= 0 && port <= 65535) {
            config->admin_port = port;
            log_info("Config override from %s: %d", env_var_name, port);
        } else {
            log_warn("Invalid port in %s: %s", env_var_name, env_value);
        }
    }

    /* ADMIN_SOCKET */
    env_var_name = config->admin_socket_env ? config->admin_socket_env : "AUTH_ADMIN_SOCKET";
    env_value = getenv(env_var_name);
    if (env_value) {
        char *new_value = str_dup(env_value);
        if (new_value) {
            free(config->admin_socket);
            config->admin_socket = new_value;
            log_info("Config override from %s: %s", env_var_name, env_value);
        } else {
            log_error("Failed to allocate memory for %s override", env_var_name);
        }
    }

    /* DB_TYPE: Use custom env var name if specified, else default AUTH_DB_TYPE */
    env_var_name = config->db_type_env ? config->db_type_env : "AUTH_DB_TYPE";
    env_value = getenv(env_var_name);
    if (env_value && *env_value) {
        if (strcmp(env_value, "sqlite") == 0) {
            config->db_type = DB_TYPE_SQLITE;
            log_info("Config override from %s: sqlite", env_var_name);
        } else if (strcmp(env_value, "postgresql") == 0) {
            config->db_type = DB_TYPE_POSTGRESQL;
            log_info("Config override from %s: postgresql", env_var_name);
        } else {
            log_warn("Unknown %s '%s', keeping current value", env_var_name, env_value);
        }
    }

    /* DB_HOST */
    env_var_name = config->db_host_env ? config->db_host_env : "AUTH_DB_HOST";
    env_value = getenv(env_var_name);
    if (env_value) {
        char *new_value = str_dup(env_value);
        if (new_value) {
            free(config->db_host);
            config->db_host = new_value;
            log_info("Config override from %s", env_var_name);
        } else {
            log_error("Failed to allocate memory for %s override", env_var_name);
        }
    }

    /* DB_PORT */
    env_var_name = config->db_port_env ? config->db_port_env : "AUTH_DB_PORT";
    env_value = getenv(env_var_name);
    if (env_value && *env_value) {
        int port = 0;
        parse_int(env_value, &port);
        if (port > 0 && port <= 65535) {
            config->db_port = port;
            log_info("Config override from %s: %d", env_var_name, port);
        } else {
            log_warn("Invalid port in %s: %s", env_var_name, env_value);
        }
    }

    /* DB_NAME */
    env_var_name = config->db_name_env ? config->db_name_env : "AUTH_DB_NAME";
    env_value = getenv(env_var_name);
    if (env_value) {
        char *new_value = str_dup(env_value);
        if (new_value) {
            free(config->db_name);
            config->db_name = new_value;
            log_info("Config override from %s", env_var_name);
        } else {
            log_error("Failed to allocate memory for %s override", env_var_name);
        }
    }

    /* DB_USER */
    env_var_name = config->db_user_env ? config->db_user_env : "AUTH_DB_USER";
    env_value = getenv(env_var_name);
    if (env_value) {
        char *new_value = str_dup(env_value);
        if (new_value) {
            free(config->db_user);
            config->db_user = new_value;
            log_info("Config override from %s", env_var_name);
        } else {
            log_error("Failed to allocate memory for %s override", env_var_name);
        }
    }

    /* DB_PASSWORD */
    env_var_name = config->db_password_env ? config->db_password_env : "AUTH_DB_PASSWORD";
    env_value = getenv(env_var_name);
    if (env_value) {
        char *new_value = str_dup(env_value);
        if (new_value) {
            if (config->db_password) OPENSSL_cleanse(config->db_password, strlen(config->db_password));
            free(config->db_password);
            config->db_password = new_value;
            log_info("Config override from %s: [REDACTED]", env_var_name);
        } else {
            log_error("Failed to allocate memory for %s override", env_var_name);
        }
    }

    /* DB_OWNER_ROLE */
    env_var_name = config->db_owner_role_env ? config->db_owner_role_env : "AUTH_DB_OWNER_ROLE";
    env_value = getenv(env_var_name);
    if (env_value) {
        if (strlen(env_value) > 32) {
            log_warn("Ignoring %s: value too long (max 32 characters)", env_var_name);
        } else {
            char *new_value = str_dup(env_value);
            if (new_value) {
                free(config->db_owner_role);
                config->db_owner_role = new_value;
                log_info("Config override from %s", env_var_name);
            } else {
                log_error("Failed to allocate memory for %s override", env_var_name);
            }
        }
    }

    /* ENCRYPTION_KEY */
    env_var_name = config->encryption_key_env ? config->encryption_key_env : "AUTH_ENCRYPTION_KEY";
    env_value = getenv(env_var_name);
    if (env_value) {
        char *new_value = str_dup(env_value);
        if (new_value) {
            if (config->encryption_key) OPENSSL_cleanse(config->encryption_key, strlen(config->encryption_key));
            free(config->encryption_key);
            config->encryption_key = new_value;
            log_info("Config override from %s: [REDACTED]", env_var_name);
        } else {
            log_error("Failed to allocate memory for %s override", env_var_name);
        }
    }

    /* ENCRYPTION_KEY_PREVIOUS */
    env_var_name = config->encryption_key_previous_env ? config->encryption_key_previous_env
                                                       : "AUTH_ENCRYPTION_KEY_PREVIOUS";
    env_value = getenv(env_var_name);
    if (env_value) {
        char *new_value = str_dup(env_value);
        if (new_value) {
            if (config->encryption_key_previous) {
                OPENSSL_cleanse(config->encryption_key_previous, strlen(config->encryption_key_previous));
            }
            free(config->encryption_key_previous);
            config->encryption_key_previous = new_value;
            log_info("Config override from %s: [REDACTED]", env_var_name);
        } else {
            log_error("Failed to allocate memory for %s override", env_var_name);
        }
    }

    /* MOTHERSHIP_URL */
    env_var_name = config->mothership_url_env ? config->mothership_url_env : "AUTH_MOTHERSHIP_URL";
    env_value = getenv(env_var_name);
    if (env_value) {
        char *new_value = str_dup(env_value);
        if (new_value) {
            free(config->mothership_url);
            config->mothership_url = new_value;
            log_info("Config override from %s", env_var_name);
        } else {
            log_error("Failed to allocate memory for %s override", env_var_name);
        }
    }

    /* LOG_LEVEL */
    env_var_name = config->log_level_env ? config->log_level_env : "AUTH_LOG_LEVEL";
    env_value = getenv(env_var_name);
    if (env_value && *env_value) {
        /* Parse string to enum immediately, don't store string */
        if (parse_log_level(env_value, &config->log_level) == 0) {
            log_info("Config override from %s: %s", env_var_name, env_value);
        } else {
            log_warn("Unknown %s '%s', keeping current value", env_var_name, env_value);
        }
    }

    /* STRICT: a value it can't read marks strict -1, as the file's does (see
       set_config_value) */
    env_var_name = config->strict_env ? config->strict_env : "AUTH_STRICT";
    env_value = getenv(env_var_name);
    if (env_value && *env_value) {
        if (strcmp(env_value, "true") == 0 || strcmp(env_value, "1") == 0) {
            config->strict = 1;
            log_info("Config override from %s: on", env_var_name);
        } else if (strcmp(env_value, "false") == 0 || strcmp(env_value, "0") == 0) {
            config->strict = 0;
            log_info("Config override from %s: off", env_var_name);
        } else {
            log_warn("Invalid %s value '%s', must be true/false or 1/0", env_var_name, env_value);
            config->strict = -1;
        }
    }

    /* CLIENT_ID_DOCUMENTS */
    env_value = getenv("AUTH_CLIENT_ID_DOCUMENTS");
    if (env_value && *env_value) {
        if (strcmp(env_value, "true") == 0 || strcmp(env_value, "1") == 0) {
            config->client_id_documents = 1;
            log_info("Config override from AUTH_CLIENT_ID_DOCUMENTS: enabled");
        } else if (strcmp(env_value, "false") == 0 || strcmp(env_value, "0") == 0) {
            config->client_id_documents = 0;
            log_info("Config override from AUTH_CLIENT_ID_DOCUMENTS: disabled");
        } else {
            log_warn("Invalid AUTH_CLIENT_ID_DOCUMENTS value '%s', must be true/false or 1/0. "
                     "Keeping current: %d", env_value, config->client_id_documents);
        }
    }

    /* CLEANER_ENABLED */
    env_value = getenv("AUTH_CLEANER_ENABLED");
    if (env_value && *env_value) {
        if (strcmp(env_value, "true") == 0 || strcmp(env_value, "1") == 0) {
            config->cleaner_enabled = 1;
            log_info("Config override from AUTH_CLEANER_ENABLED: enabled");
        } else if (strcmp(env_value, "false") == 0 || strcmp(env_value, "0") == 0) {
            config->cleaner_enabled = 0;
            log_info("Config override from AUTH_CLEANER_ENABLED: disabled");
        } else {
            log_warn("Invalid AUTH_CLEANER_ENABLED value '%s', must be true/false or 1/0. "
                     "Keeping current: %d", env_value, config->cleaner_enabled);
        }
    }

    /* CLEANER_INTERVAL_SECONDS */
    env_value = getenv("AUTH_CLEANER_INTERVAL_SECONDS");
    if (env_value && *env_value) {
        int interval = 0;
        parse_int(env_value, &interval);
        if (interval >= 1) {
            config->cleaner_interval_seconds = interval;
            log_info("Config override from AUTH_CLEANER_INTERVAL_SECONDS: %d", interval);
        } else {
            log_warn("Invalid AUTH_CLEANER_INTERVAL_SECONDS: %s", env_value);
        }
    }

    /* CLEANER_BATCH_SIZE */
    env_value = getenv("AUTH_CLEANER_BATCH_SIZE");
    if (env_value && *env_value) {
        int batch = 0;
        parse_int(env_value, &batch);
        if (batch >= 1) {
            config->cleaner_batch_size = batch;
            log_info("Config override from AUTH_CLEANER_BATCH_SIZE: %d", batch);
        } else {
            log_warn("Invalid AUTH_CLEANER_BATCH_SIZE: %s", env_value);
        }
    }

    /* CLEANER_SQLITE_VACUUM_PAGES */
    env_value = getenv("AUTH_CLEANER_SQLITE_VACUUM_PAGES");
    if (env_value && *env_value) {
        int pages = 0;
        parse_int(env_value, &pages);
        if (pages >= 1) {
            config->cleaner_sqlite_vacuum_pages = pages;
            log_info("Config override from AUTH_CLEANER_SQLITE_VACUUM_PAGES: %d", pages);
        } else {
            log_warn("Invalid AUTH_CLEANER_SQLITE_VACUUM_PAGES: %s", env_value);
        }
    }

    /* CLEANER_POSTGRES_VACUUM_ENABLED */
    env_value = getenv("AUTH_CLEANER_POSTGRES_VACUUM_ENABLED");
    if (env_value && *env_value) {
        if (strcmp(env_value, "true") == 0 || strcmp(env_value, "1") == 0) {
            config->cleaner_postgres_vacuum_enabled = 1;
            log_info("Config override from AUTH_CLEANER_POSTGRES_VACUUM_ENABLED: enabled");
        } else if (strcmp(env_value, "false") == 0 || strcmp(env_value, "0") == 0) {
            config->cleaner_postgres_vacuum_enabled = 0;
            log_info("Config override from AUTH_CLEANER_POSTGRES_VACUUM_ENABLED: disabled");
        } else {
            log_warn("Invalid AUTH_CLEANER_POSTGRES_VACUUM_ENABLED value '%s', must be true/false "
                     "or 1/0. Keeping current: %d", env_value, config->cleaner_postgres_vacuum_enabled);
        }
    }

    /* RETENTION_USAGE_LOGS_DAYS */
    env_value = getenv("AUTH_RETENTION_USAGE_LOGS_DAYS");
    if (env_value && *env_value) {
        int days = 0;
        parse_int(env_value, &days);
        if (days >= 1) {
            config->retention_usage_logs_days = days;
            log_info("Config override from AUTH_RETENTION_USAGE_LOGS_DAYS: %d", days);
        } else {
            log_warn("Invalid AUTH_RETENTION_USAGE_LOGS_DAYS: %s", env_value);
        }
    }

    /* RETENTION_HISTORY_DAYS */
    env_value = getenv("AUTH_RETENTION_HISTORY_DAYS");
    if (env_value && *env_value) {
        int days = 0;
        parse_int(env_value, &days);
        if (days >= 1) {
            config->retention_history_days = days;
            log_info("Config override from AUTH_RETENTION_HISTORY_DAYS: %d", days);
        } else {
            log_warn("Invalid AUTH_RETENTION_HISTORY_DAYS: %s", env_value);
        }
    }

    /* RETENTION_SESSIONS_GRACE_DAYS */
    env_value = getenv("AUTH_RETENTION_SESSIONS_GRACE_DAYS");
    if (env_value && *env_value) {
        int days = 0;
        parse_int(env_value, &days);
        if (days >= 1) {
            config->retention_sessions_grace_days = days;
            log_info("Config override from AUTH_RETENTION_SESSIONS_GRACE_DAYS: %d", days);
        } else {
            log_warn("Invalid AUTH_RETENTION_SESSIONS_GRACE_DAYS: %s", env_value);
        }
    }

    /* RETENTION_TOKENS_GRACE_DAYS */
    env_value = getenv("AUTH_RETENTION_TOKENS_GRACE_DAYS");
    if (env_value && *env_value) {
        int days = 0;
        parse_int(env_value, &days);
        if (days >= 1) {
            config->retention_tokens_grace_days = days;
            log_info("Config override from AUTH_RETENTION_TOKENS_GRACE_DAYS: %d", days);
        } else {
            log_warn("Invalid AUTH_RETENTION_TOKENS_GRACE_DAYS: %s", env_value);
        }
    }

#ifdef EMAIL_SUPPORT
    /* EMAIL_COMMAND */
    env_var_name = config->email_command_env ? config->email_command_env : "AUTH_EMAIL_COMMAND";
    env_value = getenv(env_var_name);
    if (env_value) {
        char *new_value = str_dup(env_value);
        if (new_value) {
            free(config->email_command);
            config->email_command = new_value;
            log_info("Config override from %s", env_var_name);
        } else {
            log_error("Failed to allocate memory for %s override", env_var_name);
        }
    }

    /* EMAIL_FROM */
    env_var_name = config->email_from_env ? config->email_from_env : "AUTH_EMAIL_FROM";
    env_value = getenv(env_var_name);
    if (env_value) {
        char *new_value = str_dup(env_value);
        if (new_value) {
            free(config->email_from);
            config->email_from = new_value;
            log_info("Config override from %s", env_var_name);
        } else {
            log_error("Failed to allocate memory for %s override", env_var_name);
        }
    }

    /* EMAIL_FROM_NAME */
    env_var_name = config->email_from_name_env ? config->email_from_name_env : "AUTH_EMAIL_FROM_NAME";
    env_value = getenv(env_var_name);
    if (env_value) {
        char *new_value = str_dup(env_value);
        if (new_value) {
            free(config->email_from_name);
            config->email_from_name = new_value;
            log_info("Config override from %s", env_var_name);
        } else {
            log_error("Failed to allocate memory for %s override", env_var_name);
        }
    }

#endif

    /* ENABLE_HISTORY_TABLES */
    env_value = getenv("AUTH_ENABLE_HISTORY_TABLES");
    if (env_value && *env_value) {
        if (strcmp(env_value, "true") == 0 || strcmp(env_value, "1") == 0) {
            config->enable_history_tables = 1;
            log_info("Config override from AUTH_ENABLE_HISTORY_TABLES: enabled");
        } else if (strcmp(env_value, "false") == 0 || strcmp(env_value, "0") == 0) {
            config->enable_history_tables = 0;
            log_info("Config override from AUTH_ENABLE_HISTORY_TABLES: disabled");
        } else {
            log_warn("Invalid AUTH_ENABLE_HISTORY_TABLES value '%s', must be true/false or 1/0. "
                     "Keeping current: %d", env_value, config->enable_history_tables);
        }
    }
}

/* Whether text is what a browser has after "https://" in an origin: a host name or an IPv4
 * address, in lower case, or an IPv6 one in brackets, and a :port unless it's 443, which a
 * browser leaves out. The issuer, and the console's redirect URI and API address that
 * bootstrap stores, are compared with what browsers send, character by character. */
static int is_origin_host(const char *text) {
    static const char word[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    const char *end;
    if (text[0] == '[') {
        end = text + 1 + strspn(text + 1, "0123456789abcdef:.");
        if (end == text + 1 || *end++ != ']') return 0;
    } else {
        end = text + strspn(text, "abcdefghijklmnopqrstuvwxyz0123456789.-_");
        if (text + strcspn(text, word) >= end) return 0;  /* only dots and dashes */
    }
    if (*end == ':') {
        const char *port = end + 1;
        end = port + strspn(port, "0123456789");
        long number = end - port <= 5 ? strtol(port, NULL, 10) : 0;
        if (*port == '0' || number < 1 || number > 65535 || number == 443) return 0;
    }
    return *end == '\0';
}

/*
 * Derive public_base_url (see config.h) once host and port are final. localhost
 * is a development setup reached directly, so http and the listen port; any other
 * host is reached through the TLS-terminating proxy, on the default port. A host that's
 * empty, an address in full, or spelled as no browser spells it refuses the start: token
 * issuers, links in emails and the console's addresses (stored at bootstrap, for good) would
 * all be "https://", "https://https://auth.example.com", or an address nobody's browser is
 * ever at. So does localhost with a port: it's server_port's to give, and http.
 */
static int set_public_base_url(config_t *config) {
    if (config->host[0] == '\0') {
        log_error("server_host is empty (in auth.conf, or %s): the server's public address, "
                  "https:// and the host, needs one",
                  config->server_host_env ? config->server_host_env : "AUTH_SERVER_HOST");
        return -1;
    }
    if (!is_origin_host(config->host) || strncmp(config->host, "localhost:", 10) == 0) {
        log_error("server_host is '%s': write what a browser shows after https://, such as "
                  "auth.example.com, in lower case, without a path, and with a :port only if it "
                  "isn't 443. localhost goes alone: server_port gives its port", config->host);
        return -1;
    }
    /* A browser leaves out the scheme's own port: 443, refused above, and http's 80 */
    size_t size = sizeof(config->public_base_url);
    int n = strcmp(config->host, "localhost") != 0
        ? snprintf(config->public_base_url, size, "https://%s", config->host)
        : config->port == 80
        ? snprintf(config->public_base_url, size, "http://localhost")
        : snprintf(config->public_base_url, size, "http://localhost:%d", config->port);
    if (n < 0 || (size_t)n >= size) {
        log_error("server_host is too long: the server's public address, https:// and "
                  "the host, may be at most %d characters", PUBLIC_BASE_URL_MAX);
        return -1;
    }
    return 0;
}

config_t *config_load(const char *config_file) {
    /* Allocate config with defaults */
    config_t *config = calloc(1, sizeof(config_t));
    if (!config) {
        log_error("Failed to allocate config");
        return NULL;
    }

    /* Set defaults - check allocations */
    config->host = str_dup(DEFAULT_HOST);
    if (!config->host) {
        log_error("Failed to allocate default host");
        config_free(config);
        return NULL;
    }

    config->port = DEFAULT_PORT;
    config->admin_port = 0;  /* the admin API on loopback TCP only when asked */
    config->admin_socket = str_dup(DEFAULT_ADMIN_SOCKET);
    config->admin_socket_mode = DEFAULT_ADMIN_SOCKET_MODE;
    if (!config->admin_socket) {
        log_error("Failed to allocate default admin_socket");
        config_free(config);
        return NULL;
    }
    config->workers = DEFAULT_WORKERS;
    config->db_type = DEFAULT_DB_TYPE;

    config->db_path = str_dup(DEFAULT_DB_PATH);
    if (!config->db_path) {
        log_error("Failed to allocate default db_path");
        config_free(config);
        return NULL;
    }

    config->db_host = NULL;
    config->db_port = DEFAULT_DB_PORT;
    config->db_name = NULL;
    config->db_user = NULL;
    config->db_password = NULL;
    config->db_owner_role = NULL;

    /* ENV variable name overrides (NULL = use defaults) */
    config->db_type_env = NULL;
    config->db_host_env = NULL;
    config->db_port_env = NULL;
    config->db_name_env = NULL;
    config->db_user_env = NULL;
    config->db_password_env = NULL;
    config->db_owner_role_env = NULL;
    config->encryption_key_env = NULL;
    config->encryption_key_previous_env = NULL;
    config->encryption_key_previous = NULL;
    config->server_host_env = NULL;
    config->server_port_env = NULL;
    config->admin_port_env = NULL;
    config->admin_socket_env = NULL;
    config->mothership_url_env = NULL;
    config->mothership_url = NULL;

    /* Encryption default */
    config->encryption_key = str_dup(DEFAULT_ENCRYPTION_KEY);
    if (!config->encryption_key) {
        log_error("Failed to allocate default encryption_key");
        config_free(config);
        return NULL;
    }

    /* Password hashing defaults */
    config->secret_hashing_algorithm = PASSWORD_HASH_ARGON2ID;  /* Default to Argon2id */
    config->secret_hash_min_iterations = 4;                     /* Default constant iterations */
    config->secret_hash_max_iterations = 4;
    config->machine_secret_hashing_algorithm = PASSWORD_HASH_UNSET;  /* the above, unless set */
    config->machine_secret_hash_min_iterations = 0;
    config->machine_secret_hash_max_iterations = 0;
    config->password_min_length = 1;
    config->strict = 0;

    /* OAuth2 token limits */
    config->max_access_token_ttl_seconds = DEFAULT_MAX_ACCESS_TOKEN_TTL_SECONDS;
    config->client_id_documents = 0;  /* off until the operator registers documents */

    /* JWT settings */
    config->jwt_clock_skew_seconds = DEFAULT_JWT_CLOCK_SKEW_SECONDS;

    /* Invitation token TTL */
    config->invitation_token_ttl_seconds = DEFAULT_INVITATION_TOKEN_TTL_SECONDS;

    /* Browser session TTL */
    config->session_ttl_seconds = DEFAULT_SESSION_TTL_SECONDS;

    /* Database cleaner defaults */
    config->cleaner_enabled = DEFAULT_CLEANER_ENABLED;
    config->cleaner_interval_seconds = DEFAULT_CLEANER_INTERVAL_SECONDS;
    config->cleaner_batch_size = DEFAULT_CLEANER_BATCH_SIZE;
    config->cleaner_sqlite_vacuum_pages = DEFAULT_CLEANER_SQLITE_VACUUM_PAGES;
    config->cleaner_postgres_vacuum_enabled = DEFAULT_CLEANER_POSTGRES_VACUUM_ENABLED;
    config->retention_usage_logs_days = DEFAULT_RETENTION_USAGE_LOGS_DAYS;
    config->retention_history_days = DEFAULT_RETENTION_HISTORY_DAYS;
    config->retention_sessions_grace_days = DEFAULT_RETENTION_SESSIONS_GRACE_DAYS;
    config->retention_tokens_grace_days = DEFAULT_RETENTION_TOKENS_GRACE_DAYS;

    /* Logging defaults */
    parse_log_level(DEFAULT_LOG_LEVEL, &config->log_level);
    config->log_level_env = NULL;
    config->strict_env = NULL;

    config->schema_dir = str_dup(DEFAULT_SCHEMA_DIR);
    if (!config->schema_dir) {
        log_error("Failed to allocate default schema_dir");
        config_free(config);
        return NULL;
    }

    config->enable_history_tables = DEFAULT_ENABLE_HISTORY_TABLES;

#ifdef EMAIL_SUPPORT
    /* Email defaults (all NULL = not configured) */
    config->email_command = NULL;
    config->email_from = NULL;
    config->email_from_name = NULL;
    config->password_reset_token_ttl_seconds = DEFAULT_PASSWORD_RESET_TOKEN_TTL_SECONDS;
    config->email_verification_token_ttl_seconds = DEFAULT_EMAIL_VERIFICATION_TOKEN_TTL_SECONDS;
    config->passwordless_login_token_ttl_seconds = DEFAULT_PASSWORDLESS_LOGIN_TOKEN_TTL_SECONDS;
    config->email_command_env = NULL;
    config->email_from_env = NULL;
    config->email_from_name_env = NULL;
#endif

    /* Try to open config file. Without one, the defaults and the environment
       variables configure the server, and everything after the parse applies
       to them just the same. */
    /* A directory where the file should be reads as nothing, and the server would
       run on its defaults, the published encryption_key among them: Docker makes
       one when a bind mount's source is missing */
    struct stat config_stat;
    if (stat(config_file, &config_stat) == 0 && S_ISDIR(config_stat.st_mode)) {
        log_error("Config file '%s' is a directory, not a file. A Docker bind mount whose "
                  "source was missing makes one: put a configured copy of auth.conf.example "
                  "there instead, then start again.", config_file);
        config_free(config);
        return NULL;
    }
    FILE *file = fopen(config_file, "r");
    int open_errno = errno;
    struct stat link_stat;
    if (!file && open_errno == ENOENT && lstat(config_file, &link_stat) == 0) {
        /* A link to a file that isn't there (one kept elsewhere, not mounted yet):
           a config was meant, so the defaults won't do */
        log_error("Config file '%s' is a link to a file that isn't there. Make it point at a "
                  "configured auth.conf, or remove it to run on the defaults and the "
                  "environment.", config_file);
        config_free(config);
        return NULL;
    }
    errno = open_errno;
    if (!file && errno != ENOENT) {
        /* There but unreadable (another user's, say): running on the defaults
           instead would run on the published encryption_key */
        log_error("Can't read config file '%s': %s. Make it readable by the user the server "
                  "runs as.", config_file, strerror(errno));
        config_free(config);
        return NULL;
    }
    if (!file) {
        /* Check if an example file exists and hint to the user */
        char example_path[512];
        snprintf(example_path, sizeof(example_path), "%s.example", config_file);
        FILE *example = fopen(example_path, "r");
        if (example) {
            fclose(example);
            log_warn("Config file '%s' not found: copy '%s' to '%s' and customize it",
                     config_file, example_path, config_file);
        } else {
            log_warn("Config file '%s' not found, using defaults", config_file);
        }
    } else {
        log_info("Loading config from '%s'", config_file);

        /* Parse config file */
        char line[MAX_LINE_LENGTH];
        char key[128], value[MAX_LINE_LENGTH];
        int line_num = 0;

        while (fgets(line, sizeof(line), file)) {
            line_num++;

            /* Remove newline */
            size_t len = strlen(line);
            if (len > 0 && line[len - 1] == '\n') {
                line[--len] = '\0';
            } else if (len == sizeof(line) - 1) {
                /* The line goes on past the buffer: refused, rather than read as pieces,
                   the first a setting whose value is cut short (a key sealing the
                   database under part of itself), as a value that can't be read is */
                int next = fgetc(file);
                if (next != '\n' && next != EOF) {
                    log_error("Line %d of config file '%s' is longer than %d bytes, so it "
                              "can't be read whole: shorten it, or set a value that long "
                              "through its AUTH_ environment variable",
                              line_num, config_file, MAX_LINE_LENGTH - 1);
                    fclose(file);
                    OPENSSL_cleanse(line, sizeof(line));
                    OPENSSL_cleanse(value, sizeof(value));
                    config_free(config);
                    return NULL;
                }
            }
            if (len > 0 && line[len - 1] == '\r') line[--len] = '\0';

            /* Trim whitespace */
            trim(line);

            /* Skip empty lines and comments */
            if (line[0] == '\0' || line[0] == '#' || line[0] == ';') {
                continue;
            }

            /* Parse key=value */
            if (parse_key_value(line, key, sizeof(key), value, sizeof(value)) == 0) {
                set_config_value(config, key, value);
            } else {
                log_warn("Line %d: Invalid line format", line_num);
            }
        }

        int read_failed = ferror(file);
        fclose(file);

        /* Cleanse parse buffers (may contain db_password or encryption_key) */
        OPENSSL_cleanse(line, sizeof(line));
        OPENSSL_cleanse(value, sizeof(value));
        OPENSSL_cleanse(key, sizeof(key));

        /* Read only in part: refuse, rather than run on what was read */
        if (read_failed) {
            log_error("Failed to read config file '%s'", config_file);
            config_free(config);
            return NULL;
        }

        config->secrets_in_file = strcmp(config->encryption_key, DEFAULT_ENCRYPTION_KEY) != 0 ||
                                  config->encryption_key_previous ||
                                  (config->db_password && config->db_password[0]);
    }

    /* Apply environment variable overrides */
    apply_env_overrides(config);

    if (config->strict < 0) {
        log_error("strict must be true or false (or 1 or 0): the server won't start without "
                  "knowing whether to refuse unsafe defaults");
        config_free(config);
        return NULL;
    }

    /* Refused rather than kept at the current value, as other numbers are: that would
       leave the default of 1 in place for someone asking for more */
    if (config->password_min_length > PASSWORD_MIN_LENGTH_CAP) {
        log_error("password_min_length is %d, over its limit of %d: a generated key secret "
                  "is %d characters, and the same minimum applies to it",
                  config->password_min_length, PASSWORD_MIN_LENGTH_CAP, PASSWORD_MIN_LENGTH_CAP);
        config_free(config);
        return NULL;
    }

    /* SQLite takes an empty file name for a temporary database, which keeps nothing */
    if (config->db_type == DB_TYPE_SQLITE && config->db_path[0] == '\0') {
        log_error("db_path is empty (in auth.conf): SQLite would open a temporary database, "
                  "and keep nothing");
        config_free(config);
        return NULL;
    }

    if (set_public_base_url(config) != 0) {
        config_free(config);
        return NULL;
    }

    /* Machine secrets: each setting left out takes the password setting's value,
       so an auth.conf without them hashes machine secrets as it hashes passwords */
    if (config->machine_secret_hashing_algorithm == PASSWORD_HASH_UNSET) {
        config->machine_secret_hashing_algorithm = config->secret_hashing_algorithm;
    }
    if (config->machine_secret_hash_min_iterations == 0) {
        config->machine_secret_hash_min_iterations = config->secret_hash_min_iterations;
    }
    if (config->machine_secret_hash_max_iterations == 0) {
        config->machine_secret_hash_max_iterations = config->secret_hash_max_iterations;
    }

    /* Validate each kind's iterations: max at least min, and within the
       algorithm's limit */
    struct {
        const char *prefix;
        password_hash_algorithm_t algorithm;
        int *min, *max;
    } kinds[] = {
        { "secret", config->secret_hashing_algorithm,
          &config->secret_hash_min_iterations, &config->secret_hash_max_iterations },
        { "machine_secret", config->machine_secret_hashing_algorithm,
          &config->machine_secret_hash_min_iterations, &config->machine_secret_hash_max_iterations },
    };
    for (size_t i = 0; i < sizeof(kinds) / sizeof(kinds[0]); i++) {
        if (*kinds[i].max < *kinds[i].min) {
            log_warn("%s_hash_max_iterations (%d) < %s_hash_min_iterations (%d). Setting max = min.",
                     kinds[i].prefix, *kinds[i].max, kinds[i].prefix, *kinds[i].min);
            *kinds[i].max = *kinds[i].min;
        }
        int argon2 = kinds[i].algorithm == PASSWORD_HASH_ARGON2ID;
        int algo_max = argon2 ? 20 : 10000000;
        if (*kinds[i].max > algo_max) {
            log_error("%s_hash_max_iterations (%d) exceeds maximum for %s (%d)",
                      kinds[i].prefix, *kinds[i].max, argon2 ? "argon2id" : "pbkdf2-sha256",
                      algo_max);
            config_free(config);
            return NULL;
        }
    }

    log_info("Configuration loaded successfully");
    return config;
}

/*
 * Append a libpq single-quoted value to dst at position pos.
 * Escapes ' and \ per libpq connection string rules.
 * Returns chars written, or -1 on overflow.
 */
static int pg_quote_append(char *dst, size_t dst_size, size_t pos, const char *value) {
    size_t i = pos;
    if (i >= dst_size) return -1;
    dst[i++] = '\'';
    for (const char *p = value; *p; p++) {
        if (*p == '\'' || *p == '\\') {
            if (i + 2 >= dst_size) return -1;
            dst[i++] = '\\';
        } else {
            if (i + 1 >= dst_size) return -1;
        }
        dst[i++] = *p;
    }
    if (i + 1 >= dst_size) return -1;
    dst[i++] = '\'';
    dst[i] = '\0';
    return (int)(i - pos);
}

int config_check_password_hashing(const config_t *config) {
    if (config->secret_hashing_algorithm != PASSWORD_HASH_PBKDF2_SHA256 ||
        config->secret_hash_min_iterations >= STRICT_PBKDF2_MIN_ITERATIONS) {
        return 0;
    }
    /* argon2id's counts, 4 by default, left in place for pbkdf2-sha256 make passwords, and
     * the encryption key's stretch, nearly as cheap to guess as an unhashed one */
    const char *advice = "set secret_hash_min_iterations and secret_hash_max_iterations to "
                         "600000 or more for pbkdf2-sha256";
    if (config->strict) {
        log_error("strict: passwords are hashed with pbkdf2-sha256 at %d iterations: %s",
                  config->secret_hash_min_iterations, advice);
        return -1;
    }
    log_warn("Passwords are hashed with pbkdf2-sha256 at %d iterations: %s",
             config->secret_hash_min_iterations, advice);
    return 0;
}

int config_check_weak_defaults(const config_t *config) {
    int weak = 0;
    if (strcmp(config->encryption_key, DEFAULT_ENCRYPTION_KEY) == 0) {
        weak = 1;
        if (config->strict) {
            log_error("strict: encryption_key is the shipped default, " DEFAULT_ENCRYPTION_KEY
                      ", which anyone can read: set encryption_key in auth.conf, or "
                      "AUTH_ENCRYPTION_KEY");
        } else {
            log_warn("Using default encryption key: set encryption_key in auth.conf or "
                     "AUTH_ENCRYPTION_KEY env");
        }
    }
    if (config_check_password_hashing(config) != 0) weak = 1;
    if (config->strict && config->password_min_length < STRICT_PASSWORD_MIN_LENGTH) {
        weak = 1;
        log_error("strict: password_min_length is %d, under %d", config->password_min_length,
                  STRICT_PASSWORD_MIN_LENGTH);
    }
    return config->strict && weak ? -1 : 0;
}

int config_build_pg_connection_string(const config_t *config, char *out, size_t out_size) {
    int n = snprintf(out, out_size, "host=");
    if (n < 0 || (size_t)n >= out_size) return -1;
    size_t pos = (size_t)n;

    int q = pg_quote_append(out, out_size, pos, config->db_host);
    if (q < 0) return -1;
    pos += q;

    n = snprintf(out + pos, out_size - pos, " port=%d dbname=", config->db_port);
    if (n < 0 || (size_t)n >= out_size - pos) return -1;
    pos += n;

    q = pg_quote_append(out, out_size, pos, config->db_name);
    if (q < 0) return -1;
    pos += q;

    n = snprintf(out + pos, out_size - pos, " user=");
    if (n < 0 || (size_t)n >= out_size - pos) return -1;
    pos += n;

    q = pg_quote_append(out, out_size, pos, config->db_user);
    if (q < 0) return -1;
    pos += q;

    n = snprintf(out + pos, out_size - pos, " password=");
    if (n < 0 || (size_t)n >= out_size - pos) return -1;
    pos += n;

    q = pg_quote_append(out, out_size, pos, config->db_password);
    if (q < 0) return -1;
    pos += q;

    /* When the database's host stops answering without closing its connections (a
     * failover that loses the old host, a network partition), nothing comes back, and
     * the kernel's own timers would hold every worker, /health included, for a quarter
     * of an hour. So a connection gives up after about 10 seconds of unacknowledged data,
     * or 15 of unanswered probes when idle, and a reconnect after 5. A live host
     * acknowledges both while a long statement runs, so none is cut short. On a Unix
     * socket only connect_timeout applies. */
    n = snprintf(out + pos, out_size - pos,
                 " connect_timeout=5 tcp_user_timeout=10000"
                 " keepalives_idle=10 keepalives_interval=5 keepalives_count=3");
    if (n < 0 || (size_t)n >= out_size - pos) return -1;

    return 0;
}

/* unsetenv leaves the value where the kernel put it when the process started, which is
 * what /proc/<pid>/environ shows to anything running as the same user */
static void drop_secret_env(const char *name) {
    char *value = getenv(name);
    if (value) OPENSSL_cleanse(value, strlen(value));
    unsetenv(name);
}

void config_unset_secret_env(const config_t *config) {
    drop_secret_env(config->db_password_env ? config->db_password_env : "AUTH_DB_PASSWORD");
    drop_secret_env(config->encryption_key_env ? config->encryption_key_env : "AUTH_ENCRYPTION_KEY");
    drop_secret_env(config->encryption_key_previous_env ? config->encryption_key_previous_env
                                                        : "AUTH_ENCRYPTION_KEY_PREVIOUS");
}

void config_free(config_t *config) {
    if (!config) return;

    free(config->host);
    free(config->db_path);
    free(config->db_host);
    free(config->db_name);
    free(config->db_user);
    free(config->db_owner_role);
    /* Cleanse sensitive values before freeing */
    if (config->db_password) {
        OPENSSL_cleanse(config->db_password, strlen(config->db_password));
    }
    if (config->encryption_key) {
        OPENSSL_cleanse(config->encryption_key, strlen(config->encryption_key));
    }
    if (config->encryption_key_previous) {
        OPENSSL_cleanse(config->encryption_key_previous, strlen(config->encryption_key_previous));
    }

    free(config->db_password);
    free(config->schema_dir);

    /* Free ENV variable name overrides */
    free(config->db_type_env);
    free(config->db_host_env);
    free(config->db_port_env);
    free(config->db_name_env);
    free(config->db_user_env);
    free(config->db_password_env);
    free(config->db_owner_role_env);
    free(config->encryption_key_env);
    free(config->encryption_key_previous_env);
    free(config->log_level_env);
    free(config->strict_env);
    free(config->server_host_env);
    free(config->server_port_env);
    free(config->admin_port_env);
    free(config->admin_socket_env);
    free(config->admin_socket);
    free(config->mothership_url_env);
    free(config->mothership_url);
    free(config->client_ip_header);
    free(config->username_pattern);
    free(config->email_pattern);
    free(config->code_name_pattern);
    free(config->password_pattern);
    free(config->machine_secret_pattern);

    free(config->encryption_key);
    free(config->encryption_key_previous);

#ifdef EMAIL_SUPPORT
    free(config->email_command);
    free(config->email_from);
    free(config->email_from_name);
    free(config->email_command_env);
    free(config->email_from_env);
    free(config->email_from_name_env);
#endif

    free(config);
}
