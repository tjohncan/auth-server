/* clock_gettime */
#define _POSIX_C_SOURCE 200809L

#include "db/db.h"
#include "util/log.h"
#include "util/str.h"
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdio.h>
#include <time.h>
#include <limits.h>
#include <stdatomic.h>

/* Backend-specific includes (conditionally compiled) */
#ifdef DB_BACKEND_SQLITE
#include "sqlite3.h"
#endif

#ifdef DB_BACKEND_POSTGRESQL
#include <libpq-fe.h>
#endif

/* Maximum SQL statement length after formatting */
#define MAX_SQL_LENGTH 8192

/*
 * Statements a connection keeps prepared, by their text. Planning a lookup by key, which
 * nearly every statement here is, takes longer than running it, on either database.
 *
 * The most one connection keeps, which is more texts than the code has. Past this, a
 * statement is planned each time, and a slot once taken is never given back, so the SQL a
 * request shapes, an update naming only the columns it was sent, isn't kept at all
 * (db_prepare_once): hundreds of those would leave /userinfo's planned at every call.
 */
#define KEPT_MAX 512

typedef struct {
    char *sql;            /* NULL: a free slot */
    unsigned int hash;
#ifdef DB_BACKEND_SQLITE
    sqlite3_stmt *stmt;
    int in_use;           /* between db_prepare and db_finalize */
#endif
#ifdef DB_BACKEND_POSTGRESQL
    unsigned int serial;  /* its name on the server: s<serial> */
    int ready;            /* 0: to be prepared again, under a name of its own */
#endif
} kept_stmt_t;

/*
 * Database handle structure
 */
struct db_handle_t {
    db_type_t type;
    void *connection;  /* sqlite3* or PGconn* */
    char error_msg[512];

    /* What must hold on the session before it runs anything (db_set_session_hook) */
    db_session_hook_t session_hook;
    int session_ready;    /* the hook has held since the last (re)connect */
    int in_session_hook;  /* the hook's own statements run ungated */

    kept_stmt_t kept[KEPT_MAX];
#ifdef DB_BACKEND_POSTGRESQL
    unsigned int pg_prepared_serial;  /* the last name given */
#endif
};

/*
 * Result set structure
 */
struct db_result_t {
    int row_count;
    int column_count;
    char ***data;         /* 2D array: data[row][col] */
};

/*
 * Prepared statement structure
 */
struct db_stmt_t {
    db_type_t type;
    void *stmt;  /* sqlite3_stmt* (unused for PostgreSQL) */
    db_handle_t *db;  /* Parent database handle */
    char error_msg[512];
    int once;         /* Not to be kept (db_prepare_once) */
    int param_count;  /* Total parameters in query */
    int bound_count;  /* Number of bind calls (assumes sequential, no re-binding) */
#ifdef DB_BACKEND_SQLITE
    kept_stmt_t *kept;  /* the slot it goes back to; NULL if it's this use's alone */
    /* A write's rows, once it has run to its end (sqlite_run_write): its columns read from
       these copies, row after row */
    int ran;
    sqlite3_value **values;
    int row, row_count, column_count;
#endif
#ifdef DB_BACKEND_POSTGRESQL
    char *pg_query;             /* SQL string (duped from prepare) */
    char **pg_param_values;     /* Parameter value strings */
    int *pg_param_lengths;      /* Parameter lengths */
    int *pg_param_formats;      /* Per param: 0 text, 1 binary (a blob's bytes) */
    char **pg_param_bufs;       /* Allocated buffers for int/blob conversions (to free) */
    PGresult *pg_result;        /* Current result set */
    int pg_current_row;         /* Cursor position for step() emulation */
    int pg_total_rows;          /* PQntuples(result) */
    int pg_executed;            /* Has step() been called? */
    unsigned char *pg_blob_buf; /* Decoded blob buffer (reused per column_blob call) */
    size_t pg_blob_len;         /* Length of last decoded blob */
    int pg_blob_col;            /* The column it was decoded from, this row (-1: none) */
#endif
};

/*
 * Helper: Format SQL with variadic args
 *
 * WARNING: SQL INJECTION RISK
 * This function uses vsnprintf string formatting, NOT prepared statements.
 * It should ONLY be used for:
 * - Static SQL (schema, system queries)
 * - Trusted compile-time constants
 *
 * NEVER use with user input:
 *   BAD:  db_execute_trusted(db, "SELECT * FROM user WHERE name='%s'", user_input)
 *   GOOD: Use prepared statements via db_prepare/db_bind_XXX/db_step API
 */
static int format_sql(char *buffer, size_t size, const char *format, va_list args) {
    int result = vsnprintf(buffer, size, format, args);
    if (result < 0 || (size_t)result >= size) {
        log_error("SQL statement too long or formatting error");
        return -1;
    }
    return 0;
}

/*
 * The slot of a statement among those its connection keeps: the one that holds this text,
 * or a free one for it (sql NULL), or NULL if there's neither. *hash is the text's.
 */
static kept_stmt_t *kept_slot(db_handle_t *db, const char *sql, unsigned int *hash) {
    unsigned int h = 2166136261u;  /* FNV-1a */
    for (const unsigned char *c = (const unsigned char *)sql; *c; c++) {
        h = (h ^ *c) * 16777619u;
    }
    *hash = h;

    for (unsigned int i = 0; i < KEPT_MAX; i++) {
        kept_stmt_t *at = &db->kept[(h + i) % KEPT_MAX];
        if (!at->sql || (at->hash == h && strcmp(at->sql, sql) == 0)) return at;
    }
    return NULL;
}

/* ============================================================================
 * SQLite Backend (conditionally compiled)
 * ============================================================================ */

#ifdef DB_BACKEND_SQLITE

/*
 * SQLite: wait for another writer, of this process or another, for 2.2 seconds at most
 *
 * SQLite's own wait (sqlite3_busy_timeout) sleeps for 1 ms, then 2, 5 and 10. A write here has
 * the lock for a small part of one, so two workers that write would spend most of their time
 * in those sleeps, serving nobody. This looks again every 50 us, twenty times, and then every
 * millisecond, for whoever holds it longer: a purge, or a maintenance run.
 */
static int sqlite_wait_for_writer(void *unused, int tries) {
    (void)unused;
    static _Thread_local struct timespec since;
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    if (tries == 0) since = now;
    if ((now.tv_sec - since.tv_sec) * 1000 + (now.tv_nsec - since.tv_nsec) / 1000000 >= 2200) {
        return 0;
    }
    struct timespec pause = { 0, tries < 20 ? 50000 : 1000000 };
    nanosleep(&pause, NULL);
    return 1;
}

/*
 * SQLite: Connect to database
 */
static int sqlite_connect(db_handle_t *db, const char *path) {
    sqlite3 *conn = NULL;
    int rc = sqlite3_open(path, &conn);

    if (rc != SQLITE_OK) {
        snprintf(db->error_msg, sizeof(db->error_msg),
                "SQLite open failed: %s", sqlite3_errmsg(conn));
        log_error("%s", db->error_msg);
        if (conn) {
            sqlite3_close_v2(conn);
        }
        return -1;
    }

    sqlite3_busy_handler(conn, sqlite_wait_for_writer, NULL);

    /* A plan never looks at the values bound: SQLite otherwise plans a kept statement again
       whenever those it looked at change, which with this schema's partial indexes is every
       use of every join */
    sqlite3_db_config(conn, SQLITE_DBCONFIG_ENABLE_QPSG, 1, NULL);

    db->connection = conn;
    log_info("Connected to SQLite database: %s", path);
    return 0;
}

/*
 * SQLite: Disconnect
 */
static int sqlite_disconnect(db_handle_t *db) {
    if (!db->connection) {
        return 0;
    }

    for (int i = 0; i < KEPT_MAX; i++) {
        sqlite3_finalize(db->kept[i].stmt);
        free(db->kept[i].sql);
    }
    memset(db->kept, 0, sizeof(db->kept));

    sqlite3 *conn = (sqlite3 *)db->connection;
    int rc = sqlite3_close_v2(conn);

    if (rc != SQLITE_OK) {
        snprintf(db->error_msg, sizeof(db->error_msg),
                "SQLite close failed: %s", sqlite3_errmsg(conn));
        log_error("%s", db->error_msg);
        return -1;
    }

    db->connection = NULL;
    log_info("Disconnected from SQLite database");
    return 0;
}

/*
 * SQLite: Execute statement (no result)
 */
static int sqlite_execute(db_handle_t *db, const char *sql) {
    sqlite3 *conn = (sqlite3 *)db->connection;
    char *err_msg = NULL;

    int rc = sqlite3_exec(conn, sql, NULL, NULL, &err_msg);

    if (rc != SQLITE_OK) {
        snprintf(db->error_msg, sizeof(db->error_msg),
                "SQLite execute failed: %s", err_msg ? err_msg : "unknown error");
        log_error("%s", db->error_msg);
        log_debug("Failed SQL: %s", sql);
        if (err_msg) {
            sqlite3_free(err_msg);
        }
        return -1;
    }

    return 0;
}

/*
 * Helper: Cleanup partially constructed result on error
 */
static void cleanup_partial_result(db_result_t *res, char ***temp_data,
                                   int rows_allocated, int col_count) {
    if (!res) return;

    /* Free temp_data rows */
    if (temp_data) {
        for (int r = 0; r < rows_allocated; r++) {
            if (temp_data[r]) {
                for (int c = 0; c < col_count; c++) {
                    free(temp_data[r][c]);
                }
                free(temp_data[r]);
            }
        }
        free(temp_data);
    }

    free(res);
}

/*
 * SQLite: Query (with results)
 */
static int sqlite_query(db_handle_t *db, db_result_t **result, const char *sql) {
    sqlite3 *conn = (sqlite3 *)db->connection;
    sqlite3_stmt *stmt = NULL;

    /* Initialize result to NULL */
    *result = NULL;

    /* Prepare statement */
    int rc = sqlite3_prepare_v2(conn, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        snprintf(db->error_msg, sizeof(db->error_msg),
                "SQLite prepare failed: %s", sqlite3_errmsg(conn));
        log_error("%s", db->error_msg);
        log_debug("Failed SQL: %s", sql);
        return -1;
    }

    /* Get column count */
    int col_count = sqlite3_column_count(stmt);

    /* Allocate result structure */
    db_result_t *res = calloc(1, sizeof(db_result_t));
    if (!res) {
        log_error("Failed to allocate result structure");
        sqlite3_finalize(stmt);
        return -1;
    }

    res->column_count = col_count;
    res->row_count = 0;

    /* Count rows first */
    int capacity = 16;  /* Initial capacity */
    char ***temp_data = calloc(capacity, sizeof(char **));
    if (!temp_data) {
        log_error("Failed to allocate data array");
        cleanup_partial_result(res, NULL, 0, col_count);
        sqlite3_finalize(stmt);
        return -1;
    }

    /* Fetch all rows */
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        /* Expand capacity if needed */
        if (res->row_count >= capacity) {
            capacity *= 2;
            char ***new_data = realloc(temp_data, capacity * sizeof(char **));
            if (!new_data) {
                log_error("Failed to expand data array");
                cleanup_partial_result(res, temp_data, res->row_count, col_count);
                sqlite3_finalize(stmt);
                return -1;
            }
            temp_data = new_data;
        }

        /* Allocate row */
        temp_data[res->row_count] = calloc(col_count, sizeof(char *));
        if (!temp_data[res->row_count]) {
            log_error("Failed to allocate row");
            cleanup_partial_result(res, temp_data, res->row_count, col_count);
            sqlite3_finalize(stmt);
            return -1;
        }

        /* Copy column values */
        for (int i = 0; i < col_count; i++) {
            const unsigned char *text = sqlite3_column_text(stmt, i);
            if (text) {
                temp_data[res->row_count][i] = str_dup((const char *)text);
                if (!temp_data[res->row_count][i]) {
                    log_error("Failed to duplicate column value at row %d, col %d",
                              res->row_count, i);
                    /* Increment row_count to ensure cleanup of partially filled row */
                    res->row_count++;
                    cleanup_partial_result(res, temp_data, res->row_count, col_count);
                    sqlite3_finalize(stmt);
                    return -1;
                }
            } else {
                temp_data[res->row_count][i] = NULL;
            }
        }

        res->row_count++;
    }

    if (rc != SQLITE_DONE) {
        snprintf(db->error_msg, sizeof(db->error_msg),
                "SQLite step failed: %s", sqlite3_errmsg(conn));
        log_error("%s", db->error_msg);
        cleanup_partial_result(res, temp_data, res->row_count, col_count);
        sqlite3_finalize(stmt);
        return -1;
    }

    /* Finalize statement */
    sqlite3_finalize(stmt);

    /* Store data in result */
    res->data = temp_data;
    *result = res;

    log_debug("Query returned %d rows, %d columns", res->row_count, res->column_count);
    return 0;
}

/*
 * SQLite: Prepare statement: the one kept for this text, or a new one, kept if there's
 * room. The same text prepared again while the kept one is in use gets one of its own.
 * Not for a PRAGMA that sets something: some act as they're prepared, and a kept one
 * wouldn't act again (db_execute_trusted keeps nothing).
 */
static int sqlite_prepare(db_handle_t *db, db_stmt_t **stmt, const char *sql, int once) {
    sqlite3 *conn = (sqlite3 *)db->connection;

    /* Allocate statement handle */
    db_stmt_t *s = calloc(1, sizeof(db_stmt_t));
    if (!s) {
        log_error("Failed to allocate statement handle");
        return -1;
    }

    unsigned int hash = 0;
    kept_stmt_t *slot = once ? NULL : kept_slot(db, sql, &hash);
    sqlite3_stmt *sqlite_stmt = NULL;
    if (slot && slot->sql && !slot->in_use) {
        sqlite_stmt = slot->stmt;
    } else {
        char *copy = slot && !slot->sql ? str_dup(sql) : NULL;
        int rc = sqlite3_prepare_v3(conn, sql, -1, copy ? SQLITE_PREPARE_PERSISTENT : 0,
                                    &sqlite_stmt, NULL);
        if (rc != SQLITE_OK) {
            snprintf(db->error_msg, sizeof(db->error_msg),
                    "SQLite prepare failed: %s", sqlite3_errmsg(conn));
            log_error("%s", db->error_msg);
            log_debug("Failed SQL: %s", sql);
            free(copy);
            free(s);
            return -1;
        }
        if (copy) {
            slot->sql = copy;
            slot->hash = hash;
            slot->stmt = sqlite_stmt;
        } else {
            slot = NULL;
        }
    }
    if (slot) slot->in_use = 1;

    s->type = db->type;
    s->stmt = sqlite_stmt;
    s->kept = slot;
    s->db = db;
    s->error_msg[0] = '\0';
    s->param_count = sqlite3_bind_parameter_count(sqlite_stmt);
    s->bound_count = 0;

    *stmt = s;
    return 0;
}

/*
 * SQLite: Bind text parameter
 */
static int sqlite_bind_text(db_stmt_t *stmt, int index, const char *value, int len) {
    sqlite3_stmt *sqlite_stmt = (sqlite3_stmt *)stmt->stmt;

    /* Use SQLITE_TRANSIENT to copy the string internally */
    int rc = sqlite3_bind_text(sqlite_stmt, index, value, len, SQLITE_TRANSIENT);
    if (rc != SQLITE_OK) {
        sqlite3 *conn = (sqlite3 *)stmt->db->connection;
        snprintf(stmt->error_msg, sizeof(stmt->error_msg),
                "SQLite bind_text failed: %s", sqlite3_errmsg(conn));
        log_error("%s", stmt->error_msg);
        return -1;
    }

    stmt->bound_count++;
    return 0;
}

/*
 * SQLite: Bind int parameter
 */
static int sqlite_bind_int(db_stmt_t *stmt, int index, int value) {
    sqlite3_stmt *sqlite_stmt = (sqlite3_stmt *)stmt->stmt;

    int rc = sqlite3_bind_int(sqlite_stmt, index, value);
    if (rc != SQLITE_OK) {
        sqlite3 *conn = (sqlite3 *)stmt->db->connection;
        snprintf(stmt->error_msg, sizeof(stmt->error_msg),
                "SQLite bind_int failed: %s", sqlite3_errmsg(conn));
        log_error("%s", stmt->error_msg);
        return -1;
    }

    stmt->bound_count++;
    return 0;
}

/*
 * SQLite: Bind int64 parameter
 */
static int sqlite_bind_int64(db_stmt_t *stmt, int index, long long value) {
    sqlite3_stmt *sqlite_stmt = (sqlite3_stmt *)stmt->stmt;

    int rc = sqlite3_bind_int64(sqlite_stmt, index, value);
    if (rc != SQLITE_OK) {
        sqlite3 *conn = (sqlite3 *)stmt->db->connection;
        snprintf(stmt->error_msg, sizeof(stmt->error_msg),
                "SQLite bind_int64 failed: %s", sqlite3_errmsg(conn));
        log_error("%s", stmt->error_msg);
        return -1;
    }

    stmt->bound_count++;
    return 0;
}

/*
 * SQLite: Bind blob parameter
 */
static int sqlite_bind_blob(db_stmt_t *stmt, int index, const void *value, int len) {
    sqlite3_stmt *sqlite_stmt = (sqlite3_stmt *)stmt->stmt;

    /* Use SQLITE_TRANSIENT to copy the data internally */
    int rc = sqlite3_bind_blob(sqlite_stmt, index, value, len, SQLITE_TRANSIENT);
    if (rc != SQLITE_OK) {
        sqlite3 *conn = (sqlite3 *)stmt->db->connection;
        snprintf(stmt->error_msg, sizeof(stmt->error_msg),
                "SQLite bind_blob failed: %s", sqlite3_errmsg(conn));
        log_error("%s", stmt->error_msg);
        return -1;
    }

    stmt->bound_count++;
    return 0;
}

/*
 * SQLite: Bind NULL parameter
 */
static int sqlite_bind_null(db_stmt_t *stmt, int index) {
    sqlite3_stmt *sqlite_stmt = (sqlite3_stmt *)stmt->stmt;

    int rc = sqlite3_bind_null(sqlite_stmt, index);
    if (rc != SQLITE_OK) {
        sqlite3 *conn = (sqlite3 *)stmt->db->connection;
        snprintf(stmt->error_msg, sizeof(stmt->error_msg),
                "SQLite bind_null failed: %s", sqlite3_errmsg(conn));
        log_error("%s", stmt->error_msg);
        return -1;
    }

    stmt->bound_count++;
    return 0;
}

/* Let go of a write's rows, for the statement to run again or be done with */
static void sqlite_free_rows(db_stmt_t *stmt) {
    for (int i = 0; i < stmt->row_count * stmt->column_count; i++) {
        sqlite3_value_free(stmt->values[i]);
    }
    free(stmt->values);
    stmt->values = NULL;
    stmt->ran = stmt->row = stmt->row_count = stmt->column_count = 0;
}

/*
 * Run a write to its end, keeping the rows its RETURNING gives.
 *
 * SQLite gives them first. Outside a transaction it commits when the statement completes,
 * so a full disk or an I/O error fails the write only then, and whoever reads one row and
 * stops takes a write that was undone for one that was made. PostgreSQL's rows come with
 * the commit done. So these are read to the end, each a few short columns, and the first
 * db_step says whether the write took.
 *
 * Returns: SQLITE_DONE, or an error
 */
static int sqlite_run_write(db_stmt_t *stmt) {
    sqlite3_stmt *sqlite_stmt = (sqlite3_stmt *)stmt->stmt;
    int columns = sqlite3_column_count(sqlite_stmt);
    int capacity = 0, rc;

    while ((rc = sqlite3_step(sqlite_stmt)) == SQLITE_ROW) {
        if (stmt->row_count == capacity) {
            int grown = capacity ? capacity * 2 : 1;
            void *more = realloc(stmt->values, (size_t)grown * (size_t)columns * sizeof(*stmt->values));
            if (!more) return SQLITE_NOMEM;
            stmt->values = more;
            capacity = grown;
        }
        sqlite3_value **row = stmt->values + stmt->row_count * columns;
        int failed = 0;
        for (int i = 0; i < columns; i++) {
            row[i] = sqlite3_value_dup(sqlite3_column_value(sqlite_stmt, i));
            if (!row[i]) failed = 1;
        }
        stmt->column_count = columns;
        stmt->row_count++;
        if (failed) return SQLITE_NOMEM;
    }
    return rc;
}

/* A column of a write's current row; NULL past the last */
static sqlite3_value *sqlite_kept_value(const db_stmt_t *stmt, int col) {
    return stmt->row < stmt->row_count && col >= 0 && col < stmt->column_count
        ? stmt->values[stmt->row * stmt->column_count + col] : NULL;
}

/*
 * SQLite: Execute statement / fetch next row
 */
static int sqlite_step(db_stmt_t *stmt) {
    sqlite3_stmt *sqlite_stmt = (sqlite3_stmt *)stmt->stmt;
    sqlite3 *conn = (sqlite3 *)stmt->db->connection;

    /* Validate all parameters are bound */
    if (stmt->bound_count < stmt->param_count) {
        snprintf(stmt->error_msg, sizeof(stmt->error_msg),
                "Not all parameters bound: %d of %d bound",
                stmt->bound_count, stmt->param_count);
        log_error("%s", stmt->error_msg);
        return -1;
    }

    if (stmt->ran) {
        if (stmt->row < stmt->row_count) stmt->row++;
        return stmt->row < stmt->row_count ? DB_ROW : DB_DONE;
    }

    int rc;
    if (sqlite3_column_count(sqlite_stmt) > 0 && !sqlite3_stmt_readonly(sqlite_stmt) &&
        sqlite3_get_autocommit(conn)) {
        rc = sqlite_run_write(stmt);
        if (rc == SQLITE_DONE) {
            stmt->ran = 1;
            return stmt->row_count > 0 ? DB_ROW : DB_DONE;
        }
    } else {
        rc = sqlite3_step(sqlite_stmt);
    }

    if (rc == SQLITE_ROW) {
        return DB_ROW;
    } else if (rc == SQLITE_DONE) {
        return DB_DONE;
    } else {
        snprintf(stmt->error_msg, sizeof(stmt->error_msg),
                "SQLite step failed: %s", sqlite3_errmsg(conn));
        log_error("%s", stmt->error_msg);
        return -1;
    }
}

/*
 * SQLite: Reset statement
 */
static int sqlite_reset(db_stmt_t *stmt) {
    sqlite3_stmt *sqlite_stmt = (sqlite3_stmt *)stmt->stmt;

    sqlite_free_rows(stmt);
    int rc = sqlite3_reset(sqlite_stmt);
    if (rc != SQLITE_OK) {
        sqlite3 *conn = (sqlite3 *)stmt->db->connection;
        snprintf(stmt->error_msg, sizeof(stmt->error_msg),
                "SQLite reset failed: %s", sqlite3_errmsg(conn));
        log_error("%s", stmt->error_msg);
        return -1;
    }

    /* Reset bindings cleared, need to rebind parameters */
    stmt->bound_count = 0;

    return 0;
}

/*
 * SQLite: Get text column
 */
static const char *sqlite_column_text(db_stmt_t *stmt, int col) {
    if (stmt->ran) {
        sqlite3_value *v = sqlite_kept_value(stmt, col);
        return v ? (const char *)sqlite3_value_text(v) : NULL;
    }
    return (const char *)sqlite3_column_text((sqlite3_stmt *)stmt->stmt, col);
}

/*
 * SQLite: Get int column
 */
static int sqlite_column_int(db_stmt_t *stmt, int col) {
    if (stmt->ran) {
        sqlite3_value *v = sqlite_kept_value(stmt, col);
        return v ? sqlite3_value_int(v) : 0;
    }
    return sqlite3_column_int((sqlite3_stmt *)stmt->stmt, col);
}

/*
 * SQLite: Get int64 column
 */
static long long sqlite_column_int64(db_stmt_t *stmt, int col) {
    if (stmt->ran) {
        sqlite3_value *v = sqlite_kept_value(stmt, col);
        return v ? sqlite3_value_int64(v) : 0;
    }
    return sqlite3_column_int64((sqlite3_stmt *)stmt->stmt, col);
}

/*
 * SQLite: Get blob column
 */
static const void *sqlite_column_blob(db_stmt_t *stmt, int col) {
    if (stmt->ran) {
        sqlite3_value *v = sqlite_kept_value(stmt, col);
        return v ? sqlite3_value_blob(v) : NULL;
    }
    return sqlite3_column_blob((sqlite3_stmt *)stmt->stmt, col);
}

/*
 * SQLite: Get column size in bytes
 */
static int sqlite_column_bytes(db_stmt_t *stmt, int col) {
    if (stmt->ran) {
        sqlite3_value *v = sqlite_kept_value(stmt, col);
        return v ? sqlite3_value_bytes(v) : 0;
    }
    return sqlite3_column_bytes((sqlite3_stmt *)stmt->stmt, col);
}

/*
 * SQLite: Get column type
 */
static int sqlite_column_type(db_stmt_t *stmt, int col) {
    int sqlite_type;
    if (stmt->ran) {
        sqlite3_value *v = sqlite_kept_value(stmt, col);
        sqlite_type = v ? sqlite3_value_type(v) : SQLITE_NULL;
    } else {
        sqlite_type = sqlite3_column_type((sqlite3_stmt *)stmt->stmt, col);
    }

    /* Map SQLite types to our type constants */
    switch (sqlite_type) {
        case SQLITE_INTEGER: return DB_INTEGER;
        case SQLITE_FLOAT:   return DB_FLOAT;
        case SQLITE_TEXT:    return DB_TEXT;
        case SQLITE_BLOB:    return DB_BLOB;
        case SQLITE_NULL:    return DB_NULL;
        default:             return DB_NULL;
    }
}

/*
 * SQLite: Finalize statement: a kept one goes back to its slot, run and unbound, since
 * token hashes and sealed values are among what's bound
 */
static int sqlite_finalize(db_stmt_t *stmt) {
    if (!stmt || !stmt->stmt) {
        return 0;
    }

    sqlite3_stmt *sqlite_stmt = (sqlite3_stmt *)stmt->stmt;
    sqlite_free_rows(stmt);
    int rc;
    if (stmt->kept) {
        rc = sqlite3_reset(sqlite_stmt);
        sqlite3_clear_bindings(sqlite_stmt);
        stmt->kept->in_use = 0;
    } else {
        rc = sqlite3_finalize(sqlite_stmt);
    }

    if (rc != SQLITE_OK) {
        sqlite3 *conn = (sqlite3 *)stmt->db->connection;
        snprintf(stmt->error_msg, sizeof(stmt->error_msg),
                "SQLite finalize failed: %s", sqlite3_errmsg(conn));
        log_error("%s", stmt->error_msg);
        free(stmt);
        return -1;
    }

    free(stmt);
    return 0;
}

#endif /* DB_BACKEND_SQLITE */

/* ============================================================================
 * PostgreSQL Backend (conditionally compiled)
 * ============================================================================ */

#ifdef DB_BACKEND_POSTGRESQL

/* PostgreSQL type OIDs for blob decoding */
#define PG_BOOL_OID    16
#define PG_BYTEA_OID   17
#define PG_INT8_OID    20
#define PG_INT4_OID    23
#define PG_TEXT_OID    25
#define PG_UUID_OID    2950

/*
 * Why a statement or connection failed, for the log line, as sqlite3_errmsg
 * gives SQLite's. A statement's primary message only: its DETAIL can quote key
 * values. Else the connection's message, which spans lines; it's folded onto one.
 */
static void pg_reason(const PGresult *result, const PGconn *conn, char *out, size_t size) {
    const char *msg = result ? PQresultErrorField(result, PG_DIAG_MESSAGE_PRIMARY) : NULL;
    if (!msg) msg = conn ? PQerrorMessage(conn) : "";
    size_t n = 0;
    for (const char *c = msg; *c && n + 1 < size; c++) {
        out[n++] = (*c == '\n' || *c == '\r') ? ' ' : *c;
    }
    while (n > 0 && out[n - 1] == ' ') n--;
    out[n] = '\0';
}

/*
 * What every session is set to, at connect and after a reconnect.
 *
 * timezone: the schema's timestamps have no time zone, and C's time(NULL) is UTC epoch,
 * so PostgreSQL must read naive timestamps as UTC for EXTRACT(EPOCH FROM ...) to agree.
 *
 * enable_mergejoin: every statement here looks rows up by key, which a merge join never
 * suits. With statistics taken while only the earliest accounts had signed in, the
 * planner takes one to join a later account's session or token to its account, expecting
 * to stop at the first pins it knows, and walks the account index from its start to that
 * account.
 */
#define PG_SESSION_SETTINGS "SET timezone = 'UTC'; SET enable_mergejoin = off"

/*
 * Connect to PostgreSQL database
 */
static int pg_connect(db_handle_t *db, const char *connection_string) {
    PGconn *conn = PQconnectdb(connection_string);
    if (PQstatus(conn) != CONNECTION_OK) {
        char reason[384];
        pg_reason(NULL, conn, reason, sizeof(reason));
        snprintf(db->error_msg, sizeof(db->error_msg),
                 "PostgreSQL connection failed: %s", reason);
        log_error("%s", db->error_msg);
        PQfinish(conn);
        return -1;
    }

    db->connection = conn;

    PGresult *settings = PQexec(conn, PG_SESSION_SETTINGS);
    if (PQresultStatus(settings) != PGRES_COMMAND_OK) {
        str_copy(db->error_msg, sizeof(db->error_msg),
                 "Failed to set the session's settings on a new connection");
        log_error("%s", db->error_msg);
        PQclear(settings);
        PQfinish(conn);
        db->connection = NULL;
        return -1;
    }
    PQclear(settings);

    log_debug("PostgreSQL connected successfully");
    return 0;
}

/* A new session has none of the statements this one prepared */
static void pg_prepared_clear(db_handle_t *db) {
    for (int i = 0; i < KEPT_MAX; i++) free(db->kept[i].sql);
    memset(db->kept, 0, sizeof(db->kept));
}

/*
 * Disconnect from PostgreSQL database
 */
static int pg_disconnect(db_handle_t *db) {
    PGconn *conn = (PGconn *)db->connection;
    pg_prepared_clear(db);
    if (conn) {
        PQfinish(conn);
        db->connection = NULL;
    }
    return 0;
}

/*
 * While the database's host gives no answer, one connection tries it at a time. An
 * attempt takes all of connect_timeout to fail, and a worker waiting it out serves
 * nothing else, /health included; with every worker taking its turn, few requests
 * would be answered until the host came back. So after an attempt that timed out, the
 * next waits PG_RETRY_PAUSE_MS, one connection makes it, and the statements of the
 * others fail at once meanwhile. An attempt refused at once, as while PostgreSQL
 * restarts, costs nothing to repeat, so each connection makes its own.
 */
#define PG_RETRY_PAUSE_MS 5000

/* When the next attempt may start, monotonic ms: 0 while the host answers, LLONG_MAX
 * while one connection makes the attempt */
static _Atomic long long pg_retry_at;

static long long monotonic_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/*
 * Reconnect a dead PostgreSQL connection in place.
 * Uses PQreset (libpq re-establishes using original connect params).
 * Returns 0 on success, -1 if reconnect failed or another attempt comes first.
 */
static int pg_reconnect(db_handle_t *db) {
    PGconn *conn = (PGconn *)db->connection;
    long long started = monotonic_ms();
    long long due = atomic_load(&pg_retry_at);

    if (due != 0 && (started < due ||
                     !atomic_compare_exchange_strong(&pg_retry_at, &due, LLONG_MAX))) {
        return -1;
    }

    log_warn("PostgreSQL connection lost, attempting reconnect...");
    PQreset(conn);

    /* A new session: the hook holds again before it runs anything else */
    db->session_ready = 0;
    pg_prepared_clear(db);

    int connected = PQstatus(conn) == CONNECTION_OK;
    long long now = monotonic_ms();
    atomic_store(&pg_retry_at, connected || now - started < 1000 ? 0 : now + PG_RETRY_PAUSE_MS);

    if (!connected) {
        char reason[384];
        pg_reason(NULL, conn, reason, sizeof(reason));
        snprintf(db->error_msg, sizeof(db->error_msg),
                 "PostgreSQL reconnect failed: %s", reason);
        log_error("%s", db->error_msg);
        return -1;
    }

    PGresult *settings = PQexec(conn, PG_SESSION_SETTINGS);
    if (PQresultStatus(settings) != PGRES_COMMAND_OK) {
        log_error("Failed to set the session's settings after a reconnect");
        PQclear(settings);
        return -1;
    }
    PQclear(settings);

    log_info("PostgreSQL reconnected successfully");
    return 0;
}

/*
 * The session hook must hold before this connection runs a statement: once at
 * connect, and again after every reconnect. Returns 0, or -1 if it doesn't (the
 * statement isn't run).
 */
static int pg_session_gate(db_handle_t *db) {
    /* A connection already known to be dead, whose last reconnect failed or waited for
     * another's: tried again now, or this statement would be one more to fail on it once
     * the database is back. It has no transaction open to carry on. */
    if (PQstatus((PGconn *)db->connection) == CONNECTION_BAD && pg_reconnect(db) != 0) {
        str_copy(db->error_msg, sizeof(db->error_msg), "No connection to PostgreSQL");
        log_error("%s", db->error_msg);
        return -1;
    }

    if (!db->session_hook || db->session_ready || db->in_session_hook) return 0;
    db->in_session_hook = 1;
    int rc = db->session_hook(db);
    db->in_session_hook = 0;
    db->session_ready = rc == 0;
    if (rc != 0) {
        str_copy(db->error_msg, sizeof(db->error_msg),
                 "This connection's session doesn't hold what it must to run statements");
        return -1;
    }
    return 0;
}

/*
 * Execute SQL directly (no parameters, no result set)
 */
static int pg_execute(db_handle_t *db, const char *sql) {
    if (pg_session_gate(db) != 0) return -1;
    PGconn *conn = (PGconn *)db->connection;
    PGresult *result = PQexec(conn, sql);
    ExecStatusType status = PQresultStatus(result);

    if (status != PGRES_COMMAND_OK && status != PGRES_TUPLES_OK) {
        char reason[384];
        pg_reason(result, conn, reason, sizeof(reason));
        snprintf(db->error_msg, sizeof(db->error_msg),
                 "PostgreSQL execute failed: %s", reason);
        log_error("%s", db->error_msg);
        PQclear(result);
        if (PQstatus(conn) == CONNECTION_BAD)
            pg_reconnect(db);
        return -1;
    }

    PQclear(result);
    return 0;
}

/*
 * Execute SQL and collect results into db_result_t
 */
static int pg_query(db_handle_t *db, const char *sql, db_result_t **out) {
    if (pg_session_gate(db) != 0) return -1;
    PGconn *conn = (PGconn *)db->connection;
    PGresult *pg_result = PQexec(conn, sql);
    ExecStatusType status = PQresultStatus(pg_result);

    if (status != PGRES_TUPLES_OK) {
        char reason[384];
        pg_reason(pg_result, conn, reason, sizeof(reason));
        snprintf(db->error_msg, sizeof(db->error_msg),
                 "PostgreSQL query failed: %s", reason);
        log_error("%s", db->error_msg);
        PQclear(pg_result);
        if (PQstatus(conn) == CONNECTION_BAD)
            pg_reconnect(db);
        return -1;
    }

    int row_count = PQntuples(pg_result);
    int col_count = PQnfields(pg_result);

    /* Allocate result structure */
    db_result_t *result = calloc(1, sizeof(db_result_t));
    if (!result) {
        log_error("Failed to allocate result structure");
        PQclear(pg_result);
        return -1;
    }

    result->row_count = row_count;
    result->column_count = col_count;

    /* Row data */
    if (row_count > 0) {
        result->data = calloc(row_count, sizeof(char **));
        if (!result->data) {
            free(result);
            PQclear(pg_result);
            return -1;
        }

        for (int r = 0; r < row_count; r++) {
            result->data[r] = calloc(col_count, sizeof(char *));
            if (!result->data[r]) {
                log_error("Failed to allocate row data");
                db_result_free(result);
                PQclear(pg_result);
                return -1;
            }

            for (int c = 0; c < col_count; c++) {
                if (PQgetisnull(pg_result, r, c)) {
                    result->data[r][c] = NULL;
                } else {
                    result->data[r][c] = str_dup(PQgetvalue(pg_result, r, c));
                    if (!result->data[r][c]) {
                        log_error("Failed to duplicate cell value");
                        db_result_free(result);
                        PQclear(pg_result);
                        return -1;
                    }
                }
            }
        }
    }

    PQclear(pg_result);
    *out = result;
    return 0;
}

/*
 * Count maximum $N parameter placeholder in SQL string
 */
static int pg_count_params(const char *sql) {
    int max_param = 0;
    const char *p = sql;

    while ((p = strchr(p, '$')) != NULL) {
        p++;
        if (*p >= '1' && *p <= '9') {
            int n = 0;
            while (*p >= '0' && *p <= '9') {
                n = n * 10 + (*p - '0');
                p++;
            }
            if (n > max_param) {
                max_param = n;
            }
        }
    }

    return max_param;
}

/*
 * Free parameter buffers allocated during binding
 */
static void pg_free_param_bufs(db_stmt_t *stmt) {
    if (!stmt->pg_param_bufs) return;
    for (int i = 0; i < stmt->param_count; i++) {
        free(stmt->pg_param_bufs[i]);
        stmt->pg_param_bufs[i] = NULL;
    }
}

/*
 * Clear parameter values (for reset/rebind)
 */
static void pg_clear_params(db_stmt_t *stmt) {
    pg_free_param_bufs(stmt);
    if (stmt->pg_param_values) {
        memset(stmt->pg_param_values, 0, stmt->param_count * sizeof(char *));
    }
    if (stmt->pg_param_lengths) {
        memset(stmt->pg_param_lengths, 0, stmt->param_count * sizeof(int));
    }
    if (stmt->pg_param_formats) {
        memset(stmt->pg_param_formats, 0, stmt->param_count * sizeof(int));
    }
}

/*
 * Prepare a PostgreSQL statement
 */
static int pg_prepare(db_handle_t *db, db_stmt_t **stmt_out, const char *sql, int once) {
    int param_count = pg_count_params(sql);

    db_stmt_t *stmt = calloc(1, sizeof(db_stmt_t));
    if (!stmt) {
        log_error("Failed to allocate statement");
        return -1;
    }

    stmt->type = DB_TYPE_POSTGRESQL;
    stmt->db = db;
    stmt->once = once;
    stmt->param_count = param_count;
    stmt->bound_count = 0;
    stmt->pg_executed = 0;
    stmt->pg_current_row = -1;
    stmt->pg_total_rows = 0;
    stmt->pg_result = NULL;
    stmt->pg_blob_buf = NULL;
    stmt->pg_blob_len = 0;
    stmt->pg_blob_col = -1;

    /* Duplicate SQL string */
    stmt->pg_query = str_dup(sql);
    if (!stmt->pg_query) {
        log_error("Failed to duplicate SQL");
        free(stmt);
        return -1;
    }

    /* Allocate parameter arrays */
    if (param_count > 0) {
        stmt->pg_param_values = calloc(param_count, sizeof(char *));
        stmt->pg_param_lengths = calloc(param_count, sizeof(int));
        stmt->pg_param_formats = calloc(param_count, sizeof(int));
        stmt->pg_param_bufs = calloc(param_count, sizeof(char *));

        if (!stmt->pg_param_values || !stmt->pg_param_lengths ||
            !stmt->pg_param_formats || !stmt->pg_param_bufs) {
            log_error("Failed to allocate parameter arrays");
            free(stmt->pg_query);
            free(stmt->pg_param_values);
            free(stmt->pg_param_lengths);
            free(stmt->pg_param_formats);
            free(stmt->pg_param_bufs);
            free(stmt);
            return -1;
        }
    }

    *stmt_out = stmt;
    return 0;
}

/*
 * Bind text parameter
 */
static int pg_bind_text(db_stmt_t *stmt, int index, const char *value, int len) {
    int idx = index - 1;  /* Convert 1-based to 0-based */
    if (idx < 0 || idx >= stmt->param_count) {
        log_error("Parameter index %d out of range (1-%d)", index, stmt->param_count);
        return -1;
    }

    /* Free any previous buffer for this param slot */
    free(stmt->pg_param_bufs[idx]);
    stmt->pg_param_bufs[idx] = NULL;

    if (len < 0) {
        /* Null-terminated string, store pointer directly.
         * Caller must keep the string alive until db_step(). */
        stmt->pg_param_values[idx] = (char *)value;
    } else {
        /* Explicit length: must copy and null-terminate */
        char *buf = malloc(len + 1);
        if (!buf) {
            log_error("Failed to allocate text param buffer");
            return -1;
        }
        memcpy(buf, value, len);
        buf[len] = '\0';
        stmt->pg_param_bufs[idx] = buf;
        stmt->pg_param_values[idx] = buf;
    }

    stmt->pg_param_lengths[idx] = 0;  /* Text format */
    stmt->pg_param_formats[idx] = 0;  /* Text format */
    stmt->bound_count++;
    return 0;
}

/*
 * Bind integer parameter (convert to text)
 */
static int pg_bind_int(db_stmt_t *stmt, int index, int value) {
    int idx = index - 1;
    if (idx < 0 || idx >= stmt->param_count) {
        log_error("Parameter index %d out of range (1-%d)", index, stmt->param_count);
        return -1;
    }

    char *buf = malloc(16);
    if (!buf) {
        log_error("Failed to allocate int param buffer");
        return -1;
    }

    snprintf(buf, 16, "%d", value);

    free(stmt->pg_param_bufs[idx]);
    stmt->pg_param_bufs[idx] = buf;
    stmt->pg_param_values[idx] = buf;
    stmt->pg_param_lengths[idx] = 0;
    stmt->pg_param_formats[idx] = 0;
    stmt->bound_count++;
    return 0;
}

/*
 * Bind 64-bit integer parameter (convert to text)
 */
static int pg_bind_int64(db_stmt_t *stmt, int index, long long value) {
    int idx = index - 1;
    if (idx < 0 || idx >= stmt->param_count) {
        log_error("Parameter index %d out of range (1-%d)", index, stmt->param_count);
        return -1;
    }

    char *buf = malloc(24);
    if (!buf) {
        log_error("Failed to allocate int64 param buffer");
        return -1;
    }

    snprintf(buf, 24, "%lld", value);

    free(stmt->pg_param_bufs[idx]);
    stmt->pg_param_bufs[idx] = buf;
    stmt->pg_param_values[idx] = buf;
    stmt->pg_param_lengths[idx] = 0;
    stmt->pg_param_formats[idx] = 0;
    stmt->bound_count++;
    return 0;
}

/*
 * Bind blob parameter: the bytes themselves, in binary format, which PostgreSQL
 * reads as whatever type the statement gives the parameter: a uuid takes its 16
 * bytes, a bytea any number. In text format the type would have to be guessed
 * from the length, and a 16-byte bytea guessed to be a uuid would be stored as
 * the uuid's 36 characters.
 */
static int pg_bind_blob(db_stmt_t *stmt, int index, const void *value, int len) {
    int idx = index - 1;
    if (idx < 0 || idx >= stmt->param_count) {
        log_error("Parameter index %d out of range (1-%d)", index, stmt->param_count);
        return -1;
    }
    if (len < 0 || (len > 0 && !value)) {
        log_error("Invalid blob for parameter %d", index);
        return -1;
    }

    char *buf = malloc(len > 0 ? (size_t)len : 1);
    if (!buf) {
        log_error("Failed to allocate blob param buffer");
        return -1;
    }
    if (len > 0) memcpy(buf, value, (size_t)len);

    free(stmt->pg_param_bufs[idx]);
    stmt->pg_param_bufs[idx] = buf;
    stmt->pg_param_values[idx] = buf;
    stmt->pg_param_lengths[idx] = len;
    stmt->pg_param_formats[idx] = 1;  /* Binary format */
    stmt->bound_count++;
    return 0;
}

/*
 * Bind NULL parameter
 */
static int pg_bind_null(db_stmt_t *stmt, int index) {
    int idx = index - 1;
    if (idx < 0 || idx >= stmt->param_count) {
        log_error("Parameter index %d out of range (1-%d)", index, stmt->param_count);
        return -1;
    }

    free(stmt->pg_param_bufs[idx]);
    stmt->pg_param_bufs[idx] = NULL;
    stmt->pg_param_values[idx] = NULL;
    stmt->pg_param_lengths[idx] = 0;
    stmt->pg_param_formats[idx] = 0;
    stmt->bound_count++;
    return 0;
}

/*
 * A connection prepares a statement on the server the first time it runs, and sends its
 * parameters alone from then on. Its name is a serial, never reused, so a statement
 * forgotten (pg_step) can't meet its old one again.
 *
 * Returns the statement's slot, prepared; or NULL, with *failure the result saying why
 * it couldn't be prepared, or NULL when there's no room for it (sent as text).
 */
static kept_stmt_t *pg_prepared_entry(db_handle_t *db, const char *sql, PGresult **failure) {
    *failure = NULL;

    unsigned int hash;
    kept_stmt_t *entry = kept_slot(db, sql, &hash);
    if (!entry) return NULL;
    if (entry->ready) return entry;

    char *copy = entry->sql ? entry->sql : str_dup(sql);
    if (!copy) return NULL;

    char name[16];
    snprintf(name, sizeof(name), "s%u", db->pg_prepared_serial + 1);
    PGresult *result = PQprepare((PGconn *)db->connection, name, sql, 0, NULL);
    if (PQresultStatus(result) != PGRES_COMMAND_OK) {
        if (!entry->sql) free(copy);
        *failure = result;
        return NULL;
    }
    PQclear(result);

    entry->sql = copy;
    entry->hash = hash;
    entry->serial = ++db->pg_prepared_serial;
    entry->ready = 1;
    return entry;
}

/*
 * Execute prepared statement / advance cursor
 */
static int pg_step(db_stmt_t *stmt) {
    /* Validate all parameters are bound */
    if (stmt->bound_count < stmt->param_count) {
        snprintf(stmt->error_msg, sizeof(stmt->error_msg),
                 "Not all parameters bound: %d/%d", stmt->bound_count, stmt->param_count);
        log_error("%s", stmt->error_msg);
        return -1;
    }

    if (!stmt->pg_executed) {
        /* First call: execute the query */
        if (pg_session_gate(stmt->db) != 0) return -1;
        PGconn *conn = (PGconn *)stmt->db->connection;

        PGresult *failure = NULL;
        kept_stmt_t *prepared = stmt->once ? NULL
                                           : pg_prepared_entry(stmt->db, stmt->pg_query, &failure);
        if (prepared) {
            char name[16];
            snprintf(name, sizeof(name), "s%u", prepared->serial);
            stmt->pg_result = PQexecPrepared(conn,
                name,
                stmt->param_count,
                (const char * const *)stmt->pg_param_values,
                stmt->pg_param_lengths,
                stmt->pg_param_formats,
                0);                  /* Text format results */
        } else if (failure) {
            stmt->pg_result = failure;
        } else {
            stmt->pg_result = PQexecParams(conn,
                stmt->pg_query,
                stmt->param_count,
                NULL,                /* Let server infer types */
                (const char * const *)stmt->pg_param_values,
                stmt->pg_param_lengths,
                stmt->pg_param_formats,
                0);                  /* Text format results */
        }

        ExecStatusType status = PQresultStatus(stmt->pg_result);

        if (status != PGRES_TUPLES_OK && status != PGRES_COMMAND_OK) {
            /* "cached plan must not change result type": a column's type changed under it
             * (DDL run by hand while the server serves). Prepared anew, it works again. */
            const char *state = PQresultErrorField(stmt->pg_result, PG_DIAG_SQLSTATE);
            if (prepared && state && strcmp(state, "0A000") == 0) prepared->ready = 0;

            char reason[384];
            pg_reason(stmt->pg_result, conn, reason, sizeof(reason));
            snprintf(stmt->error_msg, sizeof(stmt->error_msg),
                     "PostgreSQL step failed: %s", reason);
            log_error("%s", stmt->error_msg);
            PQclear(stmt->pg_result);
            stmt->pg_result = NULL;
            if (PQstatus(conn) == CONNECTION_BAD)
                pg_reconnect(stmt->db);
            return -1;
        }

        stmt->pg_executed = 1;

        if (status == PGRES_COMMAND_OK) {
            /* INSERT/UPDATE/DELETE with no RETURNING — no rows */
            stmt->pg_total_rows = 0;
            return DB_DONE;
        }

        /* TUPLES_OK — may have rows */
        stmt->pg_total_rows = PQntuples(stmt->pg_result);
        if (stmt->pg_total_rows == 0) {
            return DB_DONE;
        }

        stmt->pg_current_row = 0;
        return DB_ROW;
    }

    /* Subsequent calls: advance cursor */
    /* Free previous blob decode if any */
    free(stmt->pg_blob_buf);
    stmt->pg_blob_buf = NULL;
    stmt->pg_blob_len = 0;
    stmt->pg_blob_col = -1;

    stmt->pg_current_row++;
    if (stmt->pg_current_row < stmt->pg_total_rows) {
        return DB_ROW;
    }

    return DB_DONE;
}

/*
 * Reset statement for reuse
 */
static int pg_reset(db_stmt_t *stmt) {
    if (stmt->pg_result) {
        PQclear(stmt->pg_result);
        stmt->pg_result = NULL;
    }

    free(stmt->pg_blob_buf);
    stmt->pg_blob_buf = NULL;
    stmt->pg_blob_len = 0;
    stmt->pg_blob_col = -1;

    pg_clear_params(stmt);

    stmt->pg_executed = 0;
    stmt->pg_current_row = -1;
    stmt->pg_total_rows = 0;
    stmt->bound_count = 0;

    return 0;
}

/*
 * Helper: decode a single hex character to its value (0-15)
 * Returns -1 on invalid input
 */
static int hex_char_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/*
 * Decode a UUID string "550e8400-e29b-41d4-a716-446655440000" to 16 raw bytes
 * Returns 0 on success, -1 on error
 */
static int pg_decode_uuid(const char *str, unsigned char *out) {
    int byte_idx = 0;
    for (const char *p = str; *p && byte_idx < 16; p++) {
        if (*p == '-') continue;
        int hi = hex_char_val(*p);
        p++;
        if (!*p) return -1;
        int lo = hex_char_val(*p);
        if (hi < 0 || lo < 0) return -1;
        out[byte_idx++] = (unsigned char)((hi << 4) | lo);
    }
    return (byte_idx == 16) ? 0 : -1;
}

/*
 * Get column value as text
 */
static const char *pg_column_text(db_stmt_t *stmt, int col) {
    if (!stmt->pg_result || stmt->pg_current_row < 0) return NULL;
    if (PQgetisnull(stmt->pg_result, stmt->pg_current_row, col)) return NULL;
    return PQgetvalue(stmt->pg_result, stmt->pg_current_row, col);
}

/*
 * Get column value as integer
 */
static int pg_column_int(db_stmt_t *stmt, int col) {
    const char *val = pg_column_text(stmt, col);
    if (!val) return 0;

    /* Handle PostgreSQL boolean text format */
    if (val[0] == 't' && val[1] == '\0') return 1;
    if (val[0] == 'f' && val[1] == '\0') return 0;

    return atoi(val);
}

/*
 * Get column value as 64-bit integer
 */
static long long pg_column_int64(db_stmt_t *stmt, int col) {
    const char *val = pg_column_text(stmt, col);
    if (!val) return 0;
    return strtoll(val, NULL, 10);
}

/*
 * Get column value as raw blob bytes
 * Decodes UUID text or bytea hex format. Stores result in stmt->pg_blob_buf.
 * Returned pointer valid until next column_blob/step/reset/finalize.
 */
static const void *pg_column_blob(db_stmt_t *stmt, int col) {
    if (!stmt->pg_result || stmt->pg_current_row < 0) return NULL;
    if (PQgetisnull(stmt->pg_result, stmt->pg_current_row, col)) return NULL;

    /* Free previous decode; what this one gives is this column's (a failed one
       leaves its length 0) */
    free(stmt->pg_blob_buf);
    stmt->pg_blob_buf = NULL;
    stmt->pg_blob_len = 0;
    stmt->pg_blob_col = col;

    Oid col_type = PQftype(stmt->pg_result, col);
    const char *val = PQgetvalue(stmt->pg_result, stmt->pg_current_row, col);

    if (col_type == PG_UUID_OID) {
        /* UUID text: "550e8400-e29b-41d4-a716-446655440000" → 16 bytes */
        stmt->pg_blob_buf = malloc(16);
        if (!stmt->pg_blob_buf) return NULL;
        if (pg_decode_uuid(val, stmt->pg_blob_buf) != 0) {
            free(stmt->pg_blob_buf);
            stmt->pg_blob_buf = NULL;
            log_error("Failed to decode UUID: %s", val);
            return NULL;
        }
        stmt->pg_blob_len = 16;
        return stmt->pg_blob_buf;
    }

    if (col_type == PG_BYTEA_OID) {
        /* bytea hex format: \x0102... → raw bytes */
        size_t decoded_len = 0;
        unsigned char *decoded = PQunescapeBytea((const unsigned char *)val, &decoded_len);
        if (!decoded) {
            log_error("Failed to decode bytea value");
            return NULL;
        }
        /* Copy to our own buffer so we can free with free() consistently */
        stmt->pg_blob_buf = malloc(decoded_len);
        if (!stmt->pg_blob_buf) {
            PQfreemem(decoded);
            return NULL;
        }
        memcpy(stmt->pg_blob_buf, decoded, decoded_len);
        stmt->pg_blob_len = decoded_len;
        PQfreemem(decoded);
        return stmt->pg_blob_buf;
    }

    /* Unknown type: return raw text value as bytes */
    stmt->pg_blob_len = PQgetlength(stmt->pg_result, stmt->pg_current_row, col);
    return val;
}

/*
 * Get a column's length in bytes, as SQLite's does: the column asked for, read
 * before or after its blob or any other column's. PostgreSQL sends a uuid or
 * bytea as text, so its length in bytes is worked out from that text, leaving
 * the decoded blob alone: a uuid is 16, hex bytea ("\x", two digits a byte) is
 * half its digits, and the older escape form is decoded for its length.
 * Straight after db_column_blob on the same column, it's what that read gave,
 * 0 if it failed.
 */
static int pg_column_bytes(db_stmt_t *stmt, int col) {
    if (!stmt->pg_result || stmt->pg_current_row < 0) return 0;
    if (PQgetisnull(stmt->pg_result, stmt->pg_current_row, col)) return 0;

    if (stmt->pg_blob_col == col) return (int)stmt->pg_blob_len;

    int len = PQgetlength(stmt->pg_result, stmt->pg_current_row, col);
    Oid col_type = PQftype(stmt->pg_result, col);
    if (col_type == PG_UUID_OID) return 16;
    if (col_type == PG_BYTEA_OID) {
        const char *val = PQgetvalue(stmt->pg_result, stmt->pg_current_row, col);
        if (len >= 2 && val[0] == '\\' && val[1] == 'x') return (len - 2) / 2;
        size_t decoded_len = 0;
        unsigned char *decoded = PQunescapeBytea((const unsigned char *)val, &decoded_len);
        if (!decoded) return 0;
        PQfreemem(decoded);
        return (int)decoded_len;
    }
    return len;
}

/*
 * Get column type
 */
static int pg_column_type(db_stmt_t *stmt, int col) {
    if (!stmt->pg_result || stmt->pg_current_row < 0) return DB_NULL;
    if (PQgetisnull(stmt->pg_result, stmt->pg_current_row, col)) return DB_NULL;

    Oid oid = PQftype(stmt->pg_result, col);
    switch (oid) {
        case PG_INT4_OID:
        case PG_INT8_OID:
        case PG_BOOL_OID:
            return DB_INTEGER;
        case PG_TEXT_OID:
        case 1043:  /* VARCHAR OID */
            return DB_TEXT;
        case PG_BYTEA_OID:
        case PG_UUID_OID:
            return DB_BLOB;
        default:
            return DB_TEXT;  /* Default to text for unknown types */
    }
}

/*
 * Finalize (clean up) a prepared statement
 */
static int pg_finalize(db_stmt_t *stmt) {
    if (stmt->pg_result) {
        PQclear(stmt->pg_result);
    }

    free(stmt->pg_query);
    pg_free_param_bufs(stmt);
    free(stmt->pg_param_values);
    free(stmt->pg_param_lengths);
    free(stmt->pg_param_formats);
    free(stmt->pg_param_bufs);
    free(stmt->pg_blob_buf);

    free(stmt);
    return 0;
}

#endif /* DB_BACKEND_POSTGRESQL */

/* ============================================================================
 * Public API
 * ============================================================================ */

int db_connect(db_handle_t **db, db_type_t type, const char *connection_string) {
    if (!db || !connection_string) {
        log_error("Invalid arguments to db_connect");
        return -1;
    }

    /* Allocate handle */
    db_handle_t *handle = calloc(1, sizeof(db_handle_t));
    if (!handle) {
        log_error("Failed to allocate database handle");
        return -1;
    }

    handle->type = type;
    handle->connection = NULL;
    handle->error_msg[0] = '\0';

    /* Connect based on type */
    int result = -1;
    switch (type) {
#ifdef DB_BACKEND_SQLITE
        case DB_TYPE_SQLITE:
            result = sqlite_connect(handle, connection_string);
            break;
#endif

#ifdef DB_BACKEND_POSTGRESQL
        case DB_TYPE_POSTGRESQL:
            result = pg_connect(handle, connection_string);
            break;
#endif

        default:
            snprintf(handle->error_msg, sizeof(handle->error_msg),
                    "Database backend not compiled: %d", type);
            log_error("%s", handle->error_msg);
            break;
    }

    if (result != 0) {
        free(handle);
        return -1;
    }

    /* Apply per-connection SQLite pragmas.
     * foreign_keys defaults to OFF and synchronous defaults to FULL;
     * both are per-connection settings that do not persist. */
#ifdef DB_BACKEND_SQLITE
    if (type == DB_TYPE_SQLITE) {
        db_execute_trusted(handle, "PRAGMA foreign_keys = ON;");
        db_execute_trusted(handle, "PRAGMA synchronous = NORMAL;");
    }
#endif

    *db = handle;
    return 0;
}

int db_disconnect(db_handle_t *db) {
    if (!db) {
        return 0;
    }

    int result = -1;
    switch (db->type) {
#ifdef DB_BACKEND_SQLITE
        case DB_TYPE_SQLITE:
            result = sqlite_disconnect(db);
            break;
#endif

#ifdef DB_BACKEND_POSTGRESQL
        case DB_TYPE_POSTGRESQL:
            result = pg_disconnect(db);
            break;
#endif

        default:
            log_error("Database backend not compiled: %d", db->type);
            break;
    }

    free(db);
    return result;
}

int db_set_session_hook(db_handle_t *db, db_session_hook_t hook) {
    if (!db || !hook) {
        log_error("Invalid arguments to db_set_session_hook");
        return -1;
    }
    db->session_hook = hook;
    db->in_session_hook = 1;
    int rc = hook(db);
    db->in_session_hook = 0;
    db->session_ready = rc == 0;
    return rc;
}

int db_execute_trusted(db_handle_t *db, const char *sql, ...) {
    if (!db || !sql) {
        log_error("Invalid arguments to db_execute_trusted");
        return -1;
    }

    /* Format SQL with variadic args */
    char formatted_sql[MAX_SQL_LENGTH];
    va_list args;
    va_start(args, sql);
    int format_result = format_sql(formatted_sql, sizeof(formatted_sql), sql, args);
    va_end(args);

    if (format_result != 0) {
        return -1;
    }

    /* Execute based on type */
    switch (db->type) {
#ifdef DB_BACKEND_SQLITE
        case DB_TYPE_SQLITE:
            return sqlite_execute(db, formatted_sql);
#endif

#ifdef DB_BACKEND_POSTGRESQL
        case DB_TYPE_POSTGRESQL:
            return pg_execute(db, formatted_sql);
#endif

        default:
            log_error("Database backend not compiled: %d", db->type);
            return -1;
    }
}

int db_execute_direct(db_handle_t *db, const char *sql) {
    if (!db || !sql) {
        log_error("Invalid arguments to db_execute_direct");
        return -1;
    }

    /* Execute directly without formatting */
    switch (db->type) {
#ifdef DB_BACKEND_SQLITE
        case DB_TYPE_SQLITE:
            return sqlite_execute(db, sql);
#endif

#ifdef DB_BACKEND_POSTGRESQL
        case DB_TYPE_POSTGRESQL:
            return pg_execute(db, sql);
#endif

        default:
            log_error("Database backend not compiled: %d", db->type);
            return -1;
    }
}

int db_query(db_handle_t *db, db_result_t **result, const char *sql, ...) {
    if (!db || !result || !sql) {
        log_error("Invalid arguments to db_query");
        return -1;
    }

    /* Format SQL with variadic args */
    char formatted_sql[MAX_SQL_LENGTH];
    va_list args;
    va_start(args, sql);
    int format_result = format_sql(formatted_sql, sizeof(formatted_sql), sql, args);
    va_end(args);

    if (format_result != 0) {
        return -1;
    }

    /* Query based on type */
    switch (db->type) {
#ifdef DB_BACKEND_SQLITE
        case DB_TYPE_SQLITE:
            return sqlite_query(db, result, formatted_sql);
#endif

#ifdef DB_BACKEND_POSTGRESQL
        case DB_TYPE_POSTGRESQL:
            return pg_query(db, formatted_sql, result);
#endif

        default:
            log_error("Database backend not compiled: %d", db->type);
            return -1;
    }
}

int db_result_row_count(db_result_t *result) {
    return result ? result->row_count : 0;
}

const char *db_result_get(db_result_t *result, int row, int col) {
    if (!result || row < 0 || row >= result->row_count ||
        col < 0 || col >= result->column_count) {
        return NULL;
    }
    return result->data[row][col];
}

void db_result_free(db_result_t *result) {
    if (!result) {
        return;
    }

    /* Free data */
    if (result->data) {
        for (int r = 0; r < result->row_count; r++) {
            if (result->data[r]) {
                for (int c = 0; c < result->column_count; c++) {
                    free(result->data[r][c]);
                }
                free(result->data[r]);
            }
        }
        free(result->data);
    }

    free(result);
}

/* ============================================================================
 * Prepared Statement API
 * ============================================================================ */

static int prepare(db_handle_t *db, db_stmt_t **stmt, const char *sql, int once) {
    if (!db || !stmt || !sql) {
        log_error("Invalid arguments to db_prepare");
        return -1;
    }

    switch (db->type) {
#ifdef DB_BACKEND_SQLITE
        case DB_TYPE_SQLITE:
            return sqlite_prepare(db, stmt, sql, once);
#endif

#ifdef DB_BACKEND_POSTGRESQL
        case DB_TYPE_POSTGRESQL:
            return pg_prepare(db, stmt, sql, once);
#endif

        default:
            log_error("Database backend not compiled: %d", db->type);
            return -1;
    }
}

int db_prepare(db_handle_t *db, db_stmt_t **stmt, const char *sql) {
    return prepare(db, stmt, sql, 0);
}

int db_prepare_once(db_handle_t *db, db_stmt_t **stmt, const char *sql) {
    return prepare(db, stmt, sql, 1);
}

int db_bind_text(db_stmt_t *stmt, int index, const char *value, int len) {
    if (!stmt || !value) {
        log_error("Invalid arguments to db_bind_text");
        return -1;
    }

    switch (stmt->type) {
#ifdef DB_BACKEND_SQLITE
        case DB_TYPE_SQLITE:
            return sqlite_bind_text(stmt, index, value, len);
#endif

#ifdef DB_BACKEND_POSTGRESQL
        case DB_TYPE_POSTGRESQL:
            return pg_bind_text(stmt, index, value, len);
#endif

        default:
            log_error("Database backend not compiled: %d", stmt->type);
            return -1;
    }
}

int db_bind_int(db_stmt_t *stmt, int index, int value) {
    if (!stmt) {
        log_error("Invalid arguments to db_bind_int");
        return -1;
    }

    switch (stmt->type) {
#ifdef DB_BACKEND_SQLITE
        case DB_TYPE_SQLITE:
            return sqlite_bind_int(stmt, index, value);
#endif

#ifdef DB_BACKEND_POSTGRESQL
        case DB_TYPE_POSTGRESQL:
            return pg_bind_int(stmt, index, value);
#endif

        default:
            log_error("Database backend not compiled: %d", stmt->type);
            return -1;
    }
}

int db_bind_int64(db_stmt_t *stmt, int index, long long value) {
    if (!stmt) {
        log_error("Invalid arguments to db_bind_int64");
        return -1;
    }

    switch (stmt->type) {
#ifdef DB_BACKEND_SQLITE
        case DB_TYPE_SQLITE:
            return sqlite_bind_int64(stmt, index, value);
#endif

#ifdef DB_BACKEND_POSTGRESQL
        case DB_TYPE_POSTGRESQL:
            return pg_bind_int64(stmt, index, value);
#endif

        default:
            log_error("Database backend not compiled: %d", stmt->type);
            return -1;
    }
}

int db_bind_blob(db_stmt_t *stmt, int index, const void *value, int len) {
    if (!stmt || !value) {
        log_error("Invalid arguments to db_bind_blob");
        return -1;
    }

    switch (stmt->type) {
#ifdef DB_BACKEND_SQLITE
        case DB_TYPE_SQLITE:
            return sqlite_bind_blob(stmt, index, value, len);
#endif

#ifdef DB_BACKEND_POSTGRESQL
        case DB_TYPE_POSTGRESQL:
            return pg_bind_blob(stmt, index, value, len);
#endif

        default:
            log_error("Database backend not compiled: %d", stmt->type);
            return -1;
    }
}

int db_bind_null(db_stmt_t *stmt, int index) {
    if (!stmt) {
        log_error("Invalid arguments to db_bind_null");
        return -1;
    }

    switch (stmt->type) {
#ifdef DB_BACKEND_SQLITE
        case DB_TYPE_SQLITE:
            return sqlite_bind_null(stmt, index);
#endif

#ifdef DB_BACKEND_POSTGRESQL
        case DB_TYPE_POSTGRESQL:
            return pg_bind_null(stmt, index);
#endif

        default:
            log_error("Database backend not compiled: %d", stmt->type);
            return -1;
    }
}

int db_bind_text_or_null(db_stmt_t *stmt, int index, const char *value) {
    return value ? db_bind_text(stmt, index, value, -1) : db_bind_null(stmt, index);
}

int db_step(db_stmt_t *stmt) {
    if (!stmt) {
        log_error("Invalid arguments to db_step");
        return -1;
    }

    switch (stmt->type) {
#ifdef DB_BACKEND_SQLITE
        case DB_TYPE_SQLITE:
            return sqlite_step(stmt);
#endif

#ifdef DB_BACKEND_POSTGRESQL
        case DB_TYPE_POSTGRESQL:
            return pg_step(stmt);
#endif

        default:
            log_error("Database backend not compiled: %d", stmt->type);
            return -1;
    }
}

int db_reset(db_stmt_t *stmt) {
    if (!stmt) {
        log_error("Invalid arguments to db_reset");
        return -1;
    }

    switch (stmt->type) {
#ifdef DB_BACKEND_SQLITE
        case DB_TYPE_SQLITE:
            return sqlite_reset(stmt);
#endif

#ifdef DB_BACKEND_POSTGRESQL
        case DB_TYPE_POSTGRESQL:
            return pg_reset(stmt);
#endif

        default:
            log_error("Database backend not compiled: %d", stmt->type);
            return -1;
    }
}

const char *db_column_text(db_stmt_t *stmt, int col) {
    if (!stmt) {
        return NULL;
    }

    switch (stmt->type) {
#ifdef DB_BACKEND_SQLITE
        case DB_TYPE_SQLITE:
            return sqlite_column_text(stmt, col);
#endif

#ifdef DB_BACKEND_POSTGRESQL
        case DB_TYPE_POSTGRESQL:
            return pg_column_text(stmt, col);
#endif

        default:
            log_error("Database backend not compiled: %d", stmt->type);
            return NULL;
    }
}

int db_column_int(db_stmt_t *stmt, int col) {
    if (!stmt) {
        return 0;
    }

    switch (stmt->type) {
#ifdef DB_BACKEND_SQLITE
        case DB_TYPE_SQLITE:
            return sqlite_column_int(stmt, col);
#endif

#ifdef DB_BACKEND_POSTGRESQL
        case DB_TYPE_POSTGRESQL:
            return pg_column_int(stmt, col);
#endif

        default:
            log_error("Database backend not compiled: %d", stmt->type);
            return 0;
    }
}

long long db_column_int64(db_stmt_t *stmt, int col) {
    if (!stmt) {
        return 0;
    }

    switch (stmt->type) {
#ifdef DB_BACKEND_SQLITE
        case DB_TYPE_SQLITE:
            return sqlite_column_int64(stmt, col);
#endif

#ifdef DB_BACKEND_POSTGRESQL
        case DB_TYPE_POSTGRESQL:
            return pg_column_int64(stmt, col);
#endif

        default:
            log_error("Database backend not compiled: %d", stmt->type);
            return 0;
    }
}

const void *db_column_blob(db_stmt_t *stmt, int col) {
    if (!stmt) {
        return NULL;
    }

    switch (stmt->type) {
#ifdef DB_BACKEND_SQLITE
        case DB_TYPE_SQLITE:
            return sqlite_column_blob(stmt, col);
#endif

#ifdef DB_BACKEND_POSTGRESQL
        case DB_TYPE_POSTGRESQL:
            return pg_column_blob(stmt, col);
#endif

        default:
            log_error("Database backend not compiled: %d", stmt->type);
            return NULL;
    }
}

int db_column_bytes(db_stmt_t *stmt, int col) {
    if (!stmt) {
        return 0;
    }

    switch (stmt->type) {
#ifdef DB_BACKEND_SQLITE
        case DB_TYPE_SQLITE:
            return sqlite_column_bytes(stmt, col);
#endif

#ifdef DB_BACKEND_POSTGRESQL
        case DB_TYPE_POSTGRESQL:
            return pg_column_bytes(stmt, col);
#endif

        default:
            log_error("Database backend not compiled: %d", stmt->type);
            return 0;
    }
}

int db_column_type(db_stmt_t *stmt, int col) {
    if (!stmt) {
        return DB_NULL;
    }

    switch (stmt->type) {
#ifdef DB_BACKEND_SQLITE
        case DB_TYPE_SQLITE:
            return sqlite_column_type(stmt, col);
#endif

#ifdef DB_BACKEND_POSTGRESQL
        case DB_TYPE_POSTGRESQL:
            return pg_column_type(stmt, col);
#endif

        default:
            log_error("Database backend not compiled: %d", stmt->type);
            return DB_NULL;
    }
}

int db_finalize(db_stmt_t *stmt) {
    if (!stmt) {
        return 0;
    }

    switch (stmt->type) {
#ifdef DB_BACKEND_SQLITE
        case DB_TYPE_SQLITE:
            return sqlite_finalize(stmt);
#endif

#ifdef DB_BACKEND_POSTGRESQL
        case DB_TYPE_POSTGRESQL:
            return pg_finalize(stmt);
#endif

        default:
            log_error("Database backend not compiled: %d", stmt->type);
            free(stmt);
            return -1;
    }
}

/* ============================================================================
 * Multi-Record Query Result Helpers
 * ============================================================================ */

/*
 * Append data to result list
 *
 * Single allocation for node + data (cache-friendly).
 * Appends to end of list (preserves insertion order).
 */
int db_results_append(db_result_node_t **head, db_result_node_t **tail,
                      const void *data, size_t size) {
    if (!head || !tail || !data || size == 0) {
        log_error("Invalid arguments to db_results_append");
        return -1;
    }

    /* Allocate node + data in single malloc (flexible array member) */
    db_result_node_t *node = malloc(sizeof(db_result_node_t) + size);
    if (!node) {
        log_error("Failed to allocate result node (%zu bytes)", sizeof(db_result_node_t) + size);
        return -1;
    }

    /* Copy data into flexible array member */
    memcpy(node->data, data, size);
    node->next = NULL;

    /* O(1) append via tail pointer */
    if (*tail) {
        (*tail)->next = node;
    } else {
        *head = node;
    }
    *tail = node;

    return 0;
}

/*
 * Convert linked list to array
 *
 * Allocates contiguous array with exact size.
 * ALWAYS frees the input list (even on malloc failure).
 */
void *db_results_to_array(db_result_node_t *head, int *out_count, size_t elem_size) {
    if (!out_count) {
        log_error("Invalid arguments to db_results_to_array (out_count is NULL)");
        db_results_free(head);
        return NULL;
    }

    if (elem_size == 0) {
        log_error("Invalid arguments to db_results_to_array (elem_size is 0)");
        db_results_free(head);
        *out_count = 0;
        return NULL;
    }

    /* Count nodes */
    int count = 0;
    for (db_result_node_t *n = head; n != NULL; n = n->next) {
        count++;
    }

    *out_count = count;

    /* Handle empty list */
    if (count == 0) {
        db_results_free(head);
        return NULL;
    }

    /* Allocate contiguous array */
    void *array = malloc(count * elem_size);
    if (!array) {
        log_error("Failed to allocate result array (%d elements, %zu bytes each)",
                  count, elem_size);
        db_results_free(head);
        *out_count = 0;
        return NULL;
    }

    /* Copy data from linked list to array */
    char *dest = (char *)array;
    db_result_node_t *node = head;
    for (int i = 0; i < count; i++) {
        memcpy(dest + (i * elem_size), node->data, elem_size);
        node = node->next;
    }

    /* Free linked list */
    db_results_free(head);

    log_debug("Converted result list to array (%d elements, %zu bytes each)",
              count, elem_size);

    return array;
}

/*
 * Free result list without converting
 *
 * NULL-safe, handles partial lists.
 */
void db_results_free(db_result_node_t *head) {
    while (head) {
        db_result_node_t *next = head->next;
        free(head);
        head = next;
    }
}
