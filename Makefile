# Database backend selection (sqlite or postgresql)
# Override with: make DB_BACKEND=postgresql
DB_BACKEND ?= sqlite

# Email support (0 or 1)
# Override with: make EMAIL_SUPPORT=1
EMAIL_SUPPORT ?= 0

# Compiler and flags
CC = gcc
CFLAGS = -Wall -Wextra -std=c11 -O2 -Iinclude
LDFLAGS = -lpthread -lm -ldl -largon2 -lssl -lcrypto

# Goals that compile no database code: the fuzz targets, the str, http and router
# suites (on their own or under test-sanitized), and the email delivery test. A fresh
# clone can run them before it has vendored the 9 MB SQLite amalgamation or
# installed libpq. DB_GOALS is what is left of the named goals without them, or
# `all` when none is named, and the backend checks below run only when it isn't
# empty: one exempt goal on the command line doesn't excuse the others.
NO_DB_GOALS = clean help fuzz fuzz-regress test-str test-http test-router test-email test-sanitized
DB_GOALS = $(if $(MAKECMDGOALS),$(filter-out $(NO_DB_GOALS),$(MAKECMDGOALS)),all)

# Configure database backend
ifeq ($(DB_BACKEND),sqlite)
    CFLAGS += -Ivendor/sqlite -DDB_BACKEND_SQLITE
    DB_VENDOR_SRCS = vendor/sqlite/sqlite3.c
    ifeq ($(wildcard vendor/sqlite/sqlite3.c),)
        ifneq ($(DB_GOALS),)
            $(error SQLite amalgamation not found at vendor/sqlite/sqlite3.c — see vendor/setup_notes.txt)
        endif
    endif
else ifeq ($(DB_BACKEND),postgresql)
    # Resolved once with :=, not per-expansion. CFLAGS is recursive (see the = above),
    # so an inline $(shell) here re-runs pg_config for every rule that expands CFLAGS.
    PG_INCLUDEDIR := $(shell pg_config --includedir 2>/dev/null)
    CFLAGS += -DDB_BACKEND_POSTGRESQL
    LDFLAGS += -lpq
    DB_VENDOR_SRCS =
    ifeq ($(PG_INCLUDEDIR),)
        # Same shape as the amalgamation check above. The append lives in the else
        # rather than after this block because a bare -isystem consumes the NEXT flag
        # as its argument: -fstack-protector-strong silently becomes an include
        # directory and the build succeeds unhardened, with no diagnostic. The exempt
        # goals still compile C, so skipping the $(error) must not leave the bad flag
        # behind.
        ifneq ($(DB_GOALS),)
            $(error pg_config not found — install libpq-dev)
        endif
    else
        # -isystem, not -I: libpq is third-party, and -I would put its headers on the
        # user include chain where -Wall -Wextra applies to them. src/db/db.c includes
        # <libpq-fe.h> and is the only consumer, so nothing depends on the user-path
        # search. -Iinclude still precedes this, so resolution order is unchanged.
        CFLAGS += -isystem $(PG_INCLUDEDIR)
    endif
else
    $(error Invalid DB_BACKEND: $(DB_BACKEND). Must be 'sqlite' or 'postgresql')
endif

# test-postgresql runs the database suites as PostgreSQL builds; refused before
# anything is compiled for SQLite instead
ifneq ($(filter test-postgresql,$(MAKECMDGOALS)),)
    ifneq ($(DB_BACKEND),postgresql)
        $(error test-postgresql runs the PostgreSQL build: make DB_BACKEND=postgresql test-postgresql)
    endif
endif

# Configure email support
ifeq ($(EMAIL_SUPPORT),1)
    CFLAGS += -DEMAIL_SUPPORT
endif

# Security hardening flags (enabled by default)
# - fstack-protector-strong: Stack buffer overflow protection
# - D_FORTIFY_SOURCE=2: Buffer overflow detection in libc (requires -O1+)
# - fPIE: Position-independent executable for ASLR
# - Wformat-security: Warn about dangerous format strings
SECURITY_FLAGS = -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -Wformat -Wformat-security
SECURITY_LDFLAGS = -pie -Wl,-z,relro,-z,now

# Debug flags (use with: make debug)
DEBUG_FLAGS = -g -O0 -DDEBUG
RELEASE_FLAGS = -O2 -DNDEBUG

# Source files (organized by subdirectory)
SERVER_SRCS = src/server/event_loop.c src/server/http.c src/server/router.c
UTIL_SRCS = src/util/log.c src/util/str.c src/util/config.c src/util/data.c src/util/validation.c src/util/json.c src/util/template.c
ifeq ($(EMAIL_SUPPORT),1)
    UTIL_SRCS += src/util/email.c
endif
HANDLER_SRCS = src/handlers/common.c src/handlers/health.c src/handlers/admin.c src/handlers/admin_http.c \
               src/handlers/admin_org_http.c src/handlers/session.c src/handlers/session_http.c \
               src/handlers/oauth.c src/handlers/oauth_http.c src/handlers/static.c \
               src/handlers/mfa.c src/handlers/mfa_http.c \
               src/handlers/rs.c src/handlers/rs_http.c src/handlers/routes.c \
               src/handlers/client_document.c
DB_SRCS = src/db/db.c src/db/db_pool.c src/db/cleaner.c src/db/init/db_init.c src/db/init/db_history.c \
          src/db/instance_lock.c src/db/maintenance.c src/db/encryption_params.c \
          src/db/queries/org.c src/db/queries/user.c src/db/queries/client.c src/db/queries/resource_server.c src/db/queries/oauth.c \
          src/db/queries/mfa.c src/db/queries/secret.c src/db/queries/client_document.c
CRYPTO_SRCS = src/crypto/random.c src/crypto/argon2.c src/crypto/pbkdf2.c src/crypto/password.c src/crypto/hmac.c src/crypto/sha256.c src/crypto/jwt.c src/crypto/signing_keys.c src/crypto/totp.c src/crypto/encrypt.c

SRCS = src/main.c $(SERVER_SRCS) $(UTIL_SRCS) $(HANDLER_SRCS) $(DB_SRCS) $(CRYPTO_SRCS) $(DB_VENDOR_SRCS)
OBJS = $(SRCS:.c=.o)

# The SQLite amalgamation is compiled once, by the %.o rule below, and that object is
# what the server and the test programs that need SQLite link. Compiling the 9 MB file
# is most of a full build.
DB_VENDOR_OBJS = $(DB_VENDOR_SRCS:.c=.o)

# Target executable
TARGET = auth-server

# Default target - builds the server
all: $(TARGET)

# Link object files into executable
$(TARGET): $(OBJS)
	$(CC) $(OBJS) -o $(TARGET) $(LDFLAGS) $(SECURITY_LDFLAGS)
	@echo "Build complete! Run with: ./$(TARGET)"

# Compile .c files into .o files
%.o: %.c
	$(CC) $(CFLAGS) $(SECURITY_FLAGS) -c $< -o $@

# The rule above says foo.o depends on foo.c and nothing else, so editing a header
# leaves every object whose .c file was not also touched linked as-is. A changed struct
# then has two different layouts in one binary: silent memory corruption at runtime
# rather than a build error. Depend all project objects on all project headers instead.
# Coarse, but cheaper than a `make clean`: filter-out keeps the SQLite amalgamation, which
# includes no project header and is the slow part of a full rebuild, out of it. := for the
# same reason as PG_INCLUDEDIR above.
HEADERS := $(shell find include -name '*.h')
$(filter-out vendor/%,$(OBJS)): $(HEADERS)

# Nor does it say foo.o depends on the flags: `make EMAIL_SUPPORT=1` after a plain `make`
# would link the objects already there into a server without email, and say it's complete.
# Each of these files holds the flags its objects were compiled with, and is written only
# when they differ, so an unchanged build compiles nothing. The amalgamation has its own,
# without EMAIL_SUPPORT, which nothing in it reads.
.build-flags: BUILD_FLAGS = $(CC) $(CFLAGS) $(SECURITY_FLAGS)
.build-flags-vendor: BUILD_FLAGS = $(CC) $(filter-out -DEMAIL_SUPPORT,$(CFLAGS)) $(SECURITY_FLAGS)
.build-flags .build-flags-vendor: ALWAYS
	@echo '$(BUILD_FLAGS)' | cmp -s - $@ || echo '$(BUILD_FLAGS)' > $@
$(filter-out vendor/%,$(OBJS)): .build-flags
$(DB_VENDOR_OBJS): .build-flags-vendor
.PHONY: ALWAYS

# Nothing compiles the SQLite amalgamation until vendor/verify-sqlite.sh has checked
# it against approved hashes, however it arrived. Only the object rule compiles it,
# and the check runs whenever that rule is considered rather than once per stamp:
# hashing both files takes a fraction of a second, and a stamp judged by file times
# would trust a replacement whose times were restored, as unzip, cp -p and tar all do.
# Order-only, so a passing check never forces a recompile. test/sanitize.sh, which
# compiles outside make, runs it too.
#
# Nothing built with sanitizer flags depends on the object. test-sanitized appends
# them as a target-specific variable, which make passes down to prerequisites, so it
# would be compiled again under them, and again by the next plain build. The suites
# test-sanitized runs don't link SQLite.
ifeq ($(DB_BACKEND),sqlite)
.PHONY: verify-sqlite
verify-sqlite:
	@sh vendor/verify-sqlite.sh

vendor/sqlite/sqlite3.o: | verify-sqlite
endif

# Debug build (security flags applied except _FORTIFY_SOURCE which requires -O1+)
debug: CFLAGS += $(DEBUG_FLAGS)
debug: SECURITY_FLAGS = -fstack-protector-strong -fPIE -Wformat -Wformat-security
debug: $(TARGET)

# Release build (full security hardening)
release: CFLAGS += $(RELEASE_FLAGS)
release: $(TARGET)

# Clean build artifacts
clean:
	rm -f src/*.o src/**/*.o src/**/**/*.o vendor/**/*.o $(TARGET) test-str test-http test-router test-db test-crypto test-handlers test-handlers-email test-email
	rm -rf fuzz-replay fuzz-replay-http fuzz-replay-jwt fuzz-replay-json fuzz_http fuzz_jwt fuzz_json fuzz_http_replay auth-server-asan .fuzz-work
	rm -f .build-flags .build-flags-vendor
	@echo "Cleaned build artifacts (crash seeds in test/fuzz/crashes/ are kept — they are tests)"

# Test programs

# Where the database suites get databases of their own (test/scratch_db.h)
SCRATCH_DB_SRCS = test/scratch_db.c

test-str:
	$(CC) $(CFLAGS) $(SECURITY_FLAGS) test/test_str.c src/util/str.c src/util/json.c src/util/log.c src/util/validation.c -o test-str $(SECURITY_LDFLAGS)
	@echo "Test built! Run with: ./test-str"

test-http:
	$(CC) $(CFLAGS) $(SECURITY_FLAGS) test/test_http.c src/server/http.c src/handlers/common.c $(UTIL_SRCS) -o test-http $(LDFLAGS) $(SECURITY_LDFLAGS)
	@echo "HTTP parser test built! Run with: ./test-http"

test-router:
	$(CC) $(CFLAGS) $(SECURITY_FLAGS) test/test_router.c src/server/router.c src/server/http.c src/handlers/common.c $(UTIL_SRCS) -o test-router $(LDFLAGS) $(SECURITY_LDFLAGS)
	@echo "Router test built! Run with: ./test-router"

test-db: $(DB_VENDOR_OBJS)
	$(CC) $(CFLAGS) $(SECURITY_FLAGS) test/test_db.c $(SCRATCH_DB_SRCS) $(UTIL_SRCS) $(DB_SRCS) $(CRYPTO_SRCS) $(DB_VENDOR_OBJS) -o test-db $(LDFLAGS) $(SECURITY_LDFLAGS)
	@echo "Database test built! Run with: ./test-db"

test-crypto: $(DB_VENDOR_OBJS)
	$(CC) $(CFLAGS) $(SECURITY_FLAGS) test/test_crypto.c $(CRYPTO_SRCS) $(UTIL_SRCS) $(DB_SRCS) $(DB_VENDOR_OBJS) -o test-crypto $(LDFLAGS) $(SECURITY_LDFLAGS)
	@echo "Crypto test built! Run with: ./test-crypto"

test-handlers: $(DB_VENDOR_OBJS)
	$(CC) $(CFLAGS) $(SECURITY_FLAGS) test/test_handlers.c $(SCRATCH_DB_SRCS) src/server/router.c src/server/http.c $(HANDLER_SRCS) $(UTIL_SRCS) $(DB_SRCS) $(CRYPTO_SRCS) $(DB_VENDOR_OBJS) -o test-handlers $(LDFLAGS) $(SECURITY_LDFLAGS)
	@echo "Handler test built! Run with: ./test-handlers"

# The handler suite again with email support compiled in, whatever EMAIL_SUPPORT says,
# so the flows that exist only there (emailed invitations, reset and verification links)
# run in every `make test`. It points the email command at a capture of what would have
# been sent. Compiled from source like test-handlers, so the flag reaches every file;
# the SQLite object it shares includes no project header.
test-handlers-email: $(DB_VENDOR_OBJS)
	$(CC) $(CFLAGS) -DEMAIL_SUPPORT $(SECURITY_FLAGS) test/test_handlers.c $(SCRATCH_DB_SRCS) src/server/router.c src/server/http.c $(HANDLER_SRCS) $(filter-out src/util/email.c,$(UTIL_SRCS)) src/util/email.c $(DB_SRCS) $(CRYPTO_SRCS) $(DB_VENDOR_OBJS) -o test-handlers-email $(LDFLAGS) $(SECURITY_LDFLAGS)
	@echo "Handler test with email support built! Run with: ./test-handlers-email"

test-email:
ifeq ($(EMAIL_SUPPORT),1)
	$(CC) $(CFLAGS) $(SECURITY_FLAGS) test/test_email.c $(UTIL_SRCS) -o test-email $(LDFLAGS) $(SECURITY_LDFLAGS)
	@echo "Email test built! Run with: ./test-email <recipient_email> [config_file]"
else
	@echo "Email support not enabled. Build with: make EMAIL_SUPPORT=1 test-email"
endif

test: test-str test-http test-router test-db test-crypto test-handlers test-handlers-email
	@echo "All tests built! Running..."
	./test-str && ./test-http && ./test-router && ./test-db && ./test-crypto && ./test-handlers && ./test-handlers-email
	@$(MAKE) --no-print-directory fuzz-regress

# The database suites on PostgreSQL: test-db and both handler suites, built for it
# and run against a throwaway cluster that test/pg-cluster.sh starts and removes.
# That needs PostgreSQL's server programs (initdb, pg_ctl); against a server of
# your own instead, set AUTH_TEST_PG and run the three binaries.
test-postgresql: test-db test-handlers test-handlers-email
	sh test/pg-cluster.sh run sh -c './test-db && ./test-handlers && ./test-handlers-email'


# Three of the six suites, rebuilt under ASan+UBSan.
#
# `make test` already replays the fuzz corpus under sanitizers, and stops there:
# the unit suites themselves build without them. That leaves the arithmetic most
# worth watching uninstrumented — the resumable header-end scan's boundary cases
# and the routing added for CORS and HEAD — which is exactly the code where an
# off-by-one is likeliest and review is weakest.
#
# str, http and router, deliberately not all six. None of the three links the
# database, so this needs no amalgamation and no configuration. The other three
# link the SQLite object, which nothing built with sanitizer flags may (see its
# rule above), and they wouldn't repay it: db and handlers are integration coverage
# rather than memory safety, and Argon2 at 64 MiB under ASan costs crypto real time
# for no arithmetic payoff.
#
# CFLAGS is assigned with `=`, so overriding it on the command line would replace
# it wholesale and drop -Iinclude; appending through a target-specific variable is
# the shape that works, the same one `debug:` uses. ASan is incompatible with
# _FORTIFY_SOURCE, so SECURITY_FLAGS is replaced rather than extended — again the
# same substitution `debug:` makes.
test-sanitized: CFLAGS += -fsanitize=address,undefined -fno-sanitize-recover=undefined \
                          -fno-omit-frame-pointer -g -O1
test-sanitized: SECURITY_FLAGS = -fstack-protector-strong -fPIE -Wformat -Wformat-security
test-sanitized: test-str test-http test-router
	@echo "Running str, http and router under ASan+UBSan..."
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 ./test-str
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 ./test-http
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 ./test-router
	@echo "Sanitized suites clean."

# ============================================================================
# Fuzzing and sanitizers (see test/fuzz/README.md)
# ============================================================================
#
# These build with ASan+UBSan, which is incompatible with _FORTIFY_SOURCE, so they
# carry their own flags instead of reusing SECURITY_FLAGS.
#
# -fno-sanitize-recover=undefined matters: by default UBSan only PRINTS a diagnostic
# and keeps running, so a check that greps for a crash reports "clean" on code that
# is quietly undefined. This makes UB abort like ASan does.
#
# Per fuzz target: the harness, and the extra TUs it links (the http parser needs no
# database or crypto; the jwt decoder needs the hmac/base64/json stack; the json
# target needs only json.c and str.c). Each target owns its own corpus/ and
# crashes/ subdirectory.
FUZZ_SAN         = -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer
FUZZ_HTTP_SRCS   = test/fuzz/fuzz_http.c src/server/http.c src/util/str.c src/util/json.c src/util/log.c
FUZZ_JWT_SRCS    = test/fuzz/fuzz_jwt.c src/crypto/jwt.c src/crypto/hmac.c src/crypto/random.c \
                   src/crypto/sha256.c src/util/data.c src/util/str.c src/util/json.c src/util/log.c
FUZZ_JSON_SRCS   = test/fuzz/fuzz_json.c src/util/json.c src/util/str.c src/util/log.c
FUZZ_TIME       ?= 60
FUZZ_TARGET     ?= http

# Replay every saved crash and seed through its parser under ASan+UBSan. Needs only
# gcc, runs in seconds, and is what makes test/fuzz/crashes/ a real regression test
# instead of a folder of souvenirs. Runs as part of `make test`.
fuzz-regress:
	@$(CC) -std=c11 -g -O1 -Iinclude $(FUZZ_SAN) -DFUZZ_STANDALONE \
	    $(FUZZ_HTTP_SRCS) -lcrypto -o fuzz-replay-http
	@$(CC) -std=c11 -g -O1 -Iinclude $(FUZZ_SAN) -DFUZZ_STANDALONE \
	    $(FUZZ_JWT_SRCS) -lcrypto -o fuzz-replay-jwt
	@$(CC) -std=c11 -g -O1 -Iinclude $(FUZZ_SAN) -DFUZZ_STANDALONE \
	    $(FUZZ_JSON_SRCS) -o fuzz-replay-json
	@echo "=== Fuzz regression seeds (ASan+UBSan) ==="
	@fail=0; for target in http jwt json; do \
	    for f in test/fuzz/crashes/$$target/* test/fuzz/corpus/$$target/*; do \
	        [ -f "$$f" ] || continue; \
	        if ./fuzz-replay-$$target "$$f" >/dev/null 2>&1; then \
	            printf '  \342\234\223 %s\n' "$$f"; \
	        else \
	            printf '  \342\234\227 %s  <-- SANITIZER FIRED\n' "$$f"; \
	            ./fuzz-replay-$$target "$$f" 2>&1 | head -20; \
	            fail=1; \
	        fi; \
	    done; \
	done; \
	if [ $$fail -ne 0 ]; then echo "FAILED: a known-bad input is crashing again."; exit 1; fi; \
	echo "=== All seeds clean ==="

# Coverage-guided fuzz run. Needs clang (libFuzzer). Pick target and budget:
#   make fuzz                              # http, 60s
#   make fuzz FUZZ_TARGET=jwt FUZZ_TIME=3600
#   make fuzz FUZZ_TARGET=json
fuzz:
	@./test/fuzz/run.sh $(FUZZ_TARGET) $(FUZZ_TIME)

# ASan+UBSan build of the whole server, to drive by hand (login, OAuth, sandbox).
sanitize:
	@./test/sanitize.sh

# Show help
help:
	@echo "Available targets:"
	@echo "  make                - Build the server (default)"
	@echo "  make debug          - Build with debug symbols"
	@echo "  make release        - Build optimized version"
	@echo "  make test-str       - Build string utilities test"
	@echo "  make test-http      - Build HTTP parser test"
	@echo "  make test-router    - Build router test"
	@echo "  make test-db        - Build database integration test"
	@echo "  make test-crypto    - Build crypto test (random generation, password hashing, hmac, jwt)"
	@echo "  make test-handlers  - Build request-flow test (route table, handlers, in-memory DB)"
	@echo "  make test-handlers-email - The same, with email support compiled in"
	@echo "  make test-email     - Build email delivery test (requires EMAIL_SUPPORT=1)"
	@echo "  make test           - Build and run all tests (excludes test-email)"
	@echo "  make DB_BACKEND=postgresql test-postgresql - The database suites on a throwaway PostgreSQL"
	@echo "  make clean          - Remove build artifacts"
	@echo "  make help           - Show this help"
	@echo ""
	@echo "Memory safety (see test/fuzz/README.md):"
	@echo "  make fuzz-regress   - Replay saved crash seeds under ASan+UBSan (gcc, seconds)"
	@echo "  make fuzz           - Coverage-guided fuzz (clang; FUZZ_TARGET=http|jwt|json, FUZZ_TIME=60)"
	@echo "  make sanitize       - Build the whole server with ASan+UBSan to drive by hand"

.PHONY: all debug release clean help test test-str test-http test-router test-db test-crypto test-handlers test-handlers-email test-email \
        test-postgresql test-sanitized fuzz fuzz-regress sanitize
