#include "crypto/hmac.h"
#include "util/data.h"
#include "util/log.h"
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/crypto.h>
#include <string.h>

/* Cached EVP_MAC — fetched once, reused for all HMAC operations. The lazy fetch
 * below needs no lock: main() derives the field keys (init_field_keys, whose
 * encrypt_derive_keys HMACs for HKDF) before spawning any worker, so g_mac is always
 * warmed single-threaded. Preserve that ordering, or make this a pthread_once. */
static EVP_MAC *g_mac = NULL;

/*
 * Compute HMAC using EVP_MAC API (OpenSSL 3.0+)
 * Internal helper — callers use crypto_hmac_sha256 / crypto_hmac_sha1
 */
static int hmac_compute(const char *digest,
                        const unsigned char *key, size_t key_len,
                        const unsigned char *data, size_t data_len,
                        unsigned char *out, size_t out_size, size_t *out_len) {
    if (!g_mac) {
        g_mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
        if (!g_mac) return -1;
    }

    EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(g_mac);
    if (!ctx) return -1;

    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string("digest", (char *)digest, 0),
        OSSL_PARAM_construct_end()
    };

    int rc = -1;
    if (EVP_MAC_init(ctx, key, key_len, params) == 1 &&
        EVP_MAC_update(ctx, data, data_len) == 1 &&
        EVP_MAC_final(ctx, out, out_len, out_size) == 1) {
        rc = 0;
    }

    EVP_MAC_CTX_free(ctx);
    return rc;
}

int crypto_hmac_sha256(const unsigned char *key, size_t key_len,
                      const unsigned char *data, size_t data_len,
                      unsigned char *out_hmac, size_t hmac_len) {
    if (!key || !data || !out_hmac) {
        log_error("Invalid arguments to crypto_hmac_sha256");
        return -1;
    }

    if (hmac_len < HMAC_SHA256_LENGTH) {
        log_error("Output buffer too small for HMAC-SHA256 (need %d bytes)", HMAC_SHA256_LENGTH);
        return -1;
    }

    size_t result_len = 0;
    if (hmac_compute("SHA256", key, key_len, data, data_len,
                     out_hmac, hmac_len, &result_len) != 0 ||
        result_len != HMAC_SHA256_LENGTH) {
        log_error("HMAC-SHA256 computation failed");
        return -1;
    }

    return 0;
}

int crypto_hmac_sha1(const unsigned char *key, size_t key_len,
                     const unsigned char *data, size_t data_len,
                     unsigned char *out_hmac, size_t hmac_len) {
    if (!key || !data || !out_hmac) {
        log_error("Invalid arguments to crypto_hmac_sha1");
        return -1;
    }

    if (hmac_len < HMAC_SHA1_LENGTH) {
        log_error("Output buffer too small for HMAC-SHA1 (need %d bytes)", HMAC_SHA1_LENGTH);
        return -1;
    }

    size_t result_len = 0;
    if (hmac_compute("SHA1", key, key_len, data, data_len,
                     out_hmac, hmac_len, &result_len) != 0 ||
        result_len != HMAC_SHA1_LENGTH) {
        log_error("HMAC-SHA1 computation failed");
        return -1;
    }

    return 0;
}

int crypto_hmac_sha256_hex(const unsigned char *key, size_t key_len,
                          const unsigned char *data, size_t data_len,
                          char *out_hmac_hex, size_t hmac_hex_len) {
    if (!key || !data || !out_hmac_hex) {
        log_error("Invalid arguments to crypto_hmac_sha256_hex");
        return -1;
    }

    if (hmac_hex_len < HMAC_SHA256_HEX_LENGTH) {
        log_error("Output buffer too small for HMAC-SHA256 hex (need %d bytes)", HMAC_SHA256_HEX_LENGTH);
        return -1;
    }

    /* Compute binary HMAC */
    unsigned char hmac_binary[HMAC_SHA256_LENGTH];
    if (crypto_hmac_sha256(key, key_len, data, data_len,
                          hmac_binary, sizeof(hmac_binary)) != 0) {
        return -1;
    }

    /* Convert to hex string */
    bytes_to_hex(hmac_binary, HMAC_SHA256_LENGTH, out_hmac_hex, hmac_hex_len);

    return 0;
}

int crypto_hmac_compare(const unsigned char *hmac1, const unsigned char *hmac2, size_t len) {
    if (!hmac1 || !hmac2) {
        log_error("Invalid arguments to crypto_hmac_compare");
        return 0;  /* Not equal on error */
    }

    /* Constant-time comparison */
    return CRYPTO_memcmp(hmac1, hmac2, len) == 0 ? 1 : 0;
}

void crypto_hmac_cleanup(void) {
    if (g_mac) {
        EVP_MAC_free(g_mac);
        g_mac = NULL;
    }
}
