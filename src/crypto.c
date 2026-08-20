/*
 * crypto.c — AES-XTS, PBKDF2, RFC-3394 key wrap, keybag parsing, VEK pipeline.
 */

#define _GNU_SOURCE
#include "crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>
#include <openssl/aes.h>
#include <openssl/sha.h>
#include <openssl/crypto.h>

#include "apfs_globals.h"
#include "compat.h"
#include "log.h"

#define METADATA_DISCOVERY_LIMIT (64ULL * 1024ULL * 1024ULL)

/* ============================================================================
 * Low-level AES block operations
 * ============================================================================
 */


static void multiply_tweak(uint8_t *tweak) {
    int carry = 0;
    for (int i = 0; i < 16; i++) {
        int new_carry  = (tweak[i] >> 7) & 1;
        tweak[i]       = ((tweak[i] << 1) | carry) & 0xFF;
        carry          = new_carry;
    }
    if (carry) tweak[0] ^= 0x87;
}

/* ============================================================================
 * AES-XTS public API
 * ============================================================================
 */

void crypto_aes_xts_init(aes_xts_ctx_t *ctx,
                          const uint8_t *key1, const uint8_t *key2) {
    memcpy(ctx->key1, key1, 16);
    memcpy(ctx->key2, key2, 16);
    ctx->initialized = true;
}

bool crypto_aes_xts_decrypt_with_sector_offset(const aes_xts_ctx_t *ctx,
                                                const uint8_t *ciphertext,
                                                uint8_t *plaintext,
                                                size_t len,
                                                uint64_t base_sector_no,
                                                int64_t sector_offset) {
    if (len % 16 != 0) return false;

    /* Expand key schedules once per call instead of once per block. */
    AES_KEY enc_sched, dec_sched;
    AES_set_encrypt_key(ctx->key2, 128, &enc_sched);
    AES_set_decrypt_key(ctx->key1, 128, &dec_sched);

    int     sector_size = 512;
    /* #25: avoid signed overflow; clamp result to [0, INT64_MAX]. */
    int64_t sector_no;
    if (base_sector_no > (uint64_t)INT64_MAX) {
        sector_no = INT64_MAX;
    } else {
        int64_t base = (int64_t)base_sector_no;
        if (sector_offset > 0 && base > INT64_MAX - sector_offset)
            sector_no = INT64_MAX;
        else if (sector_offset < 0 && base < INT64_MIN - sector_offset)
            sector_no = 0;
        else
            sector_no = base + sector_offset;
    }
    /* #36: negative sector_no produces wrong XTS tweak — signal failure. */
    if (sector_no < 0) return false;

    for (size_t sector_start = 0; sector_start < len; sector_start += sector_size) {
        uint8_t tweak_input[16] = {0};
        memcpy(tweak_input, &sector_no, sizeof(sector_no));

        uint8_t tweak[16];
        AES_encrypt(tweak_input, tweak, &enc_sched);

        for (int i = 0; i < sector_size && sector_start + i < len; i += 16) {
            const uint8_t *ct  = ciphertext + sector_start + i;
            uint8_t       *pt  = plaintext  + sector_start + i;
            uint8_t xored[16], decrypted[16];
            for (int j = 0; j < 16; j++) xored[j] = ct[j] ^ tweak[j];
            AES_decrypt(xored, decrypted, &dec_sched);
            for (int j = 0; j < 16; j++) pt[j] = decrypted[j] ^ tweak[j];
            multiply_tweak(tweak);
        }
        sector_no++;
    }
    return true;
}

bool crypto_aes_xts_decrypt(const aes_xts_ctx_t *ctx,
                             const uint8_t *ciphertext,
                             uint8_t *plaintext,
                             size_t len,
                             uint64_t block_no) {
    if (len % 16 != 0) return false;

    /* Expand key schedules once per call instead of once per block. */
    AES_KEY enc_sched, dec_sched;
    AES_set_encrypt_key(ctx->key2, 128, &enc_sched);
    AES_set_decrypt_key(ctx->key1, 128, &dec_sched);

    int sector_size = 512;
    /* Use actual block size so this stays correct if g_block_size != 4096. */
    int cs_factor   = (g_block_size > 0) ? (int)(g_block_size / (uint32_t)sector_size) : 8;
    /* Metadata blocks use container-relative (partition-offset-free) tweaks */
    uint64_t sector_no = block_no * (uint64_t)cs_factor;

    for (size_t sector_start = 0; sector_start < len; sector_start += sector_size) {
        uint8_t tweak_input[16] = {0};
        memcpy(tweak_input, &sector_no, sizeof(sector_no));

        uint8_t tweak[16];
        AES_encrypt(tweak_input, tweak, &enc_sched);

        for (int i = 0; i < sector_size && sector_start + i < len; i += 16) {
            const uint8_t *ct = ciphertext + sector_start + i;
            uint8_t       *pt = plaintext  + sector_start + i;
            uint8_t xored[16], decrypted[16];
            for (int j = 0; j < 16; j++) xored[j] = ct[j] ^ tweak[j];
            AES_decrypt(xored, decrypted, &dec_sched);
            for (int j = 0; j < 16; j++) pt[j] = decrypted[j] ^ tweak[j];
            multiply_tweak(tweak);
        }
        sector_no++;
    }
    return true;
}

/* ============================================================================
 * Key derivation
 * ============================================================================
 */

int crypto_pbkdf2_sha256(const char *password, size_t password_len,
                          const uint8_t *salt, size_t salt_len,
                          int iterations,
                          uint8_t *out, size_t out_len) {
    return PKCS5_PBKDF2_HMAC(password, (int)password_len,
                              salt, (int)salt_len,
                              iterations, EVP_sha256(),
                              (int)out_len, out);
}

bool crypto_aes_key_unwrap(const uint8_t *wrapped, size_t wrapped_len,
                            const uint8_t *kek, size_t kek_len,
                            uint8_t *unwrapped, size_t *unwrapped_len) {
    if (wrapped_len < 24 || wrapped_len % 8 != 0) return false;

    int n = (int)(wrapped_len / 8) - 1;
    uint8_t a[8];
    memcpy(a, wrapped, 8);

    uint8_t *r = malloc(n * 8);
    if (!r) return false;
    for (int i = 0; i < n; i++)
        memcpy(r + i * 8, wrapped + 8 + i * 8, 8);

    AES_KEY aes_key;
    AES_set_decrypt_key(kek, (int)(kek_len * 8), &aes_key);

    for (int j = 5; j >= 0; j--) {
        for (int i = n - 1; i >= 0; i--) {
            uint64_t t = (uint64_t)(n * j + i + 1);
            uint8_t t_bytes[8];
            for (int k = 7; k >= 0; k--) { t_bytes[k] = t & 0xFF; t >>= 8; }
            for (int k = 0; k < 8; k++) a[k] ^= t_bytes[k];

            uint8_t block[16], decrypted[16];
            memcpy(block,     a,         8);
            memcpy(block + 8, r + i * 8, 8);
            AES_decrypt(block, decrypted, &aes_key);
            memcpy(a,         decrypted,     8);
            memcpy(r + i * 8, decrypted + 8, 8);
        }
    }

    const uint8_t expected_iv[8] = {0xA6,0xA6,0xA6,0xA6,0xA6,0xA6,0xA6,0xA6};
    if (memcmp(a, expected_iv, 8) != 0) { free(r); return false; }

    *unwrapped_len = n * 8;
    memcpy(unwrapped, r, n * 8);
    free(r);
    return true;
}

/* ============================================================================
 * Keybag parsing
 * ============================================================================
 */

bool crypto_parse_keybag(const uint8_t *data, size_t len, keybag_t *keybag) {
    if (len < 48) return false;

    /* Entries start after obj header (32 bytes) + locker header (16 bytes) = 48 */
    uint16_t nkeys = get_u16(data + 34);
    keybag->count  = 0;
    size_t offset  = 48;

    if (nkeys > MAX_KEYBAG_ENTRIES)
        LOG_EXEC_ONLY("Warning: keybag has %u entries, reading first %d",
                   nkeys, MAX_KEYBAG_ENTRIES);

    for (int i = 0; i < nkeys && i < MAX_KEYBAG_ENTRIES; i++) {
        if (offset + 24 > len) break;

        keybag_entry_t *entry = &keybag->entries[keybag->count];
        memcpy(entry->uuid, data + offset, 16);
        entry->tag    = get_u16(data + offset + 16);
        entry->keylen = get_u16(data + offset + 18);

        if (offset + 24 + entry->keylen > len) break;

        entry->key_data = malloc(entry->keylen);
        if (!entry->key_data) break;
        memcpy(entry->key_data, data + offset + 24, entry->keylen);

        keybag->count++;
        size_t entry_size = ((24 + entry->keylen) + 15) & ~15;
        offset += entry_size;
    }
    return keybag->count > 0;
}

keybag_entry_t *crypto_find_keybag_entry(keybag_t *keybag,
                                          const uint8_t *uuid, uint16_t tag) {
    for (int i = 0; i < keybag->count; i++) {
        if (keybag->entries[i].tag == tag) {
            if (!uuid || memcmp(keybag->entries[i].uuid, uuid, 16) == 0)
                return &keybag->entries[i];
        }
    }
    return NULL;
}

void crypto_free_keybag(keybag_t *keybag) {
    for (int i = 0; i < keybag->count; i++)
        free(keybag->entries[i].key_data);
    keybag->count = 0;
}

/* ============================================================================
 * Crypto state lookup
 * ============================================================================
 */

crypto_state_t *crypto_lookup_state(uint64_t crypto_id) {
    for (int i = 0; i < g_crypto_state_count; i++) {
        if (g_crypto_states[i].crypto_id == crypto_id &&
            g_crypto_states[i].initialized)
            return &g_crypto_states[i];
    }
    return NULL;
}

/* ============================================================================
 * VEK pipeline helpers
 * ============================================================================
 */

typedef struct {
    const uint8_t *wrapped;
    const uint8_t *salt;
    uint64_t       iterations;
    uint32_t       flags;
} parsed_kek_t;

typedef struct {
    const uint8_t *wrapped;
    uint8_t        uuid[16];
    uint32_t       flags;
} parsed_vek_t;

/* Read one definite-length DER TLV.  APFS key blobs use single-byte tags but
 * may use either short- or long-form lengths. */
static bool der_read_tlv(const uint8_t **cursor, const uint8_t *end,
                         uint8_t expected_tag,
                         const uint8_t **value, size_t *value_len) {
    const uint8_t *p = *cursor;
    if (p >= end || *p++ != expected_tag || p >= end) return false;

    uint8_t lb = *p++;
    size_t len = 0;
    if ((lb & 0x80) == 0) {
        len = lb;
    } else {
        size_t n = lb & 0x7f;
        if (n == 0 || n > sizeof(size_t) || (size_t)(end - p) < n)
            return false;
        for (size_t i = 0; i < n; i++)
            len = (len << 8) | *p++;
    }
    if ((size_t)(end - p) < len) return false;

    *value = p;
    *value_len = len;
    *cursor = p + len;
    return true;
}

/* Decode the common authenticated key header and return a cursor positioned
 * at the key-specific fields inside the context-3 body. */
static bool parse_key_header(const uint8_t *data, size_t len,
                             const uint8_t **fields,
                             const uint8_t **fields_end,
                             uint8_t uuid[16], uint32_t *flags) {
    const uint8_t *p = data;
    const uint8_t *end = data + len;
    const uint8_t *v = NULL;
    size_t n = 0;

    if (!der_read_tlv(&p, end, 0x30, &v, &n)) return false;
    p = v;
    end = v + n;
    if (!der_read_tlv(&p, end, 0x80, &v, &n) ||
        !der_read_tlv(&p, end, 0x81, &v, &n) || n != 32 ||
        !der_read_tlv(&p, end, 0x82, &v, &n) || n != 8 ||
        !der_read_tlv(&p, end, 0xa3, &v, &n))
        return false;

    p = v;
    end = v + n;
    if (!der_read_tlv(&p, end, 0x80, &v, &n) || n > 8 ||
        !der_read_tlv(&p, end, 0x81, &v, &n) || n != 16)
        return false;
    memcpy(uuid, v, 16);
    if (!der_read_tlv(&p, end, 0x82, &v, &n) || n < 4 || n > 22)
        return false;
    *flags = get_u32(v);
    *fields = p;
    *fields_end = end;
    return true;
}

static bool parse_kek_blob(const uint8_t *data, size_t len,
                           parsed_kek_t *kek) {
    const uint8_t *p = NULL, *end = NULL, *v = NULL;
    size_t n = 0;
    uint8_t uuid[16];
    memset(kek, 0, sizeof(*kek));
    if (!parse_key_header(data, len, &p, &end, uuid, &kek->flags))
        return false;
    if (!der_read_tlv(&p, end, 0x83, &v, &n) || n != 40) return false;
    kek->wrapped = v;
    if (!der_read_tlv(&p, end, 0x84, &v, &n) || n == 0 || n > 8)
        return false;
    for (size_t i = 0; i < n; i++)
        kek->iterations = (kek->iterations << 8) | v[i];
    if (!der_read_tlv(&p, end, 0x85, &v, &n) || n != 16) return false;
    kek->salt = v;
    return kek->iterations > 0;
}

static bool parse_vek_blob(const uint8_t *data, size_t len,
                           parsed_vek_t *vek) {
    const uint8_t *p = NULL, *end = NULL, *v = NULL;
    size_t n = 0;
    memset(vek, 0, sizeof(*vek));
    if (!parse_key_header(data, len, &p, &end, vek->uuid, &vek->flags))
        return false;
    if (!der_read_tlv(&p, end, 0x83, &v, &n) || n != 40) return false;
    vek->wrapped = v;
    return true;
}

/* ============================================================================
 * VEK pipeline — public functions
 * ============================================================================
 */

bool crypto_find_and_decrypt_keybag(uint8_t **keybag_data, size_t *keybag_len) {
    if (!g_data || g_data_size < 36) return false;   /* #10: null/size guard */
    uint8_t *container = NULL;

    /* find_partition() has already resolved the container geometry.  Use it
     * directly instead of rescanning the entire image for a four-byte magic. */
    if (g_partition_offset + 36 <= g_data_size &&
        memcmp(g_data + g_partition_offset + 32, "NXSB", 4) == 0) {
        container = g_data + g_partition_offset;
    } else {
        size_t search_size = g_data_size;
        if (search_size > METADATA_DISCOVERY_LIMIT)
            search_size = (size_t)METADATA_DISCOVERY_LIMIT;
        uint8_t *nxsb = memmem(g_data, search_size, "NXSB", 4);
        if (!nxsb || (nxsb - g_data) < 32) return false; /* #9: underflow guard */
        container = nxsb - 32;
    }

    size_t container_offset  = (size_t)(container - g_data);
    g_container_offset       = container_offset;

    memcpy(g_container_uuid, container + 72, 16);

    uint64_t keylocker_paddr = get_u64(container + 1296);
    uint64_t keylocker_count = get_u64(container + 1304);
    if (keylocker_paddr == 0 || keylocker_count == 0) return false;

    LOG_EXEC_ONLY("  Keylocker at block %llu", (unsigned long long)keylocker_paddr);

    size_t keybag_offset = g_partition_offset + keylocker_paddr * g_block_size;
    if (keybag_offset + g_block_size > g_data_size) return false;

    uint8_t *keybag_block = g_data + keybag_offset;

    /* Decrypt container keybag using container UUID as key material.
     * Keybag uses container-relative addressing (no partition offset in tweak). */
    aes_xts_ctx_t keybag_ctx;
    crypto_aes_xts_init(&keybag_ctx, g_container_uuid, g_container_uuid);

    *keybag_data = malloc(g_block_size);
    if (!*keybag_data) return false;

    int      sector_size     = 512;
    int      cs_factor       = (int)(g_block_size / sector_size);
    uint64_t keybag_sector   = keylocker_paddr * cs_factor;
    (void)crypto_aes_xts_decrypt_with_sector_offset(&keybag_ctx, keybag_block,
                                                    *keybag_data, g_block_size,
                                                    keybag_sector, 0);

    uint32_t obj_type = get_u32(*keybag_data + 24);
    if (obj_type != 0x6b657973) {
        LOG_EXEC_ONLY("  Container keybag decryption failed (type=0x%08x)", obj_type);
        free(*keybag_data);
        *keybag_data = NULL;
        return false;
    }

    LOG_EXEC_ONLY("  Container keybag decrypted successfully");
    *keybag_len = g_block_size;
    return true;
}

bool crypto_find_volume_uuid(void) {
    /* #30: apply g_partition_offset so we scan within the correct partition.
     * Also use g_block_size and memcpy for the unaligned type read (#14). */
    for (uint64_t i = 32; i < 200000; i++) {
        uint64_t off = g_partition_offset + i * g_block_size;
        if (off + g_block_size > g_data_size) break;
        uint32_t type;
        memcpy(&type, g_data + off + 24, 4);
        if (type == 0x80000003 || type == 0x00000003) {
            memcpy(g_volume_uuid, g_data + off + 264, 16);
            return true;
        }
    }
    return false;
}

bool crypto_derive_vek_from_password(keybag_t *keybag) {
    bool ok = false;

    /* A container keybag may hold several volume-key/keybag pairs, and each
     * volume keybag may hold several password KEKs.  Try the candidates as
     * pairs matched by volume UUID; choosing the last tag-2/tag-3 entry (the
     * previous behaviour) fails on perfectly healthy multi-volume APFS
     * containers. */
    uint8_t *vol_kb_dec = malloc(g_block_size);
    if (!vol_kb_dec) return false;

    for (int i = 0; i < keybag->count; i++) {
        keybag_entry_t *ref = &keybag->entries[i];
        if (ref->tag != 3 || ref->keylen < 16) continue;

        keybag_entry_t *vek_entry = crypto_find_keybag_entry(keybag, ref->uuid, 2);
        if (!vek_entry) continue;

        uint64_t vol_kb_block = get_u64(ref->key_data);
        uint64_t vol_kb_count = get_u64(ref->key_data + 8);
        if (vol_kb_count == 0) continue;
        LOG_EXEC_ONLY("  Trying volume keybag at block %llu",
                      (unsigned long long)vol_kb_block);

        size_t vol_kb_offset = g_partition_offset + vol_kb_block * g_block_size;
        if (vol_kb_offset + g_block_size > g_data_size) continue;

        aes_xts_ctx_t vol_ctx;
        crypto_aes_xts_init(&vol_ctx, ref->uuid, ref->uuid);
        uint64_t sno = vol_kb_block * (uint64_t)(g_block_size / 512);
        (void)crypto_aes_xts_decrypt_with_sector_offset(&vol_ctx,
            g_data + vol_kb_offset, vol_kb_dec, g_block_size, sno, 0);

        if (get_u32(vol_kb_dec + 24) != 0x72656373) continue; /* 'recs' */

        keybag_t recs = {0};
        if (!crypto_parse_keybag(vol_kb_dec, g_block_size, &recs)) continue;

        parsed_vek_t vek;
        if (!parse_vek_blob(vek_entry->key_data, vek_entry->keylen, &vek)) {
            crypto_free_keybag(&recs);
            continue;
        }

        for (int j = 0; j < recs.count && !ok; j++) {
            keybag_entry_t *kek_entry = &recs.entries[j];
            if (kek_entry->tag != 3) continue;

            parsed_kek_t kek;
            if (!parse_kek_blob(kek_entry->key_data, kek_entry->keylen, &kek))
                continue;

            uint8_t derived_key[32] = {0};
            uint8_t unwrapped_kek[32] = {0};
            size_t kek_len = 0;
            size_t vek_len = 0;

            LOG_EXEC_ONLY("  Trying password KEK (%llu PBKDF2 iterations, AES-%u)",
                          (unsigned long long)kek.iterations,
                          (kek.flags & 2) ? 128U : 256U);
            if (crypto_pbkdf2_sha256(g_password, strlen(g_password),
                                      kek.salt, 16, (int)kek.iterations,
                                      derived_key, sizeof(derived_key)) &&
                crypto_aes_key_unwrap(kek.wrapped,
                                      (kek.flags & 2) ? 24 : 40,
                                      derived_key, (kek.flags & 2) ? 16 : 32,
                                      unwrapped_kek, &kek_len) &&
                kek_len == ((kek.flags & 2) ? 16U : 32U) &&
                crypto_aes_key_unwrap(vek.wrapped,
                                      (vek.flags & 2) ? 24 : 40,
                                      unwrapped_kek, kek_len,
                                      g_vek, &vek_len) &&
                vek_len == ((vek.flags & 2) ? 16U : 32U)) {
                if (vek.flags & 2) {
                    uint8_t hash_input[32];
                    uint8_t digest[SHA256_DIGEST_LENGTH];
                    memcpy(hash_input, g_vek, 16);
                    memcpy(hash_input + 16, vek.uuid, 16);
                    SHA256(hash_input, sizeof(hash_input), digest);
                    memcpy(g_vek + 16, digest, 16);
                    OPENSSL_cleanse(hash_input, sizeof(hash_input));
                    OPENSSL_cleanse(digest, sizeof(digest));
                }
                crypto_aes_xts_init(&g_aes_xts, g_vek, g_vek + 16);
                g_encryption_enabled = true;
                LOG_EXEC_ONLY("  VEK derived successfully");
                ok = true;
            }

            OPENSSL_cleanse(derived_key, sizeof(derived_key));
            OPENSSL_cleanse(unwrapped_kek, sizeof(unwrapped_kek));
        }
        crypto_free_keybag(&recs);
        if (ok) break;
    }

    if (!ok)
        LOG_EXEC_ONLY("  No volume/password key pair could unlock a VEK");

    free(vol_kb_dec);
    return ok;
}
