#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "vkp.h"

static uint8_t *read_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    assert(f != NULL);
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    assert(sz > 0);
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    assert(buf != NULL);
    size_t n = fread(buf, 1, (size_t)sz, f);
    assert(n == (size_t)sz);
    fclose(f);
    *out_len = (size_t)sz;
    return buf;
}

int main(int argc, char **argv) {
    assert(argc >= 2);
    size_t png_len = 0;
    uint8_t *png = read_file(argv[1], &png_len);

    uint8_t hash[32];
    assert(vkp_image_hash_png(png, png_len, hash) == VKP_STATUS_OK);

    uint8_t seed[32];
    memset(seed, 0x05, sizeof(seed));

    VkpBuffer pub_asc = {0}, sec_asc = {0}, bundle = {0};
    VkpStatus st = vkp_keygen(
        png, png_len,
        "C FFI User <c@vkp.example>",
        "c-secret-pass",
        seed,
        1735000500U,
        &pub_asc, &sec_asc, &bundle
    );
    if (st != VKP_STATUS_OK) {
        fprintf(stderr, "vkp_keygen failed: %s\n", vkp_last_error());
        return 1;
    }

    VkpBuffer report1 = {0};
    assert(vkp_verify_cert(pub_asc.ptr, pub_asc.len, png, png_len, &report1) == VKP_STATUS_OK);
    assert(report1.len > 0);

    VkpBuffer report2 = {0};
    assert(vkp_verify_bundle(bundle.ptr, bundle.len, &report2) == VKP_STATUS_OK);
    assert(report2.len > 0);

    const char *msg = "Hello from C FFI smoke test!";
    VkpBuffer sig = {0};
    assert(vkp_sign_detached(
        sec_asc.ptr, sec_asc.len, "c-secret-pass",
        (const uint8_t *)msg, strlen(msg), 1735000501U, &sig
    ) == VKP_STATUS_OK);

    int valid = 0;
    assert(vkp_verify_detached(
        pub_asc.ptr, pub_asc.len,
        (const uint8_t *)msg, strlen(msg),
        sig.ptr, sig.len, &valid
    ) == VKP_STATUS_OK);
    assert(valid == 1);

    /* Wrong passphrase must fail */
    VkpBuffer bad_sig = {0};
    assert(vkp_sign_detached(
        sec_asc.ptr, sec_asc.len, "wrong-pass",
        (const uint8_t *)msg, strlen(msg), 1735000501U, &bad_sig
    ) == VKP_STATUS_ERR_BAD_PASSPHRASE);

    vkp_buffer_free(pub_asc);
    vkp_buffer_free_secret(sec_asc);
    vkp_buffer_free(bundle);
    vkp_buffer_free(report1);
    vkp_buffer_free(report2);
    vkp_buffer_free(sig);
    vkp_buffer_free(bad_sig);
    free(png);

    printf("PASS: C-ABI smoke test succeeded!\n");
    return 0;
}

