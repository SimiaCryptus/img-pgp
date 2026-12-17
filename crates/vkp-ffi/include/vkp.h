#ifndef VKP_FFI_H
#define VKP_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum VkpStatus {
    VKP_STATUS_OK = 0,
    VKP_STATUS_ERR_INVALID_ARG = 1,
    VKP_STATUS_ERR_INVALID_PNG = 2,
    VKP_STATUS_ERR_INVALID_CERT = 3,
    VKP_STATUS_ERR_VERIFY_FAILED = 4,
    VKP_STATUS_ERR_BAD_PASSPHRASE = 5,
    VKP_STATUS_ERR_INTERNAL = 99
} VkpStatus;

typedef struct VkpBuffer {
    uint8_t *ptr;
    size_t len;
    size_t cap;
} VkpBuffer;

const char *vkp_last_error(void);
void vkp_buffer_free(VkpBuffer buf);
void vkp_buffer_free_secret(VkpBuffer buf);

VkpStatus vkp_image_hash_png(
    const uint8_t *png_ptr,
    size_t png_len,
    uint8_t out_hash[32]
);

VkpStatus vkp_derive_verify(
    const uint8_t q33[33],
    const uint8_t p33[33],
    const uint8_t h32[32]
);

VkpStatus vkp_keygen(
    const uint8_t *png_ptr,
    size_t png_len,
    const char *user_id,
    const char *passphrase_opt,
    const uint8_t *seed32_opt,
    uint32_t timestamp,
    VkpBuffer *out_pub_asc,
    VkpBuffer *out_sec_asc,
    VkpBuffer *out_bundle
);

VkpStatus vkp_verify_cert(
    const uint8_t *cert_ptr,
    size_t cert_len,
    const uint8_t *png_ptr_opt,
    size_t png_len,
    VkpBuffer *out_json_report
);

VkpStatus vkp_verify_bundle(
    const uint8_t *bundle_ptr,
    size_t bundle_len,
    VkpBuffer *out_json_report
);

VkpStatus vkp_sign_detached(
    const uint8_t *sec_ptr,
    size_t sec_len,
    const char *passphrase_opt,
    const uint8_t *msg_ptr,
    size_t msg_len,
    uint32_t timestamp,
    VkpBuffer *out_sig_asc
);

VkpStatus vkp_verify_detached(
    const uint8_t *cert_ptr,
    size_t cert_len,
    const uint8_t *msg_ptr,
    size_t msg_len,
    const uint8_t *sig_ptr,
    size_t sig_len,
    int *out_valid
);

#ifdef __cplusplus
}
#endif

#endif /* VKP_FFI_H */
