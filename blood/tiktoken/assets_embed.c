// Embeds the four .tiktoken vocabulary assets directly from zig/tiktoken/src/assets/
// with zero duplication in git. Portable across macOS Mach-O and Linux ELF.

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(__APPLE__)
#define TIKTOKEN_ASSET(sym, relpath)                                          \
    __asm__(".section __TEXT,__const\n"                                       \
            ".globl _" #sym "_start\n"                                        \
            ".globl _" #sym "_end\n"                                          \
            "_" #sym "_start:\n"                                              \
            ".incbin \"" relpath "\"\n"                                       \
            "_" #sym "_end:\n");                                              \
    extern const uint8_t sym##_start[];                                       \
    extern const uint8_t sym##_end[];
#else
#define TIKTOKEN_ASSET(sym, relpath)                                          \
    __asm__(".section .rodata\n"                                              \
            ".globl " #sym "_start\n"                                         \
            ".globl " #sym "_end\n"                                           \
            #sym "_start:\n"                                                  \
            ".incbin \"" relpath "\"\n"                                       \
            #sym "_end:\n");                                                  \
    extern const uint8_t sym##_start[];                                       \
    extern const uint8_t sym##_end[];
#endif

TIKTOKEN_ASSET(blood_asset_r50k, "../../zig/tiktoken/src/assets/r50k_base.tiktoken")
TIKTOKEN_ASSET(blood_asset_p50k, "../../zig/tiktoken/src/assets/p50k_base.tiktoken")
TIKTOKEN_ASSET(blood_asset_cl100k, "../../zig/tiktoken/src/assets/cl100k_base.tiktoken")
TIKTOKEN_ASSET(blood_asset_o200k, "../../zig/tiktoken/src/assets/o200k_base.tiktoken")

static int asset_bounds(uint32_t id, const uint8_t **out_ptr, uint64_t *out_len) {
    switch (id) {
        case 0:
            *out_ptr = blood_asset_r50k_start;
            *out_len = (uint64_t)(blood_asset_r50k_end - blood_asset_r50k_start);
            return 1;
        case 1:
            *out_ptr = blood_asset_p50k_start;
            *out_len = (uint64_t)(blood_asset_p50k_end - blood_asset_p50k_start);
            return 1;
        case 2:
            *out_ptr = blood_asset_cl100k_start;
            *out_len = (uint64_t)(blood_asset_cl100k_end - blood_asset_cl100k_start);
            return 1;
        case 3:
            *out_ptr = blood_asset_o200k_start;
            *out_len = (uint64_t)(blood_asset_o200k_end - blood_asset_o200k_start);
            return 1;
        default:
            *out_ptr = NULL;
            *out_len = 0;
            return 0;
    }
}

uint64_t blood_tiktoken_asset_len(uint32_t id) {
    const uint8_t *ptr = NULL;
    uint64_t len = 0;
    if (!asset_bounds(id, &ptr, &len)) {
        return 0;
    }
    return len;
}

uint64_t blood_tiktoken_asset_read(uint32_t id, uint64_t offset, uint8_t *dst, size_t dst_len) {
    const uint8_t *ptr = NULL;
    uint64_t len = 0;
    if (!dst || dst_len == 0 || !asset_bounds(id, &ptr, &len) || offset >= len) {
        return 0;
    }
    uint64_t avail = len - offset;
    uint64_t n = avail < (uint64_t)dst_len ? avail : (uint64_t)dst_len;
    memcpy(dst, ptr + offset, (size_t)n);
    return n;
}
