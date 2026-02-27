#ifndef UAC_API_H
#define UAC_API_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32) && defined(UAC_SHARED)
#if defined(UAC_BUILD_DLL)
#define UAC_API __declspec(dllexport)
#else
#define UAC_API __declspec(dllimport)
#endif
#else
#define UAC_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* -------- ABI 版本 -------- */
#define UAC_API_VERSION_MAJOR 1u
#define UAC_API_VERSION_MINOR 0u
#define UAC_API_VERSION_PATCH 0u

#define UAC_MAKE_VERSION(major, minor, patch) \
    (((uint32_t)(major) << 22u) | ((uint32_t)(minor) << 12u) | (uint32_t)(patch))

#define UAC_API_VERSION \
    UAC_MAKE_VERSION(UAC_API_VERSION_MAJOR, UAC_API_VERSION_MINOR, UAC_API_VERSION_PATCH)

#define UAC_KEY_SCHEMA_V1 1u

typedef struct uac_context_t uac_context_t;
typedef uint64_t uac_handle_t;

#define UAC_INVALID_HANDLE ((uac_handle_t)0u)

/* -------- 状态模型 --------
 * - lookup: HIT | MISS | BAD_ARG | IO_ERR | CORRUPT | SHUTTING_DOWN | INTERNAL...
 * - store:  OK  | BAD_ARG | IO_ERR | NO_SPACE | SHUTTING_DOWN | INTERNAL...
 * - release: OK | BAD_ARG | BAD_STATE
 */
typedef enum uac_status_t {
    UAC_STATUS_OK = 0,
    UAC_STATUS_HIT = 1,
    UAC_STATUS_MISS = 2,

    UAC_STATUS_BAD_ARG = 10,
    UAC_STATUS_BAD_STATE = 11,
    UAC_STATUS_BUSY = 12,
    UAC_STATUS_SHUTTING_DOWN = 13,

    UAC_STATUS_IO_ERR = 20,
    UAC_STATUS_NO_SPACE = 21,
    UAC_STATUS_CORRUPT = 22,
    UAC_STATUS_UNSUPPORTED = 23,

    UAC_STATUS_INTERNAL = 255
} uac_status_t;

typedef enum uac_init_flags_t {
    UAC_INIT_F_NONE = 0,
    UAC_INIT_F_CREATE_CACHE_DIR = 1ull << 0,
    UAC_INIT_F_READ_ONLY = 1ull << 1,
    UAC_INIT_F_STRICT_DURABILITY = 1ull << 2
} uac_init_flags_t;

typedef enum uac_lookup_flags_t {
    UAC_LOOKUP_F_NONE = 0
} uac_lookup_flags_t;

typedef enum uac_store_flags_t {
    UAC_STORE_F_NONE = 0,
    UAC_STORE_F_REPLACE = 1ull << 0
} uac_store_flags_t;

/* 初始化选项，用于 ABI 前向兼容扩展。
 * 调用方必须设置：
 *   - struct_size = sizeof(uac_init_options_t)
 *   - api_version = UAC_API_VERSION
 *   - app_name/cache_dir
 */
typedef struct uac_init_options_t {
    uint32_t struct_size;
    uint32_t api_version;

    const char* app_name;
    const char* cache_dir;

    uint64_t flags;               /* uac_init_flags_t 位图 */
    uint32_t max_worker_threads;  /* 0 表示由实现自行决定默认值 */
    uint32_t reserved0;
    uint64_t reserved[4];
} uac_init_options_t;

/* Key 完全由调用方提供，避免热点路径重复计算哈希。
 * 建议组成：
 *   guest_addr + guest_env_flags + translator_version + x86_code_hash + x86_code_size
 * 调用方必须设置：
 *   - struct_size = sizeof(uac_key_t)
 *   - key_schema_version = UAC_KEY_SCHEMA_V1
 */
typedef struct uac_key_t {
    uint32_t struct_size;
    uint32_t key_schema_version;

    uint64_t guest_addr;
    uint64_t guest_env_flags;
    uint64_t translator_version;

    uint64_t x86_code_hash;
    uint32_t x86_code_size;
    uint32_t reserved0;
    uint64_t reserved[3];
} uac_key_t;

/* 除非另有声明，全部 API 默认线程安全。
 *
 * 生命周期契约：
 *   - lookup 命中时返回只读指针 + size + handle。
 *   - 指针在调用 uac_release(ctx, handle) 前保持有效。
 *   - 调用方禁止写入返回内存。
 *   - 每个 HIT 的 handle 必须恰好 release 一次。
 *
 * 关闭契约：
 *   - 即使其他线程仍在执行操作，uac_destroy(ctx) 也必须可安全调用。
 *   - 实现应阻止新请求，并安全完成/失效在途请求，最后再回收资源并返回。
 */
UAC_API uac_status_t uac_create(const uac_init_options_t* options, uac_context_t** out_ctx);
UAC_API void uac_destroy(uac_context_t* ctx);

UAC_API uac_status_t uac_lookup(
    uac_context_t* ctx,
    const uac_key_t* key,
    const void** out_loongarch_code,
    size_t* out_la_size,
    uac_handle_t* out_handle,
    uint64_t lookup_flags);

UAC_API uac_status_t uac_store(
    uac_context_t* ctx,
    const uac_key_t* key,
    const void* loongarch_code,
    size_t la_size,
    uint64_t store_flags);

UAC_API uac_status_t uac_release(uac_context_t* ctx, uac_handle_t handle);

/* 可选辅助接口：给尚未接入哈希流水线的调用方使用。 */
UAC_API uac_status_t uac_hash_x86_code(const uint8_t* x86_code, size_t code_size, uint64_t* out_hash);

UAC_API const char* uac_status_string(uac_status_t status);

#ifdef __cplusplus
}
#endif

#endif /* UAC_API_H */
