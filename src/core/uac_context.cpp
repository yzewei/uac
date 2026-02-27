#include <uac_api.h>
#include <filesystem>
#include <string>
#include <system_error>
#include <memory>
#include <shared_mutex>
#include <mutex>
#include <unordered_map>
#include <vector>
#include <cstring>
#include <iostream>
#include <atomic>
#include <thread>

struct UacKeyEqual {
    bool operator()(const uac_key_t& a, const uac_key_t& b) const {
        return  a.guest_addr == b.guest_addr &&
                a.guest_env_flags == b.guest_env_flags &&
                a.translator_version == b.translator_version &&
                a.x86_code_hash == b.x86_code_hash &&
                a.x86_code_size == b.x86_code_size;
    }
};

struct UacKeyHash {
    size_t operator()(const uac_key_t& key) const {
        size_t h = 0;
        h ^= std::hash<uint64_t>{}(key.guest_addr) + 0x9e3779b9 + (h << 4) + (h >> 4);
        h ^= std::hash<uint64_t>{}(key.guest_env_flags) + 0x9e3779b9 + (h << 4) + (h >> 4);
        h ^= std::hash<uint64_t>{}(key.translator_version) + 0x9e3779b9 + (h << 4) + (h >> 4);
        h ^= std::hash<uint64_t>{}(key.x86_code_hash) + 0x9e3779b9 + (h << 4) + (h >> 4);
        h ^= std::hash<uint32_t>{}(key.x86_code_size) + 0x9e3779b9 + (h << 4) + (h >> 4);
        return h;
    }
};

struct uac_context_t {
    std::string app_name;
    std::filesystem::path cache_dir;
    std::shared_mutex rw_mutex;
    std::unordered_map<uac_key_t, std::shared_ptr<std::vector<uint8_t>>, UacKeyHash, UacKeyEqual> memory_cache;
    std::atomic<bool> shutting_down{false};
    std::mutex handle_mutex;
    std::atomic<uint64_t> next_handle_id{1};
    std::unordered_map<uac_handle_t, std::shared_ptr<std::vector<uint8_t>>> handle_cache;
    std::atomic<uint64_t> active_operations{0};
};

void set_null(uac_context_t** ctx) {
    if (ctx != nullptr) {
        *ctx = nullptr;
    }
}

extern "C" {

    UAC_API uac_status_t uac_create(const uac_init_options_t* options, uac_context_t** out_ctx) {
        if (options == nullptr || out_ctx == nullptr || options->struct_size != sizeof(uac_init_options_t) ||
            options->api_version != UAC_API_VERSION || options->app_name == nullptr || options->cache_dir == nullptr) {
                set_null(out_ctx);
                return UAC_STATUS_BAD_ARG;
        }

        try{
            std::filesystem::path dir_path(options->cache_dir);
            if(options->flags & UAC_INIT_F_CREATE_CACHE_DIR) {
                std::error_code ec; // avoid throwing exceptions 
                std::filesystem::create_directories(dir_path, ec);
                if (ec) {
                    set_null(out_ctx);
                    return UAC_STATUS_IO_ERR;
                }
            } else {
                if (!std::filesystem::exists(dir_path) || !std::filesystem::is_directory(dir_path)) {
                    set_null(out_ctx);
                    return UAC_STATUS_IO_ERR;
                }
            }

            auto ctx = std::make_unique<uac_context_t>();
            if(ctx == nullptr) {
                return UAC_STATUS_INTERNAL;
            }
            ctx->app_name = options->app_name;
            ctx->cache_dir = dir_path;
            *out_ctx = ctx.release();
            return UAC_STATUS_OK;
        } catch ( const std::bad_alloc& ) {
            set_null(out_ctx);
            return UAC_STATUS_INTERNAL;
        } catch ( const std::filesystem::filesystem_error& ) {
            set_null(out_ctx);
            return UAC_STATUS_IO_ERR;
        } catch ( ... ) {
            set_null(out_ctx);
            return UAC_STATUS_INTERNAL;
        }
    }

    UAC_API void uac_destroy(uac_context_t* ctx) {
        if(ctx != nullptr) {
            ctx->shutting_down.store(true, std::memory_order_release);
            
            // Wait for all active operations to complete (P1 fix: ensures thread safety)
            while (ctx->active_operations.load(std::memory_order_acquire) > 0) {
                std::this_thread::sleep_for(std::chrono::microseconds(10));
            }
            
            {
                std::unique_lock lock(ctx->rw_mutex);
                ctx->memory_cache.clear();
            }

            delete ctx;
        }
    }

    UAC_API uac_status_t uac_store(uac_context_t* ctx, const uac_key_t* key, const void* loongarch_code, size_t la_size, 
        uint64_t store_flags) {
        if (ctx == nullptr || key == nullptr || loongarch_code == nullptr || la_size == 0) {
            return UAC_STATUS_BAD_ARG;
        }

        ctx->active_operations.fetch_add(1, std::memory_order_acquire);
        if (ctx->shutting_down.load(std::memory_order_acquire)) {
            ctx->active_operations.fetch_sub(1, std::memory_order_release);
            return UAC_STATUS_SHUTTING_DOWN;
        }
        
        try {
            auto code_vec = std::make_shared<std::vector<uint8_t>>(la_size);
            std::memcpy(code_vec->data(), loongarch_code, la_size);

            std::unique_lock lock(ctx->rw_mutex);
            
            if (ctx->memory_cache.count(*key) > 0) {
                if (!(store_flags & UAC_STORE_F_REPLACE)) {
                    ctx->active_operations.fetch_sub(1, std::memory_order_release);
                    return UAC_STATUS_BUSY;
                }
            }
            ctx->memory_cache[*key] = code_vec;
            ctx->active_operations.fetch_sub(1, std::memory_order_release);
            return UAC_STATUS_OK;
        } catch ( const std::bad_alloc& ) {
            ctx->active_operations.fetch_sub(1, std::memory_order_release);
            return UAC_STATUS_INTERNAL;
        } catch ( ... ) {
            ctx->active_operations.fetch_sub(1, std::memory_order_release);
            return UAC_STATUS_INTERNAL;
        }
    }

    UAC_API uac_status_t uac_lookup(uac_context_t* ctx, const uac_key_t* key, const void** out_loongarch_code, 
        size_t* out_la_size, uac_handle_t* out_handle, uint64_t lookup_flags) {
        if (ctx == nullptr || key == nullptr || out_loongarch_code == nullptr || out_la_size == nullptr || out_handle == nullptr) {
            // Clean output parameters on bad args
            if (out_loongarch_code != nullptr) *out_loongarch_code = nullptr;
            if (out_la_size != nullptr) *out_la_size = 0;
            if (out_handle != nullptr) *out_handle = UAC_INVALID_HANDLE;
            return UAC_STATUS_BAD_ARG;
        }

        ctx->active_operations.fetch_add(1, std::memory_order_acquire);
        if (ctx->shutting_down.load(std::memory_order_acquire)) {
            *out_loongarch_code = nullptr;
            *out_la_size = 0;
            *out_handle = UAC_INVALID_HANDLE;
            ctx->active_operations.fetch_sub(1, std::memory_order_release);
            return UAC_STATUS_SHUTTING_DOWN;
        }
        
        try
        {
            std::shared_ptr<std::vector<uint8_t>> found_code;
            {
                std::shared_lock lock(ctx->rw_mutex);
                auto it = ctx->memory_cache.find(*key);
                if (it == ctx->memory_cache.end()) {
                    ctx->active_operations.fetch_sub(1, std::memory_order_release);
                    *out_loongarch_code = nullptr;
                    *out_la_size = 0;
                    *out_handle = UAC_INVALID_HANDLE;
                    return UAC_STATUS_MISS;
                }
                found_code = it->second;
            }
            uac_handle_t handle = ctx->next_handle_id.fetch_add(1, std::memory_order_relaxed);
            {
                std::lock_guard handle_lock(ctx->handle_mutex);
                ctx->handle_cache[handle] = found_code;
            }
            *out_loongarch_code = found_code->data();
            *out_la_size = found_code->size();
            *out_handle = handle;
            ctx->active_operations.fetch_sub(1, std::memory_order_release);
            return UAC_STATUS_HIT;
        }
        catch(...)
        {
            ctx->active_operations.fetch_sub(1, std::memory_order_release);
            *out_loongarch_code = nullptr;
            *out_la_size = 0;
            *out_handle = UAC_INVALID_HANDLE;
            return UAC_STATUS_INTERNAL;
        }
    }

    UAC_API uac_status_t uac_release(uac_context_t* ctx, uac_handle_t handle) {
        if (ctx == nullptr || handle == UAC_INVALID_HANDLE) {
            return UAC_STATUS_BAD_ARG;
        }
        ctx->active_operations.fetch_add(1, std::memory_order_acquire);
        if (ctx->shutting_down.load(std::memory_order_acquire)) {
            ctx->active_operations.fetch_sub(1, std::memory_order_release);
            return UAC_STATUS_SHUTTING_DOWN;
        }
        
        try {
            std::lock_guard handle_lock(ctx->handle_mutex);
            auto it = ctx->handle_cache.find(handle);
            if (it == ctx->handle_cache.end()) {
                ctx->active_operations.fetch_sub(1, std::memory_order_release);
                return UAC_STATUS_BAD_ARG;
            }
            ctx->handle_cache.erase(it);
            ctx->active_operations.fetch_sub(1, std::memory_order_release);
            return UAC_STATUS_OK;
        } catch ( ... ) {
            ctx->active_operations.fetch_sub(1, std::memory_order_release);
            return UAC_STATUS_INTERNAL;
        }
    }

    // // Destructor helper for C++ cleanup if needed
    // void cleanup_uac_context(uac_context_t* ctx) {
    //     uac_destroy(ctx);
    // }

}