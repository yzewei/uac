#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <string>
#include <thread>
#include <vector>

extern "C" {
#include "uac_api.h"
}

namespace uac::contract {

struct ApiBinding {
    decltype(&uac_create) create = nullptr;
    decltype(&uac_destroy) destroy = nullptr;
    decltype(&uac_lookup) lookup = nullptr;
    decltype(&uac_store) store = nullptr;
    decltype(&uac_release) release = nullptr;
};

enum class FsFaultPoint {
    kReadOpen,
    kReadData,
    kWriteOpen,
    kWriteData,
    kFsync,
    kRename
};

struct TestHooks {
    bool (*inject_fault_once)(uac_context_t* ctx, FsFaultPoint point) = nullptr;
    void (*clear_faults)(uac_context_t* ctx) = nullptr;
};

/* 默认情况下这是测试骨架，运行时会跳过。
 * 当实现存在后，开启 -DUAC_CONTRACT_LINK_REAL_API=ON，
 * 并将该测试目标链接到 libuac。
 */
const ApiBinding& GetApiBinding() {
#if defined(UAC_CONTRACT_LINK_REAL_API)
    static const ApiBinding kBinding{
        &uac_create,
        &uac_destroy,
        &uac_lookup,
        &uac_store,
        &uac_release,
    };
    return kBinding;
#else
    static const ApiBinding kEmpty{};
    return kEmpty;
#endif
}

bool IsApiBound(const ApiBinding& api) {
    return api.create != nullptr && api.destroy != nullptr && api.lookup != nullptr && api.store != nullptr &&
           api.release != nullptr;
}

/* IO 故障注入的可选钩子。
 * 在实现提供测试钩子之前保持为空。
 */
const TestHooks& GetTestHooks() {
    static const TestHooks kEmpty{};
    return kEmpty;
}

uac_key_t MakeKey(uint64_t guest_addr, uint64_t env_flags, uint64_t translator_version, uint64_t hash, uint32_t x86_size) {
    uac_key_t key{};
    key.struct_size = sizeof(uac_key_t);
    key.key_schema_version = UAC_KEY_SCHEMA_V1;
    key.guest_addr = guest_addr;
    key.guest_env_flags = env_flags;
    key.translator_version = translator_version;
    key.x86_code_hash = hash;
    key.x86_code_size = x86_size;
    return key;
}

std::vector<uint8_t> MakePayload(uint32_t generation, size_t size) {
    std::vector<uint8_t> data(size, static_cast<uint8_t>(generation & 0xFFu));
    if (size < 24) {
        return data;
    }

    const uint64_t kHeadMagic = 0x5541435F48454144ull; /* "UAC_HEAD" */
    const uint64_t kTailMagic = 0x5541435F5441494Cull; /* "UAC_TAIL" */
    std::memcpy(data.data(), &kHeadMagic, sizeof(kHeadMagic));
    std::memcpy(data.data() + 8, &generation, sizeof(generation));
    std::memcpy(data.data() + size - 8, &kTailMagic, sizeof(kTailMagic));
    return data;
}

bool IsTornOrCorrupt(const void* ptr, size_t size) {
    if (ptr == nullptr || size < 24) {
        return true;
    }

    const uint64_t kHeadMagic = 0x5541435F48454144ull;
    const uint64_t kTailMagic = 0x5541435F5441494Cull;

    uint64_t head = 0;
    uint64_t tail = 0;
    std::memcpy(&head, ptr, sizeof(head));
    std::memcpy(&tail, static_cast<const uint8_t*>(ptr) + size - 8, sizeof(tail));
    return head != kHeadMagic || tail != kTailMagic;
}

class UacApiContractTest : public ::testing::Test {
protected:
    void SetUp() override {
        api_ = &GetApiBinding();
        hooks_ = &GetTestHooks();
        if (api_->create == nullptr || api_->destroy == nullptr || api_->lookup == nullptr || api_->store == nullptr ||
            api_->release == nullptr) {
            GTEST_SKIP() << "Skeleton mode: define UAC_CONTRACT_LINK_REAL_API and link real UAC implementation.";
        }

        const auto unique = std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
        cache_dir_ = (std::filesystem::temp_directory_path() / ("uac_contract_" + unique)).string();
        std::filesystem::create_directories(cache_dir_);

        uac_init_options_t opts{};
        opts.struct_size = sizeof(opts);
        opts.api_version = UAC_API_VERSION;
        opts.app_name = "uac-contract-tests";
        opts.cache_dir = cache_dir_.c_str();
        opts.flags = UAC_INIT_F_CREATE_CACHE_DIR;
        ASSERT_EQ(api_->create(&opts, &ctx_), UAC_STATUS_OK);
    }

    void TearDown() override {
        if (ctx_ != nullptr && api_ != nullptr && api_->destroy != nullptr) {
            api_->destroy(ctx_);
            ctx_ = nullptr;
        }
        if (!cache_dir_.empty()) {
            std::error_code ec;
            std::filesystem::remove_all(cache_dir_, ec);
        }
    }

    const ApiBinding* api_ = nullptr;
    const TestHooks* hooks_ = nullptr;
    uac_context_t* ctx_ = nullptr;
    std::string cache_dir_;
};

TEST(UacApiContractStandaloneTest, CreateValidatesArgsAndVersion_API_001_API_002) {
    const ApiBinding& api = GetApiBinding();
    if (!IsApiBound(api)) {
        GTEST_SKIP() << "Skeleton mode: no real API binding.";
    }

    uac_context_t* ctx = nullptr;
    EXPECT_EQ(api.create(nullptr, &ctx), UAC_STATUS_BAD_ARG);

    uac_init_options_t opts{};
    opts.struct_size = sizeof(opts);
    opts.api_version = UAC_API_VERSION;
    opts.app_name = "uac-contract-tests";
    opts.cache_dir = "/tmp";
    EXPECT_EQ(api.create(&opts, nullptr), UAC_STATUS_BAD_ARG);

    opts.api_version = UAC_MAKE_VERSION(99u, 0u, 0u);
    const uac_status_t st = api.create(&opts, &ctx);
    EXPECT_TRUE(st == UAC_STATUS_BAD_ARG || st == UAC_STATUS_UNSUPPORTED);
}

TEST_F(UacApiContractTest, EmptyCacheLookupReturnsMiss_SEM_001) {
    const uac_key_t key = MakeKey(0x50000000u, 0x1u, 0x20260226u, 0xA5A5A5A5u, 96u);

    const void* code = nullptr;
    size_t code_size = 0;
    uac_handle_t handle = UAC_INVALID_HANDLE;
    EXPECT_EQ(api_->lookup(ctx_, &key, &code, &code_size, &handle, UAC_LOOKUP_F_NONE), UAC_STATUS_MISS);
}

TEST_F(UacApiContractTest, StoreThenLookupReturnsHit_SEM_002_SEM_004) {
    const uac_key_t key = MakeKey(0x60000000u, 0x2u, 0x20260226u, 0xB6B6B6B6u, 128u);
    const auto blob = MakePayload(3u, 256u);

    ASSERT_EQ(api_->store(ctx_, &key, blob.data(), blob.size(), UAC_STORE_F_REPLACE), UAC_STATUS_OK);

    const void* code = nullptr;
    size_t code_size = 0;
    uac_handle_t handle = UAC_INVALID_HANDLE;
    ASSERT_EQ(api_->lookup(ctx_, &key, &code, &code_size, &handle, UAC_LOOKUP_F_NONE), UAC_STATUS_HIT);
    EXPECT_NE(code, nullptr);
    EXPECT_GT(code_size, 0u);
    EXPECT_NE(handle, UAC_INVALID_HANDLE);
    EXPECT_EQ(api_->release(ctx_, handle), UAC_STATUS_OK);
}

TEST_F(UacApiContractTest, KeyMismatchReturnsMiss_SEM_003) {
    const uac_key_t key = MakeKey(0x70000000u, 0x8u, 0x20260226u, 0xC7C7C7C7u, 32u);
    const auto blob = MakePayload(4u, 256u);
    ASSERT_EQ(api_->store(ctx_, &key, blob.data(), blob.size(), UAC_STORE_F_REPLACE), UAC_STATUS_OK);

    uac_key_t mismatched = key;
    mismatched.guest_env_flags ^= 0x1u;

    const void* code = nullptr;
    size_t code_size = 0;
    uac_handle_t handle = UAC_INVALID_HANDLE;
    EXPECT_EQ(api_->lookup(ctx_, &mismatched, &code, &code_size, &handle, UAC_LOOKUP_F_NONE), UAC_STATUS_MISS);
}

TEST_F(UacApiContractTest, ConcurrencyLookupStoreNoTornRead_CONC_001_CONC_002) {
    const uac_key_t key = MakeKey(0x10000000u, 0x2u, 0x20260226u, 0xABCDEF01u, 64u);
    const auto blob_a = MakePayload(1u, 256u);
    const auto blob_b = MakePayload(2u, 256u);

    ASSERT_EQ(api_->store(ctx_, &key, blob_a.data(), blob_a.size(), UAC_STORE_F_REPLACE), UAC_STATUS_OK);

    std::atomic<bool> stop{false};
    std::atomic<bool> found_corruption{false};

    std::thread writer_a([&] {
        while (!stop.load(std::memory_order_relaxed)) {
            const uac_status_t st = api_->store(ctx_, &key, blob_a.data(), blob_a.size(), UAC_STORE_F_REPLACE);
            if (st != UAC_STATUS_OK && st != UAC_STATUS_BUSY) {
                found_corruption.store(true, std::memory_order_relaxed);
                break;
            }
        }
    });

    std::thread writer_b([&] {
        while (!stop.load(std::memory_order_relaxed)) {
            const uac_status_t st = api_->store(ctx_, &key, blob_b.data(), blob_b.size(), UAC_STORE_F_REPLACE);
            if (st != UAC_STATUS_OK && st != UAC_STATUS_BUSY) {
                found_corruption.store(true, std::memory_order_relaxed);
                break;
            }
        }
    });

    constexpr int kReaderCount = 8;
    std::vector<std::thread> readers;
    readers.reserve(kReaderCount);
    for (int i = 0; i < kReaderCount; ++i) {
        readers.emplace_back([&] {
            while (!stop.load(std::memory_order_relaxed)) {
                const void* code = nullptr;
                size_t code_size = 0;
                uac_handle_t handle = UAC_INVALID_HANDLE;
                const uac_status_t st = api_->lookup(ctx_, &key, &code, &code_size, &handle, UAC_LOOKUP_F_NONE);
                if (st == UAC_STATUS_HIT) {
                    if (IsTornOrCorrupt(code, code_size)) {
                        found_corruption.store(true, std::memory_order_relaxed);
                    }
                    const uac_status_t rel = api_->release(ctx_, handle);
                    if (rel != UAC_STATUS_OK) {
                        found_corruption.store(true, std::memory_order_relaxed);
                    }
                } else if (st != UAC_STATUS_MISS && st != UAC_STATUS_BUSY) {
                    found_corruption.store(true, std::memory_order_relaxed);
                }
            }
        });
    }

    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    stop.store(true, std::memory_order_relaxed);

    writer_a.join();
    writer_b.join();
    for (auto& t : readers) {
        t.join();
    }

    EXPECT_FALSE(found_corruption.load(std::memory_order_relaxed));
}

TEST_F(UacApiContractTest, LookupViewSurvivesOverwriteUntilRelease_LIFE_001_LIFE_002) {
    const uac_key_t key = MakeKey(0x20000000u, 0x1u, 0x20260226u, 0x11223344u, 128u);
    const auto stable_blob = MakePayload(7u, 256u);
    ASSERT_EQ(api_->store(ctx_, &key, stable_blob.data(), stable_blob.size(), UAC_STORE_F_REPLACE), UAC_STATUS_OK);

    const void* initial_view = nullptr;
    size_t initial_size = 0;
    uac_handle_t handle = UAC_INVALID_HANDLE;
    ASSERT_EQ(api_->lookup(ctx_, &key, &initial_view, &initial_size, &handle, UAC_LOOKUP_F_NONE), UAC_STATUS_HIT);
    ASSERT_NE(initial_view, nullptr);
    ASSERT_NE(handle, UAC_INVALID_HANDLE);

    std::vector<uint8_t> snapshot(initial_size);
    std::memcpy(snapshot.data(), initial_view, initial_size);

    std::atomic<bool> stop{false};
    std::thread writer([&] {
        uint32_t generation = 8u;
        while (!stop.load(std::memory_order_relaxed)) {
            const auto replacement = MakePayload(generation++, 256u);
            const uac_status_t st = api_->store(ctx_, &key, replacement.data(), replacement.size(), UAC_STORE_F_REPLACE);
            if (st != UAC_STATUS_OK && st != UAC_STATUS_BUSY) {
                break;
            }
        }
    });

    bool memory_changed = false;
    for (int i = 0; i < 10000; ++i) {
        if (std::memcmp(initial_view, snapshot.data(), initial_size) != 0) {
            memory_changed = true;
            break;
        }
    }

    stop.store(true, std::memory_order_relaxed);
    writer.join();

    EXPECT_FALSE(memory_changed) << "View changed before release; potential UAF or view aliasing bug.";
    EXPECT_EQ(api_->release(ctx_, handle), UAC_STATUS_OK);
}

TEST_F(UacApiContractTest, StoreReturnsIoErrWhenWriteFaultInjected_IO_001) {
    if (hooks_->inject_fault_once == nullptr || hooks_->clear_faults == nullptr) {
        GTEST_SKIP() << "No IO fault-injection hooks bound.";
    }

    const uac_key_t key = MakeKey(0x30000000u, 0x3u, 0x20260226u, 0x55667788u, 256u);
    const auto blob = MakePayload(1u, 256u);

    ASSERT_TRUE(hooks_->inject_fault_once(ctx_, FsFaultPoint::kWriteData));
    const uac_status_t st = api_->store(ctx_, &key, blob.data(), blob.size(), UAC_STORE_F_REPLACE);
    EXPECT_EQ(st, UAC_STATUS_IO_ERR);
    hooks_->clear_faults(ctx_);
}

TEST_F(UacApiContractTest, LookupReturnsIoErrWhenReadFaultInjected_IO_003) {
    if (hooks_->inject_fault_once == nullptr || hooks_->clear_faults == nullptr) {
        GTEST_SKIP() << "No IO fault-injection hooks bound.";
    }

    const uac_key_t key = MakeKey(0x40000000u, 0x4u, 0x20260226u, 0xDEADBEEFu, 512u);
    const auto blob = MakePayload(1u, 256u);
    ASSERT_EQ(api_->store(ctx_, &key, blob.data(), blob.size(), UAC_STORE_F_REPLACE), UAC_STATUS_OK);

    ASSERT_TRUE(hooks_->inject_fault_once(ctx_, FsFaultPoint::kReadData));
    const void* code = nullptr;
    size_t code_size = 0;
    uac_handle_t handle = UAC_INVALID_HANDLE;
    const uac_status_t st = api_->lookup(ctx_, &key, &code, &code_size, &handle, UAC_LOOKUP_F_NONE);
    EXPECT_EQ(st, UAC_STATUS_IO_ERR);
    hooks_->clear_faults(ctx_);
}

}  // namespace uac::contract
