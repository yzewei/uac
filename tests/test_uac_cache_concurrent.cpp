#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <random>
#include <string>
#include <thread>
#include <vector>

extern "C" {
#include "uac_api.h"
}

namespace {

// 测试辅助：生成唯一缓存目录，避免并行测试互相污染。
std::filesystem::path MakeUniqueCacheDir(const char* tag) {
    const auto tick = std::chrono::steady_clock::now().time_since_epoch().count();
    return std::filesystem::temp_directory_path() /
           ("uac_cache_concurrent_" + std::string(tag) + "_" + std::to_string(tick));
}

// 测试辅助：构造合法 key，确保字段完整，便于直接用于 store/lookup。
uac_key_t MakeKey(uint64_t id) {
    uac_key_t key{};
    key.struct_size = sizeof(uac_key_t);
    key.key_schema_version = UAC_KEY_SCHEMA_V1;
    key.guest_addr = 0x40000000ull + (id << 4);
    key.guest_env_flags = 0x1ull;
    key.translator_version = 0x20260227ull;
    key.x86_code_hash = 0x9E3779B97F4A7C15ull ^ (id * 0xBF58476D1CE4E5B9ull);
    key.x86_code_size = 64u;
    return key;
}

// 测试辅助：构造可校验完整性的 payload。
// 头尾魔数 + 中间确定性数据，有利于快速发现读到脏数据/撕裂数据。
std::vector<uint8_t> MakePayload(uint64_t id, size_t size = 256u) {
    std::vector<uint8_t> data(size, 0);
    if (size < 24u) {
        for (size_t i = 0; i < size; ++i) {
            data[i] = static_cast<uint8_t>((id + i) & 0xFFu);
        }
        return data;
    }

    const uint64_t kHeadMagic = 0x5541435F43414348ull;  // "UAC_CACH"
    const uint64_t kTailMagic = 0x5541435F5441494Cull;  // "UAC_TAIL"
    std::memcpy(data.data(), &kHeadMagic, sizeof(kHeadMagic));
    std::memcpy(data.data() + 8, &id, sizeof(id));
    for (size_t i = 16; i < size - 8; ++i) {
        data[i] = static_cast<uint8_t>((id * 131ull + i) & 0xFFu);
    }
    std::memcpy(data.data() + size - 8, &kTailMagic, sizeof(kTailMagic));
    return data;
}

class UacCacheConcurrentTest : public ::testing::Test {
protected:
    void SetUp() override {
        // 测试目的：每个用例创建独立 context，避免跨用例状态共享导致误报。
        cache_dir_path_ = MakeUniqueCacheDir("case");
        cache_dir_ = cache_dir_path_.string();

        uac_init_options_t opts{};
        opts.struct_size = sizeof(opts);
        opts.api_version = UAC_API_VERSION;
        opts.app_name = "uac-cache-concurrent-tests";
        opts.cache_dir = cache_dir_.c_str();
        opts.flags = UAC_INIT_F_CREATE_CACHE_DIR;

        ASSERT_EQ(uac_create(&opts, &ctx_), UAC_STATUS_OK);
        ASSERT_NE(ctx_, nullptr);
    }

    void TearDown() override {
        // 测试目的：验证 destroy 可正常回收，并清理磁盘目录，保持测试可重复执行。
        if (ctx_ != nullptr) {
            uac_destroy(ctx_);
            ctx_ = nullptr;
        }
        std::error_code ec;
        std::filesystem::remove_all(cache_dir_path_, ec);
    }

    uac_context_t* ctx_ = nullptr;
    std::filesystem::path cache_dir_path_;
    std::string cache_dir_;
};

/*
 * 测试目的：
 * 1) 验证最基础的 store -> lookup -> release 正常闭环；
 * 2) lookup 命中后返回的数据长度与内容必须和写入一致；
 * 3) 命中后返回的 handle 必须可被 release 成功回收。
 */
TEST_F(UacCacheConcurrentTest, BasicStoreAndLookup) {
    const uac_key_t key = MakeKey(1u);
    const std::vector<uint8_t> payload = MakePayload(1u, 256u);

    ASSERT_EQ(uac_store(ctx_, &key, payload.data(), payload.size(), UAC_STORE_F_REPLACE), UAC_STATUS_OK);

    const void* code = nullptr;
    size_t code_size = 0u;
    uac_handle_t handle = UAC_INVALID_HANDLE;
    ASSERT_EQ(uac_lookup(ctx_, &key, &code, &code_size, &handle, UAC_LOOKUP_F_NONE), UAC_STATUS_HIT);

    // 命中时返回值必须完整可用。
    ASSERT_NE(code, nullptr);
    ASSERT_EQ(code_size, payload.size());
    ASSERT_NE(handle, UAC_INVALID_HANDLE);

    // 数据一致性校验：要求你实现返回完全一致的二进制内容。
    EXPECT_EQ(std::memcmp(code, payload.data(), payload.size()), 0);

    // 生命周期契约校验：每个 HIT 必须可以 release。
    EXPECT_EQ(uac_release(ctx_, handle), UAC_STATUS_OK);
}

/*
 * 测试目的：
 * 1) 验证未写入 key 的 lookup 返回 MISS；
 * 2) 验证关键参数为 nullptr 时返回 BAD_ARG；
 * 3) 防止实现把错误参数误判成 MISS 或崩溃。
 */
TEST_F(UacCacheConcurrentTest, MissAndBadKey) {
    const uac_key_t missing_key = MakeKey(0xDEADBEEFull);
    const void* code = nullptr;
    size_t code_size = 0u;
    uac_handle_t handle = UAC_INVALID_HANDLE;

    EXPECT_EQ(uac_lookup(ctx_, &missing_key, &code, &code_size, &handle, UAC_LOOKUP_F_NONE), UAC_STATUS_MISS);

    const std::vector<uint8_t> payload = MakePayload(7u, 128u);

    // lookup 参数校验。
    EXPECT_EQ(uac_lookup(nullptr, &missing_key, &code, &code_size, &handle, UAC_LOOKUP_F_NONE), UAC_STATUS_BAD_ARG);
    EXPECT_EQ(uac_lookup(ctx_, nullptr, &code, &code_size, &handle, UAC_LOOKUP_F_NONE), UAC_STATUS_BAD_ARG);
    EXPECT_EQ(uac_lookup(ctx_, &missing_key, nullptr, &code_size, &handle, UAC_LOOKUP_F_NONE), UAC_STATUS_BAD_ARG);
    EXPECT_EQ(uac_lookup(ctx_, &missing_key, &code, nullptr, &handle, UAC_LOOKUP_F_NONE), UAC_STATUS_BAD_ARG);
    EXPECT_EQ(uac_lookup(ctx_, &missing_key, &code, &code_size, nullptr, UAC_LOOKUP_F_NONE), UAC_STATUS_BAD_ARG);

    // store 参数校验。
    EXPECT_EQ(uac_store(nullptr, &missing_key, payload.data(), payload.size(), UAC_STORE_F_NONE), UAC_STATUS_BAD_ARG);
    EXPECT_EQ(uac_store(ctx_, nullptr, payload.data(), payload.size(), UAC_STORE_F_NONE), UAC_STATUS_BAD_ARG);
    EXPECT_EQ(uac_store(ctx_, &missing_key, nullptr, payload.size(), UAC_STORE_F_NONE), UAC_STATUS_BAD_ARG);
}

/*
 * 测试目的（核心压测）：
 * 1) 在高并发读写下验证不会 crash / 死锁 / 断言失败；
 * 2) 命中时返回的数据必须完整无误（逐字节比对）；
 * 3) 命中后的 handle 必须可以稳定 release；
 * 4) 压测期间读写操作数应达到一定规模，避免“线程几乎没跑起来”的假通过。
 */
TEST_F(UacCacheConcurrentTest, ConcurrentReadWriteStress) {
    constexpr size_t kKeyCount = 128u;
    constexpr int kWriterThreads = 6;  // 至少 10 线程要求：6 writer + 6 reader = 12
    constexpr int kReaderThreads = 6;
    constexpr auto kDuration = std::chrono::milliseconds(1200);

    std::vector<uac_key_t> keys;
    keys.reserve(kKeyCount);
    std::vector<std::vector<uint8_t>> payloads;
    payloads.reserve(kKeyCount);

    for (size_t i = 0; i < kKeyCount; ++i) {
        keys.push_back(MakeKey(i + 1u));
        payloads.push_back(MakePayload(i + 1u, 256u));
    }

    // 预热写入：降低纯并发阶段大量 MISS 的干扰。
    for (size_t i = 0; i < kKeyCount; ++i) {
        ASSERT_EQ(uac_store(ctx_, &keys[i], payloads[i].data(), payloads[i].size(), UAC_STORE_F_REPLACE), UAC_STATUS_OK);
    }

    std::atomic<bool> start{false};
    std::atomic<bool> stop{false};
    std::atomic<bool> failed{false};
    std::atomic<int> first_bad_status{0};
    std::atomic<uint64_t> write_ops{0u};
    std::atomic<uint64_t> read_hit_ops{0u};

    auto mark_failed = [&](uac_status_t st) {
        failed.store(true, std::memory_order_relaxed);
        int expected = 0;
        first_bad_status.compare_exchange_strong(expected, static_cast<int>(st), std::memory_order_relaxed);
    };

    std::vector<std::thread> threads;
    threads.reserve(static_cast<size_t>(kWriterThreads + kReaderThreads));

    // Writer: 高频覆盖写入随机 key。
    for (int i = 0; i < kWriterThreads; ++i) {
        threads.emplace_back([&, tid = i]() {
            std::mt19937_64 rng(0xA5A5A5A5ull + static_cast<uint64_t>(tid) * 17ull);
            std::uniform_int_distribution<size_t> dist(0u, kKeyCount - 1u);

            while (!start.load(std::memory_order_acquire)) {
                std::this_thread::yield();
            }

            while (!stop.load(std::memory_order_relaxed) && !failed.load(std::memory_order_relaxed)) {
                const size_t idx = dist(rng);
                const uac_status_t st =
                    uac_store(ctx_, &keys[idx], payloads[idx].data(), payloads[idx].size(), UAC_STORE_F_REPLACE);
                if (st == UAC_STATUS_OK) {
                    write_ops.fetch_add(1u, std::memory_order_relaxed);
                } else if (st != UAC_STATUS_BUSY) {
                    mark_failed(st);
                    break;
                }
            }
        });
    }

    // Reader: 高频读取随机 key，并严格校验命中内容与 handle 生命周期。
    for (int i = 0; i < kReaderThreads; ++i) {
        threads.emplace_back([&, tid = i]() {
            std::mt19937_64 rng(0x5A5A5A5Aull + static_cast<uint64_t>(tid) * 29ull);
            std::uniform_int_distribution<size_t> dist(0u, kKeyCount - 1u);

            while (!start.load(std::memory_order_acquire)) {
                std::this_thread::yield();
            }

            while (!stop.load(std::memory_order_relaxed) && !failed.load(std::memory_order_relaxed)) {
                const size_t idx = dist(rng);
                const void* code = nullptr;
                size_t code_size = 0u;
                uac_handle_t handle = UAC_INVALID_HANDLE;

                const uac_status_t st = uac_lookup(ctx_, &keys[idx], &code, &code_size, &handle, UAC_LOOKUP_F_NONE);
                if (st == UAC_STATUS_HIT) {
                    if (code == nullptr || code_size != payloads[idx].size() || handle == UAC_INVALID_HANDLE) {
                        mark_failed(UAC_STATUS_INTERNAL);
                        break;
                    }
                    if (std::memcmp(code, payloads[idx].data(), payloads[idx].size()) != 0) {
                        // 命中但数据不一致，说明并发可见性/原子提交有问题。
                        mark_failed(UAC_STATUS_CORRUPT);
                        break;
                    }
                    const uac_status_t rel = uac_release(ctx_, handle);
                    if (rel != UAC_STATUS_OK) {
                        mark_failed(rel);
                        break;
                    }
                    read_hit_ops.fetch_add(1u, std::memory_order_relaxed);
                } else if (st == UAC_STATUS_MISS || st == UAC_STATUS_BUSY) {
                    continue;
                } else {
                    mark_failed(st);
                    break;
                }
            }
        });
    }

    start.store(true, std::memory_order_release);
    std::this_thread::sleep_for(kDuration);
    stop.store(true, std::memory_order_relaxed);

    for (auto& t : threads) {
        t.join();
    }

    // 结果断言：无失败 + 操作量达到阈值，确保压测有效。
    EXPECT_FALSE(failed.load(std::memory_order_relaxed))
        << "first_bad_status=" << first_bad_status.load(std::memory_order_relaxed);
    EXPECT_GT(write_ops.load(std::memory_order_relaxed), 100u);
    EXPECT_GT(read_hit_ops.load(std::memory_order_relaxed), 100u);
}

}  // namespace
