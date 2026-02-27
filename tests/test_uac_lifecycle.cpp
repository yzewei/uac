#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <string>

extern "C" {
#include "uac_api.h"
}

namespace uac::lifecycle {

struct ApiBinding {
    decltype(&uac_create) create = nullptr;
    decltype(&uac_destroy) destroy = nullptr;
};

/* 默认使用骨架模式避免链接失败；接入真实实现后再开启。 */
const ApiBinding& GetApiBinding() {
#if defined(UAC_LIFECYCLE_LINK_REAL_API)
    static const ApiBinding kBinding{
        &uac_create,
        &uac_destroy,
    };
    return kBinding;
#else
    static const ApiBinding kEmpty{};
    return kEmpty;
#endif
}

std::filesystem::path MakeUniqueCacheDir(const char* tag) {
    const auto tick = std::chrono::steady_clock::now().time_since_epoch().count();
    return std::filesystem::temp_directory_path() /
           ("uac_lifecycle_" + std::string(tag) + "_" + std::to_string(tick));
}

uac_init_options_t MakeDefaultOptions(const std::string& cache_dir, uint64_t flags) {
    uac_init_options_t opts{};
    opts.struct_size = sizeof(opts);
    opts.api_version = UAC_API_VERSION;
    opts.app_name = "uac-lifecycle-tests";
    opts.cache_dir = cache_dir.c_str();
    opts.flags = flags;
    return opts;
}

class UacLifecycleTest : public ::testing::Test {
protected:
    void SetUp() override {
        api_ = &GetApiBinding();
        if (api_->create == nullptr || api_->destroy == nullptr) {
            GTEST_SKIP() << "Skeleton mode: define UAC_LIFECYCLE_LINK_REAL_API and link real UAC implementation.";
        }
    }

    const ApiBinding* api_ = nullptr;
};

TEST_F(UacLifecycleTest, CreateReturnsBadArgForInvalidParameters) {
    uac_context_t* ctx = nullptr;
    EXPECT_EQ(api_->create(nullptr, &ctx), UAC_STATUS_BAD_ARG);

    const auto dir_path = MakeUniqueCacheDir("bad_arg");
    const std::string cache_dir = dir_path.string();
    std::error_code ec;
    std::filesystem::create_directories(dir_path, ec);

    uac_init_options_t opts = MakeDefaultOptions(cache_dir, UAC_INIT_F_NONE);
    EXPECT_EQ(api_->create(&opts, nullptr), UAC_STATUS_BAD_ARG);

    opts.app_name = nullptr;
    EXPECT_EQ(api_->create(&opts, &ctx), UAC_STATUS_BAD_ARG);

    opts.app_name = "uac-lifecycle-tests";
    opts.cache_dir = nullptr;
    EXPECT_EQ(api_->create(&opts, &ctx), UAC_STATUS_BAD_ARG);

    opts.cache_dir = cache_dir.c_str();
    opts.struct_size = 0;
    EXPECT_EQ(api_->create(&opts, &ctx), UAC_STATUS_BAD_ARG);

    std::filesystem::remove_all(dir_path, ec);
}

TEST_F(UacLifecycleTest, CreateAndDestroySuccess) {
    const auto dir_path = MakeUniqueCacheDir("create_destroy");
    const std::string cache_dir = dir_path.string();
    std::error_code ec;

    ASSERT_TRUE(std::filesystem::create_directories(dir_path, ec) || std::filesystem::exists(dir_path));

    uac_init_options_t opts = MakeDefaultOptions(cache_dir, UAC_INIT_F_NONE);
    uac_context_t* ctx = nullptr;
    ASSERT_EQ(api_->create(&opts, &ctx), UAC_STATUS_OK);
    ASSERT_NE(ctx, nullptr);

    api_->destroy(ctx);

    std::filesystem::remove_all(dir_path, ec);
}

TEST_F(UacLifecycleTest, CreateCacheDirFlagCreatesDirectoryOnDisk) {
    const auto dir_path = MakeUniqueCacheDir("create_dir_flag");
    const std::string cache_dir = dir_path.string();
    std::error_code ec;

    std::filesystem::remove_all(dir_path, ec);
    ASSERT_FALSE(std::filesystem::exists(dir_path));

    uac_init_options_t opts = MakeDefaultOptions(cache_dir, UAC_INIT_F_CREATE_CACHE_DIR);
    uac_context_t* ctx = nullptr;
    ASSERT_EQ(api_->create(&opts, &ctx), UAC_STATUS_OK);
    ASSERT_NE(ctx, nullptr);

    EXPECT_TRUE(std::filesystem::exists(dir_path));
    EXPECT_TRUE(std::filesystem::is_directory(dir_path));

    api_->destroy(ctx);
    std::filesystem::remove_all(dir_path, ec);
}

}  // namespace uac::lifecycle
