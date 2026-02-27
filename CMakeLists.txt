cmake_minimum_required(VERSION 3.16)
project(uac LANGUAGES C CXX)

option(UAC_BUILD_TESTS "构建 UAC API 合约测试" ON)
option(UAC_CONTRACT_LINK_REAL_API "将合约测试链接到真实 UAC 实现" OFF)

add_library(uac_api_headers INTERFACE)
target_include_directories(uac_api_headers INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/include)

add_library(uac_core STATIC
    src/core/uac_context.cpp
)
target_compile_features(uac_core PUBLIC cxx_std_17)
target_include_directories(uac_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)

if(UAC_BUILD_TESTS)
    enable_testing()
    find_package(Threads REQUIRED)
    find_package(GTest REQUIRED)

    add_executable(uac_api_contract_tests
        tests/uac_api_contract_test.cpp
    )
    target_compile_features(uac_api_contract_tests PRIVATE cxx_std_17)
    target_include_directories(uac_api_contract_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_compile_definitions(uac_api_contract_tests PRIVATE
        $<$<BOOL:${UAC_CONTRACT_LINK_REAL_API}>:UAC_CONTRACT_LINK_REAL_API>
    )
    target_link_libraries(uac_api_contract_tests PRIVATE
        uac_api_headers
        GTest::gtest
        GTest::gtest_main
        Threads::Threads
    )

    include(GoogleTest)
    gtest_discover_tests(uac_api_contract_tests)

    add_executable(uac_lifecycle_tests
        tests/test_uac_lifecycle.cpp
    )
    target_compile_features(uac_lifecycle_tests PRIVATE cxx_std_17)
    target_include_directories(uac_lifecycle_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_compile_definitions(uac_lifecycle_tests PRIVATE UAC_LIFECYCLE_LINK_REAL_API)
    target_link_libraries(uac_lifecycle_tests PRIVATE
        uac_core
        GTest::gtest
        GTest::gtest_main
        Threads::Threads
    )
    gtest_discover_tests(uac_lifecycle_tests)

    add_executable(uac_cache_concurrent_tests
        tests/test_uac_cache_concurrent.cpp
    )
    target_compile_features(uac_cache_concurrent_tests PRIVATE cxx_std_17)
    target_include_directories(uac_cache_concurrent_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_link_libraries(uac_cache_concurrent_tests PRIVATE
        uac_core
        GTest::gtest
        GTest::gtest_main
        Threads::Threads
    )
    gtest_discover_tests(uac_cache_concurrent_tests)
endif()
