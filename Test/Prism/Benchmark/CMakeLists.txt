# 组件微基准与端到端吞吐/延迟测量分开登记。
if(NOT PRISM_ENABLE_BENCHMARK)
    return()
endif()

set(BENCHMARK_ENABLE_TESTING OFF CACHE BOOL "" FORCE)
set(BENCHMARK_ENABLE_WERROR OFF CACHE BOOL "" FORCE)
set(BENCHMARK_ENABLE_INSTALL OFF CACHE BOOL "" FORCE)
FetchContent_Declare(PrismGoogleBenchmark
    URL https://github.com/google/benchmark/archive/refs/tags/v1.9.1.tar.gz
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
FetchContent_MakeAvailable(PrismGoogleBenchmark)

if(CMAKE_BUILD_TYPE STREQUAL "Release" AND NOT PRISM_ENABLE_ASAN AND NOT PRISM_ENABLE_COVERAGE AND
   CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    set(_benchmark_compile_options -g1 -Os)
else()
    set(_benchmark_compile_options)
endif()

add_executable(StatisticsBenchmark Baseline/StatsBench.cpp)
target_compile_options(StatisticsBenchmark PRIVATE ${_benchmark_compile_options})
target_link_libraries(StatisticsBenchmark PRIVATE PrismStatistics)
add_test(NAME Benchmark_StatisticsBenchmark COMMAND StatisticsBenchmark)

add_executable(CodecPerf Protocol/Proxy/Codec/CodecPerf.cpp)
target_compile_options(CodecPerf PRIVATE ${_benchmark_compile_options})
target_link_libraries(CodecPerf PRIVATE
    PrismProtocolHysteria2 PrismProtocolShadowsocks2022 PrismProtocolSocks5 PrismProtocolTrojan
    PrismProtocolTuic PrismProtocolVless PrismProtocolVmess PrismTestSupport)
add_test(NAME Benchmark_CodecPerf COMMAND CodecPerf)

add_executable(CorePerf Baseline/CorePerf.cpp Baseline/RingPerf.cpp)
target_compile_options(CorePerf PRIVATE ${_benchmark_compile_options})
target_link_libraries(CorePerf PRIVATE PrismFoundation PrismProtocolHttp3 PrismStatistics PrismTestSupport benchmark::benchmark)
add_test(NAME Benchmark_CorePerf COMMAND CorePerf --benchmark_min_time=0.1s)

add_executable(EventReadPerf Baseline/EventRead.cpp Baseline/OpRead.cpp)
target_compile_options(EventReadPerf PRIVATE ${_benchmark_compile_options})
target_include_directories(EventReadPerf PRIVATE "${PROJECT_SOURCE_DIR}/Src")
target_link_libraries(EventReadPerf PRIVATE PrismApplication benchmark::benchmark_main)
add_test(NAME Benchmark_EventReadPerf COMMAND EventReadPerf --benchmark_min_time=0.1s)
set_tests_properties(Benchmark_StatisticsBenchmark Benchmark_CodecPerf Benchmark_CorePerf Benchmark_EventReadPerf
    PROPERTIES LABELS benchmark RUN_SERIAL TRUE TIMEOUT 600)

AddPrismBenchmarkTest(Protocol/Proxy/Codec/QuicQCost.cpp QuicQueueCostBenchmark)
target_link_libraries(QuicQueueCostBenchmark PRIVATE PrismFoundation Threads::Threads)
AddPrismBenchmarkTest(Baseline/ArenaPerf.cpp MemoryPerfTest)
target_link_libraries(MemoryPerfTest PRIVATE PrismFoundation PrismProtocolSocks5 PrismTestSupport)

add_custom_target(PreviewCodecBench DEPENDS CodecPerf CorePerf)
