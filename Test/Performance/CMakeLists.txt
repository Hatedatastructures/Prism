# 性能测试包含独立程序和 GoogleTest 目标。
# 注册为 perf 的用例可用 ctest -L '^perf$' 单独执行。

if(NOT PRISM_ENABLE_BENCHMARK)
    message(STATUS "Preview performance tests disabled (PRISM_ENABLE_BENCHMARK=OFF)")
    return()
endif()

set(_PERF_TIMEOUT 600)
# 无参数的 Perf_Recognition 保留既有 1000/7/10000、HTTP/VLESS 和三模式矩阵；
# --owner-compare 是显式的 8/64/1024、1/2/4、五轮 AB/BA owner 合同入口。
# owner compare 的 A/B 语义和 Session/Configuration production-entry gap 由运行记录输出。
set(_RECOGNITION_PERF_TIMEOUT 1800)

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    set(_perf_compile_options -g1 -Os)
else()
    set(_perf_compile_options)
endif()

# 协议性能目标在 Prism 测试子目录中定义，共享报告辅助头在此登记。
foreach(_protocol_report_target IN ITEMS
    GunSocketGrpcPerf H2MuxMultiStreamPerf MuxEgressTopologyPerf
    YamuxMultiStreamPerf WsStreamBulkPerf)
    if(TARGET ${_protocol_report_target})
        target_sources(${_protocol_report_target} PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/Protocol/PerfReport.hpp)
    endif()
endforeach()
if(TARGET MuxEgressTopologyPerf)
    target_sources(MuxEgressTopologyPerf PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/Protocol/Mux/TopoCheck.hpp)
endif()

add_executable(AllProtoTransfer Transfer/AllProto.cpp)
target_compile_options(AllProtoTransfer PRIVATE ${_perf_compile_options})
target_link_libraries(AllProtoTransfer PRIVATE
    PrismTransport PrismProtocolShadowsocks2022 PrismProtocolSocks5 PrismProtocolTrojan
    PrismProtocolVless PrismProtocolVmess PrismTestSupport)
add_test(NAME Perf_AllProtoTransfer COMMAND AllProtoTransfer)
set_tests_properties(Perf_AllProtoTransfer PROPERTIES LABELS perf TIMEOUT ${_PERF_TIMEOUT})

AddPrismPerfTest(Net/DialPerf.cpp DialerLatencyPerf 60 RUN_SERIAL)
target_sources(DialerLatencyPerf PRIVATE Net/DialTypes.hpp)
target_link_libraries(DialerLatencyPerf PRIVATE
    PrismFoundation PrismTransport PrismNet PrismNetworkModel)

AddPrismPerfTest(Transport/BulkTest.cpp MemoryPerf)
target_link_libraries(MemoryPerf PRIVATE PrismFoundation PrismTransport PrismTestSupport)

AddPrismPerfTest(Protocol/Trusttunnel/T414Block.cpp TrusttunnelSubmitBlockPerf)
target_sources(TrusttunnelSubmitBlockPerf PRIVATE Protocol/Trusttunnel/T414Util.hpp)
target_include_directories(TrusttunnelSubmitBlockPerf PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(TrusttunnelSubmitBlockPerf PRIVATE
    PrismFoundation PrismAccount PrismIngressContract PrismIoContracts PrismTransport
    PrismNet PrismProtocolHttp2 PrismProtocolHttp PrismProtocolShadowsocks2022
    PrismProtocolSocks5 PrismRuntime PrismProtocolTrusttunnel OpenSSL::SSL OpenSSL::Crypto)
set_property(TARGET TrusttunnelSubmitBlockPerf PROPERTY PRISM_TEST_PURPOSE "ProtocolPerformance")
if(WIN32)
    target_link_libraries(DialerLatencyPerf PRIVATE psapi)
    target_link_libraries(TrusttunnelSubmitBlockPerf PRIVATE psapi)
endif()

AddPrismPerfTest(Protocol/Xhttp/StreamOne.cpp XhttpStreamOnePerf)
target_sources(XhttpStreamOnePerf PRIVATE Protocol/Xhttp/WireTrace.hpp)
target_include_directories(XhttpStreamOnePerf PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(XhttpStreamOnePerf PRIVATE
    PrismFoundation PrismIoContracts PrismProtocolHttp2 PrismProtocolXhttp
    PrismTestSupport PrismTransport OpenSSL::SSL OpenSSL::Crypto)

add_executable(ConcurrentBench Core/Workers.cpp)
target_compile_options(ConcurrentBench PRIVATE ${_perf_compile_options})
target_link_libraries(ConcurrentBench PRIVATE PrismFoundation PrismProtocolSocks5 PrismTestSupport)
add_test(NAME Perf_ConcurrentBench COMMAND ConcurrentBench)
set_tests_properties(Perf_ConcurrentBench PROPERTIES LABELS perf TIMEOUT ${_PERF_TIMEOUT})

add_executable(TlsBurstCost Transfer/TlsBurst.cpp)
target_include_directories(TlsBurstCost PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(TlsBurstCost PRIVATE PrismFoundation PrismTransport PrismTestSupport GTest::gtest)

if(WIN32)
    add_executable(TlsRelayBreakdown EXCLUDE_FROM_ALL
        Transfer/TlsRelay.cpp Transfer/RelayStats.hpp Transfer/Affinity.hpp)
    target_include_directories(TlsRelayBreakdown PRIVATE ${PROJECT_SOURCE_DIR}/Src)
    target_link_libraries(TlsRelayBreakdown PRIVATE
        PrismFoundation PrismTransport PrismTestSupport GTest::gtest)
endif()

add_executable(MultiConnLinear Transfer/ConnLinear.cpp)
target_compile_options(MultiConnLinear PRIVATE ${_perf_compile_options})
target_link_libraries(MultiConnLinear PRIVATE PrismTransport PrismProtocolVmess PrismTestSupport)
add_test(NAME Perf_MultiConnLinear COMMAND MultiConnLinear)
set_tests_properties(Perf_MultiConnLinear PROPERTIES LABELS perf TIMEOUT ${_PERF_TIMEOUT})

add_executable(ProtocolTransferBench
        Transfer/ProtoBench.cpp
        Transfer/ProtoAlloc.cpp
        Transfer/ChunkBench.cpp
        Transfer/Preflight.cpp
        Transfer/ProtoRpt.cpp
        Transfer/RoundBench.cpp
        Transfer/SocksBench.cpp
        Transfer/ProtoUtil.cpp
        Transfer/VmessBench.cpp
        Transfer/ProtoBench.hpp)
target_compile_options(ProtocolTransferBench PRIVATE ${_perf_compile_options})
target_link_libraries(ProtocolTransferBench PRIVATE
    PrismTransport PrismProtocolSocks5 PrismProtocolVmess PrismTestSupport)
add_test(NAME Perf_ProtocolTransferBench COMMAND ProtocolTransferBench)
set_tests_properties(Perf_ProtocolTransferBench PROPERTIES LABELS perf TIMEOUT ${_PERF_TIMEOUT})

add_executable(TransferPerf
        Transfer/XferPerf.cpp
        Transfer/PerfAlloc.cpp
        Transfer/TcpBase.cpp
        Transfer/PerfReport.cpp
        Transfer/PerfRound.cpp
        Transfer/PerfUtil.cpp
        Transfer/IoPerf.cpp
        Transfer/XferPerf.hpp)
target_sources(TransferPerf PRIVATE Transfer/AllocWin.hpp)
target_compile_options(TransferPerf PRIVATE ${_perf_compile_options})
target_link_libraries(TransferPerf PRIVATE PrismTransport PrismProtocolSocks5 PrismTestSupport)
add_test(NAME Perf_TransferPerf COMMAND TransferPerf --io-compare)
set_tests_properties(Perf_TransferPerf PROPERTIES LABELS perf TIMEOUT ${_PERF_TIMEOUT})

# 独立真实 Mux child lane：保留 TCP transport 对照的类型边界，单独验证
# Mux::Client/Server、StreamTx、确定性碎片和 FIN/EOF/drain。
add_executable(TransferPerfMux Transfer/PerfMux.cpp Transfer/MuxMain.cpp Transfer/PerfMux.hpp)
target_sources(TransferPerfMux PRIVATE Transfer/FragIo.hpp)
target_compile_options(TransferPerfMux PRIVATE ${_perf_compile_options})
target_link_libraries(TransferPerfMux PRIVATE PrismTransport PrismProtocolMux PrismTestMemoryStream)
add_test(NAME Perf_TransferPerfMux COMMAND TransferPerfMux)
set_tests_properties(Perf_TransferPerfMux PROPERTIES LABELS perf TIMEOUT ${_PERF_TIMEOUT})

add_executable(VmessDepth Protocol/VmessDepth.cpp)
target_compile_options(VmessDepth PRIVATE ${_perf_compile_options})
target_link_libraries(VmessDepth PRIVATE PrismTransport PrismProtocolVmess PrismTestSupport)
add_test(NAME Perf_VmessDepth COMMAND VmessDepth)
set_tests_properties(Perf_VmessDepth PROPERTIES LABELS perf TIMEOUT ${_PERF_TIMEOUT})

add_executable(VmessMultiThread Protocol/VmessMt.cpp)
target_compile_options(VmessMultiThread PRIVATE ${_perf_compile_options})
target_link_libraries(VmessMultiThread PRIVATE PrismTransport PrismProtocolVmess PrismTestSupport)
add_test(NAME Perf_VmessMultiThread COMMAND VmessMultiThread)
set_tests_properties(Perf_VmessMultiThread PROPERTIES LABELS perf TIMEOUT ${_PERF_TIMEOUT})

# DNS 解析子系统对标基准（对标 benchmarks/ DnsCacheBench/DnsMessageBench/ResolveBench）
add_executable(DnsPerf
        Dns/DnsPerf.cpp
        Dns/PerfAlloc.cpp
        Dns/CoalMetric.cpp
        Dns/CoalOwner.cpp
        Dns/CoalRun.cpp
        Dns/DnsRuntime.cpp
        Dns/Coalesce.hpp
        Dns/DnsPerf.hpp
        Dns/DnsRuntime.hpp)
target_compile_options(DnsPerf PRIVATE ${_perf_compile_options})
target_link_libraries(DnsPerf PRIVATE PrismNet PrismTestSupport)
add_test(NAME Perf_Dns COMMAND DnsPerf)
set_tests_properties(Perf_Dns PROPERTIES LABELS perf TIMEOUT ${_PERF_TIMEOUT})

# 配置解析与校验基线；可执行程序输出固定输入的 A/B 记录。
add_executable(ValidationCompare
        Configuration/ValCompare.cpp
        Configuration/ValCompare.hpp
        Configuration/ValAlloc.cpp
        Configuration/ValAlloc.hpp
        Configuration/ValCase.cpp
        Configuration/ValCase.hpp
        Configuration/ValMeasure.cpp
        Configuration/ValMeasure.hpp
        Configuration/ValReport.cpp)
target_compile_options(ValidationCompare PRIVATE ${_perf_compile_options})
target_link_libraries(ValidationCompare PRIVATE PrismConfiguration PrismComposition)
if(WIN32)
    target_link_libraries(ValidationCompare PRIVATE psapi)
endif()
add_test(NAME Perf_ValidationCompareValidation
        COMMAND ValidationCompare --validate-only)
set_tests_properties(Perf_ValidationCompareValidation
        PROPERTIES LABELS perf TIMEOUT ${_PERF_TIMEOUT})

add_executable(RecognitionPerf
        Recognition/RecogPerf.cpp
        Recognition/PerfAlloc.cpp
        Recognition/OwnMeasure.cpp
        Recognition/OwnMeasure.hpp
        Recognition/OwnerTrace.cpp
        Recognition/OwnWorkers.cpp
        Recognition/OwnQuic.hpp
        Recognition/OwnerOps.hpp
        Recognition/OwnTypes.hpp
        Recognition/PipePerf.cpp
        Recognition/RecogPerf.hpp)
target_compile_options(RecognitionPerf PRIVATE ${_perf_compile_options})
target_link_libraries(RecognitionPerf PRIVATE
    PrismFoundation PrismTransport PrismRuntime PrismComposition PrismBoundary
    PrismProtocolHttp PrismProtocolVless PrismProtocolVmess PrismTestSupport)
add_test(NAME Perf_Recognition COMMAND RecognitionPerf)
# RecognitionPerf 的预热和采样矩阵较大；为较慢或繁忙的 CI 主机延长超时，
# 不放宽其他性能测试的限制。
set_tests_properties(Perf_Recognition PROPERTIES LABELS perf TIMEOUT ${_RECOGNITION_PERF_TIMEOUT})

add_executable(CompactPathBenchmark Diagnose/PathBench.cpp)
target_compile_definitions(CompactPathBenchmark PRIVATE PRISM_DIAGNOSE_COMPACT_BENCHMARK=1)
target_compile_options(CompactPathBenchmark PRIVATE ${_perf_compile_options})
target_link_libraries(CompactPathBenchmark PRIVATE
        PrismFoundation PrismApplication PrismTestSupport spdlog::spdlog)
target_include_directories(CompactPathBenchmark PRIVATE "${PROJECT_SOURCE_DIR}/Src")
add_test(NAME Perf_CompactPathBenchmark
        COMMAND CompactPathBenchmark "${CMAKE_BINARY_DIR}/preview-diagnose-compact.json")
set_tests_properties(Perf_CompactPathBenchmark PROPERTIES LABELS perf TIMEOUT ${_PERF_TIMEOUT})

add_executable(ExtendedPathBenchmark Diagnose/PathBench.cpp)
target_compile_definitions(ExtendedPathBenchmark PRIVATE PRISM_DIAGNOSE_EXTENDED_BENCHMARK=1)
target_compile_options(ExtendedPathBenchmark PRIVATE ${_perf_compile_options})
target_link_libraries(ExtendedPathBenchmark PRIVATE
        PrismFoundation PrismApplication PrismTestSupport spdlog::spdlog)
target_include_directories(ExtendedPathBenchmark PRIVATE "${PROJECT_SOURCE_DIR}/Src")
add_test(NAME Perf_ExtendedPathBenchmark_HumanWithFields
        COMMAND ExtendedPathBenchmark HumanWithFields
                "${CMAKE_BINARY_DIR}/preview-diagnose-human-with-fields.json")
add_test(NAME Perf_ExtendedPathBenchmark_Structured
        COMMAND ExtendedPathBenchmark Structured
                "${CMAKE_BINARY_DIR}/preview-diagnose-structured.json")
set_tests_properties(Perf_ExtendedPathBenchmark_HumanWithFields
        Perf_ExtendedPathBenchmark_Structured PROPERTIES LABELS perf TIMEOUT ${_PERF_TIMEOUT})
add_custom_target(PreviewDiagnoseBench DEPENDS CompactPathBenchmark ExtendedPathBenchmark)

# 领域级基准入口依赖已有的聚焦程序，不纳入默认构建。
add_custom_target(PreviewTransportBench DEPENDS
        TransferPerf TransferPerfMux ProtocolTransferBench ConcurrentBench)
add_custom_target(PreviewRuntimeBench DEPENDS AllProtoTransfer MultiConnLinear VmessDepth VmessMultiThread)
add_custom_target(PreviewDnsBench DEPENDS DnsPerf)
