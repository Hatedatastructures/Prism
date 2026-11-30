# transport 子模块测试
AddPrismTest(Decorators/ConnDecoratorDeep.cpp)
target_link_libraries(ConnDecoratorDeep PRIVATE PrismFoundation PrismTransport PrismProtocolAnytls PrismProtocolGun
    PrismProtocolMux PrismProtocolReality PrismProtocolTuic)
target_compile_options(ConnDecoratorDeep PRIVATE -O0 -fno-inline)
AddPrismTest(Core/TransmissionLayerTest.cpp)
AddPrismTest(Core/HandlerTest.cpp TransmissionHandlerTest)
target_link_libraries(TransmissionLayerTest PRIVATE
    PrismFoundation PrismIoContracts PrismProtocolsCommon PrismTransport PrismTestSupport)
target_include_directories(TransmissionLayerTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_sources(TransmissionLayerTest PRIVATE Core/TransmissionSupport.hpp)
target_link_libraries(TransmissionHandlerTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
target_sources(TransmissionHandlerTest PRIVATE Core/TransmissionSupport.hpp)
AddPrismTest(Core/TransmissionTest.cpp PrismTransmissionTest)
target_link_libraries(PrismTransmissionTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
AddPrismTest(Core/MockContractTest.cpp MockTransportContractTest)
target_link_libraries(MockTransportContractTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
AddPrismTest(Tls/NativeTlsTest.cpp)
target_sources(NativeTlsTest PRIVATE Tls/IoLayerTest.cpp)
target_link_libraries(NativeTlsTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
AddPrismTest(Tls/MixedTlsEndpointsTest.cpp)
target_sources(MixedTlsEndpointsTest PRIVATE
    Tls/TlsPathCostSupport.hpp Tls/TlsPathCostRawAsioSupport.hpp Core/Resources.hpp)
target_link_libraries(MixedTlsEndpointsTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
AddPrismTest(Tls/FacadeAllocatorLifetimeTest.cpp)
target_link_libraries(FacadeAllocatorLifetimeTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
AddPrismTest(Tls/TlsWriteBatchingTest.cpp TlsWriteBatchingTest)
target_include_directories(TlsWriteBatchingTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(TlsWriteBatchingTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
target_sources(TlsWriteBatchingTest PRIVATE Core/Resources.hpp Tls/TlsOperationLayoutTest.cpp)
target_sources(TlsWriteBatchingTest PRIVATE Tls/TlsTakeoverTest.cpp)
target_sources(TlsWriteBatchingTest PRIVATE Tls/TlsStagedReadTest.cpp)
AddPrismTest(Tls/T87FullWriteCancellationProbe.cpp)
target_sources(T87FullWriteCancellationProbe PRIVATE
    Tls/TlsPathCostSupport.hpp Core/CancellationSocketFixture.hpp)
target_link_libraries(T87FullWriteCancellationProbe PRIVATE PrismFoundation PrismTransport PrismTestSupport)
add_executable(T56L1Child Tls/T56L1Child.cpp)
target_include_directories(T56L1Child BEFORE PRIVATE
    ${CMAKE_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/Test
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/Include)
target_link_libraries(T56L1Child PRIVATE PrismFoundation PrismTransport PrismTestSupport)
target_sources(T56L1Child PRIVATE Tls/T56L1Common.hpp)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(T56L1Child PRIVATE -g1 -Os)
endif()
if(MINGW)
    target_compile_options(T56L1Child PRIVATE -Wa,-mbig-obj -fno-keep-inline-dllexport)
endif()
set_target_properties(T56L1Child PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
AddPrismTest(Tls/T56L1IoCountTest.cpp T56L1IoCountTest)
target_link_libraries(T56L1IoCountTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
target_sources(T56L1IoCountTest PRIVATE Tls/T56L1Common.hpp)
target_compile_definitions(T56L1IoCountTest PRIVATE
    T56L1_CHILD_EXE="$<TARGET_FILE:T56L1Child>"
    T56L1_PARENT_EXE="${CMAKE_BINARY_DIR}/tests/T56L1IoCountTest.exe")
add_dependencies(T56L1IoCountTest T56L1Child)
AddPrismTest(Tls/T52OperationLeaseCostTest.cpp T52OperationLeaseCostPerf)
target_link_libraries(T52OperationLeaseCostPerf PRIVATE PrismFoundation PrismTransport PrismTestSupport)
target_include_directories(T52OperationLeaseCostPerf PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_sources(T52OperationLeaseCostPerf PRIVATE Core/Resources.hpp)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(T52OperationLeaseCostPerf PRIVATE "SHELL:-O3")
endif()

AddPrismTest(Tls/T213TlsDirectReadPerf.cpp T213TlsDirectReadPerf)
target_link_libraries(T213TlsDirectReadPerf PRIVATE PrismFoundation PrismTransport PrismTestSupport)
target_sources(T213TlsDirectReadPerf PRIVATE Tls/TlsPathCostSupport.hpp Core/Resources.hpp)
target_include_directories(T213TlsDirectReadPerf PRIVATE ${PROJECT_SOURCE_DIR}/Src)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(T213TlsDirectReadPerf PRIVATE "SHELL:-O3")
endif()

add_executable(TlsPathCostPerf Tls/TlsPathCostTest.cpp ${_prism_test_main})
target_sources(TlsPathCostPerf PRIVATE Tls/TlsPathCostSupport.hpp Core/Resources.hpp)
target_include_directories(TlsPathCostPerf BEFORE PRIVATE
    ${CMAKE_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/Test
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/Include)
target_link_libraries(TlsPathCostPerf PRIVATE GTest::gtest PrismFoundation PrismTransport PrismTestSupport)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(TlsPathCostPerf PRIVATE -g1 -O3)
endif()
if(MINGW)
    target_compile_options(TlsPathCostPerf PRIVATE -Wa,-mbig-obj -fno-keep-inline-dllexport)
    set_target_properties(TlsPathCostPerf PROPERTIES
        ENABLE_EXPORTS OFF
        CROSSCOMPILING_EMULATOR ""
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
    get_filename_component(_TlsPathCostRuntimeBin "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_test(NAME TlsPathCostPerf COMMAND ${CMAKE_COMMAND} -E env
        "PATH=${_TlsPathCostRuntimeBin};C:/Windows/System32;C:/Windows"
        "PRISM_TLS_PATH_COST_OUTPUT_DIR=${CMAKE_BINARY_DIR}/Testing/Temporary/TlsPathCostPerf"
        $<TARGET_FILE:TlsPathCostPerf> --gtest_color=no)
else()
    add_test(NAME TlsPathCostPerf COMMAND ${CMAKE_COMMAND} -E env
        "PRISM_TLS_PATH_COST_OUTPUT_DIR=${CMAKE_BINARY_DIR}/Testing/Temporary/TlsPathCostPerf"
        $<TARGET_FILE:TlsPathCostPerf> --gtest_color=no)
endif()
set_tests_properties(TlsPathCostPerf PROPERTIES LABELS perf TIMEOUT 600)
set_property(GLOBAL APPEND PROPERTY PrismTestTargets TlsPathCostPerf)

add_executable(TlsPathCostFacadePerf Tls/TlsPathCostFacadeTest.cpp ${_prism_test_main})
target_sources(TlsPathCostFacadePerf PRIVATE
    Tls/TlsPathCostSupport.hpp Tls/TlsPathCostFacadeSupport.hpp Core/Resources.hpp)
target_include_directories(TlsPathCostFacadePerf BEFORE PRIVATE
    ${CMAKE_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/Test
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/Include)
target_link_libraries(TlsPathCostFacadePerf PRIVATE
    GTest::gtest PrismFoundation PrismTransport PrismTestSupport)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(TlsPathCostFacadePerf PRIVATE -g1 -O3)
endif()
if(MINGW)
    target_compile_options(TlsPathCostFacadePerf PRIVATE -Wa,-mbig-obj -fno-keep-inline-dllexport)
    set_target_properties(TlsPathCostFacadePerf PROPERTIES
        ENABLE_EXPORTS OFF
        CROSSCOMPILING_EMULATOR ""
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
    get_filename_component(_TlsPathCostFacadeRuntimeBin "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_test(NAME TlsPathCostFacadePerf COMMAND ${CMAKE_COMMAND} -E env
        "PATH=${_TlsPathCostFacadeRuntimeBin};C:/Windows/System32;C:/Windows"
        "PRISM_TLS_PATH_COST_OUTPUT_DIR=${CMAKE_BINARY_DIR}/Testing/Temporary/TlsPathCostFacadePerf"
        "PRISM_TLS_PATH_COST_BLOCKS=4"
        $<TARGET_FILE:TlsPathCostFacadePerf> --gtest_color=no)
else()
    add_test(NAME TlsPathCostFacadePerf COMMAND ${CMAKE_COMMAND} -E env
        "PRISM_TLS_PATH_COST_OUTPUT_DIR=${CMAKE_BINARY_DIR}/Testing/Temporary/TlsPathCostFacadePerf"
        "PRISM_TLS_PATH_COST_BLOCKS=4"
        $<TARGET_FILE:TlsPathCostFacadePerf> --gtest_color=no)
endif()
set_tests_properties(TlsPathCostFacadePerf PROPERTIES LABELS perf TIMEOUT 1800)
set_property(GLOBAL APPEND PROPERTY PrismTestTargets TlsPathCostFacadePerf)

# T75c identity must be frozen at configure time; runtime source reads are only a drift guard.
file(SHA256 "${CMAKE_CURRENT_SOURCE_DIR}/Tls/TlsPathCostRawAsioTest.cpp" T75C_RAW_ASIO_TEST_SHA256)
file(SHA256 "${CMAKE_CURRENT_SOURCE_DIR}/Tls/TlsPathCostRawAsioSupport.hpp" T75C_RAW_ASIO_SUPPORT_SHA256)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/Tls/TlsPathCostRawAsioTest.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/Tls/TlsPathCostRawAsioSupport.hpp")

add_executable(TlsPathCostRawAsioPerf Tls/TlsPathCostRawAsioTest.cpp ${_prism_test_main})
target_sources(TlsPathCostRawAsioPerf PRIVATE
    Tls/TlsPathCostSupport.hpp Tls/TlsPathCostRawAsioSupport.hpp Core/Resources.hpp)
target_include_directories(TlsPathCostRawAsioPerf BEFORE PRIVATE
    ${CMAKE_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/Test
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/Include)
target_link_libraries(TlsPathCostRawAsioPerf PRIVATE
    GTest::gtest PrismFoundation PrismTransport PrismTestSupport)
target_compile_definitions(TlsPathCostRawAsioPerf PRIVATE
    "T75C_RAW_ASIO_TEST_SHA256=\"${T75C_RAW_ASIO_TEST_SHA256}\""
    "T75C_RAW_ASIO_SUPPORT_SHA256=\"${T75C_RAW_ASIO_SUPPORT_SHA256}\"")
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(TlsPathCostRawAsioPerf PRIVATE -g1 -O3)
endif()
if(MINGW)
    target_compile_options(TlsPathCostRawAsioPerf PRIVATE -Wa,-mbig-obj -fno-keep-inline-dllexport)
    set_target_properties(TlsPathCostRawAsioPerf PROPERTIES
        ENABLE_EXPORTS OFF
        CROSSCOMPILING_EMULATOR ""
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
    get_filename_component(_TlsPathCostRawAsioRuntimeBin "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_test(NAME TlsPathCostRawAsioPerf COMMAND ${CMAKE_COMMAND} -E env
        "PATH=${_TlsPathCostRawAsioRuntimeBin};C:/Windows/System32;C:/Windows"
        "PRISM_TLS_PATH_COST_RAW_ASIO_OUTPUT_DIR=${CMAKE_BINARY_DIR}/Testing/Temporary/TlsPathCostRawAsioPerf"
        $<TARGET_FILE:TlsPathCostRawAsioPerf> --gtest_color=no)
else()
    add_test(NAME TlsPathCostRawAsioPerf COMMAND ${CMAKE_COMMAND} -E env
        "PRISM_TLS_PATH_COST_RAW_ASIO_OUTPUT_DIR=${CMAKE_BINARY_DIR}/Testing/Temporary/TlsPathCostRawAsioPerf"
        $<TARGET_FILE:TlsPathCostRawAsioPerf> --gtest_color=no)
endif()
set_tests_properties(TlsPathCostRawAsioPerf PROPERTIES LABELS perf TIMEOUT 1800)
set_property(GLOBAL APPEND PROPERTY PrismTestTargets TlsPathCostRawAsioPerf)

# T76a freezes the production-adapter test, shared support and production TLS identities.
file(SHA256 "${CMAKE_CURRENT_SOURCE_DIR}/Tls/H6aProductionAdapterTest.cpp" H6A_TEST_SHA256)
file(SHA256 "${CMAKE_CURRENT_SOURCE_DIR}/Tls/H6aProductionAdapterSupport.hpp" H6A_SUPPORT_SHA256)
file(SHA256 "${CMAKE_CURRENT_SOURCE_DIR}/Tls/H6aRetirementSupport.hpp" H6A_RETIREMENT_SHA256)
file(SHA256 "${CMAKE_CURRENT_SOURCE_DIR}/Tls/TlsPathCostSupport.hpp" H6A_TLS_SUPPORT_SHA256)
file(SHA256 "${CMAKE_CURRENT_SOURCE_DIR}/Tls/TlsPathCostFacadeSupport.hpp" H6A_FACADE_SUPPORT_SHA256)
file(SHA256 "${CMAKE_CURRENT_SOURCE_DIR}/Tls/TlsPathCostRawAsioSupport.hpp" H6A_RAW_ASIO_SUPPORT_SHA256)
file(SHA256 "${CMAKE_SOURCE_DIR}/Src/Prism/Transport/Detail/TlsInput.hpp" H6A_TLS_INPUT_SHA256)
file(SHA256 "${CMAKE_SOURCE_DIR}/Src/Prism/Transport/Detail/TlsEngine.hpp" H6A_TLS_ENGINE_SHA256)
file(SHA256 "${CMAKE_SOURCE_DIR}/Src/Prism/Transport/TlsStream.cpp" H6A_TLS_STREAM_SHA256)
file(SHA256 "${CMAKE_SOURCE_DIR}/Src/Prism/Transport/RelaySession.cpp" H6A_RELAY_SESSION_SHA256)
file(SHA256 "${CMAKE_SOURCE_DIR}/Src/Prism/Transport/NativeTls.cpp" H6A_NATIVE_TLS_SHA256)
file(SHA256 "${CMAKE_CURRENT_SOURCE_DIR}/CMakeLists.txt" H6A_CMAKE_SHA256)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/Tls/H6aProductionAdapterTest.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/Tls/H6aProductionAdapterSupport.hpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/Tls/H6aRetirementSupport.hpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/Tls/TlsPathCostSupport.hpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/Tls/TlsPathCostFacadeSupport.hpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/Tls/TlsPathCostRawAsioSupport.hpp"
    "${CMAKE_SOURCE_DIR}/Src/Prism/Transport/Detail/TlsInput.hpp"
    "${CMAKE_SOURCE_DIR}/Src/Prism/Transport/Detail/TlsEngine.hpp"
    "${CMAKE_SOURCE_DIR}/Src/Prism/Transport/TlsStream.cpp"
    "${CMAKE_SOURCE_DIR}/Src/Prism/Transport/RelaySession.cpp"
    "${CMAKE_SOURCE_DIR}/Src/Prism/Transport/NativeTls.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/CMakeLists.txt")

add_executable(H6aProductionAdapterPerf Tls/H6aProductionAdapterTest.cpp ${_prism_test_main})
target_sources(H6aProductionAdapterPerf PRIVATE
    Tls/H6aRetirementSupport.hpp Tls/H6aProductionAdapterSupport.hpp Tls/TlsPathCostSupport.hpp Tls/TlsPathCostFacadeSupport.hpp
    Tls/TlsPathCostRawAsioSupport.hpp Core/Resources.hpp)
target_include_directories(H6aProductionAdapterPerf BEFORE PRIVATE
    ${CMAKE_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/Test
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/Include)
target_link_libraries(H6aProductionAdapterPerf PRIVATE
    GTest::gtest PrismFoundation PrismTransport PrismTestSupport)
target_compile_definitions(H6aProductionAdapterPerf PRIVATE
    "H6A_TEST_SHA256=\"${H6A_TEST_SHA256}\""
    "H6A_SUPPORT_SHA256=\"${H6A_SUPPORT_SHA256}\""
    "H6A_RETIREMENT_SHA256=\"${H6A_RETIREMENT_SHA256}\""
    "H6A_TLS_SUPPORT_SHA256=\"${H6A_TLS_SUPPORT_SHA256}\""
    "H6A_FACADE_SUPPORT_SHA256=\"${H6A_FACADE_SUPPORT_SHA256}\""
    "H6A_RAW_ASIO_SUPPORT_SHA256=\"${H6A_RAW_ASIO_SUPPORT_SHA256}\""
    "H6A_TLS_INPUT_SHA256=\"${H6A_TLS_INPUT_SHA256}\""
    "H6A_TLS_ENGINE_SHA256=\"${H6A_TLS_ENGINE_SHA256}\""
    "H6A_TLS_STREAM_SHA256=\"${H6A_TLS_STREAM_SHA256}\""
    "H6A_RELAY_SESSION_SHA256=\"${H6A_RELAY_SESSION_SHA256}\""
    "H6A_NATIVE_TLS_SHA256=\"${H6A_NATIVE_TLS_SHA256}\""
    "H6A_CMAKE_SHA256=\"${H6A_CMAKE_SHA256}\"")
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(H6aProductionAdapterPerf PRIVATE -g1 -O3)
endif()
if(MINGW)
    target_compile_options(H6aProductionAdapterPerf PRIVATE -Wa,-mbig-obj -fno-keep-inline-dllexport)
    set_target_properties(H6aProductionAdapterPerf PROPERTIES
        ENABLE_EXPORTS OFF
        CROSSCOMPILING_EMULATOR ""
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
    get_filename_component(_H6aRuntimeBin "${CMAKE_CXX_COMPILER}" DIRECTORY)
    add_test(NAME H6aProductionAdapterPerf COMMAND ${CMAKE_COMMAND} -E env
        "PATH=${_H6aRuntimeBin};C:/Windows/System32;C:/Windows"
        "PRISM_H6A_OUTPUT_DIR=${CMAKE_BINARY_DIR}/Testing/Temporary/H6aProductionAdapterPerf"
        $<TARGET_FILE:H6aProductionAdapterPerf> --gtest_color=no)
else()
    add_test(NAME H6aProductionAdapterPerf COMMAND ${CMAKE_COMMAND} -E env
        "PRISM_H6A_OUTPUT_DIR=${CMAKE_BINARY_DIR}/Testing/Temporary/H6aProductionAdapterPerf"
        $<TARGET_FILE:H6aProductionAdapterPerf> --gtest_color=no)
endif()
set_tests_properties(H6aProductionAdapterPerf PROPERTIES LABELS perf TIMEOUT 1800)
set_property(GLOBAL APPEND PROPERTY PrismTestTargets H6aProductionAdapterPerf)

AddPrismTest(Core/AdaptersTest.cpp TestPsmTransport)
target_link_libraries(TestPsmTransport PRIVATE PrismFoundation PrismTransport PrismRuntime PrismTestSupport)
AddPrismTest(Decorators/PadTransportTest.cpp)
AddPrismTest(Decorators/PreviewTransportTest.cpp)
AddPrismTest(Decorators/EncryptedTest.cpp EncryptedDecoratorTest)
AddPrismTest(Decorators/WriterTest.cpp)
AddPrismTest(Core/ConnectorTest.cpp)
AddPrismTest(Reliable/TransportTest.cpp ReliableTransportTest)
AddPrismTest(Unreliable/TransportTest.cpp UnreliableTransportTest)
AddPrismTest(Reliable/CallbackTest.cpp ReliableCallbackTest)
target_link_libraries(PadTransportTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
target_sources(PadTransportTest PRIVATE Core/DecoratorSupport.hpp)
target_link_libraries(PreviewTransportTest PRIVATE PrismFoundation PrismIoContracts PrismTransport PrismTestSupport)
target_sources(PreviewTransportTest PRIVATE Core/DecoratorSupport.hpp Decorators/ReplayCloseTest.cpp)
target_link_libraries(EncryptedDecoratorTest PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismTestSupport)
target_sources(EncryptedDecoratorTest PRIVATE Core/DecoratorSupport.hpp)
target_link_libraries(WriterTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
target_link_libraries(ConnectorTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
target_sources(ConnectorTest PRIVATE
    Core/DecoratorSupport.hpp Core/CancellationSocketFixture.hpp Core/WriteExactCancellationTest.cpp
    Core/ReentrantScatterCancellationTest.cpp)
target_link_libraries(ReliableTransportTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
target_sources(ReliableTransportTest PRIVATE Core/DecoratorSupport.hpp)
target_link_libraries(UnreliableTransportTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
target_sources(UnreliableTransportTest PRIVATE Core/DecoratorSupport.hpp)
target_link_libraries(ReliableCallbackTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
AddPrismTest(Core/TransportTest.cpp)
target_link_libraries(TransportTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
target_sources(TransportTest PRIVATE Memory/StreamTest.cpp Memory/StreamThroughputTest.cpp)
target_sources(ReliableTransportTest PRIVATE Reliable/TimeoutTest.cpp)
target_sources(UnreliableTransportTest PRIVATE Unreliable/TimeoutTest.cpp)

AddPrismTest(Benchmark/ResultTest.cpp BenchmarkResultTest)
target_link_libraries(BenchmarkResultTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
AddPrismTest(Core/CoverageTest.cpp TransportCoverageTest)
target_link_libraries(TransportCoverageTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
AddPrismTest(Decorators/PadOwnershipAuditTest.cpp)
target_link_libraries(PadOwnershipAuditTest PRIVATE PrismFoundation PrismTransport PrismTestSupport)
target_compile_options(TestPsmTransport PRIVATE -O0 -fno-inline)
target_compile_options(PadTransportTest PRIVATE -O0 -fno-inline)
target_compile_options(PreviewTransportTest PRIVATE -O0 -fno-inline)
target_compile_options(EncryptedDecoratorTest PRIVATE -O0 -fno-inline)
target_compile_options(ConnectorTest PRIVATE -O0 -fno-inline)
target_compile_options(ReliableTransportTest PRIVATE -O0 -fno-inline)
target_compile_options(UnreliableTransportTest PRIVATE -O0 -fno-inline)
target_compile_options(ReliableCallbackTest PRIVATE -O0 -fno-inline)

# _FORTIFY_SOURCE 决定 Boost.Asio endpoint 存储布局，UDP 测试 TU 必须与生产库一致。
if (CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    foreach(TransportFortifyTarget IN ITEMS TestPsmTransport UnreliableTransportTest)
        target_compile_options(${TransportFortifyTarget} PRIVATE
            "$<$<CONFIG:Debug>:-U_FORTIFY_SOURCE>"
            "$<$<CONFIG:Release>:-O1>"
            "$<$<CONFIG:RelWithDebInfo>:-O1>"
            "$<$<CONFIG:MinSizeRel>:-O1>")
    endforeach()
endif()




# 仅实际消费共享有界池fixture的既有target登记。
foreach(TransportResourceTarget IN ITEMS
    ConnDecoratorDeep ConnectorTest EncryptedDecoratorTest NativeTlsTest PadOwnershipAuditTest
    PadTransportTest PreviewTransportTest ReliableTransportTest TestPsmTransport TransmissionLayerTest
    TransportCoverageTest TransportTest UnreliableTransportTest)
target_sources(${TransportResourceTarget} PRIVATE Core/Resources.hpp)
endforeach()

# 同一 owner 的正式职责头与行为场景，复用既有 target。
target_sources(TransmissionLayerTest PRIVATE
    Decorators/ActivityReceiptTest.cpp
    Decorators/CloseReceiptTest.cpp
    Decorators/WaitReturnedTest.cpp
    Core/TransmissionLayerControlTest.cpp
)

AddPrismTest(Core/ByteStreamResourceTest.cpp)
target_sources(ByteStreamResourceTest PRIVATE
    Core/BufferPoolResourceTest.cpp
    Core/IdleTcpRelayTest.cpp
    Core/ScatterResetTest.cpp
)
target_link_libraries(ByteStreamResourceTest PRIVATE PrismByteStream PrismFoundation)

AddPrismTest(Core/DirectIoFairnessTest.cpp)
target_link_libraries(DirectIoFairnessTest PRIVATE PrismByteStream PrismFoundation)

if(WIN32)
    AddPrismTest(Core/T177WinsockReadinessProbe.cpp)
    target_link_libraries(T177WinsockReadinessProbe PRIVATE PrismFoundation ws2_32)
endif()

AddPrismTest(Core/RelayTransferTerminalTest.cpp)
target_link_libraries(RelayTransferTerminalTest PRIVATE
    PrismAccount PrismFoundation PrismTransport PrismProtocolHttp PrismProtocolSocks5 PrismProtocolVless)

AddPrismTest(Core/NativeStreamRetirementTest.cpp)
target_link_libraries(NativeStreamRetirementTest PRIVATE PrismByteStream PrismFoundation)

AddPrismTest(Core/T162AwaitableCancellationProbeTest.cpp)
target_link_libraries(T162AwaitableCancellationProbeTest PRIVATE PrismFoundation)
