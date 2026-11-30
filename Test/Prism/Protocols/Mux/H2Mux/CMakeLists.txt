AddPrismTest(FrameError.cpp H2MuxFrameError)
target_link_libraries(H2MuxFrameError PRIVATE PrismProtocolMux PrismTestSupport)

AddPrismTest(FrameTest.cpp H2MuxFrameTest)
target_link_libraries(H2MuxFrameTest PRIVATE PrismProtocolMux)
AddPrismTest(ReadTerminalTest.cpp H2MuxReadTerminalTest)
target_link_libraries(H2MuxReadTerminalTest PRIVATE PrismFoundation PrismTransport
    PrismProtocolHttp2 PrismProtocolMux)
AddPrismTest(RelayBorrowTest.cpp H2MuxRelayBorrowTest)
target_link_libraries(H2MuxRelayBorrowTest PRIVATE PrismFoundation PrismTransport
    PrismProtocolHttp2 PrismProtocolMux)
AddPrismTest(ReadProgressTest.cpp H2MuxReadProgressTest)
target_sources(H2MuxReadProgressTest PRIVATE ReceiveCreditSocketTest.cpp)
target_link_libraries(H2MuxReadProgressTest PRIVATE PrismFoundation PrismTransport
    PrismProtocolHttp2 PrismProtocolMux)

AddPrismTest(PeerResetRetirementTest.cpp H2MuxPeerResetRetirementTest)
target_link_libraries(H2MuxPeerResetRetirementTest PRIVATE PrismFoundation PrismTransport
    PrismProtocolHttp2 PrismProtocolMux)
AddPrismTest(WriteShutdownTest.cpp H2MuxWriteShutdownTest)
target_include_directories(H2MuxWriteShutdownTest PRIVATE "${PROJECT_SOURCE_DIR}/Src")
target_link_libraries(H2MuxWriteShutdownTest PRIVATE PrismFoundation PrismTransport
    PrismProtocolHttp2 PrismProtocolMux)
AddPrismTest(FlushCoalesceTest.cpp H2MuxFlushCoalesceTest)
target_link_libraries(H2MuxFlushCoalesceTest PRIVATE PrismFoundation PrismTransport
    PrismProtocolHttp2 PrismProtocolMux)
AddPrismTest(EngineRetirementTest.cpp H2MuxEngineRetirementTest)
target_sources(H2MuxEngineRetirementTest PRIVATE
    SendWindowRetirementTest.cpp FlushBatchTest.cpp FlushGroupProgressTest.cpp)
target_link_libraries(H2MuxEngineRetirementTest PRIVATE PrismFoundation PrismTransport
    PrismRuntime PrismComposition PrismProtocolHttp2)

AddPrismTest(ReadLifetimeTest.cpp H2MuxReadLifetimeTest)
AddPrismTest(WriteLifetimeTest.cpp H2MuxWriteLifetimeTest)
AddPrismTest(RequestAdmissionTest.cpp H2MuxRequestAdmissionTest)
foreach(_target IN ITEMS H2MuxReadLifetimeTest H2MuxWriteLifetimeTest H2MuxRequestAdmissionTest)
    target_sources(${_target} PRIVATE LifetimeSupport.hpp)
    target_link_libraries(${_target} PRIVATE PrismFoundation PrismTransport PrismRuntime
        PrismComposition PrismProtocolHttp2)
endforeach()
target_include_directories(H2MuxReadLifetimeTest PRIVATE "${PROJECT_SOURCE_DIR}/Src")
