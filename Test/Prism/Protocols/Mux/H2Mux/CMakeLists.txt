AddPrismTest(ReadEnd.cpp H2MuxReadTerminalTest)
target_sources(H2MuxReadTerminalTest PRIVATE WatchDone.hpp)
target_link_libraries(H2MuxReadTerminalTest PRIVATE PrismFoundation PrismTransport
    PrismProtocolHttp2 PrismProtocolMux)
AddPrismTest(BorrowTest.cpp H2MuxRelayBorrowTest)
target_link_libraries(H2MuxRelayBorrowTest PRIVATE PrismFoundation PrismTransport
    PrismProtocolHttp2 PrismProtocolMux)
AddPrismTest(ReadProg.cpp H2MuxReadProgressTest)
target_sources(H2MuxReadProgressTest PRIVATE CreditSock.cpp)
target_link_libraries(H2MuxReadProgressTest PRIVATE PrismFoundation PrismTransport
    PrismProtocolHttp2 PrismProtocolMux)

AddPrismTest(PeerRetire.cpp H2MuxPeerResetRetirementTest)
target_link_libraries(H2MuxPeerResetRetirementTest PRIVATE PrismFoundation PrismTransport
    PrismProtocolHttp2 PrismProtocolMux)
AddPrismTest(WriteEnd.cpp H2MuxWriteShutdownTest)
target_include_directories(H2MuxWriteShutdownTest PRIVATE "${PROJECT_SOURCE_DIR}/Src")
target_link_libraries(H2MuxWriteShutdownTest PRIVATE PrismFoundation PrismTransport
    PrismProtocolHttp2 PrismProtocolMux)
AddPrismTest(Coalesce.cpp H2MuxFlushCoalesceTest)
target_link_libraries(H2MuxFlushCoalesceTest PRIVATE PrismFoundation PrismTransport
    PrismProtocolHttp2 PrismProtocolMux)
AddPrismTest(EngRetire.cpp H2MuxEngineRetirementTest)
target_sources(H2MuxEngineRetirementTest PRIVATE
    WinRetire.cpp BatchTest.cpp FlushGroup.cpp)
target_link_libraries(H2MuxEngineRetirementTest PRIVATE PrismFoundation PrismTransport
    PrismRuntime PrismComposition PrismProtocolHttp2)

AddPrismTest(ReadLife.cpp H2MuxReadLifetimeTest)
AddPrismTest(WriteLife.cpp H2MuxWriteLifetimeTest)
AddPrismTest(AdmitTest.cpp H2MuxRequestAdmissionTest)
foreach(_target IN ITEMS H2MuxReadLifetimeTest H2MuxWriteLifetimeTest H2MuxRequestAdmissionTest)
    target_sources(${_target} PRIVATE LifeKit.hpp)
    target_link_libraries(${_target} PRIVATE PrismFoundation PrismTransport PrismRuntime
        PrismComposition PrismProtocolHttp2)
endforeach()
target_include_directories(H2MuxReadLifetimeTest PRIVATE "${PROJECT_SOURCE_DIR}/Src")

target_sources(H2MuxReadTerminalTest PRIVATE ReadClock.hpp)
