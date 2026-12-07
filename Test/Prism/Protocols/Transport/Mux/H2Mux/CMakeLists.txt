AddPrismTest(../H2Life/ReadEnd.cpp H2MuxReadTerminalTest)
target_sources(H2MuxReadTerminalTest PRIVATE ../H2Io/WatchDone.hpp)
target_link_libraries(H2MuxReadTerminalTest PRIVATE PrismFoundation PrismTransport
    PrismProtocolHttp2 PrismProtocolMux)
AddPrismTest(../H2Credit/BorrowTest.cpp H2MuxRelayBorrowTest)
target_link_libraries(H2MuxRelayBorrowTest PRIVATE PrismFoundation PrismTransport
    PrismProtocolHttp2 PrismProtocolMux)
AddPrismTest(../H2Io/ReadProg.cpp H2MuxReadProgressTest)
target_sources(H2MuxReadProgressTest PRIVATE ../H2Credit/CreditSock.cpp)
target_link_libraries(H2MuxReadProgressTest PRIVATE PrismFoundation PrismTransport
    PrismProtocolHttp2 PrismProtocolMux)

AddPrismTest(../H2Life/PeerRetire.cpp H2MuxPeerResetRetirementTest)
target_link_libraries(H2MuxPeerResetRetirementTest PRIVATE PrismFoundation PrismTransport
    PrismProtocolHttp2 PrismProtocolMux)
AddPrismTest(../H2Io/WriteEnd.cpp H2MuxWriteShutdownTest)
target_include_directories(H2MuxWriteShutdownTest PRIVATE "${PROJECT_SOURCE_DIR}/Src")
target_link_libraries(H2MuxWriteShutdownTest PRIVATE PrismFoundation PrismTransport
    PrismProtocolHttp2 PrismProtocolMux)
AddPrismTest(../H2Credit/Coalesce.cpp H2MuxFlushCoalesceTest)
target_link_libraries(H2MuxFlushCoalesceTest PRIVATE PrismFoundation PrismTransport
    PrismProtocolHttp2 PrismProtocolMux)
AddPrismTest(../H2Credit/EngRetire.cpp H2MuxEngineRetirementTest)
target_sources(H2MuxEngineRetirementTest PRIVATE
    ../H2Io/WinRetire.cpp ../H2Credit/BatchTest.cpp ../H2Life/FlushGroup.cpp)
target_link_libraries(H2MuxEngineRetirementTest PRIVATE PrismFoundation PrismTransport
    PrismRuntime PrismComposition PrismProtocolHttp2)

AddPrismTest(../H2Life/ReadLife.cpp H2MuxReadLifetimeTest)
AddPrismTest(../H2Io/WriteLife.cpp H2MuxWriteLifetimeTest)
AddPrismTest(../H2Credit/AdmitTest.cpp H2MuxRequestAdmissionTest)
foreach(_target IN ITEMS H2MuxReadLifetimeTest H2MuxWriteLifetimeTest H2MuxRequestAdmissionTest)
    target_sources(${_target} PRIVATE ../H2Life/LifeKit.hpp)
    target_link_libraries(${_target} PRIVATE PrismFoundation PrismTransport PrismRuntime
        PrismComposition PrismProtocolHttp2)
endforeach()
target_include_directories(H2MuxReadLifetimeTest PRIVATE "${PROJECT_SOURCE_DIR}/Src")

target_sources(H2MuxReadTerminalTest PRIVATE ../H2Life/ReadClock.hpp)
