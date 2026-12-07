AddPrismTest(Codec/Deep.cpp GunCodecDeep)
target_sources(GunCodecDeep PRIVATE Codec/DecodeFlow.cpp)
target_link_libraries(GunCodecDeep PRIVATE PrismFoundation PrismTransport PrismProtocolGun)

AddPrismTest(Contract/Contract.cpp GunGrpcContractTest)
target_sources(GunGrpcContractTest PRIVATE
    Contract/ClientRecv.cpp
    Contract/EmptyResp.cpp
    Stream/EndTest.cpp
    Client/CloseTest.cpp
    Stream/ReadTest.cpp
    Contract/FailWire.hpp Contract/GrpcRead.hpp
    Stream/FrameScan.hpp)
target_include_directories(GunGrpcContractTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(GunGrpcContractTest PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismIngressContract PrismLifecycle Threads::Threads
    PrismProtocolGun PrismProtocolHttp2)

AddPrismTest(Client/CliPrio.cpp GunClientPriorityTest)
target_include_directories(GunClientPriorityTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(GunClientPriorityTest PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismProtocolGun PrismProtocolHttp2)

AddPrismTest(Client/EndPrio.cpp GunTerminalPriorityTest)
target_include_directories(GunTerminalPriorityTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(GunTerminalPriorityTest PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismProtocolGun PrismProtocolHttp2)

AddPrismTest(Stream/ReadEnd.cpp GunConnTerminalReadTest)
target_link_libraries(GunConnTerminalReadTest PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismProtocolGun)

AddPrismTest(Codec/FrameTest.cpp GunFrameCodecTest)
target_link_libraries(GunFrameCodecTest PRIVATE PrismProtocolGun)

if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(../../../../Performance/Protocol/Transport/Socket/GunSockPerf.cpp GunSocketGrpcPerf)
    target_sources(GunSocketGrpcPerf PRIVATE ../../../../Performance/Protocol/Transport/Socket/GunCountIo.hpp
        ../../../../Performance/Protocol/Transport/Socket/GunSockResult.hpp)
    target_include_directories(GunSocketGrpcPerf PRIVATE ${PROJECT_SOURCE_DIR}/Src)
    target_link_libraries(GunSocketGrpcPerf PRIVATE
        PrismFoundation
        PrismIoContracts
        PrismProtocolGun
        PrismProtocolHttp2
        PrismTransport
        OpenSSL::SSL
        OpenSSL::Crypto)
    if(WIN32)
        target_link_libraries(GunSocketGrpcPerf PRIVATE psapi)
    endif()
endif()

target_sources(GunGrpcContractTest PRIVATE Client/CloseWire.hpp)
