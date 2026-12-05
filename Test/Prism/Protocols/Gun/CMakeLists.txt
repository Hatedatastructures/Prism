AddPrismTest(Codec/Deep.cpp GunCodecDeep)
target_sources(GunCodecDeep PRIVATE Codec/DecodeFlow.cpp)
target_link_libraries(GunCodecDeep PRIVATE PrismFoundation PrismTransport PrismProtocolGun)

AddPrismTest(Core/Contract.cpp GunGrpcContractTest)
target_sources(GunGrpcContractTest PRIVATE
    Core/ClientRecv.cpp
    Core/EmptyResp.cpp
    Connection/EndTest.cpp
    Connection/CloseTest.cpp
    Connection/ReadTest.cpp
    Core/FailWire.hpp Core/GrpcRead.hpp
    Connection/FrameScan.hpp)
target_include_directories(GunGrpcContractTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(GunGrpcContractTest PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismIngressContract PrismLifecycle Threads::Threads
    PrismProtocolGun PrismProtocolHttp2)

AddPrismTest(Connection/CliPrio.cpp GunClientPriorityTest)
target_include_directories(GunClientPriorityTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(GunClientPriorityTest PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismProtocolGun PrismProtocolHttp2)

AddPrismTest(Connection/EndPrio.cpp GunTerminalPriorityTest)
target_include_directories(GunTerminalPriorityTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(GunTerminalPriorityTest PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismProtocolGun PrismProtocolHttp2)

AddPrismTest(Connection/ReadEnd.cpp GunConnTerminalReadTest)
target_link_libraries(GunConnTerminalReadTest PRIVATE
    PrismFoundation PrismIoContracts PrismTransport PrismProtocolGun)

AddPrismTest(Codec/FrameTest.cpp GunFrameCodecTest)
target_link_libraries(GunFrameCodecTest PRIVATE PrismProtocolGun)

if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(../../../Performance/Protocol/Gun/SockPerf.cpp GunSocketGrpcPerf)
    target_sources(GunSocketGrpcPerf PRIVATE ../../../Performance/Protocol/Gun/CountIo.hpp
        ../../../Performance/Protocol/Gun/SockResult.hpp)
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

target_sources(GunGrpcContractTest PRIVATE Connection/CloseWire.hpp)
