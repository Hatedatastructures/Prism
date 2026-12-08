if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(../../../Performance/Protocol/Transport/Socket/GunSockPerf.cpp GunSocketGrpcPerf)
    target_sources(GunSocketGrpcPerf PRIVATE ../../../Performance/Protocol/Transport/Socket/GunCountIo.hpp
        ../../../Performance/Protocol/Transport/Socket/GunSockResult.hpp
        ${PROJECT_SOURCE_DIR}/Test/TestSupport/Clients/Gun/GrpcSession.cpp)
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
