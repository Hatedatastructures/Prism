# http 子模块性能测试
if(PRISM_ENABLE_BENCHMARK)
    AddPrismPerfTest(../../../../Performance/Protocol/Http/Http1Conn.cpp Http1ChunkedForwardPerf)
    target_include_directories(Http1ChunkedForwardPerf PRIVATE
        ${PROJECT_SOURCE_DIR}/Src
        ${CMAKE_CURRENT_SOURCE_DIR}/Codec)
    target_link_libraries(Http1ChunkedForwardPerf PRIVATE
        PrismFoundation PrismProtocolHttp PrismTestSupport PrismTransport)
endif()
