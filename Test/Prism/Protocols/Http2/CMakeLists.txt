# http2 子模块测试
AddPrismTest(Codec/H2CodecTest.cpp)
target_include_directories(H2CodecTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(H2CodecTest PRIVATE PrismProtocolHttp2)
AddPrismTest(Connection/H2SessionTest.cpp)
target_sources(H2SessionTest PRIVATE Connection/H2BackpressureTest.cpp Connection/ReceiveCreditTest.cpp
    Connection/FrameSizeSettingsTest.cpp Connection/ConnectionStateFeedTest.cpp
    Connection/ConnectionStateOutputTest.cpp Core/ReceiveClosureTest.cpp)
target_include_directories(H2SessionTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(H2SessionTest PRIVATE PrismProtocolHttp2)
AddPrismTest(Codec/H2FrameValidationTest.cpp)
target_include_directories(H2FrameValidationTest PRIVATE "${PROJECT_SOURCE_DIR}/Src")
target_link_libraries(H2FrameValidationTest PRIVATE PrismProtocolHttp2 PrismFoundation)
AddPrismTest(Codec/Http2FuzzTest.cpp)
target_include_directories(Http2FuzzTest PRIVATE "${PROJECT_SOURCE_DIR}/Src")
target_link_libraries(Http2FuzzTest PRIVATE PrismProtocolHttp2)
