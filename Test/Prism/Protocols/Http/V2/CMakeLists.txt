# http2 子模块测试
AddPrismTest(Codec/H2CodecTest.cpp)
target_include_directories(H2CodecTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(H2CodecTest PRIVATE PrismProtocolHttp2)
AddPrismTest(Session/Session.cpp H2SessionTest)
target_sources(H2SessionTest PRIVATE Window/WindowTest.cpp Session/CreditTest.cpp
    Window/SizeTest.cpp Session/FeedTest.cpp
    Session/OutputTest.cpp Codec/CloseTest.cpp)
target_include_directories(H2SessionTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(H2SessionTest PRIVATE PrismProtocolHttp2)
AddPrismTest(Codec/FrameTest.cpp H2FrameValidationTest)
target_include_directories(H2FrameValidationTest PRIVATE "${PROJECT_SOURCE_DIR}/Src")
target_link_libraries(H2FrameValidationTest PRIVATE PrismProtocolHttp2 PrismFoundation)
AddPrismTest(Codec/FuzzTest.cpp Http2FuzzTest)
target_include_directories(Http2FuzzTest PRIVATE "${PROJECT_SOURCE_DIR}/Src")
target_link_libraries(Http2FuzzTest PRIVATE PrismProtocolHttp2)

target_sources(H2SessionTest PRIVATE Window/WinFeed.hpp)
