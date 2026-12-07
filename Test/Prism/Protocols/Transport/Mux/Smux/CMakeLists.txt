AddPrismTest(../Codec/FrameError.cpp SmuxFrameError)
target_link_libraries(SmuxFrameError PRIVATE PrismProtocolMux PrismTestSupport)

AddPrismTest(../Codec/FrameTest.cpp SmuxFrameTest)
target_link_libraries(SmuxFrameTest PRIVATE PrismProtocolMux)
