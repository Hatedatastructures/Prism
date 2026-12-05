# 出站拨号实验测试。
AddExperimentTest(OutTest.cpp OutboundTest)
target_link_libraries(ExperimentOutboundTest PRIVATE
    ExperimentalNetRouteSupport PrismNet)
