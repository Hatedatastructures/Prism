# 网络压力测试。
AddPrismStressTest(NetworkingStressTest.cpp)
target_link_libraries(NetworkingStressTest PRIVATE
    PrismTransport PrismNet PrismTestSupport)
