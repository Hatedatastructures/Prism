# 网络压力测试。
AddPrismStressTest(NetStress.cpp NetworkingStressTest)
target_link_libraries(NetworkingStressTest PRIVATE
    PrismTransport PrismNet PrismTestSupport)
