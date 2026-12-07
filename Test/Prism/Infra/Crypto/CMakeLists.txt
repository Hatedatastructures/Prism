# 密码学基础设施测试。
AddPrismTest(../Utility/CoreAead.cpp)
target_link_libraries(CoreAead PRIVATE PrismFoundation PrismTestSupport)
AddPrismTest(../Utility/CryptoTest.cpp CryptoPrimitiveCoverage)
target_link_libraries(CryptoPrimitiveCoverage PRIVATE PrismFoundation PrismTestSupport)
