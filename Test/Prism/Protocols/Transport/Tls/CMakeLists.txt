# native 子模块
AddPrismTest(ConnTest.cpp NativeConnTest)
target_link_libraries(NativeConnTest PRIVATE
    PrismFoundation PrismTransport PrismProtocolNative PrismProtocolEch OpenSSL::SSL OpenSSL::Crypto)

target_sources(NativeConnTest PRIVATE TlsKeys.hpp)

# ech 子模块
AddPrismTest(EchKeygenTest.cpp EchNgxTest)
target_include_directories(EchNgxTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(EchNgxTest PRIVATE PrismProtocolEch OpenSSL::SSL OpenSSL::Crypto)
