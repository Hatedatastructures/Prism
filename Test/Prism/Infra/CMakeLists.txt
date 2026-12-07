# Foundation 上下文、流量、值类型、错误与存储测试。
AddPrismTest(Base/Errors.cpp ExceptionCoverage)
target_link_libraries(ExceptionCoverage PRIVATE PrismFoundation PrismTestSupport)
AddPrismTest(Base/SqliteTest.cpp)
target_link_libraries(SqliteTest PRIVATE PrismFoundation)
AddPrismTest(Utility/AppendTest.cpp FixedTextTest)
target_link_libraries(FixedTextTest PRIVATE PrismFoundation)

# Foundation 执行上下文测试。
AddPrismTest(Base/Context.cpp RunContextTest)
target_link_libraries(RunContextTest PRIVATE PrismFoundation)

# Foundation 流量契约测试。
AddPrismTest(Base/SinkTest.cpp SinkContractTest)
target_link_libraries(SinkContractTest PRIVATE PrismFoundation)

# Foundation 值类型测试。
AddPrismTest(Base/SpanTest.cpp ByteSpanTest)
target_link_libraries(ByteSpanTest PRIVATE PrismFoundation PrismTestSupport)
target_compile_options(ByteSpanTest PRIVATE -O0 -fno-inline)
AddPrismTest(Base/ValuesTest.cpp)
target_link_libraries(ValuesTest PRIVATE PrismFoundation)
