# Foundation 上下文、流量、值类型、错误与存储测试。
add_subdirectory(Context)
add_subdirectory(Traffic)
add_subdirectory(Value)
AddPrismTest(Exception/Errors.cpp ExceptionCoverage)
target_link_libraries(ExceptionCoverage PRIVATE PrismFoundation PrismTestSupport)
AddPrismTest(Storage/SqliteTest.cpp)
target_link_libraries(SqliteTest PRIVATE PrismFoundation)
