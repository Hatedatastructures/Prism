# Telemetry/Statistics 历史与运行态统计测试。
# 统计历史查询测试。
AddPrismTest(History.cpp AnalysisHistoryTest)
target_link_libraries(AnalysisHistoryTest PRIVATE PrismStatistics)

# 统计运行态测试。
AddPrismTest(Runtime.cpp Task10StatisticsTest)
target_sources(Task10StatisticsTest PRIVATE RingProp.cpp)
target_link_libraries(Task10StatisticsTest PRIVATE PrismStatistics)

