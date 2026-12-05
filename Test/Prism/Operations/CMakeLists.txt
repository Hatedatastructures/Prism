AddPrismTest(Management/OpsTest.cpp Task10OperationsTest)
target_link_libraries(Task10OperationsTest PRIVATE PrismOperations PrismStatistics)
target_sources(Task10OperationsTest PRIVATE Http/AuthHelp.hpp)
target_sources(Task10OperationsTest PRIVATE Management/Publish.cpp)
target_sources(Task10OperationsTest PRIVATE Http/ParserTest.cpp)
target_include_directories(Task10OperationsTest PRIVATE "${PROJECT_SOURCE_DIR}/Src")

AddPrismTest(Http/HttpTest.cpp OperationsHttpTest)
target_link_libraries(OperationsHttpTest PRIVATE
    PrismApplication PrismFoundation PrismOperations PrismRuntime PrismStatistics)
target_sources(OperationsHttpTest PRIVATE Http/AuthHelp.hpp)

AddPrismTest(Management/DrainTest.cpp OperationsDrainTest)
target_link_libraries(OperationsDrainTest PRIVATE PrismOperations)
target_sources(OperationsDrainTest PRIVATE Http/AuthHelp.hpp)

# 同一 owner 的正式职责头与行为场景，复用既有 target。
target_sources(OperationsHttpTest PRIVATE
    Http/ConnEnd.cpp
    Http/Deadline.cpp
    Http/PortOwner.cpp
    Http/CfgOutcome.cpp
    Configuration/Restart.cpp
    Management/Metadata.cpp
    Management/QueryTest.cpp
)

# 同一实际owner的源文件，复用现有target。
target_sources(OperationsHttpTest PRIVATE
    Web/Runtime.cpp
    Web/Resource.cpp
    Web/WebHelp.hpp
)
target_include_directories(OperationsHttpTest PRIVATE "${PROJECT_SOURCE_DIR}/Src")
