AddPrismTest(Management/OpsTest.cpp Task10OperationsTest)
target_link_libraries(Task10OperationsTest PRIVATE PrismOperations PrismStatistics)
target_sources(Task10OperationsTest PRIVATE Http/Lifecycle/AuthHelp.hpp)
target_sources(Task10OperationsTest PRIVATE Management/Publish.cpp)
target_sources(Task10OperationsTest PRIVATE Http/Server/ParserTest.cpp)
target_include_directories(Task10OperationsTest PRIVATE "${PROJECT_SOURCE_DIR}/Src")

AddPrismTest(Http/Server/HttpTest.cpp OperationsHttpTest)
target_link_libraries(OperationsHttpTest PRIVATE
    PrismApplication PrismFoundation PrismOperations PrismRuntime PrismStatistics)
target_sources(OperationsHttpTest PRIVATE Http/Lifecycle/AuthHelp.hpp)

AddPrismTest(Management/DrainTest.cpp OperationsDrainTest)
target_link_libraries(OperationsDrainTest PRIVATE PrismOperations)
target_sources(OperationsDrainTest PRIVATE Http/Lifecycle/AuthHelp.hpp)

# 同一 owner 的正式职责头与行为场景，复用既有 target。
target_sources(OperationsHttpTest PRIVATE
    Http/Lifecycle/ConnEnd.cpp
    Http/Lifecycle/Deadline.cpp
    Http/Server/PortOwner.cpp
    Http/Lifecycle/CfgOutcome.cpp
    Management/Restart.cpp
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
