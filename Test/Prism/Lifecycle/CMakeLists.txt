AddPrismTest(Task/RegTest.cpp TaskRegistryTest)
AddPrismTest(DrainTest.cpp LifecycleDrainBarrierTest)
target_link_libraries(LifecycleDrainBarrierTest PRIVATE PrismFoundation PrismLifecycle)
target_link_libraries(TaskRegistryTest PRIVATE PrismLifecycle PrismTestSupport)
AddPrismTest(Task/AuditTest.cpp TaskRegistryAuditTest)
target_link_libraries(TaskRegistryAuditTest PRIVATE PrismLifecycle PrismTestSupport)
target_sources(TaskRegistryAuditTest PRIVATE Task/TaskAccess.hpp)
AddPrismTest(Task/CoreTest.cpp TaskRegistryCoreTest)
AddPrismTest(Task/DrainTest.cpp TaskRegistryDrainTest)
AddPrismTest(Task/OwnerTest.cpp TaskOwnershipLifecycleTest)
target_link_libraries(TaskRegistryCoreTest PRIVATE PrismFoundation PrismLifecycle PrismRuntime)
target_sources(TaskRegistryCoreTest PRIVATE Task/TaskHelp.hpp)
target_link_libraries(TaskRegistryDrainTest PRIVATE PrismFoundation PrismLifecycle PrismRuntime)
target_sources(TaskRegistryDrainTest PRIVATE Task/TaskHelp.hpp)
target_link_libraries(TaskOwnershipLifecycleTest PRIVATE PrismFoundation PrismLifecycle PrismRuntime)
target_sources(TaskOwnershipLifecycleTest PRIVATE Task/TaskHelp.hpp)


# 同一实际owner的源文件，复用现有target。
target_sources(TaskRegistryCoreTest PRIVATE
    Task/TaskAccess.hpp
    Task/RaceTest.cpp
)

# 同一实际owner的源文件，复用现有target。
target_sources(TaskRegistryDrainTest PRIVATE
    Task/TaskAccess.hpp
)

# 同一实际owner的源文件，复用现有target。
target_sources(TaskOwnershipLifecycleTest PRIVATE
    Task/TaskAccess.hpp
)
