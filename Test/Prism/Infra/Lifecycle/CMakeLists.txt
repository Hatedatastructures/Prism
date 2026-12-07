AddPrismTest(Task/Registry/RegTest.cpp TaskRegistryTest)
AddPrismTest(../Utility/DrainTest.cpp LifecycleDrainBarrierTest)
target_link_libraries(LifecycleDrainBarrierTest PRIVATE PrismFoundation PrismLifecycle)
target_link_libraries(TaskRegistryTest PRIVATE PrismLifecycle PrismTestSupport)
AddPrismTest(Task/Drain/AuditTest.cpp TaskRegistryAuditTest)
target_link_libraries(TaskRegistryAuditTest PRIVATE PrismLifecycle PrismTestSupport)
target_sources(TaskRegistryAuditTest PRIVATE Task/Registry/TaskAccess.hpp)
AddPrismTest(Task/Drain/CoreTest.cpp TaskRegistryCoreTest)
AddPrismTest(Task/Drain/DrainTest.cpp TaskRegistryDrainTest)
AddPrismTest(Task/Drain/OwnerTest.cpp TaskOwnershipLifecycleTest)
target_link_libraries(TaskRegistryCoreTest PRIVATE PrismFoundation PrismLifecycle PrismRuntime)
target_sources(TaskRegistryCoreTest PRIVATE Task/Registry/TaskHelp.hpp)
target_link_libraries(TaskRegistryDrainTest PRIVATE PrismFoundation PrismLifecycle PrismRuntime)
target_sources(TaskRegistryDrainTest PRIVATE Task/Registry/TaskHelp.hpp)
target_link_libraries(TaskOwnershipLifecycleTest PRIVATE PrismFoundation PrismLifecycle PrismRuntime)
target_sources(TaskOwnershipLifecycleTest PRIVATE Task/Registry/TaskHelp.hpp)


# 同一实际owner的源文件，复用现有target。
target_sources(TaskRegistryCoreTest PRIVATE
    Task/Registry/TaskAccess.hpp
    Task/Registry/RaceTest.cpp
)

# 同一实际owner的源文件，复用现有target。
target_sources(TaskRegistryDrainTest PRIVATE
    Task/Registry/TaskAccess.hpp
)

# 同一实际owner的源文件，复用现有target。
target_sources(TaskOwnershipLifecycleTest PRIVATE
    Task/Registry/TaskAccess.hpp
)
