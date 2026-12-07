# Runtime 子模块测试
AddPrismTest(Listener/Admission/AdmitTest.cpp ListenerAdmissionTest)
AddPrismTest(Listener/Lifecycle/StopTest.cpp ListenerShutdownTest)
AddPrismTest(Listener/Admission/LifeTest.cpp ListenerLifecycleTest)
AddPrismTest(Listener/Admission/LimitTest.cpp ListenerCapacityTest)
AddPrismTest(Listener/Lifecycle/SharedTest.cpp ListenerSharedResourcesTest)
AddPrismTest(Listener/Lifecycle/RetryTest.cpp ListenerAcceptRecoveryTest)
AddPrismTest(Listener/Lifecycle/MuxEndTest.cpp ListenerMuxShutdownTest)
target_link_libraries(ListenerAdmissionTest PRIVATE PrismFoundation PrismTransport PrismNet PrismRuntime PrismTestSupport)
target_sources(ListenerAdmissionTest PRIVATE Listener/Lifecycle/ListenHelp.hpp Session/Control/AdmitHelp.hpp)
target_link_libraries(ListenerShutdownTest PRIVATE
    PrismFoundation PrismProtocolMux PrismTransport PrismNet PrismRuntime PrismTestSupport)
target_sources(ListenerShutdownTest PRIVATE Listener/Lifecycle/ListenHelp.hpp)
target_link_libraries(ListenerLifecycleTest PRIVATE PrismFoundation PrismTransport PrismNet PrismRuntime PrismTestSupport)
target_sources(ListenerLifecycleTest PRIVATE Listener/Lifecycle/ListenHelp.hpp)
target_link_libraries(ListenerCapacityTest PRIVATE PrismFoundation PrismTransport PrismNet PrismRuntime PrismTestSupport)
target_sources(ListenerCapacityTest PRIVATE Listener/Lifecycle/ListenHelp.hpp)
target_link_libraries(ListenerSharedResourcesTest PRIVATE PrismFoundation PrismTransport PrismNet PrismRuntime PrismTestSupport)
target_sources(ListenerSharedResourcesTest PRIVATE Listener/Lifecycle/ListenHelp.hpp)
target_link_libraries(ListenerAcceptRecoveryTest PRIVATE PrismFoundation PrismRuntime PrismTestSupport)
target_include_directories(ListenerAcceptRecoveryTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(ListenerMuxShutdownTest PRIVATE
    PrismFoundation PrismIngressContract PrismIoContracts PrismNet PrismRuntime PrismTestSupport
    PrismTransport)
target_sources(ListenerMuxShutdownTest PRIVATE Listener/Lifecycle/ListenHelp.hpp)

AddPrismTest(Session/Lifecycle/OrchTest.cpp SessionOrchestrationTest)
target_link_libraries(SessionOrchestrationTest PRIVATE
    PrismAccount PrismFoundation PrismLifecycle PrismProtocolMux PrismTransport PrismRuntime PrismTestSupport)
AddPrismTest(Session/Registry/RegTest.cpp SessionRegistryTest)
target_sources(SessionRegistryTest PRIVATE Session/Lifecycle/RegOutTest.cpp Session/Lifecycle/RegHelp.hpp)
target_link_libraries(SessionRegistryTest PRIVATE PrismRuntime PrismTestSupport)
AddPrismTest(Session/Registry/RegPubTest.cpp RegistryPublicationTest)
target_link_libraries(RegistryPublicationTest PRIVATE PrismRuntime)

AddPrismTest(Session/Lifecycle/RegEndTest.cpp RegistryLifecycleTest)
target_sources(RegistryLifecycleTest PRIVATE Session/Lifecycle/RegHelp.hpp)
target_link_libraries(RegistryLifecycleTest PRIVATE
    PrismAccount PrismFoundation PrismIngressContract PrismRuntime PrismTestSupport)
AddPrismTest(Session/Registry/SvcTest.cpp SessionServicesTest)
AddPrismTest(Session/Control/CtrlTest.cpp SessionControlTest)
AddPrismTest(Session/Lifecycle/PostTest.cpp SessionDeliveryTest)
target_link_libraries(SessionServicesTest PRIVATE
    PrismAccount PrismFoundation PrismIngressContract PrismNet PrismProtocolsCommon PrismRuntime
    PrismProtocolMux PrismTestSupport PrismTransport)
target_sources(SessionServicesTest PRIVATE Session/Control/LifeHelp.hpp)
target_link_libraries(SessionControlTest PRIVATE
    PrismAccount PrismFoundation PrismIngressContract PrismNet PrismProtocolMux PrismRuntime PrismTestSupport
    PrismTransport)
target_sources(SessionControlTest PRIVATE Session/Control/LifeHelp.hpp)
target_link_libraries(SessionDeliveryTest PRIVATE
    PrismAccount PrismFoundation PrismIngressContract PrismNet PrismProtocolMux PrismRuntime PrismTestSupport
    PrismTransport)
target_sources(SessionDeliveryTest PRIVATE Session/Control/LifeHelp.hpp Session/Control/DepsTest.cpp)
target_sources(SessionControlTest PRIVATE Session/Control/ModApiTest.cpp)

AddPrismTest(Traffic/Identity.cpp TrafficIdentityTest)
target_link_libraries(TrafficIdentityTest PRIVATE PrismNet PrismTransport PrismTestSupport)
AddPrismTest(Traffic/Counter.cpp TrafficCounterTest)
target_sources(TrafficCounterTest PRIVATE Traffic/History.cpp)
target_link_libraries(TrafficCounterTest PRIVATE
    PrismAccount PrismFoundation PrismProtocolMux PrismTransport PrismRuntime PrismTestSupport)
AddPrismTest(Worker/Timing/SnapTest.cpp RuntimeSnapshotTest)
target_link_libraries(RuntimeSnapshotTest PRIVATE PrismRuntime PrismTestSupport)

AddPrismTest(Worker/Queue/DialTest.cpp DnsSessionDialTest)
target_link_libraries(DnsSessionDialTest PRIVATE
    PrismFoundation PrismIngressContract PrismNet PrismNetworkModel
    PrismRuntime PrismTestSupport PrismTransport)

AddPrismTest(Worker/Queue/QueueTest.cpp MailboxTest)
target_link_libraries(MailboxTest PRIVATE PrismRuntime)
target_include_directories(MailboxTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
AddPrismTest(ActiveTransports/OwnerTest.cpp ActiveTransportsTest)
target_link_libraries(ActiveTransportsTest PRIVATE
    PrismFoundation PrismIngressContract PrismProtocolMux PrismProtocolsCommon PrismRuntime PrismTestSupport
    PrismTransport)
AddPrismTest(ActiveTransports/RetryTest.cpp ActiveTransportsRetryTest)
target_link_libraries(ActiveTransportsRetryTest PRIVATE
    PrismFoundation PrismIngressContract PrismProtocolMux PrismProtocolsCommon PrismRuntime PrismTestSupport
    PrismTransport)
AddPrismTest(Listener/Admission/DrainTest.cpp ListenerDrainTest)
target_link_libraries(ListenerDrainTest PRIVATE
    PrismFoundation PrismIngressContract PrismProtocolMux PrismProtocolsCommon PrismRuntime PrismTestSupport
    PrismTransport)
AddPrismTest(Session/Registry/RejEndTest.cpp RejectedDatagramDrainTest)
target_link_libraries(RejectedDatagramDrainTest PRIVATE
    PrismFoundation PrismIngressContract PrismProtocolMux PrismProtocolsCommon PrismRuntime PrismTestSupport
    PrismTransport)
AddPrismTest(ActiveTransports/RetireTest.cpp CanceledRetireTest)
target_sources(CanceledRetireTest PRIVATE
    ActiveTransports/RetireHelp.hpp)
target_link_libraries(CanceledRetireTest PRIVATE
    PrismFoundation PrismIngressContract PrismRuntime PrismTestSupport PrismTransport)
target_include_directories(CanceledRetireTest PRIVATE
    ${PROJECT_SOURCE_DIR}/Src)
AddPrismTest(ActiveTransports/CancelTest.cpp CancelOnlyTest)
target_sources(CancelOnlyTest PRIVATE
    ActiveTransports/RetireHelp.hpp)
target_link_libraries(CancelOnlyTest PRIVATE
    PrismFoundation PrismIngressContract PrismRuntime PrismTestSupport PrismTransport)
target_include_directories(CancelOnlyTest PRIVATE
    ${PROJECT_SOURCE_DIR}/Src)
AddPrismTest(ActiveTransports/MuxEndTest.cpp ActiveMuxCloseTest)
target_link_libraries(ActiveMuxCloseTest PRIVATE
    PrismFoundation PrismIngressContract PrismRuntime PrismTestSupport)
AddPrismTest(Worker/Queue/GroupTest.cpp WorkerGroupTest)
target_sources(WorkerGroupTest PRIVATE Worker/Timing/TimeTest.cpp)
target_link_libraries(WorkerGroupTest PRIVATE PrismFoundation PrismRuntime)
target_include_directories(WorkerGroupTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)

# 同一 owner 的正式职责头与行为场景，复用既有 target。
target_sources(RegistryLifecycleTest PRIVATE
    Session/Control/GenAccTest.cpp
)

# 同一 owner 的正式职责头与行为场景，复用既有 target。
target_sources(ListenerAdmissionTest PRIVATE
    Listener/Lifecycle/WorkerTest.cpp
    Listener/Admission/CopyTest.cpp
    Listener/Admission/GenBpTest.cpp
)

# 同一实际owner的源文件，复用现有target。
target_sources(SessionServicesTest PRIVATE
    Session/Registry/SvcErrTest.cpp
)

# 同一实际owner的源文件，复用现有target。
target_sources(MailboxTest PRIVATE
    Worker/Timing/WorkHelp.hpp
    Worker/Timing/WaitTest.cpp
)

# 同一实际owner的源文件，复用现有target。
target_sources(WorkerGroupTest PRIVATE
    Worker/Timing/WorkHelp.hpp
    Worker/Queue/MemTest.cpp
)

target_sources(WorkerGroupTest PRIVATE Worker/Queue/DrainSock.hpp)
