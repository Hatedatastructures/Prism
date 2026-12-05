# Runtime 子模块测试
AddPrismTest(Listener/AdmitTest.cpp ListenerAdmissionTest)
AddPrismTest(Listener/StopTest.cpp ListenerShutdownTest)
AddPrismTest(Listener/LifeTest.cpp ListenerLifecycleTest)
AddPrismTest(Listener/LimitTest.cpp ListenerCapacityTest)
AddPrismTest(Listener/SharedTest.cpp ListenerSharedResourcesTest)
AddPrismTest(Listener/RetryTest.cpp ListenerAcceptRecoveryTest)
AddPrismTest(Listener/MuxEndTest.cpp ListenerMuxShutdownTest)
target_link_libraries(ListenerAdmissionTest PRIVATE PrismFoundation PrismTransport PrismNet PrismRuntime PrismTestSupport)
target_sources(ListenerAdmissionTest PRIVATE Listener/ListenHelp.hpp Session/AdmitHelp.hpp)
target_link_libraries(ListenerShutdownTest PRIVATE
    PrismFoundation PrismProtocolMux PrismTransport PrismNet PrismRuntime PrismTestSupport)
target_sources(ListenerShutdownTest PRIVATE Listener/ListenHelp.hpp)
target_link_libraries(ListenerLifecycleTest PRIVATE PrismFoundation PrismTransport PrismNet PrismRuntime PrismTestSupport)
target_sources(ListenerLifecycleTest PRIVATE Listener/ListenHelp.hpp)
target_link_libraries(ListenerCapacityTest PRIVATE PrismFoundation PrismTransport PrismNet PrismRuntime PrismTestSupport)
target_sources(ListenerCapacityTest PRIVATE Listener/ListenHelp.hpp)
target_link_libraries(ListenerSharedResourcesTest PRIVATE PrismFoundation PrismTransport PrismNet PrismRuntime PrismTestSupport)
target_sources(ListenerSharedResourcesTest PRIVATE Listener/ListenHelp.hpp)
target_link_libraries(ListenerAcceptRecoveryTest PRIVATE PrismFoundation PrismRuntime PrismTestSupport)
target_include_directories(ListenerAcceptRecoveryTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)
target_link_libraries(ListenerMuxShutdownTest PRIVATE
    PrismFoundation PrismIngressContract PrismIoContracts PrismNet PrismRuntime PrismTestSupport
    PrismTransport)
target_sources(ListenerMuxShutdownTest PRIVATE Listener/ListenHelp.hpp)

AddPrismTest(Session/OrchTest.cpp SessionOrchestrationTest)
target_link_libraries(SessionOrchestrationTest PRIVATE
    PrismAccount PrismFoundation PrismLifecycle PrismProtocolMux PrismTransport PrismRuntime PrismTestSupport)
AddPrismTest(Session/RegTest.cpp SessionRegistryTest)
target_sources(SessionRegistryTest PRIVATE Session/RegOutTest.cpp Session/RegHelp.hpp)
target_link_libraries(SessionRegistryTest PRIVATE PrismRuntime PrismTestSupport)
AddPrismTest(Session/RegPubTest.cpp RegistryPublicationTest)
target_link_libraries(RegistryPublicationTest PRIVATE PrismRuntime)

AddPrismTest(Session/RegEndTest.cpp RegistryLifecycleTest)
target_sources(RegistryLifecycleTest PRIVATE Session/RegHelp.hpp)
target_link_libraries(RegistryLifecycleTest PRIVATE
    PrismAccount PrismFoundation PrismIngressContract PrismRuntime PrismTestSupport)
AddPrismTest(Session/SvcTest.cpp SessionServicesTest)
AddPrismTest(Session/CtrlTest.cpp SessionControlTest)
AddPrismTest(Session/PostTest.cpp SessionDeliveryTest)
target_link_libraries(SessionServicesTest PRIVATE
    PrismAccount PrismFoundation PrismIngressContract PrismNet PrismProtocolsCommon PrismRuntime
    PrismProtocolMux PrismTestSupport PrismTransport)
target_sources(SessionServicesTest PRIVATE Session/LifeHelp.hpp)
target_link_libraries(SessionControlTest PRIVATE
    PrismAccount PrismFoundation PrismIngressContract PrismNet PrismProtocolMux PrismRuntime PrismTestSupport
    PrismTransport)
target_sources(SessionControlTest PRIVATE Session/LifeHelp.hpp)
target_link_libraries(SessionDeliveryTest PRIVATE
    PrismAccount PrismFoundation PrismIngressContract PrismNet PrismProtocolMux PrismRuntime PrismTestSupport
    PrismTransport)
target_sources(SessionDeliveryTest PRIVATE Session/LifeHelp.hpp Session/DepsTest.cpp)
target_sources(SessionControlTest PRIVATE Session/ModApiTest.cpp)

AddPrismTest(Traffic/Identity.cpp TrafficIdentityTest)
target_link_libraries(TrafficIdentityTest PRIVATE PrismNet PrismTransport PrismTestSupport)
AddPrismTest(Traffic/Counter.cpp TrafficCounterTest)
target_sources(TrafficCounterTest PRIVATE Traffic/History.cpp)
target_link_libraries(TrafficCounterTest PRIVATE
    PrismAccount PrismFoundation PrismProtocolMux PrismTransport PrismRuntime PrismTestSupport)
AddPrismTest(Runtime/SnapTest.cpp RuntimeSnapshotTest)
target_link_libraries(RuntimeSnapshotTest PRIVATE PrismRuntime PrismTestSupport)

AddPrismTest(Dns/DialTest.cpp DnsSessionDialTest)
target_link_libraries(DnsSessionDialTest PRIVATE
    PrismFoundation PrismIngressContract PrismNet PrismNetworkModel
    PrismRuntime PrismTestSupport PrismTransport)

AddPrismTest(Mailbox/QueueTest.cpp MailboxTest)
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
AddPrismTest(Listener/DrainTest.cpp ListenerDrainTest)
target_link_libraries(ListenerDrainTest PRIVATE
    PrismFoundation PrismIngressContract PrismProtocolMux PrismProtocolsCommon PrismRuntime PrismTestSupport
    PrismTransport)
AddPrismTest(Session/RejEndTest.cpp RejectedDatagramDrainTest)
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
AddPrismTest(Worker/GroupTest.cpp WorkerGroupTest)
target_sources(WorkerGroupTest PRIVATE Worker/TimeTest.cpp)
target_link_libraries(WorkerGroupTest PRIVATE PrismFoundation PrismRuntime)
target_include_directories(WorkerGroupTest PRIVATE ${PROJECT_SOURCE_DIR}/Src)

# 同一 owner 的正式职责头与行为场景，复用既有 target。
target_sources(RegistryLifecycleTest PRIVATE
    Session/GenAccTest.cpp
)

# 同一 owner 的正式职责头与行为场景，复用既有 target。
target_sources(ListenerAdmissionTest PRIVATE
    Listener/WorkerTest.cpp
    Listener/CopyTest.cpp
    Listener/GenBpTest.cpp
)

# 同一实际owner的源文件，复用现有target。
target_sources(SessionServicesTest PRIVATE
    Session/SvcErrTest.cpp
)

# 同一实际owner的源文件，复用现有target。
target_sources(MailboxTest PRIVATE
    Worker/WorkHelp.hpp
    Mailbox/WaitTest.cpp
)

# 同一实际owner的源文件，复用现有target。
target_sources(WorkerGroupTest PRIVATE
    Worker/WorkHelp.hpp
    Worker/MemTest.cpp
)

target_sources(WorkerGroupTest PRIVATE Worker/DrainSock.hpp)
