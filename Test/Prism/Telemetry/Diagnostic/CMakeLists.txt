# 诊断基础设施测试。
AddPrismTest(Queue/Observe.cpp ObservabilityTest)
target_link_libraries(ObservabilityTest PRIVATE PrismFoundation PrismTestSupport)

AddPrismTest(Facade/CtxState.cpp ContextStateTest)
target_link_libraries(ContextStateTest PRIVATE PrismFoundation PrismTestSupport)

AddPrismTest(Facade/Fields.cpp FieldCodecTest)
target_link_libraries(FieldCodecTest PRIVATE PrismFoundation PrismTestSupport)

AddPrismTest(Backend/CtxDecode.cpp ContextDecoderTest)
target_link_libraries(ContextDecoderTest PRIVATE PrismFoundation PrismTestSupport)

AddPrismTest(Backend/CtxLife.cpp ContextLifetimeTest)
target_link_libraries(ContextLifetimeTest PRIVATE PrismFoundation PrismTestSupport)

AddPrismTest(Queue/SessAudit.cpp SessionAuditTest)
target_link_libraries(SessionAuditTest PRIVATE
        PrismFoundation PrismTransport PrismRuntime PrismLifecycle PrismTestSupport)

AddPrismTest(Facade/FacadeTest.cpp DiagnoseFacadeTest)
target_link_libraries(DiagnoseFacadeTest PRIVATE
        PrismFoundation PrismTestSupport)

AddPrismTest(Facade/Init.cpp AsyncBackendInitTest)
target_link_libraries(AsyncBackendInitTest PRIVATE
        PrismFoundation PrismTestSupport)

AddPrismTest(Queue/Queue.cpp AsyncBackendQueueTest)
target_sources(AsyncBackendQueueTest PRIVATE Queue/SnapPool.cpp)
target_link_libraries(AsyncBackendQueueTest PRIVATE
        PrismFoundation PrismTestSupport)

AddPrismTest(Backend/BackFail.cpp AsyncBackendFallbackTest)
target_link_libraries(AsyncBackendFallbackTest PRIVATE
        PrismFoundation PrismTestSupport)

AddPrismTest(Backend/BackRotate.cpp AsyncBackendRotationTest)
target_link_libraries(AsyncBackendRotationTest PRIVATE
        PrismFoundation PrismTestSupport)

AddPrismTest(Backend/BackStop.cpp AsyncBackendShutdownTest)
target_link_libraries(AsyncBackendShutdownTest PRIVATE
        PrismFoundation PrismTestSupport)

AddPrismTest(Facade/LoggerTest.cpp)
target_link_libraries(LoggerTest PRIVATE PrismFoundation PrismTestSupport)

# 诊断测试使用后端静态实现。
foreach(PrismDiagnoseTest IN ITEMS
        ObservabilityTest ContextStateTest FieldCodecTest ContextDecoderTest ContextLifetimeTest
        SessionAuditTest DiagnoseFacadeTest AsyncBackendInitTest AsyncBackendQueueTest
        AsyncBackendFallbackTest AsyncBackendRotationTest AsyncBackendShutdownTest LoggerTest)
    target_link_libraries(${PrismDiagnoseTest} PRIVATE PrismDiagnostic PrismDiagnoseBackend)
endforeach()

# Diagnose 内部状态机白盒用例单独取得 Src include root。
foreach(PrismDiagnoseWhiteboxTest IN ITEMS
        FieldCodecTest
        ContextDecoderTest
        ContextLifetimeTest
        SessionAuditTest
        DiagnoseFacadeTest
        AsyncBackendInitTest
        AsyncBackendQueueTest
        AsyncBackendFallbackTest
        AsyncBackendRotationTest
        AsyncBackendShutdownTest
        LoggerTest)
    target_include_directories(${PrismDiagnoseWhiteboxTest} PRIVATE "${PROJECT_SOURCE_DIR}/Src")
endforeach()

foreach(PrismDiagnoseRuntimeConsumer IN ITEMS
        SessionAuditTest
        DiagnoseFacadeTest
        AsyncBackendInitTest
        AsyncBackendQueueTest
        AsyncBackendRotationTest
        AsyncBackendShutdownTest
        LoggerTest)
    target_link_libraries(${PrismDiagnoseRuntimeConsumer} PRIVATE PrismApplication)
endforeach()
