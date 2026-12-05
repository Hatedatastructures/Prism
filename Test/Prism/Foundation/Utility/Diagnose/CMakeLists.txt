# 诊断基础设施测试。
AddPrismTest(Observe.cpp ObservabilityTest)
target_link_libraries(ObservabilityTest PRIVATE PrismFoundation PrismTestSupport)

AddPrismTest(CtxState.cpp ContextStateTest)
target_link_libraries(ContextStateTest PRIVATE PrismFoundation PrismTestSupport)

AddPrismTest(Fields.cpp FieldCodecTest)
target_link_libraries(FieldCodecTest PRIVATE PrismFoundation PrismTestSupport)

AddPrismTest(CtxDecode.cpp ContextDecoderTest)
target_link_libraries(ContextDecoderTest PRIVATE PrismFoundation PrismTestSupport)

AddPrismTest(CtxLife.cpp ContextLifetimeTest)
target_link_libraries(ContextLifetimeTest PRIVATE PrismFoundation PrismTestSupport)

AddPrismTest(SessAudit.cpp SessionAuditTest)
target_link_libraries(SessionAuditTest PRIVATE
        PrismFoundation PrismTransport PrismRuntime PrismLifecycle PrismTestSupport)

AddPrismTest(FacadeTest.cpp DiagnoseFacadeTest)
target_link_libraries(DiagnoseFacadeTest PRIVATE
        PrismFoundation PrismTestSupport)

AddPrismTest(Init.cpp AsyncBackendInitTest)
target_link_libraries(AsyncBackendInitTest PRIVATE
        PrismFoundation PrismTestSupport)

AddPrismTest(Queue.cpp AsyncBackendQueueTest)
target_sources(AsyncBackendQueueTest PRIVATE SnapPool.cpp)
target_link_libraries(AsyncBackendQueueTest PRIVATE
        PrismFoundation PrismTestSupport)

AddPrismTest(BackFail.cpp AsyncBackendFallbackTest)
target_link_libraries(AsyncBackendFallbackTest PRIVATE
        PrismFoundation PrismTestSupport)

AddPrismTest(BackRotate.cpp AsyncBackendRotationTest)
target_link_libraries(AsyncBackendRotationTest PRIVATE
        PrismFoundation PrismTestSupport)

AddPrismTest(BackStop.cpp AsyncBackendShutdownTest)
target_link_libraries(AsyncBackendShutdownTest PRIVATE
        PrismFoundation PrismTestSupport)

AddPrismTest(LoggerTest.cpp)
target_link_libraries(LoggerTest PRIVATE PrismFoundation PrismTestSupport)

# 诊断测试使用后端静态实现。
foreach(PrismDiagnoseTest IN ITEMS
        ObservabilityTest ContextStateTest FieldCodecTest ContextDecoderTest ContextLifetimeTest
        SessionAuditTest DiagnoseFacadeTest AsyncBackendInitTest AsyncBackendQueueTest
        AsyncBackendFallbackTest AsyncBackendRotationTest AsyncBackendShutdownTest LoggerTest)
    target_link_libraries(${PrismDiagnoseTest} PRIVATE PrismDiagnoseBackend)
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
