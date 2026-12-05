/**
 * @file BatchTest.cpp
 * @brief 真实 TLS 写路径的 record、逻辑完成与 opaque fallback 断言。
 */
#include "Batch.hpp"

TEST(TlsWriteBatchingTest, Single64KiBAttempt)
{
    const auto Payload = MakePayload(std::byte{0x5a});
    auto Result = RunScenario([&Payload](TlsSession& Session, WriteMetrics& Metrics) -> Net::awaitable<void>
                              { co_await RunSingle64KiBAttempt(Session, Payload, Metrics); });
    auto& Metrics = Result.Metrics;
    CheckScenarioCompletion(Result);
    EXPECT_TRUE(Metrics.PeerPlaintextOk);
    EXPECT_EQ(Metrics.UpperCalls, 1U);
    EXPECT_GT(Metrics.UpperBytes, 0U);
    EXPECT_LE(Metrics.UpperBytes, PayloadBytes);
    CheckRecordStructure(Metrics);
    CheckRecordPlaintextClosure(Metrics);
    PrintMetrics("Single64KiBAttempt", Metrics);
}

TEST(TlsWriteBatchingTest, Logical64KiB)
{
    const auto Payload = MakePayload(std::byte{0xa5});
    auto Result = RunScenario(
        [&Payload](TlsSession& Session, WriteMetrics& Metrics) -> Net::awaitable<void>
        {
            co_await WriteRemaining(Session, Payload, Metrics);
            co_await ReadPeer(Session, Payload, Metrics);
            FillMetrics(Session, Metrics);
        });
    auto& Metrics = Result.Metrics;
    CheckScenarioCompletion(Result);
    EXPECT_TRUE(Metrics.PeerPlaintextOk);
    EXPECT_EQ(Metrics.UpperBytes, PayloadBytes);
    CheckRecordStructure(Metrics);
    CheckRecordPlaintextClosure(Metrics);
    PrintMetrics("Logical64KiB", Metrics);
}

TEST(TlsWriteBatchingTest, RecordBoundary)
{
    const auto Payload = MakePayload(std::byte{0x3c});
    auto Result = RunScenario(
        [&Payload](TlsSession& Session, WriteMetrics& Metrics) -> Net::awaitable<void>
        {
            co_await WriteRemaining(Session, Payload, Metrics);
            co_await ReadPeer(Session, Payload, Metrics);
            FillMetrics(Session, Metrics);
        });
    auto& Metrics = Result.Metrics;
    CheckScenarioCompletion(Result);
    EXPECT_TRUE(Metrics.PeerPlaintextOk);
    EXPECT_EQ(Metrics.UpperBytes, PayloadBytes);
    CheckRecordStructure(Metrics);
    CheckRecordPlaintextClosure(Metrics);
    PrintMetrics("RecordBoundary", Metrics);
}

TEST(TlsWriteBatchingTest, PartialWrite)
{
    const auto Payload = MakePayload(std::byte{0x77});
    auto Result = RunScenario(
        [&Payload](TlsSession& Session, WriteMetrics& Metrics) -> Net::awaitable<void>
        {
            // SetPartialLimit 在 wrapper 层注入短写，不代表 Reliable 的自然短写。
            Metrics.PartialInjected = true;
            Session.Recording().SetPartialLimit(PartialWriteLimit);
            co_await WriteRemaining(Session, Payload, Metrics);
            co_await ReadPeer(Session, Payload, Metrics);
            FillMetrics(Session, Metrics);
        });
    auto& Metrics = Result.Metrics;
    CheckScenarioCompletion(Result);
    EXPECT_TRUE(Metrics.PeerPlaintextOk);
    EXPECT_TRUE(Metrics.PartialInjected);
    EXPECT_EQ(Metrics.UpperBytes, PayloadBytes);
    EXPECT_GT(Metrics.LowerPartials, 0U);
    EXPECT_EQ(Metrics.LowerCompletedBytes, Metrics.LowerCiphertextBytes);
    CheckRecordStructure(Metrics);
    CheckRecordPlaintextClosure(Metrics);
    PrintMetrics("PartialWrite", Metrics);
}
