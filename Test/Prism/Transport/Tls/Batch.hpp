/** @file Batch.hpp @brief TLS 写入批次测试的场景和断言辅助。 */
#pragma once

#include "BatchCtx.hpp"

namespace
{
    /**
     * @brief 按记录头解析完整 TLS 记录。
     * @param Ciphertext 按顺序捕获的 TLS 密文字节。
     * @return 已解析记录及不完整末尾的字节数。
     */
    [[nodiscard]] auto ParseRecords(const std::vector<std::byte>& Ciphertext)
        -> ParsedRecords
    {
        ParsedRecords Result;
        std::size_t Offset = 0;
        while (Offset + TlsRecordHeaderBytes <= Ciphertext.size())
        {
            const auto Type = std::to_integer<std::uint8_t>(Ciphertext[Offset]);
            const auto Length =
                static_cast<std::size_t>((std::to_integer<std::uint8_t>(Ciphertext[Offset + 3]) << 8U) |
                                         std::to_integer<std::uint8_t>(Ciphertext[Offset + 4]));
            if (Offset + TlsRecordHeaderBytes + Length > Ciphertext.size())
            {
                Result.UnparsedTail = Ciphertext.size() - Offset;
                return Result;
            }
            Result.Records.push_back({Type, static_cast<std::uint16_t>(Length)});
            Offset += TlsRecordHeaderBytes + Length;
        }
        if (Offset != Ciphertext.size())
            Result.UnparsedTail = Ciphertext.size() - Offset;
        return Result;
    }

    /**
     * @brief 将载体快照和解析出的 TLS 记录追加到场景指标。
     * @param Session 提供记录装饰器的测试会话。
     * @param[in,out] Metrics 接收计数、记录信息及失败标志的指标。
     */
    auto FillMetrics(TlsSession& Session, WriteMetrics& Metrics)
        -> void
    {
        const auto Snapshot = Session.Recording().Snapshot();
        Metrics.LowerStartWrites = Snapshot.StartWrites;
        // lowerRequestBytes 是 wrapper 可见的 outer 请求，不等同于 inner Forward 字节数。
        Metrics.LowerRequestBytes = Snapshot.OuterRequestBytes;
        Metrics.OuterRequestBytes = Snapshot.OuterRequestBytes;
        Metrics.InnerRequestBytes = Snapshot.InnerRequestBytes;
        Metrics.LowerCompletedBytes = Snapshot.CompletedBytes;
        Metrics.LowerPartials = Snapshot.Partials;
        Metrics.LowerFailures = Snapshot.Failures;
        if (Metrics.LowerFailures != 0)
            Metrics.ScenarioFailed = true;
        Metrics.LowerCiphertextBytes = Snapshot.Ciphertext.size();
        const auto Parsed = ParseRecords(Snapshot.Ciphertext);
        Metrics.RecordCount = Parsed.Records.size();
        Metrics.UnparsedTail = Parsed.UnparsedTail;
        for (const auto& Record : Parsed.Records)
        {
            if (Record.Length == Tls13AesGcmRecordContentOverhead)
                ++Metrics.EmptyRecordCount;
            Metrics.RecordTypes.push_back(Record.Type);
            Metrics.RecordLengths.push_back(Record.Length);
        }
    }

    /**
     * @brief 生成固定长度的测试载荷。
     * @param Value 填入每个位置的字节值。
     * @return 由指定字节填充的载荷。
     */
    [[nodiscard]] auto MakePayload(const std::byte Value)
        -> std::vector<std::byte>
    {
        return std::vector<std::byte>(PayloadBytes, Value);
    }

    /**
     * @brief 在 I/O 结果失败时抛出包含操作名称和错误码的异常。
     * @param Result 待检查的字节数和失败原因。
     * @param What 用于异常信息的操作名称。
     */
    auto ThrowIfFailed(const Prism::IoResult& Result, const char* What)
        -> void
    {
        if (Result.Failure.Failed())
            throw std::runtime_error(std::string(What) + " failed with code " +
                                     std::to_string(static_cast<unsigned>(Result.Failure.Code)));
    }

    /**
     * @brief 从头写完载荷并累计写入次数和字节数。
     * @param Session 测试会话，借用至协程结束。
     * @param Payload 待写载荷，借用至协程结束。
     * @param[in,out] Metrics 接收写入统计，借用至协程结束。
     * @return 等待全部写入；传输失败或进度无效时抛出异常。
     */
    auto WriteRemaining(TlsSession& Session, const std::vector<std::byte>& Payload, WriteMetrics& Metrics)
        -> Net::awaitable<void>
    {
        std::size_t Offset = 0;
        while (Offset < Payload.size())
        {
            const auto Remaining = std::span<const std::byte>(Payload).subspan(Offset);
            const auto Result = co_await Session.Server().WriteRelay(Remaining);
            ThrowIfFailed(Result, "TLS WriteRelay");
            if (Result.Bytes == 0 || Result.Bytes > Remaining.size())
                throw std::runtime_error("TLS WriteRelay returned an invalid byte count");
            ++Metrics.UpperCalls;
            Metrics.UpperBytes += Result.Bytes;
            Offset += Result.Bytes;
        }
    }

    /**
     * @brief 等待对端读取并比较完整期望载荷。
     * @param Session 测试会话，借用至协程结束。
     * @param Payload 期望的明文，借用至协程结束。
     * @param[out] Metrics 接收明文比较结果，借用至协程结束。
     * @return 等待期望长度的读取和比较完成；读取失败通过协程抛出异常。
     */
    auto ReadPeer(TlsSession& Session, const std::vector<std::byte>& Payload, WriteMetrics& Metrics)
        -> Net::awaitable<void>;

    /**
     * @brief 等待对端读取并比较指定长度的明文前缀。
     * @param Session 测试会话，借用至协程结束。
     * @param Expected 期望的明文前缀，缓冲须保持有效至协程结束。
     * @param[out] Metrics 接收明文比较结果，借用至协程结束。
     * @return 等待指定长度的读取和比较完成；读取失败通过协程抛出异常。
     */
    auto ReadPeerPrefix(TlsSession& Session, std::span<const std::byte> Expected, WriteMetrics& Metrics)
        -> Net::awaitable<void>;

    /**
     * @brief 发起一次写入，读取已报告的明文前缀并收集指标。
     * @param Session 测试会话，借用至协程结束。
     * @param Payload 待写载荷，借用至协程结束。
     * @param[in,out] Metrics 接收写入和记录指标，借用至协程结束。
     * @return 等待首次写入、前缀比较及指标收集；写入失败或进度无效时抛出异常。
     */
    auto RunSingle64KiBAttempt(TlsSession& Session, const std::vector<std::byte>& Payload,
                               WriteMetrics& Metrics)
        -> Net::awaitable<void>
    {
        const auto First = co_await Session.Server().WriteRelay(std::span<const std::byte>(Payload));
        ThrowIfFailed(First, "TLS WriteRelay");
        if (First.Bytes == 0 || First.Bytes > Payload.size())
            throw std::runtime_error("TLS WriteRelay returned an invalid first byte count");
        std::cout << "[TlsWriteBatchingTest] Single64KiBAttempt first upperCalls=1 upperBytes=" << First.Bytes
                  << '\n';
        Metrics.UpperCalls = 1;
        Metrics.UpperBytes = First.Bytes;
        co_await ReadPeerPrefix(Session, std::span<const std::byte>(Payload).first(First.Bytes), Metrics);
        FillMetrics(Session, Metrics);
    }

    /**
     * @brief 读取并核对对端发送的预期前缀。
     * @param Session 等待读取期间借用的 TLS 测试会话。
     * @param Expected 作为读取长度和比较基准的借用字节。
     * @param[out] Metrics 接收明文比较结果。
     * @return 等待预定长度读取和比较结束。
     */
    auto ReadPeerPrefix(TlsSession& Session, std::span<const std::byte> Expected, WriteMetrics& Metrics)
        -> Net::awaitable<void>
    {
        // 读取预期前缀不能证明没有额外 plaintext；本测试不引入计时或 EOF 探测。
        std::vector<std::byte> Received(Expected.size());
        co_await Net::async_read(Session.Peer(), Net::buffer(Received), Net::use_awaitable);
        Metrics.PeerPlaintextOk =
            std::equal(Received.begin(), Received.end(), Expected.begin(), Expected.end());
    }

    /**
     * @brief 读取并核对对端发送的完整负载。
     * @param Session 等待读取期间借用的 TLS 测试会话。
     * @param Payload 作为读取长度和比较基准的借用负载。
     * @param[out] Metrics 接收明文比较结果。
     * @return 等待完整负载读取和比较结束。
     */
    auto ReadPeer(TlsSession& Session, const std::vector<std::byte>& Payload, WriteMetrics& Metrics)
        -> Net::awaitable<void>
    {
        co_await ReadPeerPrefix(Session, std::span<const std::byte>(Payload), Metrics);
    }

    /**
     * @brief 将布尔状态转换为稳定的输出文本。
     * @param Value 待输出的状态。
     * @return 为 true 时返回 true 文本，否则返回 false 文本。
     */
    [[nodiscard]] auto BoolText(const bool Value) noexcept
        -> const char*
    {
        if (Value)
        {
            return "true";
        }
        return "false";
    }

    /**
     * @brief 输出供人工和机器读取的 TLS 写入指标。
     * @param Name 测试场景名称。
     * @param Metrics 要输出的场景指标。
     */
    auto PrintMetrics(const char* Name, const WriteMetrics& Metrics)
        -> void
    {
        const bool PlaintextClosed = Metrics.LowerCiphertextBytes ==
            Metrics.UpperBytes + Tls13AesGcmRecordOverhead * Metrics.RecordCount;
        const char* PartialMode = "none";
        if (Metrics.PartialInjected)
        {
            PartialMode = "injected";
        }
        const char* AllowEmpty = BoolText(AllowEmptyApplicationRecords);
        const bool Failed = !Metrics.Completed || Metrics.ScenarioFailed || Metrics.TimedOut ||
            Metrics.LowerFailures != 0 || ::testing::Test::HasFailure();
        std::cout << "[TlsWriteBatchingTest] " << Name << " upperCalls=" << Metrics.UpperCalls
                  << " upperBytes=" << Metrics.UpperBytes << " lowerStartWrites=" << Metrics.LowerStartWrites
                  << " lowerRequestBytes=" << Metrics.LowerRequestBytes
                  << " outerRequestBytes=" << Metrics.OuterRequestBytes
                  << " innerRequestBytes=" << Metrics.InnerRequestBytes
                  << " lowerCompletedBytes=" << Metrics.LowerCompletedBytes
                  << " lowerPartials=" << Metrics.LowerPartials << " lowerFailures=" << Metrics.LowerFailures
                  << " ciphertextBytes=" << Metrics.LowerCiphertextBytes
                  << " recordCount=" << Metrics.RecordCount
                  << " emptyRecordCount=" << Metrics.EmptyRecordCount << " allowEmpty=" << AllowEmpty
                  << " recordLengths=[";
        for (std::size_t Index = 0; Index < Metrics.RecordLengths.size(); ++Index)
        {
            if (Index != 0)
                std::cout << ',';
            std::cout << Metrics.RecordLengths[Index];
        }
        std::cout << "] unparsedTail=" << Metrics.UnparsedTail
                  << " peerPlaintextOk=" << BoolText(Metrics.PeerPlaintextOk)
                  << " partialMode=" << PartialMode
                  << " recordPlaintextClosed=" << BoolText(PlaintextClosed)
                  << " completed=" << BoolText(Metrics.Completed)
                  << " scenarioFailed=" << BoolText(Metrics.ScenarioFailed)
                  << " timedOut=" << BoolText(Metrics.TimedOut) << " failure=" << static_cast<int>(Failed)
                  << " extraPlaintextCheck=not_run\n";
        std::cout << "{\"schema\":\"tls-write-batching-phase0/1\",\"test\":\"" << Name
                  << "\",\"upperCalls\":" << Metrics.UpperCalls << ",\"upperBytes\":" << Metrics.UpperBytes
                  << ",\"lowerStartWrites\":" << Metrics.LowerStartWrites
                  << ",\"lowerRequestBytes\":" << Metrics.LowerRequestBytes
                  << ",\"outerRequestBytes\":" << Metrics.OuterRequestBytes
                  << ",\"innerRequestBytes\":" << Metrics.InnerRequestBytes
                  << ",\"lowerCompletedBytes\":" << Metrics.LowerCompletedBytes
                  << ",\"partial\":" << Metrics.LowerPartials << ",\"partialMode\":\"" << PartialMode
                  << "\",\"recordCount\":" << Metrics.RecordCount
                  << ",\"emptyRecordCount\":" << Metrics.EmptyRecordCount << ",\"allowEmpty\":" << AllowEmpty
                  << ",\"recordLengths\":[";
        for (std::size_t Index = 0; Index < Metrics.RecordLengths.size(); ++Index)
        {
            if (Index != 0)
                std::cout << ',';
            std::cout << Metrics.RecordLengths[Index];
        }
        std::cout << "],\"ciphertextBytes\":" << Metrics.LowerCiphertextBytes
                  << ",\"unparsedTail\":" << Metrics.UnparsedTail
                  << ",\"peerPlaintextOk\":" << BoolText(Metrics.PeerPlaintextOk)
                  << ",\"recordPlaintextClosed\":" << BoolText(PlaintextClosed)
                  << ",\"completed\":" << BoolText(Metrics.Completed)
                  << ",\"scenarioFailed\":" << BoolText(Metrics.ScenarioFailed)
                  << ",\"timedOut\":" << BoolText(Metrics.TimedOut)
                  << ",\"failure\":" << static_cast<int>(Failed) << ",\"lowerFailures\":" << Metrics.LowerFailures
                  << ",\"extraPlaintextCheck\":\"not_run\"}\n";
    }

    /**
     * @brief 断言捕获记录的类型、长度和明文字节总量。
     * @param Metrics 待检查的记录和写入指标。
     */
    auto CheckRecordStructure(const WriteMetrics& Metrics)
        -> void
    {
        EXPECT_GT(Metrics.RecordCount, 0U);
        EXPECT_EQ(Metrics.UnparsedTail, 0U);
        for (const auto Type : Metrics.RecordTypes)
            EXPECT_EQ(Type, ApplicationDataRecord);
        std::size_t EmptyRecords = 0;
        std::size_t RecordContentBytes = 0;
        std::size_t RecordBytes = 0;
        for (const auto Length : Metrics.RecordLengths)
        {
            EXPECT_GE(Length, Tls13AesGcmRecordContentOverhead);
            EXPECT_LE(Length, Tls13AesGcmRecordLength);
            if (Length == Tls13AesGcmRecordContentOverhead)
                ++EmptyRecords;
            if (Length >= Tls13AesGcmRecordContentOverhead)
                RecordContentBytes += Length - Tls13AesGcmRecordContentOverhead;
            RecordBytes += TlsRecordHeaderBytes + Length;
        }
        EXPECT_EQ(EmptyRecords, Metrics.EmptyRecordCount);
        if (!AllowEmptyApplicationRecords)
        {
            EXPECT_EQ(EmptyRecords, 0U);
            EXPECT_EQ(Metrics.EmptyRecordCount, 0U);
        }
        EXPECT_EQ(RecordContentBytes, Metrics.UpperBytes);
        EXPECT_EQ(RecordBytes, Metrics.LowerCiphertextBytes);
    }

    /**
     * @brief 断言密文字节数等于明文和记录开销之和。
     * @param Metrics 待检查的密文、明文和记录指标。
     */
    auto CheckRecordPlaintextClosure(const WriteMetrics& Metrics)
        -> void
    {
        EXPECT_EQ(Metrics.LowerCiphertextBytes,
                  Metrics.UpperBytes + Tls13AesGcmRecordOverhead * Metrics.RecordCount);
    }

    /** @brief 接收会话和指标并执行 TLS 测试的协程函数。 */
    using ScenarioBody = std::function<Net::awaitable<void>(TlsSession&, WriteMetrics&)>;

    /** @brief 保存测试场景的写入指标和异常。 */
    struct ScenarioResult final
    {
        /** @brief 场景执行及收尾后的指标。 */
        WriteMetrics Metrics;
        /** @brief 场景运行捕获的异常，无异常时为空。 */
        std::exception_ptr Error;
    };

    /**
     * @brief 执行 TLS 握手、场景和关闭收尾。
     * @param Executor 会话和计时器使用的执行器。
     * @param Body 按值持有的测试协程函数。
     * @param Metrics 运行期间持有且非空的共享指标。
     * @return 等待场景和收尾结束；超时、业务或关闭异常通过协程抛出。
     */
    auto RunSession(Net::any_io_executor Executor, ScenarioBody Body, std::shared_ptr<WriteMetrics> Metrics)
        -> Net::awaitable<void>
    {
        TlsSession Session(std::move(Executor));
        Session.ArmDeadline(Metrics);
        std::exception_ptr BusinessFailure;
        std::exception_ptr CloseFailure;
        try
        {
            co_await Session.Handshake();
            co_await Body(Session, *Metrics);
        }
        catch (...)
        {
            BusinessFailure = std::current_exception();
            Metrics->ScenarioFailed = true;
        }
        try
        {
            co_await Session.Close();
        }
        catch (...)
        {
            CloseFailure = std::current_exception();
            Metrics->ScenarioFailed = true;
        }
        if (Metrics->TimedOut)
        {
            Metrics->ScenarioFailed = true;
            throw std::runtime_error("TLS write batching scenario timed out");
        }
        if (BusinessFailure)
            std::rethrow_exception(BusinessFailure);
        if (CloseFailure)
            std::rethrow_exception(CloseFailure);
    }

    /**
     * @brief 驱动测试场景并捕获完成状态和异常。
     * @param Body 按值接收的测试协程函数。
     * @return 包含最终指标和捕获异常的场景结果。
     */
    auto RunScenario(ScenarioBody Body)
        -> ScenarioResult
    {
        Net::io_context Context;
        Net::any_io_executor Executor = Net::make_strand(Context);
        auto Metrics = std::make_shared<WriteMetrics>();
        std::exception_ptr Failure;
        try
        {
            Net::co_spawn(Executor, RunSession(Executor, std::move(Body), Metrics),
                          [&Failure, Metrics](std::exception_ptr Error)
                          {
                              Metrics->Completed = true;
                              Failure = std::move(Error);
                          });
            Context.run();
        }
        catch (...)
        {
            Failure = std::current_exception();
        }
        if (!Metrics->Completed)
        {
            Metrics->ScenarioFailed = true;
            if (!Failure && !Metrics->TimedOut)
                Failure = std::make_exception_ptr(std::runtime_error("scenario did not complete"));
        }
        if (Failure || Metrics->TimedOut)
            Metrics->ScenarioFailed = true;
        return {std::move(*Metrics), std::move(Failure)};
    }

    /**
     * @brief 断言场景已完成且没有异常、超时或失败标志。
     * @param Result 待检查的场景结果。
     */
    auto CheckScenarioCompletion(const ScenarioResult& Result)
        -> void
    {
        EXPECT_TRUE(Result.Metrics.Completed);
        EXPECT_FALSE(static_cast<bool>(Result.Error));
        EXPECT_FALSE(Result.Metrics.TimedOut);
        EXPECT_FALSE(Result.Metrics.ScenarioFailed);
    }
} // namespace
