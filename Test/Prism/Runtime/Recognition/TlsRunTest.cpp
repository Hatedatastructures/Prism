/**
 * @file TlsRunTest.cpp
 * @brief 生产 Probe 的错误进度保留契约。
 */

#include "TlsHelp.hpp"

#include <boost/asio/steady_timer.hpp>

#include <expected>
#include <optional>

/** @brief 只有载体取消或测试兜底才会完成读取的可控入站载体。 */
class DeadlineIo final : public Prism::IoCarrier
{
public:
    explicit DeadlineIo(Net::any_io_executor Executor)
        : Prism::IoCarrier(Executor), Executor_(std::move(Executor))
    {
    }

    [[nodiscard]] auto Executor() const
        -> ExecutorType override
    {
        return Executor_;
    }

    auto StartRead(std::span<std::byte> Buffer, Completion Handler)
        -> void override
    {
        const bool HasPrefix = PrefixPending_ && !Buffer.empty();
        if (HasPrefix)
        {
            PrefixPending_ = false;
            Buffer[0] = std::byte{0x16};
            PostResult(Executor_, std::move(Handler), {1U, {}});
            return;
        }
        Pending_.emplace(std::move(Handler));
    }

    auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
        -> void override
    {
        PostResult(Executor_, std::move(Handler), {Buffer.size(), {}});
    }

    auto StartWriteShutdown(Completion Handler)
        -> void override
    {
        PostResult(Executor_, std::move(Handler), {});
    }

    [[nodiscard]] auto OnCancel()
        -> ControlResult override
    {
        ++Cancels_;
        if (FailCancel_)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        CompleteRead();
        return {};
    }

    [[nodiscard]] auto OnClose()
        -> ControlResult override
    {
        ++Closes_;
        Closed_ = true;
        CompleteRead();
        return {};
    }

    [[nodiscard]] auto IsOpen() const
        -> bool override
    {
        return !Closed_;
    }

    auto ForceRead()
        -> void
    {
        Forced_ = true;
        CompleteRead();
    }

    [[nodiscard]] auto Forced() const noexcept
        -> bool
    {
        return Forced_;
    }

    [[nodiscard]] auto Cancels() const noexcept
        -> std::size_t
    {
        return Cancels_;
    }

    [[nodiscard]] auto Closes() const noexcept
        -> std::size_t
    {
        return Closes_;
    }

    /** @brief 注入取消回调失败，保留读取直到实际关闭。 */
    auto FailOnCancel() noexcept
        -> void
    {
        FailCancel_ = true;
    }

    /** @brief 在挂起读取前先交付一个不完整的 TLS 标记。 */
    auto SendPrefix() noexcept
        -> void
    {
        PrefixPending_ = true;
    }

private:
    auto CompleteRead()
        -> void
    {
        if (!Pending_)
        {
            return;
        }
        auto Handler = std::move(*Pending_);
        Pending_.reset();
        PostResult(Executor_, std::move(Handler), {0, {Prism::Fault::Code::Canceled}});
    }

    Net::any_io_executor Executor_;
    std::optional<Completion> Pending_;
    std::size_t Cancels_{0};
    std::size_t Closes_{0};
    bool Closed_{false};
    bool Forced_{false};
    /** @brief 为取消回调注入失败且不结束读取。 */
    bool FailCancel_{false};
    /** @brief 下一次非空读取先交付一个 TLS 标记。 */
    bool PrefixPending_{false};
};

/** @brief 记录入站探测和后续前缀读取的测试结果。 */
struct RawIngressProbeScenarioState final
{
    explicit RawIngressProbeScenarioState(std::shared_ptr<ScriptedTransport> Value)
        : Transport(std::move(Value))
    {
    }

    std::shared_ptr<ScriptedTransport> Transport;
    rec::RawIngressProbeResult Result;
    Prism::IoResult PrefixResult;
    Prism::IoResult FollowingResult;
    std::array<std::byte, 1> Prefix{};
    std::array<std::byte, 1> Following{};
    std::size_t ReadCallsAfterProbe{0};
};

auto RunRawIngressProbeScenario(const std::shared_ptr<RawIngressProbeScenarioState>& State)
    -> Net::awaitable<void>
{
    State->Result = co_await rec::RawProbe::Run(
        rec::RawIngressProbeRequest{std::static_pointer_cast<Prism::IoCarrier>(State->Transport),
                                    std::chrono::milliseconds::zero(), MakeTlsReassemblyBytePool()});
    State->ReadCallsAfterProbe = State->Transport->ReadRequests().size();
    if (State->Result.Transport)
    {
        State->PrefixResult = co_await State->Result.Transport->ReadSome(State->Prefix);
        State->FollowingResult = co_await State->Result.Transport->ReadSome(State->Following);
        (void)State->Result.Transport->Close();
    }
}

TEST(TlsReassemblyTest, RawIngressProbePreservesTlsMarkerReturnedWithReadError)
{
    Net::io_context Io;
    auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
    const std::vector<std::uint8_t> Wire{0x16U};
    const auto Reset = std::make_error_code(std::errc::connection_reset);
    Transport->Push(AsBytes(Wire), Reset);
    const auto State = std::make_shared<RawIngressProbeScenarioState>(Transport);

    RunCoro(Io, [State] { return RunRawIngressProbeScenario(State); });

    EXPECT_EQ(State->Result.Kind, rec::RawIngressKind::Rejected);
    EXPECT_EQ(State->Result.Code, Prism::Fault::Code::ConnectionReset);
    EXPECT_EQ(State->Result.NativeError, Reset);
    ASSERT_NE(State->Result.Transport, nullptr);
    EXPECT_EQ(State->PrefixResult.Bytes, 1U);
    EXPECT_EQ(State->Prefix[0], static_cast<std::byte>(0x16U));
    EXPECT_EQ(State->PrefixResult.Failure.Code, Prism::Fault::Code::ConnectionReset);
    EXPECT_EQ(State->PrefixResult.Failure.Native, Reset);
    EXPECT_EQ(State->FollowingResult.Bytes, 0U);
    EXPECT_EQ(State->FollowingResult.Failure.Code, Prism::Fault::Code::ConnectionReset);
    EXPECT_EQ(State->FollowingResult.Failure.Native, Reset);
    EXPECT_EQ(State->Transport->ReadRequests().size(), State->ReadCallsAfterProbe);
}

TEST(TlsReassemblyTest, RawIngressReplayExhaustionPreservesFirstFailureAndOwner)
{
    for (const bool ResetFirst : {false, true})
    {
        SCOPED_TRACE(ResetFirst);
        Net::io_context Io;
        auto Pool = std::make_shared<Prism::Memory::BytePool>(
            Prism::Memory::BytePoolOptions{64U * 1024U, 1U});
        {
            auto Held = Pool->TryAcquire(1U);
            ASSERT_TRUE(Held);
            auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
            const auto Reset = std::make_error_code(std::errc::connection_reset);
            const std::vector<std::uint8_t> Wire{0x47U};
            std::error_code ReadError;
            auto ExpectedCode = Prism::Fault::Code::ResourceUnavailable;
            if (ResetFirst)
            {
                ReadError = Reset;
                ExpectedCode = Prism::Fault::Code::ConnectionReset;
            }
            Transport->Push(AsBytes(Wire), ReadError);
            rec::RawIngressProbeResult Result;
            RunCoro(Io, [&]() -> Net::awaitable<void>
                    {
                        Result = co_await rec::RawProbe::Run(
                            {Transport, std::chrono::milliseconds::zero(), Pool});
                    });

            EXPECT_EQ(Result.Kind, rec::RawIngressKind::Rejected);
            EXPECT_EQ(Result.Code, ExpectedCode);
            EXPECT_EQ(Result.NativeError, ReadError);
            EXPECT_EQ(Result.Transport, Transport);
            Io.restart();
            RunCoro(Io, [&]() -> Net::awaitable<void>
                    {
                        const auto Closed = Transport->Close();
                        const auto Drained = co_await Transport->Activity()->Drain();
                        EXPECT_TRUE(Closed);
                        EXPECT_TRUE(Drained);
                    });
            EXPECT_EQ(Transport->Closes(), 1U);
        }
        EXPECT_EQ(Pool->UsedBytes(), 0U);
    }
}

TEST(TlsReassemblyTest, RawIngressDeadlineCancelsCarrierBeforeJoiningRead)
{
    Net::io_context Io;
    auto Transport = std::make_shared<DeadlineIo>(Io.get_executor());
    auto Pool = MakeTlsReassemblyBytePool();
    Net::steady_timer Watchdog(Io);
    Watchdog.expires_after(std::chrono::milliseconds(300));
    Watchdog.async_wait([Transport](const boost::system::error_code& Error)
                        {
                            if (!Error)
                            {
                                Transport->ForceRead();
                            }
                        });
    rec::RawIngressProbeResult Result;
    RunCoro(Io, [&]() -> Net::awaitable<void>
            {
                Result = co_await rec::RawProbe::Run({Transport, std::chrono::milliseconds(10), Pool});
                (void)Watchdog.cancel();
            });

    EXPECT_EQ(Transport->Closes(), 1U);

    Prism::SharedIoCarrier Owner = Result.Transport;
    if (!Owner)
    {
        Owner = Transport;
    }
    Io.restart();
    const auto Closed = Owner->Close();
    auto Drained = Prism::IoCarrier::ControlResult{};
    RunCoro(Io, [&]() -> Net::awaitable<void> { Drained = co_await Owner->Activity()->Drain(); });

    EXPECT_FALSE(Transport->Forced());
    EXPECT_EQ(Transport->Cancels(), 1U);
    EXPECT_EQ(Result.Kind, rec::RawIngressKind::Rejected);
    EXPECT_EQ(Result.Code, Prism::Fault::Code::Timeout);
    EXPECT_TRUE(Closed);
    EXPECT_TRUE(Drained);
    EXPECT_EQ(Pool->UsedBytes(), 0U);
}

TEST(TlsReassemblyTest, RawIngressDeadlineClosesAfterCancelHandlerFailure)
{
    Net::io_context Io;
    auto Transport = std::make_shared<DeadlineIo>(Io.get_executor());
    Transport->FailOnCancel();
    auto Pool = MakeTlsReassemblyBytePool();
    Net::steady_timer Watchdog(Io);
    Watchdog.expires_after(std::chrono::milliseconds(300));
    Watchdog.async_wait([Transport](const boost::system::error_code& Error)
                        {
                            if (!Error)
                            {
                                Transport->ForceRead();
                            }
                        });
    rec::RawIngressProbeResult Result;
    RunCoro(Io, [&]() -> Net::awaitable<void>
            {
                Result = co_await rec::RawProbe::Run({Transport, std::chrono::milliseconds(10), Pool});
                (void)Watchdog.cancel();
            });

    EXPECT_EQ(Transport->Closes(), 1U);

    Prism::SharedIoCarrier Owner = Result.Transport;
    if (!Owner)
    {
        Owner = Transport;
    }
    Io.restart();
    const auto Closed = Owner->Close();
    auto Drained = Prism::IoCarrier::ControlResult{};
    RunCoro(Io, [&]() -> Net::awaitable<void> { Drained = co_await Owner->Activity()->Drain(); });

    EXPECT_FALSE(Transport->Forced());
    EXPECT_EQ(Transport->Cancels(), 1U);
    EXPECT_EQ(Result.Kind, rec::RawIngressKind::Rejected);
    EXPECT_EQ(Result.Code, Prism::Fault::Code::Timeout);
    EXPECT_TRUE(Closed);
    EXPECT_TRUE(Drained);
    EXPECT_EQ(Pool->UsedBytes(), 0U);
}

TEST(TlsReassemblyTest, RawIngressDeadlinePreservesPrefixAfterCancelFailure)
{
    Net::io_context Io;
    auto Transport = std::make_shared<DeadlineIo>(Io.get_executor());
    Transport->FailOnCancel();
    Transport->SendPrefix();
    auto Pool = MakeTlsReassemblyBytePool();
    Net::steady_timer Watchdog(Io);
    Watchdog.expires_after(std::chrono::milliseconds(300));
    Watchdog.async_wait([Transport](const boost::system::error_code& Error)
                        {
                            if (!Error)
                            {
                                Transport->ForceRead();
                            }
                        });
    rec::RawIngressProbeResult Result;
    std::array<std::byte, 2> Prefix{};
    Prism::IoResult Read{};
    RunCoro(Io, [&]() -> Net::awaitable<void>
            {
                Result = co_await rec::RawProbe::Run({Transport, std::chrono::milliseconds(10), Pool});
                if (Result.Transport)
                {
                    Read = co_await Result.Transport->ReadSome(Prefix);
                }
                (void)Watchdog.cancel();
            });

    EXPECT_FALSE(Transport->Forced());
    EXPECT_EQ(Transport->Closes(), 1U);
    EXPECT_EQ(Result.Kind, rec::RawIngressKind::Rejected);
    EXPECT_EQ(Result.Code, Prism::Fault::Code::Timeout);
    EXPECT_NE(Result.Transport, nullptr);
    EXPECT_EQ(Read.Bytes, 1U);
    EXPECT_EQ(Prefix[0], std::byte{0x16});

    Prism::SharedIoCarrier Owner = Result.Transport;
    if (!Owner)
    {
        Owner = Transport;
    }
    Io.restart();
    const auto Closed = Owner->Close();
    auto Drained = Prism::IoCarrier::ControlResult{};
    RunCoro(Io, [&]() -> Net::awaitable<void> { Drained = co_await Owner->Activity()->Drain(); });
    EXPECT_TRUE(Closed);
    EXPECT_TRUE(Drained);
    EXPECT_EQ(Pool->UsedBytes(), 0U);
}
