/**
 * @file ReadLoop.cpp
 * @brief HTTP/3 StreamProvider 读取终态到 Data/Fin 与 Error 的确定性映射。
 */

#include <Prism/Protocols/Http3/NativeCli.hpp>
#include <Prism/Protocols/Http3/NativeSrv.hpp>
#include <Prism/Protocols/Http3/Detail/NativeCli.hpp>
#include <Prism/Protocols/Http3/Detail/NativeSrv.hpp>
#include <TestSupport/Prism/Quic/StreamAct.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <stdexcept>
#include <utility>
#include <vector>

#include "ReadAccess.hpp"

namespace
{
    namespace Net = boost::asio;
    using Prism::Http3::Detail::Http3ReadLoopTestAccess;
    using Prism::Http3::Detail::ReadLoopEventKind;
    using Prism::Http3::Detail::ReadLoopObservation;

    /** @brief 配置读取循环测试提供者的数据和终态。 */
    struct ReadLoopProviderOptions final
    {
        std::vector<std::byte> Data;
        std::error_code Error;
        std::optional<std::size_t> Count;
        std::int64_t StreamId{3};
        bool TerminalWithoutRetirement{false};
    };

    /** @brief 提供预设读取结果的 QUIC 流测试提供者。 */
    class ReadLoopProvider final : public Prism::Quic::StreamProvider
    {
    public:
        ReadLoopProvider(Net::any_io_executor Executor, ReadLoopProviderOptions Options)
            : Executor_(std::move(Executor)), Data_(std::move(Options.Data)),
              Error_(std::move(Options.Error)), Count_(Options.Count), StreamId_(Options.StreamId),
              Activity_(std::make_shared<Prism::Testing::Quic::StreamAct>(Executor_)),
              Closed_(Options.TerminalWithoutRetirement)
        {
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::CarrAct> override
        {
            return Activity_;
        }

        [[nodiscard]] auto Read(std::span<std::byte> Buffer, std::error_code &ErrorCode)
            -> Net::awaitable<std::size_t> override
        {
            const auto Operation = Activity_->BeginOperation();
            ++ReadCalls_;
            if (!Operation || Closed_)
            {
                ErrorCode = std::make_error_code(std::errc::operation_canceled);
                co_return 0U;
            }
            std::size_t Count{0U};
            if (Count_)
            {
                Count = (std::min)(Buffer.size(), *Count_);
            }
            else
            {
                Count = (std::min)(Buffer.size(), Data_.size());
            }
            std::copy_n(Data_.begin(), Count, Buffer.begin());
            ErrorCode = Error_;
            co_return Count;
        }

        [[nodiscard]] auto Write(std::span<const std::byte>, std::error_code &ErrorCode)
            -> Net::awaitable<std::size_t> override
        {
            ErrorCode.clear();
            if (Closed_)
            {
                ErrorCode = std::make_error_code(std::errc::broken_pipe);
            }
            co_return 0U;
        }

        [[nodiscard]] auto Close()
            -> Prism::Quic::StreamProvider::ControlResult override
        {
            ++CloseCalls_;
            if (CloseObserver_) CloseObserver_(CloseCalls_);
            Closed_ = true;
            Activity_->CompleteClose();
            return {};
        }

        [[nodiscard]] auto ShutdownWrite()
            -> Net::awaitable<Prism::Quic::StreamProvider::ShutdownResult> override
        {
            co_return Prism::Quic::StreamProvider::ShutdownResult{};
        }

        [[nodiscard]] auto WaitForWriteAcknowledgement()
            -> Net::awaitable<Prism::Quic::StreamProvider::ShutdownResult> override
        {
            co_return Prism::Quic::StreamProvider::ShutdownResult{};
        }

        [[nodiscard]] auto StreamId() const noexcept
            -> std::int64_t override
        {
            return StreamId_;
        }

        [[nodiscard]] auto IsClosed() const noexcept
            -> bool override
        {
            return Closed_;
        }

        [[nodiscard]] auto ReadCalls() const noexcept
            -> std::size_t
        {
            return ReadCalls_;
        }

        [[nodiscard]] auto HoldOperation()
            -> Prism::Testing::Quic::StreamAct::Operation
        {
            return Activity_->BeginOperation();
        }

        auto ObserveClose(std::function<void(std::size_t)> Observer)
            -> void
        {
            CloseObserver_ = std::move(Observer);
        }

        [[nodiscard]] auto CloseCalls() const noexcept
            -> std::size_t { return CloseCalls_; }

    private:
        Net::any_io_executor Executor_;
        std::vector<std::byte> Data_;
        std::error_code Error_;
        std::optional<std::size_t> Count_;
        std::int64_t StreamId_;
        std::shared_ptr<Prism::Testing::Quic::StreamAct> Activity_;
        std::function<void(std::size_t)> CloseObserver_;
        std::size_t ReadCalls_{0U};
        std::size_t CloseCalls_{0U};
        bool Closed_{false};
    };

    [[nodiscard]] auto AsioEof()
        -> std::error_code
    {
        return static_cast<std::error_code>(
            boost::asio::error::make_error_code(boost::asio::error::eof));
    }

    /**
     * @brief 在测试事件循环中运行协程并取出结果。
     * @tparam Value 协程结果类型。
     * @param Io 驱动协程的事件循环。
     * @param Work 按值移交的协程。
     * @return 事件循环结束后返回协程结果；异常或协程未完成时抛出异常。
     */
    template <typename Value>
    [[nodiscard]] auto RunAwaitable(Net::io_context &Io, Net::awaitable<Value> Work)
        -> Value
    {
        std::optional<Value> Result;
        std::exception_ptr Exception;
        Net::co_spawn(Io, std::move(Work), [&Result, &Exception](
            std::exception_ptr Error, Value ValueResult)
        {
            Exception = std::move(Error);
            Result.emplace(std::move(ValueResult));
        });
        Io.run();
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
        if (!Result)
        {
            throw std::runtime_error("awaitable did not complete");
        }
        return std::move(*Result);
    }

    /** @brief 保存并发排空测试的同步通道和结果。 */
    struct ConcurrentDrainScenario final
    {
        using Signal = Net::experimental::channel<void(boost::system::error_code)>;
        explicit ConcurrentDrainScenario(Net::any_io_executor Executor)
            : CloseBlocked(Executor, 1), SecondStarted(Executor, 1), Completed(Executor, 2) {}
        std::shared_ptr<Prism::Http3::Detail::SrvOwner> Owner;
        std::shared_ptr<ReadLoopProvider> Provider;
        std::optional<Prism::Testing::Quic::StreamAct::Operation> Operation;
        Signal CloseBlocked;
        Signal SecondStarted;
        Signal Completed;
        std::size_t CloseCallsWhileBlocked{0};
        std::size_t Successes{0};
        std::exception_ptr Exception;

        auto Record(std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
            -> void
        {
            if (Error) Exception = std::move(Error);
            if (Result) ++Successes;
            (void)Completed.try_send(boost::system::error_code{});
        }
    };

    [[nodiscard]] auto DrainServerWorker(std::shared_ptr<ConcurrentDrainScenario> Scenario,
        const bool Second)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        if (Second) (void)Scenario->SecondStarted.try_send(boost::system::error_code{});
        co_return co_await Scenario->Owner->Drain();
    }

    [[nodiscard]] auto RunConcurrentServerDrains(std::shared_ptr<ConcurrentDrainScenario> Scenario)
        -> Net::awaitable<bool>
    {
        const auto Executor = Scenario->Provider->Executor();
        Http3ReadLoopTestAccess::RememberServerProvider(*Scenario->Owner, Scenario->Provider);
        const auto Completion = [Scenario](std::exception_ptr Error,
            std::expected<void, Prism::Fault::Failure> Result)
        { Scenario->Record(std::move(Error), std::move(Result)); };
        Net::co_spawn(Executor, DrainServerWorker(Scenario, false), Completion);
        co_await Scenario->CloseBlocked.async_receive(Net::use_awaitable);
        Net::co_spawn(Executor, DrainServerWorker(Scenario, true), Completion);
        co_await Scenario->SecondStarted.async_receive(Net::use_awaitable);
        co_await Net::post(Executor, Net::use_awaitable);
        Scenario->CloseCallsWhileBlocked = Scenario->Provider->CloseCalls();
        Scenario->Operation.reset();
        co_await Scenario->Completed.async_receive(Net::use_awaitable);
        co_await Scenario->Completed.async_receive(Net::use_awaitable);
        co_return Scenario->Owner->IsRetired();
    }

    TEST(NativeHttp3ReadLoop, ClientAsioEofPublishesBufferedBytesWithFin)
    {
        Net::io_context Io;
        Prism::Http3::NativeClientSessionOptions Options;
        Options.Executor = Io.get_executor();
        auto Owner = std::make_shared<Prism::Http3::Detail::CliOwner>(
            std::move(Options));
        auto Provider = std::make_shared<ReadLoopProvider>(
            Io.get_executor(), ReadLoopProviderOptions{
                std::vector<std::byte>{std::byte{0x41}, std::byte{0x42}}, AsioEof(), 2U});

        const auto Result = RunAwaitable(
            Io, Http3ReadLoopTestAccess::RunClient(*Owner, Provider));

        EXPECT_EQ(Result.Kind, ReadLoopEventKind::Data);
        EXPECT_TRUE(Result.Fin);
        EXPECT_FALSE(Result.ClosedAfterRead);
        EXPECT_TRUE(Result.ClosedAtEnd);
        EXPECT_TRUE(Result.ProviderRetiredAtEnd);
        EXPECT_TRUE(Result.Failure.Succeeded());
        EXPECT_FALSE(Result.Error);
        EXPECT_EQ(Result.Data.size(), 2U);
        EXPECT_EQ(Result.Data[0], std::byte{0x41});
        EXPECT_EQ(Result.Data[1], std::byte{0x42});
        EXPECT_EQ(Provider->ReadCalls(), 1U);
    }

    TEST(NativeHttp3ReadLoop, PeerControlStreamsDoNotConsumeBidirectionalCapacity)
    {
        Net::io_context Io;
        Prism::Http3::NativeServerSessionOptions Options;
        Options.Executor = Io.get_executor();
        Options.MaxConcurrentStreams = 1U;
        bool RejectionObserved = false;
        Options.Observer = [&RejectionObserved](const Prism::Http3::NativeServerSessionEvent Event)
        {
            if (Event.Stage == Prism::Http3::NativeServerSessionStage::NewStream &&
                Event.Status == Prism::Fault::Code::ResourceUnavailable && Event.StreamId == 4)
                RejectionObserved = true;
        };
        Options.OnEvent = [](Prism::Http3::ServerEvent)
            -> Net::awaitable<Prism::Http3::SessionAction>
        {
            co_return Prism::Http3::SessionAction{Prism::Http3::StreamMode::Opaque};
        };
        auto Owner = std::make_shared<Prism::Http3::Detail::SrvOwner>(std::move(Options));
        std::vector<Prism::Quic::SharedStreamProvider> Providers;
        for (const auto Id : {3, 7, 11, 2, 6, 10, 0, 4, 14})
            Providers.push_back(std::make_shared<ReadLoopProvider>(
                Io.get_executor(), ReadLoopProviderOptions{.StreamId = Id}));
        const auto Result = RunAwaitable(Io, Http3ReadLoopTestAccess::RunServerCapacity(*Owner, Providers));
        EXPECT_TRUE(Result.FirstAccepted);
        EXPECT_TRUE(Result.SecondRejected);
        EXPECT_TRUE(Result.ExtraUnidirectionalRejected);
        EXPECT_TRUE(Result.ControlsPreserved);
        EXPECT_TRUE(RejectionObserved);
    }

    TEST(NativeHttp3ReadLoop, TerminalStreamReleasesQuotaBeforeProviderRetires)
    {
        Net::io_context Io;
        Prism::Http3::NativeServerSessionOptions Options;
        Options.Executor = Io.get_executor();
        Options.MaxConcurrentStreams = 1U;
        Options.OnEvent = [](Prism::Http3::ServerEvent)
            -> Net::awaitable<Prism::Http3::SessionAction>
        {
            co_return Prism::Http3::SessionAction{Prism::Http3::StreamMode::Opaque};
        };
        auto Owner = std::make_shared<Prism::Http3::Detail::SrvOwner>(std::move(Options));
        std::vector<Prism::Quic::SharedStreamProvider> Providers;
        Providers.push_back(std::make_shared<ReadLoopProvider>(Io.get_executor(),
            ReadLoopProviderOptions{.StreamId = 0, .TerminalWithoutRetirement = true}));
        Providers.push_back(std::make_shared<ReadLoopProvider>(Io.get_executor(),
            ReadLoopProviderOptions{.StreamId = 4}));
        const auto Result = RunAwaitable(Io,
            Http3ReadLoopTestAccess::RunServerTerminalCapacity(*Owner, Providers));
        EXPECT_TRUE(Result.FirstAccepted);
        EXPECT_TRUE(Result.TerminalProviderRetained);
    }

    TEST(NativeHttp3ReadLoop, RejectedProviderRemainsUntilItsOperationsRetire)
    {
        Net::io_context Io;
        Prism::Http3::NativeServerSessionOptions Options;
        Options.Executor = Io.get_executor();
        Options.MaxConcurrentStreams = 1U;
        auto Owner = std::make_shared<Prism::Http3::Detail::SrvOwner>(std::move(Options));
        auto Active = std::make_shared<ReadLoopProvider>(Io.get_executor(), ReadLoopProviderOptions{.StreamId = 0});
        auto Rejected = std::make_shared<ReadLoopProvider>(Io.get_executor(), ReadLoopProviderOptions{.StreamId = 4});
        std::optional<Prism::Testing::Quic::StreamAct::Operation> Operation;
        Operation.emplace(Rejected->HoldOperation());
        ASSERT_TRUE(static_cast<bool>(*Operation));
        const auto Result = RunAwaitable(Io, Http3ReadLoopTestAccess::RunServerRejection(
            *Owner, {Active, Rejected}, [&Operation] { Operation.reset(); }));
        EXPECT_TRUE(Result.Rejected);
        EXPECT_TRUE(Result.RetainedWhileActive);
        EXPECT_TRUE(Result.Drained);
        EXPECT_TRUE(Result.Released);
        EXPECT_TRUE(Result.ActivePreserved);
    }

    TEST(NativeHttp3ReadLoop, ConcurrentDrainCallsWaitForTheSameRetirement)
    {
        Net::io_context Io;
        Prism::Http3::NativeServerSessionOptions Options;
        Options.Executor = Io.get_executor();
        auto Scenario = std::make_shared<ConcurrentDrainScenario>(Io.get_executor());
        Scenario->Owner = std::make_shared<Prism::Http3::Detail::SrvOwner>(std::move(Options));
        Scenario->Provider = std::make_shared<ReadLoopProvider>(Io.get_executor(),
            ReadLoopProviderOptions{.StreamId = 0});
        Scenario->Operation.emplace(Scenario->Provider->HoldOperation());
        ASSERT_TRUE(static_cast<bool>(*Scenario->Operation));
        Scenario->Provider->ObserveClose([Weak = std::weak_ptr<ConcurrentDrainScenario>(Scenario)](std::size_t Calls)
        {
            if (Calls != 2U) return;
            if (const auto State = Weak.lock()) (void)State->CloseBlocked.try_send(boost::system::error_code{});
        });
        EXPECT_TRUE(RunAwaitable(Io, RunConcurrentServerDrains(Scenario)));
        EXPECT_EQ(Scenario->CloseCallsWhileBlocked, 2U);
        EXPECT_EQ(Scenario->Successes, 2U);
        EXPECT_FALSE(Scenario->Exception);
    }

    TEST(NativeHttp3ReadLoop, RejectedProviderRetirementHasABoundedBacklog)
    {
        Net::io_context Io;
        Prism::Http3::NativeServerSessionOptions Options;
        Options.Executor = Io.get_executor();
        Options.MaxConcurrentStreams = 1U;
        auto Owner = std::make_shared<Prism::Http3::Detail::SrvOwner>(std::move(Options));
        std::vector<Prism::Quic::SharedStreamProvider> Providers;
        Providers.push_back(std::make_shared<ReadLoopProvider>(Io.get_executor(), ReadLoopProviderOptions{.StreamId = 0}));
        Providers.push_back(std::make_shared<ReadLoopProvider>(Io.get_executor(), ReadLoopProviderOptions{.StreamId = 4}));
        for (std::size_t Index = 0; Index < Prism::Http3::HeaderLimits::MaxPendingEvents; ++Index)
            Providers.push_back(std::make_shared<ReadLoopProvider>(Io.get_executor(),
                ReadLoopProviderOptions{.StreamId = static_cast<std::int64_t>((Index + 2U) * 4U),
                    .TerminalWithoutRetirement = true}));
        const auto Result = RunAwaitable(Io,
            Http3ReadLoopTestAccess::RunServerRejectionLimit(*Owner, std::move(Providers)));
        EXPECT_TRUE(Result.Rejected);
        EXPECT_TRUE(Result.RetainedWhileActive);
        EXPECT_TRUE(Result.Drained);
        EXPECT_TRUE(Result.Released);
    }

    TEST(NativeHttp3ReadLoop, ClientZeroLengthReadPublishesEmptyFin)
    {
        Net::io_context Io;
        Prism::Http3::NativeClientSessionOptions Options;
        Options.Executor = Io.get_executor();
        auto Owner = std::make_shared<Prism::Http3::Detail::CliOwner>(
            std::move(Options));
        auto Provider = std::make_shared<ReadLoopProvider>(
            Io.get_executor(), ReadLoopProviderOptions{});

        const auto Result = RunAwaitable(
            Io, Http3ReadLoopTestAccess::RunClient(*Owner, Provider));

        EXPECT_EQ(Result.Kind, ReadLoopEventKind::Data);
        EXPECT_TRUE(Result.Fin);
        EXPECT_FALSE(Result.ClosedAfterRead);
        EXPECT_TRUE(Result.ClosedAtEnd);
        EXPECT_TRUE(Result.ProviderRetiredAtEnd);
        EXPECT_TRUE(Result.Failure.Succeeded());
        EXPECT_FALSE(Result.Error);
        EXPECT_TRUE(Result.Data.empty());
        EXPECT_EQ(Provider->ReadCalls(), 1U);
    }

    TEST(NativeHttp3ReadLoop, ClientNonEofFailureWithNoBytesPublishesTerminalError)
    {
        Net::io_context Io;
        Prism::Http3::NativeClientSessionOptions Options;
        Options.Executor = Io.get_executor();
        auto Owner = std::make_shared<Prism::Http3::Detail::CliOwner>(
            std::move(Options));
        const auto Error = std::make_error_code(std::errc::connection_reset);
        auto Provider = std::make_shared<ReadLoopProvider>(
            Io.get_executor(), ReadLoopProviderOptions{
                std::vector<std::byte>{std::byte{0x43}}, Error, 0U});

        const auto Result = RunAwaitable(
            Io, Http3ReadLoopTestAccess::RunClient(*Owner, Provider));

        EXPECT_EQ(Result.Kind, ReadLoopEventKind::Error);
        EXPECT_FALSE(Result.Fin);
        EXPECT_FALSE(Result.ClosedAfterRead);
        EXPECT_TRUE(Result.ClosedAtEnd);
        EXPECT_TRUE(Result.ProviderRetiredAtEnd);
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::ConnectionReset);
        EXPECT_EQ(Result.Error, Error);
        EXPECT_TRUE(Result.Data.empty());
    }

    TEST(NativeHttp3ReadLoop, ClientNonEofFailureRetainsReturnedBytes)
    {
        Net::io_context Io;
        Prism::Http3::NativeClientSessionOptions Options;
        Options.Executor = Io.get_executor();
        auto Owner = std::make_shared<Prism::Http3::Detail::CliOwner>(
            std::move(Options));
        const auto Error = std::make_error_code(std::errc::connection_reset);
        auto Provider = std::make_shared<ReadLoopProvider>(
            Io.get_executor(), ReadLoopProviderOptions{
                std::vector<std::byte>{std::byte{0x47}, std::byte{0x48}}, Error, 2U});

        const auto Result = RunAwaitable(
            Io, Http3ReadLoopTestAccess::RunClient(*Owner, Provider));

        EXPECT_EQ(Result.Kind, ReadLoopEventKind::Error);
        EXPECT_FALSE(Result.Fin);
        EXPECT_FALSE(Result.ClosedAfterRead);
        EXPECT_TRUE(Result.ClosedAtEnd);
        EXPECT_TRUE(Result.ProviderRetiredAtEnd);
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::ConnectionReset);
        EXPECT_EQ(Result.Error, Error);
        ASSERT_EQ(Result.Data.size(), 2U);
        EXPECT_EQ(Result.Data[0], std::byte{0x47});
        EXPECT_EQ(Result.Data[1], std::byte{0x48});
        EXPECT_EQ(Provider->ReadCalls(), 1U);
    }

    TEST(NativeHttp3ReadLoop, ServerAsioEofPublishesBufferedBytesWithFin)
    {
        Net::io_context Io;
        Prism::Http3::NativeServerSessionOptions Options;
        Options.Executor = Io.get_executor();
        auto Owner = std::make_shared<Prism::Http3::Detail::SrvOwner>(
            std::move(Options));
        auto Provider = std::make_shared<ReadLoopProvider>(
            Io.get_executor(), ReadLoopProviderOptions{
                std::vector<std::byte>{std::byte{0x44}, std::byte{0x45}}, AsioEof(), 2U});

        const auto Result = RunAwaitable(
            Io, Http3ReadLoopTestAccess::RunServer(*Owner, Provider, false));

        EXPECT_EQ(Result.Kind, ReadLoopEventKind::Data);
        EXPECT_TRUE(Result.Fin);
        EXPECT_FALSE(Result.ClosedAfterRead);
        EXPECT_TRUE(Result.ClosedAtEnd);
        EXPECT_TRUE(Result.ProviderRetiredAtEnd);
        EXPECT_TRUE(Result.Failure.Succeeded());
        EXPECT_FALSE(Result.Error);
        EXPECT_EQ(Result.Data.size(), 2U);
        EXPECT_EQ(Result.Data[0], std::byte{0x44});
        EXPECT_EQ(Result.Data[1], std::byte{0x45});
        EXPECT_EQ(Provider->ReadCalls(), 1U);
    }

    TEST(NativeHttp3ReadLoop, ServerZeroLengthReadPublishesEmptyFin)
    {
        Net::io_context Io;
        Prism::Http3::NativeServerSessionOptions Options;
        Options.Executor = Io.get_executor();
        auto Owner = std::make_shared<Prism::Http3::Detail::SrvOwner>(
            std::move(Options));
        auto Provider = std::make_shared<ReadLoopProvider>(
            Io.get_executor(), ReadLoopProviderOptions{});

        const auto Result = RunAwaitable(
            Io, Http3ReadLoopTestAccess::RunServer(*Owner, Provider, false));

        EXPECT_EQ(Result.Kind, ReadLoopEventKind::Data);
        EXPECT_TRUE(Result.Fin);
        EXPECT_FALSE(Result.ClosedAfterRead);
        EXPECT_TRUE(Result.ClosedAtEnd);
        EXPECT_TRUE(Result.ProviderRetiredAtEnd);
        EXPECT_TRUE(Result.Failure.Succeeded());
        EXPECT_FALSE(Result.Error);
        EXPECT_TRUE(Result.Data.empty());
        EXPECT_EQ(Provider->ReadCalls(), 1U);
    }

    TEST(NativeHttp3ReadLoop, ServerNonEofFailureWithNoBytesPublishesTerminalError)
    {
        Net::io_context Io;
        Prism::Http3::NativeServerSessionOptions Options;
        Options.Executor = Io.get_executor();
        auto Owner = std::make_shared<Prism::Http3::Detail::SrvOwner>(
            std::move(Options));
        const auto Error = std::make_error_code(std::errc::connection_reset);
        auto Provider = std::make_shared<ReadLoopProvider>(
            Io.get_executor(), ReadLoopProviderOptions{
                std::vector<std::byte>{std::byte{0x46}}, Error, 0U});

        const auto Result = RunAwaitable(
            Io, Http3ReadLoopTestAccess::RunServer(*Owner, Provider, false));

        EXPECT_EQ(Result.Kind, ReadLoopEventKind::Error);
        EXPECT_FALSE(Result.Fin);
        EXPECT_FALSE(Result.ClosedAfterRead);
        EXPECT_TRUE(Result.ClosedAtEnd);
        EXPECT_TRUE(Result.ProviderRetiredAtEnd);
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::ConnectionReset);
        EXPECT_EQ(Result.Error, Error);
        EXPECT_TRUE(Result.Data.empty());
    }

    TEST(NativeHttp3ReadLoop, ServerNonEofFailureRetainsReturnedBytes)
    {
        Net::io_context Io;
        Prism::Http3::NativeServerSessionOptions Options;
        Options.Executor = Io.get_executor();
        auto Owner = std::make_shared<Prism::Http3::Detail::SrvOwner>(
            std::move(Options));
        const auto Error = std::make_error_code(std::errc::connection_reset);
        auto Provider = std::make_shared<ReadLoopProvider>(
            Io.get_executor(), ReadLoopProviderOptions{
                std::vector<std::byte>{std::byte{0x49}, std::byte{0x4A}}, Error, 2U});

        const auto Result = RunAwaitable(
            Io, Http3ReadLoopTestAccess::RunServer(*Owner, Provider, false));

        EXPECT_EQ(Result.Kind, ReadLoopEventKind::Error);
        EXPECT_FALSE(Result.Fin);
        EXPECT_FALSE(Result.ClosedAfterRead);
        EXPECT_TRUE(Result.ClosedAtEnd);
        EXPECT_TRUE(Result.ProviderRetiredAtEnd);
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::ConnectionReset);
        EXPECT_EQ(Result.Error, Error);
        ASSERT_EQ(Result.Data.size(), 2U);
        EXPECT_EQ(Result.Data[0], std::byte{0x49});
        EXPECT_EQ(Result.Data[1], std::byte{0x4A});
        EXPECT_EQ(Provider->ReadCalls(), 1U);
    }
} // namespace
