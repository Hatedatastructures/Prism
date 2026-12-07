/** @file Coalesce.cpp @brief 验证并发虚拟流写者在一次有界 executor turn 内合并 Flush。 */
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Http/V2/Session.hpp>
#include <Prism/Protocols/Transport/Mux/H2Mux/State.hpp>
#include <Prism/Protocols/Transport/Mux/H2Mux/Stream.hpp>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    namespace Fault = Prism::Fault;
    namespace H2Mux = Prism::Mux::H2Mux;
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 成功完成写入的测试载体。 */
    class SuccessfulWrite final : public Prism::IoTransport
    {
    public:
        explicit SuccessfulWrite(Net::any_io_executor Executor) : Prism::IoTransport(std::move(Executor))
        {
        }

        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return Open_.load(std::memory_order_acquire);
        }

        [[nodiscard]] auto WriteCalls() const noexcept
            -> std::size_t
        {
            return WriteCalls_.load(std::memory_order_acquire);
        }

        [[nodiscard]] auto WriteBytes() const noexcept
            -> std::size_t
        {
            return WriteBytes_.load(std::memory_order_acquire);
        }

    protected:
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                {0U, Fault::Failure{Fault::Code::Canceled}});
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (!Open_.load(std::memory_order_acquire))
            {
                Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                    {0U, Fault::Failure{Fault::Code::Canceled}});
                return;
            }
            WriteCalls_.fetch_add(1U, std::memory_order_acq_rel);
            WriteBytes_.fetch_add(Buffer.size(), std::memory_order_acq_rel);
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {Buffer.size(), {}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0U, {}});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            Open_.store(false, std::memory_order_release);
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        std::atomic<bool> Open_{true};
        std::atomic<std::size_t> WriteCalls_{0U};
        std::atomic<std::size_t> WriteBytes_{0U};
    };

    /** @brief 记录合并刷新调用的结果和异常。 */
    struct CoalesceOutcome final
    {
        std::array<std::optional<H2Mux::H2State::FlushResult>, 2> Results;
        std::array<std::exception_ptr, 2> Exceptions;
        std::size_t Completed{0U};
        bool Drained{false};
        bool TimedOut{false};
    };

    /** @brief 持有刷新合并测试的载体和会话。 */
    struct CoalesceScenario final
    {
        explicit CoalesceScenario(Net::io_context& Io)
            : Raw(std::make_shared<SuccessfulWrite>(Io.get_executor())),
              State(std::make_shared<H2Mux::H2State>(Raw, 3U)), Done(State->Strand, 2U),
              Watchdog(State->Strand)
        {
            State->Session = std::make_shared<Prism::Http2::Session>(State->Strand, true);
        }

        std::shared_ptr<SuccessfulWrite> Raw;
        std::shared_ptr<H2Mux::H2State> State;
        Signal Done;
        Net::steady_timer Watchdog;
        CoalesceOutcome Outcome;
    };

    auto AbortCoalesce(const std::shared_ptr<CoalesceScenario>& Scenario)
        -> void
    {
        Scenario->Outcome.TimedOut = true;
        (void)Scenario->Watchdog.cancel();
        Scenario->State->Close();
        Scenario->Done.close();
    }

    /** @brief 在测试未完成时中止刷新合并场景。 */
    struct CoalesceCleanup final
    {
        std::shared_ptr<CoalesceScenario> Scenario;
        bool Completed{false};

        ~CoalesceCleanup()
        {
            if (!Completed)
                AbortCoalesce(Scenario);
        }
    };

    auto SubmitPing(std::shared_ptr<CoalesceScenario> Scenario, const std::size_t Index)
        -> Net::awaitable<H2Mux::H2State::FlushResult>
    {
        std::array<std::byte, 8> Opaque{};
        Opaque[0] = static_cast<std::byte>(Index);
        Scenario->State->Session->SendPing(Opaque);
        co_return co_await Scenario->State->Flush();
    }

    auto RunCoalesce(const std::shared_ptr<CoalesceScenario>& Scenario, const std::size_t StreamCount)
        -> Net::awaitable<void>
    {
        CoalesceCleanup Cleanup{Scenario};
        for (std::size_t Index = 0U; Index < StreamCount; ++Index)
        {
            const auto StreamId = static_cast<std::int32_t>(Index * 2U + 1U);
            Scenario->State->Streams.emplace(StreamId,
                std::make_shared<H2Mux::Http2Stream>(Scenario->State, StreamId));
        }
        for (std::size_t Index = 0U; Index < Scenario->Outcome.Results.size(); ++Index)
        {
            Net::co_spawn(Scenario->State->Strand, SubmitPing(Scenario, Index),
                [Scenario, Index](std::exception_ptr Exception, H2Mux::H2State::FlushResult Result)
                {
                    Scenario->Outcome.Exceptions[Index] = std::move(Exception);
                    Scenario->Outcome.Results[Index] = std::move(Result);
                    ++Scenario->Outcome.Completed;
                    (void)Scenario->Done.try_send(boost::system::error_code{});
                });
        }
        for (std::size_t Index = 0U; Index < Scenario->Outcome.Results.size(); ++Index)
        {
            boost::system::error_code Error;
            co_await Scenario->Done.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
                co_return;
        }
        Scenario->State->Streams.clear();
        Scenario->State->NotifyRunCompleted();
        Scenario->Outcome.Drained = (co_await Scenario->State->Drain()).has_value();
        Cleanup.Completed = true;
    }

    auto VerifyCoalesce(const std::size_t StreamCount, const std::size_t ExpectedWriteCalls)
        -> void
    {
        Net::io_context Io;
        auto Scenario = std::make_shared<CoalesceScenario>(Io);
        Scenario->Watchdog.expires_after(std::chrono::seconds(5));
        Scenario->Watchdog.async_wait(
            [Scenario](const boost::system::error_code Error)
            {
                if (!Error)
                    AbortCoalesce(Scenario);
            });
        std::exception_ptr Exception;
        Net::co_spawn(Scenario->State->Strand, RunCoalesce(Scenario, StreamCount),
            [Scenario, &Exception](std::exception_ptr Error)
            {
                Exception = std::move(Error);
                (void)Scenario->Watchdog.cancel();
            });
        Io.run();

        EXPECT_FALSE(Scenario->Outcome.TimedOut);
        EXPECT_FALSE(Exception);
        EXPECT_EQ(Scenario->Outcome.Completed, 2U);
        for (std::size_t Index = 0U; Index < Scenario->Outcome.Results.size(); ++Index)
        {
            EXPECT_FALSE(Scenario->Outcome.Exceptions[Index]);
            ASSERT_TRUE(Scenario->Outcome.Results[Index].has_value());
            EXPECT_TRUE(*Scenario->Outcome.Results[Index]);
        }
        EXPECT_EQ(Scenario->Raw->WriteCalls(), ExpectedWriteCalls);
        EXPECT_EQ(Scenario->Raw->WriteBytes(), 2U * 17U);
        EXPECT_FALSE(Scenario->State->PendingFlush);
        EXPECT_TRUE(Scenario->Outcome.Drained);
    }
} // namespace

TEST(H2MuxFlushCoalesce, ConcurrentWritersShareOneImmediateWrite)
{
    VerifyCoalesce(2U, 1U);
}

TEST(H2MuxFlushCoalesce, ThreeStreamsBypassTwoStreamCoalescing)
{
    VerifyCoalesce(3U, 2U);
}
