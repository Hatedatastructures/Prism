/** @file PeerRetire.cpp @brief 验证对端复位后活动退休及流的退休条件。 */
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Http/V2/Session.hpp>
#include <Prism/Protocols/Transport/Mux/H2Mux/State.hpp>
#include <Prism/Protocols/Transport/Mux/H2Mux/Stream.hpp>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include <chrono>
#include <exception>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    using Failure = Prism::Fault::Failure;

    /** @brief 提供空闲行为的测试载体。 */
    class IdleTransmission final : public Prism::IoTransport
    {
    public:
        explicit IdleTransmission(Net::any_io_executor Executor) : Prism::IoTransport(std::move(Executor))
        {
        }

        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {0U, {Prism::Fault::Code::Eof}});
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {Buffer.size(), {}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }
    };

    /** @brief 记录对端重置场景的取消、关闭和退休状态。 */
    struct Observation final
    {
        bool CancelAccepted{false};
        bool CloseAccepted{false};
        bool CloseDispatched{false};
        bool ActivityDrained{false};
        bool ActivityRetired{false};
        bool StreamRetired{false};
        Failure StateFailure;
        Failure ActivityFailure;
    };

    auto RunPeerResetCancellation(Net::any_io_executor Executor)
        -> Net::awaitable<Observation>
    {
        auto Raw = std::make_shared<IdleTransmission>(Executor);
        auto State = std::make_shared<Prism::Mux::H2Mux::H2State>(Raw, 1U);
        auto Stream = std::make_shared<Prism::Mux::H2Mux::Http2Stream>(State, 1);
        co_await Net::dispatch(State->Strand, Net::use_awaitable);
        Stream->MarkIncomingPending(false);
        Stream->SetRemoteReset(Prism::Http2::ErrorCancel);

        Observation Result;
        Result.CancelAccepted = static_cast<bool>(Stream->Cancel());
        Result.CloseAccepted = static_cast<bool>(Stream->Close());
        Result.CloseDispatched = static_cast<bool>(co_await Stream->AwaitCloseDispatch());
        const auto Activity = Stream->Activity();
        const auto ActivityDrain = co_await Activity->Drain();
        Result.ActivityDrained = static_cast<bool>(ActivityDrain);
        if (!ActivityDrain)
            Result.ActivityFailure = ActivityDrain.error();
        Result.ActivityRetired = Activity->IsRetired();
        // CanRetire 只检查退休条件；流表移除由会话负责。
        Result.StreamRetired = Stream->CanRetire();
        Result.StateFailure = State->FirstFailure.Load();

        const auto RawClose = Raw->Close();
        if (RawClose)
            (void)co_await Raw->AwaitCloseDispatch();
        (void)co_await Raw->Activity()->Drain();
        co_return Result;
    }
} // namespace

TEST(H2MuxPeerResetRetirement, RepeatedCancelAllowsStreamRetirement)
{
    Net::io_context Io;
    Observation Result;
    std::exception_ptr Exception;
    bool Completed = false;
    Net::co_spawn(Io, RunPeerResetCancellation(Io.get_executor()),
        [&Result, &Exception, &Completed](std::exception_ptr Error, Observation Value)
        {
            Exception = std::move(Error);
            Result = Value;
            Completed = true;
        });
    Io.run_for(std::chrono::seconds(2));
    if (!Completed)
        Io.stop();

    EXPECT_TRUE(Completed) << "peer-reset cancellation stalled before physical retirement";
    EXPECT_FALSE(Exception);
    EXPECT_TRUE(Result.CancelAccepted);
    EXPECT_TRUE(Result.CloseAccepted);
    EXPECT_TRUE(Result.CloseDispatched);
    EXPECT_TRUE(Result.ActivityDrained)
        << "activity fault=" << static_cast<unsigned>(Result.ActivityFailure.Code);
    EXPECT_TRUE(Result.ActivityRetired);
    EXPECT_TRUE(Result.StreamRetired);
    EXPECT_TRUE(Result.StateFailure.Succeeded())
        << "state fault=" << static_cast<unsigned>(Result.StateFailure.Code);
}
