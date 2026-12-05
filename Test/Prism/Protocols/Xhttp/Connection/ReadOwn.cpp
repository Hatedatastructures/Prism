/** @file ReadOwn.cpp @brief 接受载体读交接的异步与退休契约。 */
#include <Prism/Foundation/Executor/CloseStore.hpp>
#include <Prism/Foundation/Executor/IoCtxOwner.hpp>
#include <Prism/Protocols/Xhttp/Detail/AcceptLink.hpp>
#include <Prism/Protocols/Xhttp/Detail/RetireCtrl.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <exception>
#include <functional>
#include <memory>

namespace
{
    namespace Net = boost::asio;
    namespace Xhttp = Prism::Xhttp::Detail;

    /** @brief 记录读取开始时机和测试标记。 */
    struct ReadState final
    {
        bool Marker{false};
        bool Started{false};
        bool StartedBeforeMarker{false};
        bool InitiationReturned{false};
        bool CompletionAfterInitiation{false};
        bool CancelAfterStart{false};
        bool CancelAccepted{false};
        bool StartedInExpectedDomain{false};
        bool Retired{false};
        std::size_t CompletionCount{0};
        Prism::IoResult Result;
        std::array<std::byte, 4> Buffer{};
        Net::cancellation_signal Cancellation;
        std::weak_ptr<Prism::IoCarrier> AcceptedOwner;
        std::function<bool()> CheckDomain;
        std::exception_ptr Exception;
    };

    /** @brief 提供受控读取行为的测试载体。 */
    class ReadCarrier final : public Prism::IoCarrier
    {
    public:
        ReadCarrier(ExecutorType Executor, std::shared_ptr<ReadState> State)
            : ReadCarrier(Executor, Executor, std::move(State))
        {
        }

        ReadCarrier(ExecutorType Executor, ExecutorType Reported, std::shared_ptr<ReadState> State)
            : Prism::IoCarrier(Executor), Executor_(std::move(Executor)), Reported_(std::move(Reported)),
              State_(std::move(State))
        {
        }

        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Reported_;
        }

        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            State_->Started = true;
            State_->StartedBeforeMarker = !State_->Marker;
            State_->StartedInExpectedDomain = !State_->CheckDomain || State_->CheckDomain();
            if (State_->CancelAfterStart)
            {
                Pending_ = std::move(Handler);
                Net::post(Executor_,
                          [State = State_]
                          {
                              if (const auto Owner = State->AcceptedOwner.lock())
                                  State->CancelAccepted = Owner->Cancel().has_value();
                          });
                return;
            }
            Buffer.front() = std::byte{0x5a};
            PostResult(Executor_, std::move(Handler), {1, {}});
        }

        auto StartWrite(std::span<const std::byte>, Completion Handler)
            -> void override
        {
            PostResult(Executor_, std::move(Handler), {0, {Prism::Fault::Code::InvalidArgument}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            PostResult(Executor_, std::move(Handler), {0, {}});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            if (Pending_)
                PostResult(Executor_, std::move(Pending_), {0, {Prism::Fault::Code::Canceled}});
            return {};
        }

    private:
        ExecutorType Executor_;
        ExecutorType Reported_;
        std::shared_ptr<ReadState> State_;
        Completion Pending_;
    };

    /** @brief 持有内层活动以驱动关闭与排空。 */
    struct RetirementState final
    {
        std::shared_ptr<Prism::Contract::CarrAct> Inner;

        auto CloseAndDrain()
            -> Net::awaitable<Xhttp::FactoryRetirementReceipt>
        {
            const auto Drained = co_await Inner->Drain();
            if (!Drained)
                co_return Xhttp::FactoryRetirementReceipt{false, Drained.error()};
            co_return Xhttp::FactoryRetirementReceipt{Inner->IsRetired(), {}};
        }
    };

    using Accepted = Xhttp::AcceptLink<RetirementState>;
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;

    auto RunRead(std::shared_ptr<Accepted> Transport, std::shared_ptr<ReadState> State,
                 bool CancelBeforeDispatch)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        Signal Done(Executor, 1);
        Transport->ReadSome(State->Buffer,
                            Net::bind_cancellation_slot(State->Cancellation.slot(),
                                                        [State, &Done](Prism::IoResult Result)
                                                        {
                                                            State->CompletionAfterInitiation =
                                                                State->InitiationReturned;
                                                            ++State->CompletionCount;
                                                            State->Result = Result;
                                                            (void)Done.try_send(boost::system::error_code{});
                                                        }));
        State->InitiationReturned = true;
        if (CancelBeforeDispatch)
            State->Cancellation.emit(Net::cancellation_type::terminal);
        Net::post(Executor, [State] { State->Marker = true; });
        co_await Done.async_receive(Net::use_awaitable);
        const auto Closed = Transport->Close();
        EXPECT_TRUE(Closed.has_value());
        const auto Drained = co_await Transport->Activity()->Drain();
        EXPECT_TRUE(Drained.has_value());
        State->Retired = Transport->Activity()->IsRetired();
    }

    auto ExecuteRead(const std::shared_ptr<ReadState>& State, bool CancelBeforeDispatch,
                     bool SeparateDomains = false)
        -> void
    {
        const auto Storage = std::make_shared<Prism::Executor::CloseStore>();
        const auto Context = Prism::Executor::IoCtxOwner::Create(Storage);
        std::shared_ptr<ReadCarrier> Carrier;
        if (SeparateDomains)
        {
            const auto InnerDomain = Net::make_strand(Context->Io);
            const auto OuterDomain = Net::make_strand(Context->Io);
            State->CheckDomain = [InnerDomain] { return InnerDomain.running_in_this_thread(); };
            Carrier = std::make_shared<ReadCarrier>(InnerDomain, OuterDomain, State);
        }
        else
            Carrier = std::make_shared<ReadCarrier>(Context->Io.get_executor(), State);
        const auto RetirementOwner = std::make_shared<RetirementState>();
        RetirementOwner->Inner = Carrier->Activity();
        const auto Retirement = Xhttp::RetireCtrl<RetirementState>::Prepare(Carrier->Executor());
        Retirement->Attach(RetirementOwner);
        const auto Transport = std::make_shared<Accepted>(Retirement, Carrier);
        State->AcceptedOwner = Transport;
        Net::co_spawn(Context->Io, RunRead(Transport, State, CancelBeforeDispatch),
                      [State](std::exception_ptr Exception) { State->Exception = std::move(Exception); });
        Context->Io.run();
        EXPECT_EQ(Storage->Pending(), 0U);
        State->CheckDomain = {};
    }

    TEST(XhttpAcceptedReadHandoff, ReadCompletesAsynchronouslyAndDrains)
    {
        const auto State = std::make_shared<ReadState>();
        ExecuteRead(State, false);
        ASSERT_FALSE(State->Exception);
        EXPECT_TRUE(State->Started);
        EXPECT_TRUE(State->CompletionAfterInitiation);
        EXPECT_EQ(State->CompletionCount, 1U);
        EXPECT_EQ(State->Result.Bytes, 1U);
        EXPECT_FALSE(State->Result.Failure.Failed());
        EXPECT_EQ(State->Buffer.front(), std::byte{0x5a});
        EXPECT_TRUE(State->Retired);
    }

    TEST(XhttpAcceptedReadHandoff, QueuedCancellationAvoidsInnerReadAndDrains)
    {
        const auto State = std::make_shared<ReadState>();
        ExecuteRead(State, true);
        ASSERT_FALSE(State->Exception);
        EXPECT_FALSE(State->Started);
        EXPECT_TRUE(State->CompletionAfterInitiation);
        EXPECT_EQ(State->CompletionCount, 1U);
        EXPECT_EQ(State->Result.Bytes, 0U);
        EXPECT_EQ(State->Result.Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_TRUE(State->Retired);
    }

    TEST(XhttpAcceptedReadHandoff, InFlightCancelWaitsForInnerCompletionAndDrains)
    {
        const auto State = std::make_shared<ReadState>();
        State->CancelAfterStart = true;
        ExecuteRead(State, false);
        ASSERT_FALSE(State->Exception);
        EXPECT_TRUE(State->Started);
        EXPECT_TRUE(State->CancelAccepted);
        EXPECT_TRUE(State->CompletionAfterInitiation);
        EXPECT_EQ(State->CompletionCount, 1U);
        EXPECT_EQ(State->Result.Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_TRUE(State->Retired);
    }

    TEST(XhttpAcceptedReadHandoff, DifferentDomainsDispatchToInnerOwner)
    {
        const auto State = std::make_shared<ReadState>();
        ExecuteRead(State, false, true);
        ASSERT_FALSE(State->Exception);
        EXPECT_TRUE(State->Started);
        EXPECT_TRUE(State->StartedInExpectedDomain);
        EXPECT_FALSE(State->StartedBeforeMarker);
        EXPECT_TRUE(State->CompletionAfterInitiation);
        EXPECT_EQ(State->Result.Bytes, 1U);
        EXPECT_TRUE(State->Retired);
    }
} // namespace
