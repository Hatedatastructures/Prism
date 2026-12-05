/** @file Cancel.cpp @brief 拨号完成与取消竞争及实际退栈。 */
#include <Prism/Net/Dialer/Dialer.hpp>
#include <Prism/Net/Host.hpp>
#include <Prism/Net/Target.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <chrono>
#include <exception>
#include <memory>
#include <optional>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    namespace Dial = Prism::Network::Dialer;

    /** @brief 记录候选完成与取消竞争的信号和退栈状态。 */
    struct ReadyState final
    {
        std::shared_ptr<Net::cancellation_signal> Cancellation;
        bool Retired{false};
    };

    /**
     * @brief 投递取消信号后模拟候选连接成功，并在退出时记录退栈。
     * @param 1 未使用的连接输入。
     * @param 2 未使用的取消槽。
     * @param State 共享持有的取消信号和退栈标志。
     * @return 等待投递后的协程恢复，并返回成功错误码。
     */
    auto ReadyAfterCancellation(Dial::DialOptions::ConnectRequest, Net::cancellation_slot,
                                std::shared_ptr<ReadyState> State)
        -> Net::awaitable<boost::system::error_code>
    {
        co_await Net::this_coro::throw_if_cancelled(false);

        /** @brief 在候选连接协程退出时标记其已退栈。 */
        struct Retirement final
        {
            std::shared_ptr<ReadyState> State;

            ~Retirement()
            {
                State->Retired = true;
            }
        } Guard{State};

        const auto Executor = co_await Net::this_coro::executor;
        Net::post(Executor, [Signal = State->Cancellation] { Signal->emit(Net::cancellation_type::all); });
        co_await Net::post(Executor, Net::use_awaitable);
        co_return boost::system::error_code{};
    }

    using Outcome = std::expected<Net::ip::tcp::socket, Prism::Fault::Failure>;

    /**
     * @brief 等待拨号并将结果写入调用者提供的槽位。
     * @param Value 借用的拨号器，须存活至协程完成。
     * @param Target 按值接收的目标地址。
     * @param Result 借用的结果槽位，须存活至协程完成。
     * @return 等待拨号结果写入。
     */
    auto RunDial(Dial::Dialer& Value, Prism::Network::Target Target, std::optional<Outcome>& Result)
        -> Net::awaitable<void>
    {
        Result.emplace(co_await Value.Connect(std::move(Target)));
    }

    /** @brief 持有同步取消场景的信号、定时器和结果。 */
    struct SynchronousCancelState final
    {
        std::shared_ptr<Net::cancellation_signal> Cancellation;
        std::shared_ptr<Net::steady_timer> Pending;
        std::optional<Outcome> Result;
        std::exception_ptr Exception;
        boost::system::error_code PendingError;
        bool Entered{false};
        bool Waiting{false};
        bool Retired{false};
        bool RetiredOnReturn{false};
        bool WatchdogFired{false};
    };

    /**
     * @brief 等待绑定取消槽的定时器，并在退出时记录候选退栈。
     * @param Slot 传给定时器等待操作的取消槽。
     * @param State 共享持有的定时器和观察状态。
     * @return 等待结束后返回定时器错误码。
     */
    auto WaitForSynchronousCancel(Net::cancellation_slot Slot, std::shared_ptr<SynchronousCancelState> State)
        -> Net::awaitable<boost::system::error_code>
    {
        /** @brief 在候选连接协程退出时标记其已退栈。 */
        struct Retirement final
        {
            std::shared_ptr<SynchronousCancelState> State;

            ~Retirement()
            {
                State->Retired = true;
            }
        } Guard{State};

        State->Pending = std::make_shared<Net::steady_timer>(co_await Net::this_coro::executor);
        State->Pending->expires_at(Net::steady_timer::time_point::max());
        State->Waiting = true;
        co_await State->Pending->async_wait(
            Net::bind_cancellation_slot(Slot, Net::redirect_error(Net::use_awaitable, State->PendingError)));
        co_return State->PendingError;
    }

    /**
     * @brief 拨号后记录结果及候选在返回时是否已退栈。
     * @param Value 借用的拨号器，须存活至协程完成。
     * @param State 共享持有的拨号结果和退栈标志。
     * @return 等待拨号结果与退栈状态记录完成。
     */
    auto RunSynchronousCancelDial(Dial::Dialer& Value, std::shared_ptr<SynchronousCancelState> State)
        -> Net::awaitable<void>
    {
        const Prism::Network::Target Target{*Prism::Network::ParseHost("127.0.0.1"), 9};
        State->Result.emplace(co_await Value.Connect(Target));
        State->RetiredOnReturn = State->Retired;
    }

    auto WatchSynchronousCancel(std::shared_ptr<SynchronousCancelState> State,
                                const boost::system::error_code Error)
        -> void
    {
        if (Error)
            return;
        State->WatchdogFired = true;
        if (State->Pending)
        {
            State->Pending->cancel();
        }
    }
} // namespace

TEST(Dialer, ReadyConnectDoesNotOverrideCancellationOrRetirement)
{
    Net::io_context Ioc;
    auto Cancellation = std::make_shared<Net::cancellation_signal>();
    auto State = std::make_shared<ReadyState>();
    State->Cancellation = Cancellation;
    Dial::DialOptions Options;
    Options.Connect = [State](Dial::DialOptions::ConnectRequest Request, Net::cancellation_slot Slot)
    { return ReadyAfterCancellation(Request, Slot, State); };
    Dial::Dialer Value(Ioc.get_executor(), Options);
    const Prism::Network::Target Target{*Prism::Network::ParseHost("127.0.0.1"), 9};
    std::optional<Outcome> Result;
    std::exception_ptr Exception;
    Net::co_spawn(Ioc, RunDial(Value, Target, Result),
                  Net::bind_cancellation_slot(Cancellation->slot(), [&Exception](std::exception_ptr Error)
                                              { Exception = std::move(Error); }));
    Ioc.run();
    EXPECT_TRUE(State->Retired);
    EXPECT_FALSE(Exception);
    ASSERT_TRUE(Result.has_value());
    ASSERT_FALSE(Result->has_value());
    EXPECT_EQ(Result->error().Code, Prism::Fault::Code::Canceled);
}

TEST(Dialer, SynchronousConnectCancellationStopsStartingCandidateAndJoins)
{
    Net::io_context Ioc;
    auto State = std::make_shared<SynchronousCancelState>();
    State->Cancellation = std::make_shared<Net::cancellation_signal>();
    Dial::DialOptions Options;
    Options.Connect = [State](Dial::DialOptions::ConnectRequest, Net::cancellation_slot Slot)
    {
        State->Entered = true;
        State->Cancellation->emit(Net::cancellation_type::all);
        return WaitForSynchronousCancel(Slot, State);
    };
    Dial::Dialer Value(Ioc.get_executor(), Options);
    Net::steady_timer Watchdog(Ioc);
    Watchdog.expires_after(std::chrono::seconds(5));
    Watchdog.async_wait([State](const boost::system::error_code Error)
                        { WatchSynchronousCancel(State, Error); });
    Net::co_spawn(Ioc, RunSynchronousCancelDial(Value, State),
                  Net::bind_cancellation_slot(State->Cancellation->slot(),
                                              [State, &Watchdog](std::exception_ptr Error)
                                              {
                                                  State->Exception = std::move(Error);
                                                  Watchdog.cancel();
                                              }));
    Ioc.run();
    EXPECT_TRUE(State->Entered);
    EXPECT_TRUE(State->Waiting);
    EXPECT_FALSE(State->WatchdogFired);
    EXPECT_EQ(State->PendingError, Net::error::operation_aborted);
    EXPECT_TRUE(State->Retired);
    EXPECT_TRUE(State->RetiredOnReturn);
    EXPECT_FALSE(State->Exception);
    ASSERT_TRUE(State->Result.has_value());
    ASSERT_FALSE(State->Result->has_value());
    EXPECT_EQ(State->Result->error().Code, Prism::Fault::Code::Canceled);
}
