/**
 * @file LifeHelp.hpp
 * @brief SessionLifecycleTest.cpp 拆分后的模块共享测试夹具与构造辅助。
 */
#pragma once

#include <gtest/gtest.h>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <future>
#include <memory>
#include <string_view>
#include <stdexcept>
#include <string>
#include <thread>

#include <Prism/Foundation/Utility/Diagnose/Facade.hpp>
#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Utility/FlowSink.hpp>
#include <Prism/Account/Account.hpp>
#include <Prism/Net/Dialer/Dialer.hpp>
#include <Prism/Contract/Ingress/DataPlane.hpp>
#include <Prism/Runtime/TcpListen.hpp>
#include <Prism/Runtime/Session.hpp>
#include <Prism/Runtime/Session/SessCtrl.hpp>
#include <Prism/Runtime/Session/SessReg.hpp>
#include <Prism/Runtime/Recognition/Profile.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <TestSupport/Fixtures/RunHelp.hpp>
#include <TestSupport/Fixtures/StreamFact.hpp>
#include <TestSupport/Prism/ProvBind.hpp>

namespace
{

    namespace Net = boost::asio;
    /** @brief 传递释放信号的单次异步通道类型。 */
    using ByteChannel = Net::experimental::channel<void(boost::system::error_code)>;
    /** @brief 接收并发会话信号的事件通道类型。 */
    using ConcurrentSignal = Net::experimental::concurrent_channel<void(boost::system::error_code)>;
    using Prism::Testing::RunCoro;

    /**
     * @brief 创建容量为一的释放信号通道。
     * @param Executor 通道使用的执行器。
     * @return 新建通道的共享指针。
     */
    auto MakeReleaseChannel(Net::any_io_executor Executor)
        -> std::shared_ptr<ByteChannel>
    {
        return std::make_shared<ByteChannel>(std::move(Executor), 1);
    }

    /**
     * @brief 创建容量为一的并发信号通道。
     * @param Executor 通道使用的执行器。
     * @return 新建通道的共享指针。
     */
    auto MakeConcurrentSignal(Net::any_io_executor Executor)
        -> std::shared_ptr<ConcurrentSignal>
    {
        return std::make_shared<ConcurrentSignal>(std::move(Executor), 1);
    }

    /**
     * @brief 等待释放通道的一次接收。
     * @param Release 非空通道的共享指针引用，须保持有效直至协程完成。
     * @return 接收结束后完成；接收错误被忽略。
     */
    auto WaitForRelease(const std::shared_ptr<ByteChannel>& Release)
        -> Net::awaitable<void>
    {
        boost::system::error_code ErrorCode;
        co_await Release->async_receive(Net::redirect_error(Net::use_awaitable, ErrorCode));
    }

    /**
     * @brief 通知开始后等待释放，接收成功时设置完成标志。
     * @param Release 释放通道指针引用，须保持有效直至协程完成。
     * @param Started 开始通道指针引用，须保持有效直至协程完成。
     * @param Completed 完成标志指针引用，须保持有效直至协程完成。
     * @return 接收结束后完成；仅接收成功时设置完成标志。
     * @details 等待期间禁用协程取消。
     */
    auto WaitForReleaseAndMark(const std::shared_ptr<ByteChannel>& Release,
                               const std::shared_ptr<ByteChannel>& Started,
                               const std::shared_ptr<bool>& Completed)
        -> Net::awaitable<void>
    {
        EXPECT_TRUE(Started->try_send(boost::system::error_code{}));
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        boost::system::error_code Error;
        co_await Release->async_receive(Net::bind_cancellation_slot(
            Net::cancellation_slot{}, Net::redirect_error(Net::use_awaitable, Error)));
        if (!Error)
            *Completed = true;
    }

    /**
     * @brief 等待信号通道接收或一秒定时器。
     * @tparam Signal 提供异步接收操作的通道类型。
     * @param SignalValue 通道指针引用，须保持有效直至协程完成。
     * @param Ioc 定时器使用的事件循环，须保持有效直至协程完成。
     * @return 接收分支先完成返回 true；定时器先完成返回 false。
     * @details 接收错误被重定向并忽略。
     */
    template <typename Signal>
    auto WaitForSignalOrTimeout(const std::shared_ptr<Signal>& SignalValue, Net::io_context& Ioc)
        -> Net::awaitable<bool>
    {
        Net::steady_timer Timer(Ioc);
        Timer.expires_after(std::chrono::seconds(1));
        using Net::experimental::awaitable_operators::operator||;
        boost::system::error_code ErrorCode;
        auto Race =
            co_await (SignalValue->async_receive(Net::redirect_error(Net::use_awaitable, ErrorCode)) ||
                      Timer.async_wait(Net::use_awaitable));
        co_return Race.index() == 0U;
    }

    /**
     * @brief 构造生命周期测试的会话信息。
     * @param Id 会话标识，也用于生成测试用户名。
     * @return 包含固定对端、目标和协议的会话信息。
     */
    auto MakeInfo(std::uint64_t Id)
        -> Prism::Runtime::SessInfo
    {
        Prism::Runtime::SessInfo Info;
        Info.Id = Id;
        Info.identity = "user-" + std::to_string(Id);
        Info.peer = "127.0.0.1";
        Info.Target = "example.test:443";
        Info.Protocol = 1;
        return Info;
    }

    /**
     * @brief 检查会话控制对象当前的会话、worker 和任务身份。
     * @param Control 非空控制对象的共享句柄引用；须保持有效直至协程结束。
     * @param Expected 包含期望会话及 worker 标识的身份。
     * @return 完成身份断言后结束。
     */
    auto CheckCurrentIdentity(const std::shared_ptr<Prism::Runtime::SessCtrl>& Control,
                              Prism::Lifecycle::TaskIdentity Expected)
        -> Net::awaitable<void>
    {
        const auto Current = Control->CurrentIdentity();
        EXPECT_EQ(Current.SessionId, Expected.SessionId);
        EXPECT_EQ(Current.WorkerId, Expected.WorkerId);
        EXPECT_TRUE(static_cast<bool>(Current.TaskId));
        co_return;
    }

    /** @brief 提供接受流量退休请求的测试流量接收器。 */
    class OwnedTrafficSink final : public Prism::Foundation::FlowSink
    {
    public:
        /**
         * @brief 忽略测试中报告的流量事件。
         * @param 1 未使用的流量事件。
         */
        void Report(Prism::Foundation::TrafficEvent) noexcept override
        {
        }

        /**
         * @brief 接受测试中的流量退休请求。
         * @param Owner 按值接收的退休请求。
         * @return 完成后返回成功，不执行额外处理。
         */
        auto Retire(Prism::Foundation::TrafficRetirement Owner)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            (void)Owner;
            co_return std::expected<void, Prism::Fault::Failure>{};
        }
    };

} // namespace
