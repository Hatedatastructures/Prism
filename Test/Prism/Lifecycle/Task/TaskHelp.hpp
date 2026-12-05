/**
 * @file TaskHelp.hpp
 * @brief TaskLifecycle.cpp 拆分后的模块共享测试夹具与构造辅助。
 */
#pragma once

#include <gtest/gtest.h>

#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <atomic>
#include <barrier>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <future>
#include <iterator>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <Prism/Lifecycle/CancelTree.hpp>
#include <Prism/Lifecycle/Task/TaskReg.hpp>
#include <Prism/Foundation/Identifier/Id.hpp>
#include <Prism/Foundation/Executor/ExecReaper.hpp>
#include <Prism/Runtime/TcpListen.hpp>
#include <Prism/Runtime/Session/SessCtrl.hpp>
#include "TaskAccess.hpp"

namespace
{

    namespace Net = boost::asio;
    using Signal = Net::experimental::concurrent_channel<void(boost::system::error_code)>;

    /**
     * @brief 等待一次通道接收。
     * @param Ready 非空的共享信号通道。
     * @return 接收结束后完成；接收错误被忽略。
     */
    auto WaitForSignal(std::shared_ptr<Signal> Ready)
        -> Net::awaitable<void>
    {
        boost::system::error_code ErrorCode;
        co_await Ready->async_receive(Net::redirect_error(Net::use_awaitable, ErrorCode));
    }

    /**
     * @brief 标记开始，等待通道接收结束后标记完成。
     * @param Ready 非空的共享信号通道。
     * @param Started 非空的开始标志。
     * @param Completed 非空的完成标志。
     * @return 接收结束并通知完成标志后返回。
     */
    auto WaitForSignalAndMark(std::shared_ptr<Signal> Ready, std::shared_ptr<std::atomic<bool>> Started,
                              std::shared_ptr<std::atomic<bool>> Completed)
        -> Net::awaitable<void>
    {
        Started->store(true, std::memory_order_release);
        Started->notify_all();
        co_await WaitForSignal(std::move(Ready));
        Completed->store(true, std::memory_order_release);
        Completed->notify_all();
    }

    /**
     * @brief 设置测试标志。
     * @param Flag 非空的共享标志。
     * @return 设置标志后完成。
     */
    auto SetFlag(std::shared_ptr<std::atomic<bool>> Flag)
        -> Net::awaitable<void>
    {
        Flag->store(true, std::memory_order_release);
        co_return;
    }

    /**
     * @brief 在事件循环上驱动测试协程。
     * @param Ioc 驱动协程的事件循环。
     * @param Operation 待执行的协程。
     * @return 循环退出时完成回调记录的异常；未记录异常时为空。
     * @note 调用前须确保事件循环可运行；若未执行完成回调，空值不能证明协程完成。
     */
    auto RunCoro(Net::io_context& Ioc, Net::awaitable<void> Operation)
        -> std::exception_ptr
    {
        std::exception_ptr Failure;
        Net::co_spawn(Ioc, std::move(Operation),
                      [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Ioc.run();
        return Failure;
    }

    /**
     * @brief 构造使用固定会话、流、worker 和代次的测试身份。
     * @param TaskValue 测试任务标识。
     * @return 填充后的任务身份。
     */
    auto Identity(Prism::TaskId TaskValue = Prism::TaskId{41})
        -> Prism::Lifecycle::TaskIdentity
    {
        return Prism::Lifecycle::TaskIdentity{TaskValue, Prism::SessionId{7}, Prism::StreamId{9},
                                              Prism::WorkerId{11}, Prism::GenerationId{13}};
    }

    /**
     * @brief 根据测试身份构造任务请求。
     * @param IdentityValue 构造上下文使用的身份。
     * @param Cancel 可选取消回调。
     * @return 包含上下文和取消回调的任务请求。
     */
    auto Request(Prism::Lifecycle::TaskIdentity IdentityValue, Prism::Lifecycle::TaskCancelFn Cancel = {})
        -> Prism::Lifecycle::TaskRequest
    {
        return Prism::Lifecycle::TaskRequest{Prism::Lifecycle::TaskContext{IdentityValue.SessionId,
                                                                           IdentityValue.StreamId,
                                                                           IdentityValue.WorkerId,
                                                                           IdentityValue.Generation,
                                                                           {}},
                                             std::move(Cancel)};
    }

    /**
     * @brief 在事件循环上驱动返回结果的排空协程。
     * @param Ioc 驱动协程的事件循环。
     * @param Operation 待执行的排空协程。
     * @return 循环退出时保存的结果；协程异常映射为 IoError。
     * @note 调用前须确保事件循环可运行；未执行协程时可能返回默认成功。
     */
    auto RunDrain(Net::io_context& Ioc, Net::awaitable<std::expected<void, Prism::Fault::Failure>> Operation)
        -> std::expected<void, Prism::Fault::Failure>
    {
        std::expected<void, Prism::Fault::Failure> Result;
        std::exception_ptr Failure;
        Net::co_spawn(
            Ioc, [Operation = std::move(Operation), &Result]() mutable -> Net::awaitable<void>
            { Result = co_await std::move(Operation); },
            [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Ioc.run();
        if (Failure)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
        return Result;
    }

} // namespace
