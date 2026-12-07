/**
 * @file Hy2Diag.hpp
 * @brief Hysteria2 客户端互操作阶段刷新与有界 watchdog。
 */

#pragma once

#include <Prism/Protocols/Http/V3/NativeClient.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <memory>

namespace Prism::Testing::Integration::Hysteria2::Interop::ClientDiagnostics
{
    /**
     * @brief 获取进程内的客户端阶段记录。
     * @return 静态阶段单元的引用，存储的字符指针由调用方保活。
     */
    [[nodiscard]] inline auto StageCell()
        -> std::atomic<const char*>&
    {
        static std::atomic<const char*> Cell{"startup"};
        return Cell;
    }

    /**
     * @brief 更新并输出客户端互操作阶段。
     * @param Stage 非空的零结尾字符串；其存储须保持有效至不再读取阶段单元。
     */
    inline auto ReportStage(const char* Stage)
        -> void
    {
        StageCell().store(Stage, std::memory_order_release);
        std::fprintf(stderr, "STAGE: Hysteria2 client %s\n", Stage);
        std::fflush(stderr);
    }

    /**
     * @brief 看门狗到期后关闭会话，并忽略清理异常。
     * @param Session 调用期间借用的非空会话句柄。
     */
    inline auto CloseOnDeadline(const std::shared_ptr<Prism::Http3::NativeCli>& Session) noexcept
        -> void
    {
        ReportStage("watchdog deadline");
        try
        {
            (void)Session->Close();
        }
        catch (...)
        {
        }
    }

    /**
     * @brief 等待定时器，正常到期时请求关闭会话。
     * @param Timer 按值保活的非空定时器。
     * @param Session 按值保活的会话；定时器正常到期时须非空。
     * @return 等待定时器完成；取消或等待出错时直接退出。
     */
    inline auto WaitForDeadline(std::shared_ptr<boost::asio::steady_timer> Timer,
        std::shared_ptr<Prism::Http3::NativeCli> Session)
        -> boost::asio::awaitable<void>
    {
        boost::system::error_code WaitError;
        co_await Timer->async_wait(boost::asio::redirect_error(boost::asio::use_awaitable, WaitError));
        if (WaitError)
            co_return;
        CloseOnDeadline(Session);
    }

    /**
     * @brief 启动会话阶段看门狗，到期时请求关闭会话。
     * @param Executor 运行定时器和等待协程的执行器。
     * @param Session 按值保活的非空会话。
     * @param Limit 看门狗等待时长。
     * @return 定时器的共享句柄，可用于取消等待。
     */
    [[nodiscard]] inline auto StartSessionWatchdog(boost::asio::any_io_executor Executor,
        std::shared_ptr<Prism::Http3::NativeCli> Session, const std::chrono::seconds Limit)
        -> std::shared_ptr<boost::asio::steady_timer>
    {
        auto Timer = std::make_shared<boost::asio::steady_timer>(Executor);
        Timer->expires_after(Limit);
        boost::asio::co_spawn(Executor, WaitForDeadline(Timer, std::move(Session)), boost::asio::detached);
        return Timer;
    }
} // namespace Prism::Testing::Integration::Hysteria2::Interop::ClientDiagnostics
