/**
 * @file TimerOwn.hpp
 * @brief HTTP listener 对 request-read deadline 失败的最终 owner。
 */
#pragma once

#include <Prism/Operations/Http/Detail/ReadTimer.hpp>
#include <Prism/Operations/Http/Detail/Lifecycle.hpp>
#include <Prism/Operations/HttpServer.hpp>

#include <boost/asio/post.hpp>
#include <boost/system/errc.hpp>
#include <boost/system/system_error.hpp>

#include <atomic>
#include <cstddef>
#include <memory>
#include <system_error>

namespace Prism::Operations::HttpConnection
{

    /**
     * @brief 在状态 strand 记录读取期限失败并请求服务关闭。
     * @tparam StateValue 持有服务关闭和排空状态的类型。
     * @param State 调用期间借用的非空服务状态。
     * @param Task 调用期间借用的非空期限任务，用于发布失败已处理状态。
     * @param Failure 调用期间借用的原生失败。
     * @note 关闭和排空唤醒均为请求；通知通道发送失败会记录在任务中。
     */
    template <typename StateValue>
    inline auto FailReadDeadlineOnStateStrand(const std::shared_ptr<StateValue>& State,
                                              const std::shared_ptr<Detail::ReadTimer>& Task,
                                              const boost::system::error_code& Failure) noexcept
        -> void
    {
        if (!State->DrainFailure)
        {
            State->DrainFailure = Prism::Fault::FromNative(static_cast<std::error_code>(Failure));
        }
        State->StopRequested.store(true, std::memory_order_release);
        CloseOnStateStrand(State);
        State->StateOperationFailed.store(true, std::memory_order_release);
        boost::system::error_code Error;
        try
        {
            static_cast<void>(State->DrainTimer.cancel());
        }
        catch (const boost::system::system_error& FailureValue)
        {
            Error = FailureValue.code();
        }
        catch (...)
        {
            Error = boost::system::errc::make_error_code(boost::system::errc::io_error);
        }
        if (Error && !State->DrainFailure)
        {
            State->DrainFailure = Prism::Fault::FromNative(static_cast<std::error_code>(Error));
        }
        Task->FailureOwnerPublished.store(true, std::memory_order_release);
        if (!Task->FailureOwnerPublication.try_send(boost::system::error_code{}))
        {
            Task->FailureOwnerNotificationFailed.store(true, std::memory_order_release);
        }
    }

    /**
     * @brief 将读取期限失败投递到服务状态 strand。
     * @tparam StateValue 持有服务状态 strand 的类型。
     * @param State 非空服务状态；成功投递后由回调共享保活。
     * @param Task 非空期限任务；成功投递后由回调共享保活。
     * @param Failure 调用期间借用并复制的原生失败。
     * @note 投递失败只设置通知失败标志，返回不表示服务已关闭。
     */
    template <typename StateValue>
    inline auto NotifyReadDeadlineFailure(const std::shared_ptr<StateValue>& State,
                                          const std::shared_ptr<Detail::ReadTimer>& Task,
                                          const boost::system::error_code& Failure) noexcept
        -> void
    {
        try
        {
            Net::post(State->StateStrand,
                      [State, Task, Failure] { FailReadDeadlineOnStateStrand(State, Task, Failure); });
        }
        catch (...)
        {
            Task->FailureOwnerNotificationFailed.store(true, std::memory_order_release);
        }
    }

    /**
     * @brief 根据状态失败构造排空结果。
     * @tparam StateValue 持有排空失败状态的类型。
     * @param State 调用期间借用的非空服务状态。
     * @param RemainingConnections 观察到的活动连接数。
     * @return 已记录失败及连接数；无具体失败时使用 Blocked。
     */
    template <typename StateValue>
    [[nodiscard]] inline auto MakeStateFailureDrainResult(const std::shared_ptr<StateValue>& State,
                                                          const std::size_t RemainingConnections)
        -> HttpServer::DrainResult
    {
        auto Failure = Prism::Fault::Failure{Prism::Fault::Code::Blocked};
        if (State->DrainFailure)
        {
            Failure = *State->DrainFailure;
        }
        return {Failure, RemainingConnections};
    }

} // namespace Prism::Operations::HttpConnection
