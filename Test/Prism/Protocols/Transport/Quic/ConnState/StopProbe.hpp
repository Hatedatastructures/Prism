/** @file StopProbe.hpp @brief QUIC 回环测试的写入启动与停止发送辅助。 */
#pragma once

#include <Prism/Protocols/Transport/Quic/Lifecycle.hpp>

#include <TestSupport/Prism/Provider/QuicStreamAct.hpp>

#include "../EngBatch/DgSendAcc.hpp"
#include "../EngLoop/LoopHelp.hpp"

namespace
{
    /** @brief 保存等待写入启动并关闭对端流所需的资源。 */
    struct StopSendingRequest final
    {
        /** @brief 交付写入已启动通知的共享通道。 */
        std::shared_ptr<Net::experimental::channel<void(boost::system::error_code)>> Started;
        /** @brief 收到通知后请求关闭的对端流。 */
        Prism::Quic::SharedStreamProvider PeerStream;
        /** @brief 驱动延迟定时器的执行器。 */
        Net::any_io_executor Executor;
    };

    /**
     * @brief 等写开始后延迟关闭对端流，触发对端 STOP_SENDING。
     * @param Request 按值传入启动通道、对端流和定时器执行器。
     * @return 等待通知和延时；请求关闭后返回 true，通知失败时返回 false，定时器失败抛出异常。
     */
    auto StopSendingAfterWriteStarted(StopSendingRequest Request)
        -> Net::awaitable<bool>
    {
        boost::system::error_code StartError;
        co_await Request.Started->async_receive(Net::redirect_error(Net::use_awaitable, StartError));
        if (StartError)
        {
            co_return false;
        }
        Net::steady_timer Delay(Request.Executor);
        Delay.expires_after(std::chrono::milliseconds(10));
        co_await Delay.async_wait(Net::use_awaitable);
        Request.PeerStream->Close();
        co_return true;
    }
} // namespace
