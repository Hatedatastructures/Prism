/**
 * @file CliState.hpp
 * @brief XHTTP Stream-one 客户端的生命周期状态 owner。
 * @details 管理协议流及各层关闭回执。
 */
#pragma once

#include <Prism/Protocols/Xhttp/Detail/SessShared.hpp>
#include <Prism/Protocols/Xhttp/Detail/RetireCtrl.hpp>
#include <Prism/Protocols/Xhttp/Detail/Stream/StreamIo.hpp>
#include <Prism/Protocols/Http2/Detail/WirePump.hpp>
#include <Prism/Protocols/Xhttp/Detail/WireWriter.hpp>
#include <Prism/Transport/Encrypted.hpp>
#include <Prism/Transport/ByteStream.hpp>

#include <boost/asio/this_coro.hpp>

#include <atomic>
#include <exception>
#include <memory>

namespace Prism::Xhttp::Detail
{
    /** @brief 持有 Stream-one 客户端的协议流和生命周期状态。 */
    struct CliState final
    {
        /** @brief 承载 HTTP/2 会话的加密传输。 */
        std::shared_ptr<Prism::Transport::Encrypted> Encrypted;

        /** @brief 管理 HTTP/2 流和帧的会话。 */
        SharedH2Session Session;
        /** @brief 序列化并写出 HTTP/2 帧的驱动器。 */
        std::shared_ptr<h2detail::WirePump> Wire;
        /** @brief 承载 Stream-one 数据流的传输。 */
        std::shared_ptr<StreamIo> Transport;
        /** @brief 通知等待方服务端响应结果的通道。 */
        std::shared_ptr<ResponseChannel> Response;
        /** @brief 通知等待方驱动任务完成的通道。 */
        std::shared_ptr<DriverCompletionChannel> DriverDone;
        /** @brief 会话驱动任务是否已经启动。 */
        bool DriverStarted{false};
        /** @brief 会话驱动任务是否已经完成。 */
        bool DriverCompleted{false};
        /** @brief 是否已经请求关闭会话。 */
        std::atomic_bool Closing{false};

        /**
         * @brief 检查传输是否记录了关闭失败。
         * @return 传输存在且记录了失败时为 true，否则为 false。
         */
        [[nodiscard]] auto HasCloseFailure() const noexcept
            -> bool
        {
            return Transport && Transport->CloseFailure().Failed();
        }

        /**
         * @brief 读取传输记录的关闭结果。
         * @return 传输的关闭失败值；传输不存在时返回成功值。
         */
        [[nodiscard]] auto CloseFailureValue() const noexcept
            -> Prism::Fault::Failure
        {
            if (Transport)
            {
                return Transport->CloseFailure();
            }
            return {};
        }

        /**
         * @brief 关闭客户端各层并等待排空。
         * @return 等待排空尝试结束，交付物理退休状态及首个错误。
         */
        [[nodiscard]] auto CloseAndDrain()
            -> Net::awaitable<FactoryRetirementReceipt>
        {
            return Detail::CloseAndDrainState(*this);
        }
    };
} // namespace Prism::Xhttp::Detail
