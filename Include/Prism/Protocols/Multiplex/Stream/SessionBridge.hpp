/**
 * @file SessionBridge.hpp
 * @brief 虚拟流访问多路复用会话的窄契约。
 */
#pragma once

#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Lifecycle/TaskRegistry.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>

namespace Prism::Mux
{
    namespace Net = boost::asio;

    /**
     * @class SessionBridge
     * @brief 供虚拟流访问所属多路复用会话的接口。
     * @details 同步状态须在会话执行器上串行访问。
     * @note 流句柄持有会话，移除流或退休时解除；最终关闭由会话 owner 负责。
     */
    class SessionBridge
    {
    public:
        /** @brief 释放会话接口。 */
        virtual ~SessionBridge() = default;

        /**
         * @brief 向流推送数据帧。
         * @param StreamId 目标流 ID。
         * @param Data 借用的载荷，须保持有效且不变至协程结束。
         * @return 等待写入结束后交付错误码；成功时无错误。
         * @note 取消等待不表示底层在途写入已经退出。
         */
        virtual auto PushData(std::uint32_t StreamId, std::span<const std::uint8_t> Data)
            -> Net::awaitable<ProtocolEc> = 0;

        /**
         * @brief 发送流的 FIN。
         * @param StreamId 目标流 ID。
         * @return 等待发送结束后交付协议错误码；成功时无错误。
         */
        virtual auto SendFin(std::uint32_t StreamId)
            -> Net::awaitable<ProtocolEc> = 0;

        /**
         * @brief 尽力发送流的 RST。
         * @param StreamId 目标流 ID。
         * @return 等待发送尝试结束，不保证对端收到。
         */
        virtual auto SendRst(std::uint32_t StreamId)
            -> Net::awaitable<void> = 0;

        /**
         * @brief 将流从会话流表中移除。
         * @param StreamId 目标流 ID。
         */
        virtual auto RemoveStream(std::uint32_t StreamId)
            -> void = 0;

        /**
         * @brief 查询会话是否打开。
         * @return 会话可用返回 true，否则返回 false。
         */
        [[nodiscard]] virtual auto IsOpen() const
            -> bool = 0;

        /**
         * @brief 获取会话执行器。
         * @return 执行器副本。
         */
        [[nodiscard]] virtual auto Executor() const
            -> Net::any_io_executor = 0;

        /**
         * @brief 获取会话的任务登记器。
         * @return 任务登记器的共享所有权。
         */
        [[nodiscard]] virtual auto Tasks() const noexcept
            -> std::shared_ptr<Prism::Lifecycle::TaskRegistry> = 0;

        /**
         * @brief 归还流已消费的接收字节预算。
         * @param StreamId 目标流 ID。
         * @param Bytes 已消费或释放的字节数。
         * @details 会话据此维护接收预算。
         * @note 调用方不得重复归还同一批字节。
         */
        virtual auto OnStreamRxConsumed(std::uint32_t StreamId, std::size_t Bytes) noexcept
            -> void = 0;

        /**
         * @brief 将流消费完毕的接收缓冲交还所属会话复用。
         * @param Buffer 已消费完毕的载荷缓冲。
         */
        virtual auto RecycleRxBuffer(std::vector<std::uint8_t>&& Buffer) noexcept
            -> void
        {
            static_cast<void>(Buffer);
        }
    };

} // namespace Prism::Mux
