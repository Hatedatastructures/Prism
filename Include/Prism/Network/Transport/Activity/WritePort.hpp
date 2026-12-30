/**
 * @file WritePort.hpp
 * @brief 字节writer唯一底层能力，不包含协议、认证或stream标识。
 */
#pragma once
#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/any_io_executor.hpp>

#include <cstddef>
#include <expected>
#include <memory>
#include <span>

namespace Prism::Transport
{
    namespace Net = boost::asio;

    /**
     * @brief 字节 writer 唯一的底层能力契约：partial 写、写半关闭与值结果控制命令，不含协议、认证或 stream 标识。
     * @details 操作在固定执行域交付。
     * @note 每个已接受操作在取消后仍交付一次真实字节数和首因。控制成功表示命令已受理或无需执行，
     *       由持有描述符的载体完成实际关闭，调用方等待 Activity 的排空回执。
     * @note 用户关联分配的操作必须在调用 Handler 前归还；不得把 erased allocator 代理保存到 Handler 消费
     *       之后的独立任务。取消与最后完成的持有者由实际 driver owner 承担。
     */
    class WritePort
    {
    public:
        /** @brief 部分写入和半关闭操作的完成回调。 */
        using Completion = Prism::IoTransport::Completion;
        /** @brief 控制命令受理结果。 */
        using ControlResult = std::expected<void, Fault::Failure>;

        /** @brief 销毁写入驱动接口。 */
        virtual ~WritePort() = default;

        /**
         * @brief 获取交付操作的执行器。
         * @return 写入驱动绑定的执行器。
         */
        [[nodiscard]] virtual auto Executor() const
            -> boost::asio::any_io_executor = 0;

        /**
         * @brief 获取最终关闭涉及的活动。
         * @return 供 writer 等待排空并接收晚到错误的共享活动。
         */
        [[nodiscard]] virtual auto Activity() const
            -> std::shared_ptr<Contract::TransportAction> = 0;

        /**
         * @brief 发起部分字节写入。
         * @param Buffer 借用的输入缓冲，保持有效且不变至 Handler 返回。
         * @param Handler 接收实际处理字节数与同次失败原因。
         * @details 调用 Handler 前归还用户关联的操作存储。
         * @note 不得在 Handler 消费后保存 erased allocator 代理。
         */
        virtual auto WritePartial(std::span<const std::byte> Buffer, Completion Handler)
            -> void = 0;

        /**
         * @brief 在先前写入完成后发起写半关闭，读取方向仍可用。
         * @param Handler 接收半关闭操作的结果。
         */
        virtual auto WriteShutdown(Completion Handler)
            -> void = 0;

        /**
         * @brief 请求取消在途操作。
         * @return 成功表示请求已受理或无需执行，失败时返回原因。
         */
        [[nodiscard]] virtual auto Cancel()
            -> ControlResult = 0;

        /**
         * @brief 请求关闭底层载体。
         * @return 成功表示请求已受理或无需执行，失败时返回原因。
         * @details 真实退休须等待 Activity 回执。
         */
        [[nodiscard]] virtual auto Close()
            -> ControlResult = 0;
    };
} // namespace Prism::Transport
