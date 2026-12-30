/**
 * @file Quic.hpp
 * @brief QUIC listener 的中立 UDP 发包能力与协议服务。
 */
#pragma once

#include <Prism/Contracts/Packet/Association.hpp>
#include <Prism/Contracts/Services/Stream.hpp>
#include <Prism/Infra/Support/EntityId.hpp>
#include <Prism/Telemetry/Diagnostic/LogContext.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/system/error_code.hpp>

#include <cstddef>
#include <memory>
#include <optional>
#include <span>
#include <vector>

namespace Prism::Contract
{
    /** @brief 使用 Boundary 持有的共享 socket 发送服务端 UDP 包。 */
    class QuicDatagramSender
    {
    public:
        /** @brief 销毁发送端口。 */
        virtual ~QuicDatagramSender() = default;

        /**
         * @brief 将 QUIC 包发往指定端点。
         * @param Payload 借用的包字节，须保持有效至等待结束。
         * @param Peer 借用的目标端点，须保持有效至等待结束。
         * @return 等待后返回 socket 错误码；无错误时表示发送操作成功。
         * @details socket 的最终关闭由 Boundary 负责。
         * @note Boundary 实现切换到监听执行域；停止或无法派发时可返回取消错误，其他派发异常可传播。
         */
        [[nodiscard]] virtual auto SendTo(std::span<const std::byte> Payload,
            const boost::asio::ip::udp::endpoint& Peer)
            -> boost::asio::awaitable<boost::system::error_code> = 0;

        /**
         * @brief 在调用线程与发送执行域一致且无阻塞时尝试同步批量发送，免去协程帧与结果向量分配。
         * @param Payloads 借用的包视图及其字节，须保持有效至返回。
         * @param Peer 借用的目标端点。
         * @param[out] OutError 同步发送遇到硬错误时写入，成功或未命中时保持空值。
         * @return 命中同步发送或硬错误时返回本次消耗的包数；跨执行域或内核缓冲满需异步等待时返回 std::nullopt。
         */
        [[nodiscard]] virtual auto TrySendBatchSync(
            std::span<const std::span<const std::byte>> Payloads,
            const boost::asio::ip::udp::endpoint& Peer, boost::system::error_code& OutError) noexcept
            -> std::optional<std::size_t>
        {
            (void)Payloads;
            (void)Peer;
            (void)OutError;
            return std::nullopt;
        }

        /**
         * @brief 将一组 QUIC 包按序发往同一端点。
         * @param Payloads 借用的包视图及其字节，须保持有效至等待结束。
         * @param Peer 借用的目标端点，须保持有效至等待结束。
         * @return 等待后按位置返回逐包错误；未覆盖的尾部包视为未发送。
         * @details 默认实现逐包发送，首错后截断。
         * @note 批量实现可能为多个未发送的包返回错误。
         *       Boundary 实现切换到监听执行域；无法派发时可为每包返回取消错误，其他派发异常可传播。
         */
        [[nodiscard]] virtual auto SendBatch(std::span<const std::span<const std::byte>> Payloads,
            const boost::asio::ip::udp::endpoint& Peer)
            -> boost::asio::awaitable<std::vector<boost::system::error_code>>
        {
            std::vector<boost::system::error_code> Results;
            Results.reserve(Payloads.size());
            for (const auto& Payload : Payloads)
            {
                const auto Error = co_await SendTo(Payload, Peer);
                Results.push_back(Error);
                if (Error)
                {
                    break;
                }
            }
            co_return Results;
        }
    };

    /** @brief QUIC server 冷绑定时借用的 Boundary 资源，不转移 socket 最终关闭权。 */
    struct QuicListenerResources final
    {
        /** @brief 监听 socket 的执行器。 */
        boost::asio::any_io_executor Executor;
        /** @brief 协议执行器；为空时协议可使用监听执行器。 */
        boost::asio::any_io_executor ProtocolExecutor;
        /** @brief 与 Boundary 共享的监听 socket。 */
        std::shared_ptr<boost::asio::ip::udp::socket> Socket;
        /** @brief QUIC 握手使用的 TLS 上下文。 */
        std::shared_ptr<boost::asio::ssl::context> Tls;
        /** @brief 使用监听 socket 的发送端口。 */
        std::shared_ptr<QuicDatagramSender> Sender;
    };

    /** @brief protocol worker 的稳定身份与串行执行能力。 */
    struct QuicExecutorSlot final
    {
        /** @brief 执行器所属的 worker 标识。 */
        Prism::WorkerId WorkerId{};
        /** @brief 对应 worker 的执行器。 */
        boost::asio::any_io_executor Executor;
    };

    /** @brief 可供关联选择的 worker 执行器列表。 */
    using QuicExecutorPool = std::vector<QuicExecutorSlot>;
    /** @brief 共享的只读 worker 执行器列表。 */
    using SharedQuicExecutorPool = std::shared_ptr<const QuicExecutorPool>;

    /** @brief QUIC stream/datagram 协议实际需要的独立服务端口。 */
    struct QuicBindingServices final
    {
        /** @brief 监听资源及回包能力。 */
        QuicListenerResources Listener;
        /** @brief 出站流创建服务。 */
        std::shared_ptr<StreamEgress> Streams;
        /** @brief 流转发服务。 */
        std::shared_ptr<StreamRelay> Relay;
        /** @brief 流量观察接收端。 */
        std::shared_ptr<Prism::Foundation::FlowSink> Traffic;
        /** @brief 诊断上下文。 */
        Prism::Diagnose::LogContext Trace{Prism::Diagnose::LogContext::Empty()};
        /** @brief 包关联创建服务。 */
        std::shared_ptr<DatagramAssociationFactory> Associations;
        /** @brief 可供包关联选择的 worker 执行器。 */
        SharedQuicExecutorPool AssociationExecutors;
    };
} // namespace Prism::Contract
