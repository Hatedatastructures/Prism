/**
 * @file Native.hpp
 * @brief Prism 原生 ngtcp2 QUIC 客户端、服务端与网关入口
 * @details 将原生 QUIC 流和数据报暴露为提供者。
 * @note ngtcp2 调用在连接执行器上串行进行。
 */

#pragma once

#include <Prism/Contract/Ingress/QuicConn.hpp>
#include <Prism/Contract/Services/Quic.hpp>
#include <Prism/Foundation/Executor/IoCtxOwner.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Generation/Lifetime.hpp>
#include <Prism/Protocols/Quic/Datagram/DgramLink.hpp>
#include <Prism/Protocols/Quic/Native/Options.hpp>
#include <Prism/Protocols/Quic/StreamLink.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/ssl/context.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace Prism::Quic
{

    namespace Net = boost::asio;

    class Server;

    /**
     * @brief 原生 QUIC 连接的分阶段就绪状态。
     * @details 握手完成后仍需显式标记协议就绪。
     */
    struct NativeConnectionHealth final
    {
        /** @brief socket 就绪标志。 */
        bool SocketReady{false};
        /** @brief 接收循环就绪标志。 */
        bool ReceiveLoopReady{false};
        /** @brief QUIC 握手就绪标志。 */
        bool HandshakeReady{false};
        /** @brief 上层协议已标记就绪。 */
        bool ProtocolReady{false};
        /** @brief 连接关闭标志。 */
        bool Closed{false};
        /** @brief 是否记录了连接的有界失败。 */
        bool BoundedFailure{false};
        /** @brief 接收缓冲或入队失败而丢弃的数据报数，达到上限后饱和。 */
        std::uint64_t DroppedDatagrams{0};

        /**
         * @brief 检查所有就绪阶段及关闭状态。
         * @return 全部就绪且未关闭、未受边界限制时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Healthy() const noexcept
            -> bool
        {
            return SocketReady && ReceiveLoopReady && HandshakeReady && ProtocolReady && !Closed &&
                !BoundedFailure;
        }
    };

    /** @brief Boundary 包分发只需的最小连接状态，避免热路径读取完整健康快照。 */
    struct NativeConnectionState final
    {
        /** @brief QUIC 握手是否已就绪。 */
        bool HandshakeReady{false};
        /** @brief 连接是否已关闭。 */
        bool Closed{false};
    };

    namespace Detail
    {
        class NativeConn;
        struct NativeReceiveTestAccess;
    } // namespace Detail

    /**
     * @brief 单连接原生 QUIC 客户端
     */
    class Client final : public std::enable_shared_from_this<Client>
    {
    public:
        /**
         * @brief 根据客户端配置创建原生连接。
         * @param Options 调用期间借用的配置；连接按值保存所需配置。
         */
        explicit Client(const ClientOptions& Options);
        /** @brief 请求关闭所持连接；析构不等待排空。 */
        ~Client() noexcept;

        /**
         * @brief 禁止复制客户端。
         * @param 1 不可复制的客户端。
         */
        Client(const Client&) = delete;
        /**
         * @brief 禁止复制赋值客户端。
         * @param 1 不可复制的客户端。
         * @return 此操作已删除，不产生结果。
         */
        auto operator=(const Client&)
            -> Client& = delete;

        /** @brief 启动 UDP 接收循环并发送 QUIC Initial */
        auto Start()
            -> void;

        /**
         * @brief 等待 QUIC 握手结果。
         * @return 握手成功返回 true；连接关闭、预约失败或握手失败返回 false。
         */
        [[nodiscard]] auto WaitHandshake()
            -> Net::awaitable<bool>;

        /**
         * @brief 在连接执行器上登记上层协议已完成绑定。
         * @return 登记成功返回 true；连接关闭或握手未成功时返回 false。
         */
        [[nodiscard]] auto MarkProtocolReady()
            -> Net::awaitable<bool>;

        /**
         * @brief 打开本端发起的双向流。
         * @return owning provider；关闭为 Canceled，握手未就绪为 Blocked，ngtcp2 失败保留原类别和值。
         * @note StreamProvider 持有本连接的单流 owner；最终流关闭由 QUIC connection owner 完成。
         */
        [[nodiscard]] auto OpenBidirectionalStream()
            -> Net::awaitable<std::expected<SharedStreamProvider, Prism::Fault::Failure>>;

        /**
         * @brief 打开本端发起的单向流。
         * @return owning provider；关闭为 Canceled，握手未就绪为 Blocked，ngtcp2 失败保留原类别和值。
         * @note StreamProvider 持有本连接的单流 owner；最终流关闭由 QUIC connection owner 完成。
         */
        [[nodiscard]] auto OpenUnidirectionalStream()
            -> Net::awaitable<std::expected<SharedStreamProvider, Prism::Fault::Failure>>;

        /**
         * @brief 接收服务端发起的单向流。
         * @return owning provider；本端关闭为 Canceled，真实 channel 或 native 错误保留其失败原因。
         * @note 成功将队列中的单流 owner 移交给调用者；connection owner 负责最终关闭。
         */
        [[nodiscard]] auto AcceptUnidirectionalStream()
            -> Net::awaitable<std::expected<SharedStreamProvider, Prism::Fault::Failure>>;

        /**
         * @brief 从已完成的 TLS 会话导出密钥材料。
         * @param[out] Output 接收密钥材料的非空缓冲。
         * @param Label 同步借用的非空标签。
         * @param Context 同步借用的上下文。
         * @return 导出成功返回 true，否则返回 false。
         */
        [[nodiscard]] auto ExportKeyingMaterial(std::span<std::uint8_t> Output,
            std::span<const std::uint8_t> Label, std::string_view Context) const
            -> bool;

        /**
         * @brief 获取此连接的数据报提供者。
         * @return 共享提供者；连接不可用时为空。
         */
        [[nodiscard]] auto Datagram() const
            -> SharedDatagramProvider;

        /** @brief 请求关闭连接并取消相关操作；物理退休须等待 Drain。 */
        auto Close()
            -> void;

        /**
         * @brief 请求关闭并等待连接排空。
         * @return 等待排空尝试结束；成功无值，失败返回错误。
         * @note 物理退休由 IsRetired 单独确认。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 读取原生连接的物理退休状态。
         * @return 没有连接或连接已退休时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool;

        /**
         * @brief 获取连接的分阶段就绪状态。
         * @return 健康状态快照；连接不可用时返回关闭状态。
         */
        [[nodiscard]] auto Health() const noexcept
            -> NativeConnectionHealth;

    private:
        /**
         * @brief 保活原生连接并等待其排空尝试。
         * @param Connection 按值持有的连接句柄，可为空。
         * @return 等待结束后返回排空结果；句柄为空时成功无值。
         */
        [[nodiscard]] static auto DrainConnection(std::shared_ptr<Detail::NativeConn> Connection)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;
        /** @brief 客户端持有的原生连接。 */
        std::shared_ptr<Detail::NativeConn> Connection_;
    };

    /**
     * @brief 单连接原生 QUIC 服务端，所有共享句柄保活原 Io/PMR、TLS 和 generation。
     * @details Drain 尝试排空真实 I/O。
     * @note 排空完成后 Close 和析构不再投递；材料先构造、连接先析构，不强持 Runtime 或 Worker。
     */
    class Server final : public std::enable_shared_from_this<Server>
    {
    public:
        /**
         * @brief 根据服务端配置创建原生连接。
         * @param Options 调用期间借用的配置；服务端保存所需的值和共享句柄。
         */
        explicit Server(const ServerOptions& Options);
        /** @brief 请求关闭所持连接；析构不等待排空。 */
        ~Server() noexcept;

        /**
         * @brief 禁止复制服务端。
         * @param 1 不可复制的服务端。
         */
        Server(const Server&) = delete;
        /**
         * @brief 禁止复制赋值服务端。
         * @param 1 不可复制的服务端。
         * @return 此操作已删除，不产生结果。
         */
        auto operator=(const Server&)
            -> Server& = delete;

        /** @brief 启动服务端连接；外部接收模式由调用方继续注入数据包。 */
        auto Start()
            -> void;

        /**
         * @brief 将 CID owner 路由的 UDP payload 与 peer 复制进有界 ingress queue。
         * @param Data 同步借用的数据包字节。
         * @param Peer 同步借用的对端地址。
         * @return true 表示完整包已接纳；false 表示关闭、空包或任一队列预算已满。
         * @note 调用方保持单 producer 串行调用。返回 true 仅表示异步接纳，不表示 ngtcp2 已解析。
         */
        [[nodiscard]] auto ReceivePacket(std::span<const std::byte> Data, const Net::ip::udp::endpoint& Peer)
            -> bool;

        /**
         * @brief 等待 QUIC 握手结果。
         * @return 握手成功返回 true；连接关闭、预约失败或握手失败返回 false。
         */
        [[nodiscard]] auto WaitHandshake()
            -> Net::awaitable<bool>;

        /**
         * @brief 在连接执行器上登记上层协议已完成绑定。
         * @return 登记成功返回 true；连接关闭或握手未成功时返回 false。
         */
        [[nodiscard]] auto MarkProtocolReady()
            -> Net::awaitable<bool>;

        /**
         * @brief 接收下一个对端发起的双向流。
         * @return owning provider；本端关闭为 Canceled，真实 channel 或 native 错误保留其失败原因。
         * @note 成功将队列中的单流 owner 移交给调用者；connection owner 负责最终关闭。
         */
        [[nodiscard]] auto AcceptBidirectionalStream()
            -> Net::awaitable<std::expected<SharedStreamProvider, Prism::Fault::Failure>>;

        /**
         * @brief 打开服务端发起的单向流。
         * @return owning provider；关闭为 Canceled，握手未就绪为 Blocked，ngtcp2 失败保留原类别和值。
         * @note StreamProvider 持有本连接的单流 owner；最终流关闭由 QUIC connection owner 完成。
         */
        [[nodiscard]] auto OpenUnidirectionalStream()
            -> Net::awaitable<std::expected<SharedStreamProvider, Prism::Fault::Failure>>;

        /**
         * @brief 接收客户端发起的单向流。
         * @return owning provider；本端关闭为 Canceled，真实 channel 或 native 错误保留其失败原因。
         * @note 成功将队列中的单流 owner 移交给调用者；connection owner 负责最终关闭。
         */
        [[nodiscard]] auto AcceptUnidirectionalStream()
            -> Net::awaitable<std::expected<SharedStreamProvider, Prism::Fault::Failure>>;

        /**
         * @brief 从已完成的 TLS 会话导出密钥材料。
         * @param[out] Output 接收密钥材料的非空缓冲。
         * @param Label 同步借用的非空标签。
         * @param Context 同步借用的上下文。
         * @return 导出成功返回 true，否则返回 false。
         */
        [[nodiscard]] auto ExportKeyingMaterial(std::span<std::uint8_t> Output,
            std::span<const std::uint8_t> Label, std::string_view Context) const
            -> bool;

        /**
         * @brief 获取此连接的数据报提供者。
         * @return 共享提供者；连接不可用时为空。
         */
        [[nodiscard]] auto Datagram() const
            -> SharedDatagramProvider;

        /** @brief 请求关闭连接；共享入口 socket 仍归 listener 所有。 */
        auto Close()
            -> void;

        /**
         * @brief 请求关闭并等待原生连接排空。
         * @return 等待排空尝试结束；成功无值，失败返回保留的错误。
         * @note 须驱动原执行器；物理退休可通过 IsRetired 查询。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 读取服务端持有资源的物理退休状态。
         * @return 连接、TLS 上下文和启动回调均已释放时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool;

        /**
         * @brief 获取连接的分阶段就绪状态。
         * @return 健康状态快照；连接不可用时返回关闭状态。
         */
        [[nodiscard]] auto Health() const noexcept
            -> NativeConnectionHealth;

        /**
         * @brief 读取包分发所需的握手和关闭状态。
         * @return 连接状态快照；连接不可用时返回关闭状态。
         */
        [[nodiscard]] auto State() const noexcept
            -> NativeConnectionState;

    private:
        /** @brief 原生接收行为测试的访问入口。 */
        friend struct Detail::NativeReceiveTestAccess;

        /** @brief 可用时保活连接执行域的共享句柄。 */
        std::shared_ptr<Prism::Executor::IoCtxOwner> Context_;
        /** @brief 保活连接配置代次的句柄。 */
        Prism::Foundation::GenerationPin Generation_;
        /** @brief 保活服务端 TLS 上下文的句柄。 */
        std::shared_ptr<Net::ssl::context> TlsContext_;
        /** @brief 服务端持有的原生连接。 */
        std::shared_ptr<Detail::NativeConn> Connection_;
        /** @brief Native 已物理退休后的首轮 Drain 失败；保留首因供后续 Drain 读取。 */
        Prism::Fault::Failure RetiredDrainFailure_{};
        /** @brief 启动时接收服务端句柄的回调。 */
        ServerOptions::StartedHandler OnStarted_;
        /**
         * @brief 保活服务端并等待原生连接排空。
         * @param Owner 按值持有的服务端句柄。
         * @return 等待结束后成功无值；排空失败或尚未退休时返回错误。
         */
        [[nodiscard]] static auto DrainOwned(std::shared_ptr<Server> Owner)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;
    };

    /**
     * @brief 原生 QUIC 单连接网关门面
     * @details 多连接监听与 CID 路由由外层负责。
     */
    class Gateway final
    {
    public:
        /**
         * @brief 根据服务端配置创建单连接网关。
         * @param Options 按值接收的服务端配置。
         */
        explicit Gateway(ServerOptions Options);
        /** @brief 释放持有的服务端引用；析构不等待排空。 */
        ~Gateway() noexcept = default;

        /**
         * @brief 禁止复制网关。
         * @param 1 不可复制的网关。
         */
        Gateway(const Gateway&) = delete;
        /**
         * @brief 禁止复制赋值网关。
         * @param 1 不可复制的网关。
         * @return 此操作已删除，不产生结果。
         */
        auto operator=(const Gateway&)
            -> Gateway& = delete;

        /** @brief 启动所持服务端连接。 */
        auto Start()
            -> void;
        /**
         * @brief 等待服务端握手结果。
         * @return 握手成功返回 true，否则返回 false。
         */
        [[nodiscard]] auto WaitHandshake()
            -> Net::awaitable<bool>;
        /**
         * @brief 登记上层协议已完成绑定。
         * @return 登记成功返回 true，否则返回 false。
         */
        [[nodiscard]] auto MarkProtocolReady()
            -> Net::awaitable<bool>;
        /**
         * @brief 接收对端发起的双向流。
         * @return 等待接收结束；成功返回共享流提供者，失败返回错误。
         */
        [[nodiscard]] auto AcceptBidirectionalStream()
            -> Net::awaitable<std::expected<SharedStreamProvider, Prism::Fault::Failure>>;
        /**
         * @brief 打开服务端发起的单向流。
         * @return 等待开流结束；成功返回共享流提供者，失败返回错误。
         */
        [[nodiscard]] auto OpenUnidirectionalStream()
            -> Net::awaitable<std::expected<SharedStreamProvider, Prism::Fault::Failure>>;
        /**
         * @brief 接收对端发起的单向流。
         * @return 等待接收结束；成功返回共享流提供者，失败返回错误。
         */
        [[nodiscard]] auto AcceptUnidirectionalStream()
            -> Net::awaitable<std::expected<SharedStreamProvider, Prism::Fault::Failure>>;
        /**
         * @brief 从服务端 TLS 会话导出密钥材料。
         * @param[out] Output 接收密钥材料的非空缓冲。
         * @param Label 同步借用的非空标签。
         * @param Context 同步借用的上下文。
         * @return 导出成功返回 true，否则返回 false。
         */
        [[nodiscard]] auto ExportKeyingMaterial(std::span<std::uint8_t> Output,
            std::span<const std::uint8_t> Label, std::string_view Context) const
            -> bool;
        /**
         * @brief 获取服务端数据报提供者。
         * @return 共享提供者；连接不可用时为空。
         */
        [[nodiscard]] auto Datagram() const
            -> SharedDatagramProvider;
        /** @brief 请求关闭服务端连接。 */
        auto Close()
            -> void;

        /**
         * @brief 请求关闭并等待服务端连接排空。
         * @return 等待排空尝试结束；成功无值，失败返回错误。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 读取所持服务端的物理退休状态。
         * @return 服务端为空或已退休时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool;

        /**
         * @brief 获取所持服务端的连接就绪状态。
         * @return 健康状态快照；服务端不可用时返回关闭状态。
         */
        [[nodiscard]] auto Health() const noexcept
            -> NativeConnectionHealth;

        /**
         * @brief 获取门面持有的单连接服务端。
         * @return 共享服务端句柄。
         */
        [[nodiscard]] auto Connection() const noexcept
            -> std::shared_ptr<Server>
        {
            return Server_;
        }

    private:
        /** @brief 网关持有的单连接服务端。 */
        std::shared_ptr<Server> Server_;
    };

} // namespace Prism::Quic

// 公共 QUIC 门面、provider 和 Native connection 契约聚合。
#include <Prism/Protocols/Quic/Native/NativeConn.hpp>
