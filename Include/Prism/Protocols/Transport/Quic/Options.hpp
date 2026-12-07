/**
 * @file Options.hpp
 * @brief 原生 QUIC 端点配置、服务端回调与连接标识。
 */

#pragma once

#include <Prism/Contracts/Services/Quic.hpp>
#include <Prism/Contracts/Transport/QuicConnection.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Protocols/Transport/Quic/PacketLink.hpp>
#include <Prism/Protocols/Transport/Quic/StreamLink.hpp>

#include <boost/asio/any_io_executor.hpp>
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

    /** @brief 随机源回调；返回 1 表示成功，其他值表示随机源失败。 */
    using RandomSource = std::function<int(std::uint8_t*, int)>;

    /** @brief 在不改变连接代次身份的前提下，把预分配 Native CID 随既有 generation pin 交付。 */
    class ServerConnectionIdGeneration final : public Prism::Foundation::GenerationLifetime
    {
    public:
        /**
         * @brief 用代次和预分配连接标识构造持有对象。
         * @param Generation 按值接收的原代次句柄。
         * @param ServerConnectionId 要保存的服务端连接标识。
         */
        ServerConnectionIdGeneration(Prism::Foundation::GenerationPin Generation,
            Prism::Contract::QuicServerConnectionId ServerConnectionId) noexcept
            : Generation_(std::move(Generation)), ServerConnectionId_(ServerConnectionId)
        {
        }

        /**
         * @brief 获取原代次的标识。
         * @return 原代次标识；代次句柄为空时返回默认标识。
         */
        [[nodiscard]] auto Id() const noexcept
            -> Prism::GenerationId override
        {
            if (Generation_)
            {
                return Generation_->Id();
            }
            return Prism::GenerationId{};
        }

        /**
         * @brief 获取保存的服务端连接标识。
         * @return 指向本对象内标识的引用，本对象销毁时失效。
         */
        [[nodiscard]] auto ServerConnectionId() const noexcept
            -> const Prism::Contract::QuicServerConnectionId&
        {
            return ServerConnectionId_;
        }

    private:
        /** @brief 保活原配置代次的句柄。 */
        Prism::Foundation::GenerationPin Generation_;
        /** @brief 按值保存的服务端连接标识。 */
        Prism::Contract::QuicServerConnectionId ServerConnectionId_;
    };

    /**
     * @brief 按需将服务端连接标识附着到代次句柄。
     * @param Generation 按值接收的原代次句柄。
     * @param ServerConnectionId 可选的服务端连接标识。
     * @return 有标识时返回包含该标识的新句柄，否则返回原句柄。
     */
    [[nodiscard]] inline auto AttachServerConnectionId(Prism::Foundation::GenerationPin Generation,
        const std::optional<Prism::Contract::QuicServerConnectionId>& ServerConnectionId)
        -> Prism::Foundation::GenerationPin
    {
        if (!ServerConnectionId)
        {
            return Generation;
        }
        return std::make_shared<const ServerConnectionIdGeneration>(std::move(Generation),
            *ServerConnectionId);
    }

    /** @brief 服务端连接生命周期事件的阶段。 */
    enum class ServerLifecycleStage : std::uint8_t
    {
        /** @brief 收到数据包。 */
        PacketReceived,
        /** @brief Initial 包被拒绝。 */
        InitialRejected,
        /** @brief 服务端连接已初始化。 */
        ServerInitialized,
        /** @brief 服务端连接初始化失败。 */
        ServerInitializationFailed,
        /** @brief TLS 已初始化。 */
        TlsInitialized,
        /** @brief TLS 初始化失败。 */
        TlsInitializationFailed,
        /** @brief 数据包被接纳。 */
        PacketAccepted,
        /** @brief 数据包被拒绝。 */
        PacketRejected,
        /** @brief TLS 握手完成。 */
        TlsHandshakeComplete,
        /** @brief ALPN 校验失败。 */
        AlpnRejected,
        /** @brief 服务端名称校验失败。 */
        ServerNameRejected,
        /** @brief 连接已建立。 */
        Established,
        /** @brief 包被丢弃。 */
        DatagramDropped,
        /** @brief 连接已关闭。 */
        Closed,
    };

    /** @brief 服务端生命周期阶段及其附带代码。 */
    struct ServerLifecycleEvent final
    {
        /** @brief 当前事件的阶段。 */
        ServerLifecycleStage Stage{ServerLifecycleStage::PacketReceived};
        /** @brief 该阶段附带的代码。 */
        std::int64_t Code{0};
    };

    /** @brief 接收服务端连接生命周期事件的回调。 */
    using ServerLifecycleHandler = std::function<void(ServerLifecycleEvent)>;

    /**
     * @brief 获取生命周期阶段名称。
     * @param Stage 要查询的阶段。
     * @return 静态名称视图；未知枚举值返回 Unknown。
     */
    [[nodiscard]] constexpr auto ServerLifecycleStageName(const ServerLifecycleStage Stage) noexcept
        -> std::string_view
    {
        switch (Stage)
        {
        case ServerLifecycleStage::PacketReceived:
            return "PacketReceived";
        case ServerLifecycleStage::InitialRejected:
            return "InitialRejected";
        case ServerLifecycleStage::ServerInitialized:
            return "ServerInitialized";
        case ServerLifecycleStage::ServerInitializationFailed:
            return "ServerInitializationFailed";
        case ServerLifecycleStage::TlsInitialized:
            return "TlsInitialized";
        case ServerLifecycleStage::TlsInitializationFailed:
            return "TlsInitializationFailed";
        case ServerLifecycleStage::PacketAccepted:
            return "PacketAccepted";
        case ServerLifecycleStage::PacketRejected:
            return "PacketRejected";
        case ServerLifecycleStage::TlsHandshakeComplete:
            return "TlsHandshakeComplete";
        case ServerLifecycleStage::AlpnRejected:
            return "AlpnRejected";
        case ServerLifecycleStage::ServerNameRejected:
            return "ServerNameRejected";
        case ServerLifecycleStage::Established:
            return "Established";
        case ServerLifecycleStage::DatagramDropped:
            return "DatagramDropped";
        case ServerLifecycleStage::Closed:
            return "Closed";
        }
        return "Unknown";
    }

    /**
     * @brief 原生 QUIC 服务端连接参数
     * @details 依赖已绑定的 UDP 入口。
     * @note 入口 socket 由 Boundary 最终关闭；TLS 和 generation 以共享句柄保活。
     * @note 已注册执行域由服务端保活；外部执行域由调用方保活至最后句柄释放。
     * @note 首个 Initial 后初始化；取消、半关闭和排空在连接执行器上执行。
     */
    struct ServerOptions
    {
        /** @brief 接收 ALPN 并返回连接接入结果；失败会中止原生回调。
         * @note 后续流和包状态由原生连接持有；调用方须先预约再构造适配器。
         * @note 拒绝时资源仍由原生服务端负责最终关闭。
         */
        using EstablishedHandler = std::function<std::expected<void, Prism::Fault::Failure>(std::string)>;
        /** @brief 启动连接后接收服务端共享句柄的回调。 */
        using StartedHandler = std::function<void(std::shared_ptr<Server>)>;
        /** @brief 接纳对端双向流提供者的回调；失败返回错误。 */
        using StreamHandler = std::function<std::expected<void, Prism::Fault::Failure>(SharedStreamProvider)>;
        /** @brief 接纳对端单向流提供者的回调；失败返回错误。 */
        using UnidirectionalHandler =
            std::function<std::expected<void, Prism::Fault::Failure>(SharedStreamProvider)>;
        /** @brief 接纳包提供者的回调；失败返回错误。 */
        using DatagramHandler =
            std::function<std::expected<void, Prism::Fault::Failure>(SharedDatagramProvider)>;
        /** @brief 连接关闭时调用的通知回调。 */
        using ClosedHandler = std::function<void()>;
        /** @brief 按标签和上下文导出 TLS 密钥材料的回调。 */
        using KeyingMaterialExporter =
            std::function<bool(std::span<std::uint8_t>, std::span<const std::uint8_t>, std::string_view)>;
        /** @brief 接收密钥材料导出回调并返回接纳结果的回调。 */
        using ExporterHandler =
            std::function<std::expected<void, Prism::Fault::Failure>(KeyingMaterialExporter)>;
        /** @brief 接收原对端与新对端并返回路径接纳结果的回调。 */
        using PeerChangeHandler = std::function<std::expected<void, Prism::Fault::Failure>(
            const Net::ip::udp::endpoint& Current, const Net::ip::udp::endpoint& Candidate)>;

        /** @brief 所有 native ngtcp2/ingress consumer 串行操作。 */
        Net::any_io_executor Executor{};
        /** @brief datagram 协议状态执行器；空时复用 Executor。 */
        Net::any_io_executor ProtocolExecutor{};
        /** @brief listener 拥有的已绑定 UDP socket。 */
        std::shared_ptr<Net::ip::udp::socket> Socket{};
        /** @brief 共享持有的 TLS 1.3 服务端上下文。 */
        std::shared_ptr<Net::ssl::context> TlsContext{};
        /** @brief Boundary 所有的 QUIC UDP 发包端口。 */
        std::shared_ptr<Prism::Contract::QuicDatagramSender> Sender{};
        /** @brief 可注入的随机源；缺省使用 BoringSSL RAND_bytes。 */
        RandomSource Random{};
        /** @brief 由单 listener producer 注入 owned 包；true 时只启动 ingress consumer。 */
        bool ExternalReceive{false};
        /** @brief 非空时 negotiated ALPN 必须精确匹配。 */
        std::string ExpectedAlpn{};
        /** @brief 非空时 TLS SNI 必须精确匹配。 */
        std::string ExpectedServerName{};
        /** @brief 每条连接同时打开的对端双向流上限；native close 回执后归还额度。 */
        std::size_t MaxStreams{64};
        /** @brief Native inbox 包上限；配置验证拒绝 0。 */
        std::size_t MaxDatagrams{64};
        /** @brief 握手完成后接纳协商协议的回调。 */
        EstablishedHandler OnEstablished{};
        /** @brief 启动后接收服务端共享句柄的回调。 */
        StartedHandler OnStarted{};
        /** @brief 接纳对端双向流提供者的回调。 */
        StreamHandler OnStream{};
        /** @brief 接纳对端单向流提供者的回调。 */
        UnidirectionalHandler OnUnidirectional{};
        /** @brief 接纳包提供者的回调。 */
        DatagramHandler OnDatagram{};
        /** @brief 连接关闭通知回调。 */
        ClosedHandler OnClosed{};
        /** @brief 接纳 TLS 密钥材料导出器的回调。 */
        ExporterHandler OnExporter{};
        /** @brief 接收连接生命周期事件的回调。 */
        ServerLifecycleHandler OnLifecycle{};
        /** @brief 该连接的原配置代次材料。 */
        Prism::Foundation::GenerationPin Generation{};
        /** @brief 显式 CID；为空时尝试读取代次标识，否则尝试随机生成。 */
        std::optional<Prism::Contract::QuicServerConnectionId> ServerConnectionId{};
        /** @brief 握手截止时间，必须为正。 */
        std::chrono::milliseconds HandshakeTimeout{5000};
        /** @brief QUIC 连接空闲期限，必须为正。 */
        std::chrono::milliseconds IdleTimeout{30000};
        /** @brief 控制线程缓存的 listener 地址；external receive 在 native executor 上只读此值。 */
        Net::ip::udp::endpoint LocalEndpoint{};
        /** @brief 在 Native executor 内、路径验证成功后调用；失败会关闭当前连接。 */
        PeerChangeHandler OnPeerChange{};

        /**
         * @brief 获取显式配置或代次句柄中的服务端连接标识。
         * @return 优先返回显式标识，其次返回代次携带的标识；均不存在时返回空值。
         */
        [[nodiscard]] auto ResolveServerConnectionId() const noexcept
            -> std::optional<Prism::Contract::QuicServerConnectionId>
        {
            if (ServerConnectionId)
            {
                return ServerConnectionId;
            }
            if (const auto GenerationValue =
                    std::dynamic_pointer_cast<const ServerConnectionIdGeneration>(Generation))
            {
                return GenerationValue->ServerConnectionId();
            }
            return std::nullopt;
        }
    };

    /**
     * @brief 原生 QUIC 客户端连接参数
     */
    struct ClientOptions
    {
        /** @brief 所有 QUIC 操作使用的执行器。 */
        Net::any_io_executor Executor{};
        /** @brief datagram 协议状态执行器；空时复用 Executor。 */
        Net::any_io_executor ProtocolExecutor{};
        /** @brief 已绑定 UDP socket。 */
        std::shared_ptr<Net::ip::udp::socket> Socket{};
        /** @brief 服务端 UDP 端点。 */
        Net::ip::udp::endpoint Peer{};
        /** @brief 共享持有的 TLS 1.3 客户端上下文。 */
        std::shared_ptr<Net::ssl::context> TlsContext{};
        /** @brief TLS 服务器名称指示（SNI）。 */
        std::string ServerName{};
        /** @brief 可注入的随机源；缺省使用 BoringSSL RAND_bytes。 */
        RandomSource Random{};
        /** @brief 握手截止时间，必须为正。 */
        std::chrono::milliseconds HandshakeTimeout{5000};
        /** @brief QUIC 连接空闲期限，必须为正。 */
        std::chrono::milliseconds IdleTimeout{30000};
    };

} // namespace Prism::Quic
