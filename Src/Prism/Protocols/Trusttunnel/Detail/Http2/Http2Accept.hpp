/**
 * @file Http2Accept.hpp
 * @brief TrustTunnel HTTP/2 server carrier、CONNECT request 和认证 owner。
 */

#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Contract/Ingress/InboundAdm.hpp>
#include <Prism/Contract/Ingress/DataPlane.hpp>
#include <Prism/Protocols/Http2/Session.hpp>
#include <Prism/Protocols/Trusttunnel/Codec.hpp>
#include <Prism/Protocols/Trusttunnel/IngressFac.hpp>
#include <Prism/Protocols/Trusttunnel/Http2/Server/Types.hpp>
#include <Prism/Protocols/Trusttunnel/Detail/CarrOwner.hpp>
#include <Prism/Protocols/Http2/Detail/WirePump.hpp>
#include <Prism/Protocols/Trusttunnel/Detail/Http2/DataSubmit.hpp>
#include <Prism/Protocols/Trusttunnel/Detail/Http2/H2Carrier.hpp>
#include <Prism/Protocols/Trusttunnel/Types.hpp>
#include <Prism/Transport/Encrypted.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <tuple>
#include <utility>

namespace Prism::Trusttunnel::Detail
{

    namespace Net = boost::asio;
    namespace H2 = Prism::Http2;
    using Net::experimental::awaitable_operators::operator||;
    /** @brief 交付一次 CONNECT 准备结果或终态的结果通道。 */
    using Http2ReadyChannel = Net::experimental::channel<void(boost::system::error_code, Http2ServerResult)>;

    /**
     * @brief 将失败握手留下的载体交给接入 owner 处理。
     * @param Admission 接入 owner，须保持有效至协程结束。
     * @param Handshake 按值接收的握手结果和剩余载体。
     * @return 等待拒绝或退休尝试结束，交付保留的错误。
     * @details 资源接纳失败时走拒绝路径。
     */
    [[nodiscard]] auto RetireHttp2HandshakeFailure(Prism::Contract::InboundAdm& Admission,
                                                   Prism::Transport::Encrypted::HandshakeResult Handshake)
        -> Net::awaitable<Prism::Fault::Failure>;

    /**
     * @struct Http2WireFailureCell
     * @brief 写泵失败回调到承载和传输的弱引用桥。
     * @details 弱引用在装配期间回填。
     */
    struct Http2WireFailureCell final
    {
        /** @brief 触发统一关闭的载体 owner。 */
        std::weak_ptr<CarrOwner> Carrier;
        /** @brief 接收输出失败的 CONNECT 传输。 */
        std::weak_ptr<H2Carrier> Transport;
    };

    /**
     * @struct Http2DriverParameters
     * @brief HTTP/2 承载驱动在挂起期间持有的状态。
     * @details 共享持有回调和驱动所需资源。
     */
    struct Http2DriverParameters
    {
        /** @brief 提供帧编解码与流控状态的 H2 会话。 */
        std::shared_ptr<H2::Session> Session;
        /** @brief 唯一 HTTP/2 wire 写泵。 */
        std::shared_ptr<Prism::Http2::Detail::WirePump> Wire;
        /** @brief CONNECT 流的双向上层载体。 */
        std::shared_ptr<H2Carrier> Transport;
        /** @brief TLS 加密载体。 */
        std::shared_ptr<Prism::Transport::Encrypted> Encrypted;
        /** @brief 向接入协程交付 CONNECT 准备结果。 */
        std::shared_ptr<Http2ReadyChannel> Ready;
        /** @brief 保存已认证 CONNECT authority 的共享字符串。 */
        std::shared_ptr<std::string> Target;
        /** @brief 本次连接使用的认证配置代次 pin。 */
        SharedWireAuthBinding Binding;
        /** @brief driver、Drain 和物理退休状态。 */
        std::shared_ptr<CarrierLifecycle> Lifecycle;
        /** @brief 统一关闭物理层的 carrier owner。 */
        std::shared_ptr<CarrOwner> Carrier;
        /** @brief 已解析但尚未交付的 CONNECT 结果。 */
        std::optional<Http2ServerResult> PendingReady;
        /** @brief Ready 通道是否已发布首个结果。 */
        bool ReadyPublished{false};
    };

    /**
     * @brief 等待 CONNECT 准备结果。
     * @param Ready 结果通道，须保持有效至协程结束。
     * @param Executor 计时器使用的执行器。
     * @return 等待通道或超时结束，交付准备结果或对应错误。
     */
    [[nodiscard]] auto WaitHttp2ServerReady(const std::shared_ptr<Http2ReadyChannel>& Ready,
                                            Net::any_io_executor Executor)
        -> Net::awaitable<Http2ServerResult>;

    /**
     * @brief 接收并认证服务端 HTTP/2 CONNECT 请求。
     * @details 成功后由调用方接管已认证承载。
     */
    class Http2Accept final : public std::enable_shared_from_this<Http2Accept>
    {
    public:
        /**
         * @brief 接收原始载体和认证绑定，借用 TLS 上下文。
         * @param Request 接入输入；TLS 上下文须保持有效至接入协程结束。
         */
        explicit Http2Accept(Http2AcceptRequest Request)
            : Raw_(std::move(Request.Raw)), SslContext_(Request.SslContext),
              Binding_(std::move(Request.Binding))
        {
        }

        /**
         * @brief 执行 TLS 握手并等待 CONNECT 认证结果。
         * @param Admission 接入 owner，须保持有效至协程结束。
         * @return 等待接入结束；成功返回目标和承载，失败返回接入错误。
         * @details 调用方须保持本对象有效至协程结束。
         */
        [[nodiscard]] auto Run(Prism::Contract::InboundAdm& Admission)
            -> Net::awaitable<std::expected<Http2Accepted, Prism::Fault::Failure>>;

        /**
         * @brief 供模块白盒测试观察已接管 carrier 的 driver 生命周期。
         * @param Transport 已认证并接管 carrier 的运输对象。
         * @return 该 carrier 的生命周期状态。
         */
        [[nodiscard]] static auto
        GetLifecycleForTest(const Prism::Trusttunnel::AuthenticatedTransport& Transport) noexcept
            -> std::shared_ptr<CarrierLifecycle>
        {
            return Transport.Owner_->Lifecycle;
        }

    private:
        /**
         * @brief 排空服务端失败起始的 carrier 并退休输入准入。
         * @param Admission 借用的连接准入 owner，须保持有效至等待结束。
         * @param Owner 借用的 carrier owner 共享引用，须保持有效至等待结束。
         * @param Cause 触发失败退休的首因。
         * @return 等待排空后返回首个真实失败或准入退休结果。
         */
        [[nodiscard]] static auto RetireServerFailure(Prism::Contract::InboundAdm& Admission,
                                                      const std::shared_ptr<CarrOwner>& Owner,
                                                      Prism::Fault::Failure Cause)
            -> Net::awaitable<Prism::Fault::Failure>;

        /**
         * @brief 构建 H2 Session、wire、传输、carrier 和读 driver。
         * @param Encrypted 已完成 TLS 握手的加密载体。
         * @param Admission 借用的连接准入 owner，须保持有效至等待结束。
         * @param Binding 本次连接认证配置代次 pin。
         * @return 成功返回已启动的驱动参数；失败返回退休结果。
         */
        [[nodiscard]] static auto PrepareServerDriver(std::shared_ptr<Prism::Transport::Encrypted> Encrypted,
                                                      Prism::Contract::InboundAdm& Admission,
                                                      SharedWireAuthBinding Binding)
            -> Net::awaitable<std::expected<std::shared_ptr<Http2DriverParameters>, Prism::Fault::Failure>>;

        /**
         * @brief 解析首个 CONNECT 头字段并认证。
         * @param Parameters 当前连接驱动状态。
         * @param StreamId 收到头字段的流 ID。
         * @param Headers 只借用至回调返回的头字段。
         */
        static auto HandleHeaders(Http2DriverParameters& Parameters, std::int32_t StreamId,
                                  const H2::HeaderList& Headers)
            -> void;

        /**
         * @brief 发布首个 CONNECT 准备结果。
         * @param Parameters 当前连接驱动状态。
         * @param Result 要交付的准备结果。
         */
        static auto PublishReady(Http2DriverParameters& Parameters, Http2ServerResult Result)
            -> void;

        /**
         * @brief 发布已暂存的 CONNECT 准备结果。
         * @param Parameters 当前连接驱动状态。
         */
        static auto PublishPendingReady(Http2DriverParameters& Parameters)
            -> void;

        /**
         * @brief 将绑定流的 DATA 同步复制到接收载体。
         * @param Parameters 当前连接驱动状态。
         * @param StreamId 收到 DATA 的流 ID。
         * @param Data 只借用至同步复制结束的 DATA。
         */
        static auto HandleData(Http2DriverParameters& Parameters, std::int32_t StreamId,
                               std::span<const std::byte> Data)
            -> void;

        /**
         * @brief 处理绑定流的远端结束或重置。
         * @param Parameters 当前连接驱动状态。
         * @param Closure 流 ID、关闭类别和 HTTP/2 错误码。
         */
        static auto HandleStreamClose(Http2DriverParameters& Parameters,
                                      const Prism::Http2::StreamReceiveClosure& Closure)
            -> void;

        /**
         * @brief 收尾 driver 并释放其共享状态。
         * @param Driver 要收尾的驱动状态。
         * @param Failure 驱动终态。
         */
        static auto FinishDriver(const std::shared_ptr<Http2DriverParameters>& Driver,
                                 const Prism::Fault::Failure Failure)
            -> void;

        /** @brief 处理 HTTP/2 服务端驱动的完成结果。 */
        struct DriverCompletion final
        {
            /** @brief 完成回调期间保活的 driver 生命周期。 */
            std::shared_ptr<CarrierLifecycle> Lifecycle;
            /** @brief driver 参数与资源 owner。 */
            std::shared_ptr<Http2DriverParameters> Driver;

            /**
             * @brief 处理 driver 协程的未捕获异常并发布完成。
             * @param Exception 协程未捕获异常。
             */
            auto operator()(std::exception_ptr Exception)
                -> void;
        };

        /**
         * @brief 在加密载体执行器启动服务端 driver。
         * @param Driver 要启动并保活的驱动状态。
         * @return 成功表示协程已受理；失败返回启动错误。
         */
        static auto StartDriver(const std::shared_ptr<Http2DriverParameters>& Driver)
            -> Prism::Fault::Failure;

        /**
         * @brief 驱动服务端 wire 读取、控制帧刷新和终态收尾。
         * @param Driver 保活到驱动退出的参数。
         * @return 在 driver 收尾后结束；完成通知由协程完成回调发布。
         */
        static auto RunDriver(std::shared_ptr<Http2DriverParameters> Driver)
            -> Net::awaitable<void>;

        /** @brief 首次握手消费的入站载体。 */
        SharedIoCarrier Raw_;
        /** @brief 借用到握手和 driver 构建结束的服务端 TLS 上下文。 */
        Net::ssl::context& SslContext_;
        /** @brief 移交给 carrier owner 的认证配置代次 pin。 */
        SharedWireAuthBinding Binding_;
    };
} // namespace Prism::Trusttunnel::Detail
