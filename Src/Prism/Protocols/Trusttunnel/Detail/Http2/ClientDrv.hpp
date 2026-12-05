/**
 * @file ClientDrv.hpp
 * @brief TrustTunnel HTTP/2 client 的 driver、accepted state 与真实退休 owner。
 */
#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Contract/Ingress/InboundAdm.hpp>
#include <Prism/Protocols/Http2/Session.hpp>
#include <Prism/Protocols/Trusttunnel/Codec.hpp>
#include <Prism/Protocols/Trusttunnel/Detail/ClientIo.hpp>
#include <Prism/Protocols/Trusttunnel/Detail/CarrOwner.hpp>
#include <Prism/Protocols/Trusttunnel/Detail/Http2/H2Carrier.hpp>
#include <Prism/Protocols/Http2/Detail/WirePump.hpp>
#include <Prism/Protocols/Trusttunnel/Http2/Client/Types.hpp>
#include <Prism/Protocols/Trusttunnel/Types.hpp>
#include <Prism/Transport/Encrypted.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <span>
#include <string>
#include <system_error>
#include <tuple>
#include <utility>

namespace Prism::Trusttunnel::Detail
{
    namespace Net = boost::asio;
    namespace H2 = Prism::Http2;
    using Net::experimental::awaitable_operators::operator||;

    /** @brief TLS 客户端握手输入；TLS 上下文由外部持有。 */
    struct Http2TlsClientRequest final
    {
        /** @brief 共享持有的原始载体。 */
        SharedIoCarrier Raw;
        /** @brief 借用的 TLS 上下文，须有效至握手返回。 */
        Net::ssl::context& SslContext;
        /** @brief 服务端名称。 */
        std::string ServerName;
    };

    /** @brief 交付一次 CONNECT 响应或终态的结果通道。 */
    using Http2ResponseChannel =
        Net::experimental::channel<void(boost::system::error_code, Http2ClientResult)>;

    /** @brief 保存 HTTP/2 客户端载体、驱动和退休状态。 */
    struct Http2ClientState final
    {
        /**
         * @brief 在指定执行器创建客户端生命周期。
         * @param ExecutorValue driver、通道和载体使用的执行器。
         */
        explicit Http2ClientState(Net::any_io_executor ExecutorValue)
            : Domain(std::move(ExecutorValue)), Lifecycle(std::make_shared<CarrierLifecycle>(Domain))
        {
        }

        /**
         * @brief 获取客户端状态的执行器。
         * @return 用于驱动的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor
        {
            return Domain;
        }

        /**
         * @brief 请求关闭底层载体。
         * @return 载体关闭请求的结果；无载体或已退休时返回成功。
         */
        [[nodiscard]] auto Close()
            -> Prism::IoCarrier::ControlResult;

        /**
         * @brief 请求取消底层载体操作。
         * @return 载体取消请求的结果；无载体或已退休时返回成功。
         */
        [[nodiscard]] auto Cancel()
            -> Prism::IoCarrier::ControlResult;

        /**
         * @brief 等待底层载体的排空尝试。
         * @return 等待结束后返回结果；交换结束后的部分拆除错误会被过滤。
         * @note 实际退休状态须通过 IsRetired 查询。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 查询载体是否已退休并释放本状态持有的资源。
         * @return 已退休时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool
        {
            return Retired.load(std::memory_order_acquire);
        }

        /** @brief 绑定会话、wire 和 carrier 使用的执行器。 */
        Net::any_io_executor Domain;
        /** @brief TLS 加密载体。 */
        std::shared_ptr<Prism::Transport::Encrypted> Encrypted;
        /** @brief 提供帧编解码与流控状态的 H2 会话。 */
        std::shared_ptr<H2::Session> Session;
        /** @brief 唯一 HTTP/2 wire 写泵。 */
        std::shared_ptr<Prism::Http2::Detail::WirePump> Wire;
        /** @brief CONNECT 流的双向上层载体。 */
        std::shared_ptr<H2Carrier> Transport;
        /** @brief 向建连协程交付响应头结果。 */
        std::shared_ptr<Http2ResponseChannel> Response;
        /** @brief driver 与物理层退休状态。 */
        std::shared_ptr<CarrierLifecycle> Lifecycle;
        /** @brief 统一关闭物理层的 carrier owner。 */
        std::shared_ptr<CarrOwner> Carrier;
        /** @brief 本状态持有的物理资源是否已释放。 */
        std::atomic<bool> Retired{false};
        /** @brief 过滤拆除噪声后保留的首个失败。 */
        Prism::Fault::FailState Failure;
    };

    /** @brief 向 HTTP/2 客户端流提交数据。 */
    struct Http2ClientDataWriter final
    {
        /** @brief 当前数据提交实现未读取的会话弱引用。 */
        std::weak_ptr<H2::Session> Session;
        /** @brief 持有实际 DATA 写泵的弱引用。 */
        std::weak_ptr<Prism::Http2::Detail::WirePump> Wire;

        /** @brief 保存客户端流数据提交所需的会话和缓冲。 */
        struct Request final
        {
            /** @brief 当前数据提交实现未读取的会话弱引用。 */
            std::weak_ptr<H2::Session> Session;
            /** @brief 异步提交期间查用的写泵弱引用。 */
            std::weak_ptr<Prism::Http2::Detail::WirePump> Wire;
            /** @brief 目标 HTTP/2 流 ID。 */
            std::int32_t StreamId{0};
            /** @brief 只借用至提交等待返回的载荷。 */
            std::span<const std::byte> Data;
        };

        /**
         * @brief 向绑定流提交一段 DATA。
         * @param Value 目标流、载荷和弱资源句柄。
         * @return 等待装配结束；成功表示字节已移交，写泵失效或装配失败时返回错误。
         * @details 成功不保证物理写出。
         */
        [[nodiscard]] static auto Run(Request Value)
            -> Net::awaitable<Http2ClientResult>;

        /**
         * @brief 向绑定流提交一段 DATA。
         * @param StreamId 目标 HTTP/2 流 ID。
         * @param Data 只借用至等待返回的载荷。
         * @return 等待装配结束；成功表示字节已移交，写泵失效或装配失败时返回错误。
         * @details 成功不保证物理写出。
         */
        [[nodiscard]] auto operator()(const std::int32_t StreamId,
                                      const std::span<const std::byte> Data) const
            -> Net::awaitable<Http2ClientResult>;
    };

    /** @brief 请求结束 HTTP/2 客户端流的写入。 */
    struct Http2ClientFinisher final
    {
        /** @brief 当前结束实现未读取的会话弱引用。 */
        std::weak_ptr<H2::Session> Session;
        /** @brief 持有实际 END_STREAM 写泵的弱引用。 */
        std::weak_ptr<Prism::Http2::Detail::WirePump> Wire;

        /**
         * @brief 结束绑定流的本地发送方向。
         * @param StreamId 目标 HTTP/2 流 ID。
         * @return 等待 END_STREAM 写出；失败时返回原因。
         * @details 本对象须存活至等待结束。
         */
        [[nodiscard]] auto operator()(const std::int32_t StreamId) const
            -> Net::awaitable<Http2ClientResult>;

        /**
         * @brief 结束绑定流的本地发送方向。
         * @param SessionReference 借用的会话弱引用；当前实现不读取其目标。
         * @param WireReference 借用的写泵弱引用，须保持有效至等待结束；锁定失败返回错误。
         * @param StreamId 目标 HTTP/2 流 ID。
         * @return 等待 END_STREAM 写出；失败时返回原因。
         */
        [[nodiscard]] static auto Run(const std::weak_ptr<H2::Session>& SessionReference,
                                      const std::weak_ptr<Prism::Http2::Detail::WirePump>& WireReference,
                                      const std::int32_t StreamId)
            -> Net::awaitable<Http2ClientResult>;
    };

    /** @brief 保存客户端收到的 HTTP/2 响应头事件。 */
    struct Http2ClientHeadersEvent final
    {
        /** @brief 接收响应头的传输 owner。 */
        std::shared_ptr<H2Carrier> Transport;
        /** @brief 交付首个响应结果的结果通道。 */
        std::shared_ptr<Http2ResponseChannel> Response;
        /** @brief 记录响应处理失败的生命周期。 */
        std::shared_ptr<CarrierLifecycle> Lifecycle;
        /** @brief 收到响应头的流 ID。 */
        std::int32_t StreamId{0};
        /** @brief 只借用至回调返回的响应头。 */
        const H2::HeaderList& Headers;
    };

    /**
     * @brief 校验并交付首个 CONNECT 响应头。
     * @param Input 响应头、流 ID 和共享 owner。
     */
    auto HandleHttp2ClientHeaders(Http2ClientHeadersEvent Input)
        -> void;

    /** @brief 转发客户端收到的 HTTP/2 响应头。 */
    struct Http2ClientHeadersObserver final
    {
        /** @brief 观察响应头的传输弱引用。 */
        std::weak_ptr<H2Carrier> Transport;
        /** @brief 观察首个响应结果通道的弱引用。 */
        std::weak_ptr<Http2ResponseChannel> Response;
        /** @brief 观察生命周期失败的弱引用。 */
        std::weak_ptr<CarrierLifecycle> Lifecycle;

        /**
         * @brief 将会话头字段回调桥接到客户端响应处理。
         * @param StreamId 收到头字段的流 ID。
         * @param Headers 只借用至回调返回的头字段。
         * @param 3 未使用的远端结束标记。
         */
        auto operator()(const std::int32_t StreamId, const H2::HeaderList& Headers, const bool) const
            -> void;
    };

    /**
     * @brief 将绑定流的 DATA 同步复制到接收载体。
     * @param Transport 接收 DATA 的传输 owner。
     * @param StreamId 收到 DATA 的流 ID。
     * @param Data 只借用至同步复制结束的 DATA。
     */
    auto HandleHttp2ClientData(const std::shared_ptr<H2Carrier>& Transport, const std::int32_t StreamId,
                               const std::span<const std::byte> Data)
        -> void;

    /**
     * @brief 处理绑定流的远端结束或重置。
     * @param Transport 接收终态的传输 owner。
     * @param Lifecycle 记录真实失败的生命周期。
     * @param Closure 流 ID、关闭类别和 HTTP/2 错误码。
     */
    auto HandleHttp2ClientClose(const std::shared_ptr<H2Carrier>& Transport,
                                const std::shared_ptr<CarrierLifecycle>& Lifecycle,
                                const H2::StreamReceiveClosure& Closure)
        -> void;

    /**
     * @brief 组装客户端 Session、wire、传输与 carrier owner。
     * @param Encrypted 已接管上游的 TLS 加密载体。
     * @param Endpoint 从加密层接管出的唯一 wire 数据面。
     * @return 共享的客户端驱动状态。
     */
    [[nodiscard]] auto MakeHttp2ClientState(const std::shared_ptr<Prism::Transport::Encrypted>& Encrypted,
                                            std::shared_ptr<Prism::Transport::ByteStream> Endpoint)
        -> std::shared_ptr<Http2ClientState>;

    /**
     * @brief 驱动客户端 wire 读取、控制帧刷新和终态交付。
     * @param State 保活到驱动退出的客户端状态。
     * @return 驱动结束后交付过滤后的终态失败。
     */
    [[nodiscard]] auto RunHttp2ClientDriver(std::shared_ptr<Http2ClientState> State)
        -> Net::awaitable<Prism::Fault::Failure>;

    /** @brief 处理 HTTP/2 客户端驱动的完成结果。 */
    struct Http2ClientDriverCompletion final
    {
        /** @brief 完成回调和状态收尾期间保活客户端。 */
        std::shared_ptr<Http2ClientState> State;

        /**
         * @brief 记录 driver 异常或结果并发布完成。
         * @param Exception 协程未捕获异常。
         * @param Failure driver 正常返回的终态。
         */
        auto operator()(std::exception_ptr Exception, Prism::Fault::Failure Failure) const noexcept
            -> void;
    };

    /**
     * @brief 在加密载体执行器启动客户端 driver。
     * @param State 要启动并保活的客户端状态。
     * @return 成功表示协程已受理；失败返回启动错误。
     */
    auto StartHttp2ClientDriver(std::shared_ptr<Http2ClientState> State)
        -> Prism::Fault::Failure;

    /**
     * @brief 将 Session 当前控制帧移交 wire 写泵。
     * @param State 借用的客户端状态共享引用，须保持有效至等待结束。
     * @return 等待移交操作结束；成功表示控制帧已移交，不等待物理写出。
     */
    [[nodiscard]] auto FlushHttp2ClientFrames(const std::shared_ptr<Http2ClientState>& State)
        -> Net::awaitable<Http2ClientResult>;

    /**
     * @brief 排空失败建连并退休输入准入。
     * @param Admission 借用的连接准入 owner，须保持有效至等待结束。
     * @param State 借用的客户端状态共享引用，须保持有效至等待结束。
     * @param Cause 触发起始退休的首因。
     * @return 等待本轮排空及准入处理，返回首因或排空结果；未完成时可继续重试。
     */
    [[nodiscard]] auto RetireHttp2ClientFactory(Prism::Contract::InboundAdm& Admission,
                                                const std::shared_ptr<Http2ClientState>& State,
                                                Prism::Fault::Failure Cause)
        -> Net::awaitable<Prism::Fault::Failure>;

} // namespace Prism::Trusttunnel::Detail
