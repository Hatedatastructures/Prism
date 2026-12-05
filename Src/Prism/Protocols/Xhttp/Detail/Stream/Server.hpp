/**
 * @file Server.hpp
 * @brief XHTTP Stream-one 服务端握手与 HTTP/2 驱动。
 */

#pragma once

#include <Prism/Contract/Ingress/DataPlane.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Handling.hpp>
#include <Prism/Protocols/Xhttp/Detail/SessShared.hpp>
#include <Prism/Protocols/Xhttp/Detail/Stream/StreamIo.hpp>
#include <Prism/Protocols/Http2/Detail/WirePump.hpp>
#include <Prism/Protocols/Xhttp/Detail/WireWriter.hpp>
#include <Prism/Protocols/Xhttp/Detail/AcceptLink.hpp>
#include <Prism/Protocols/Xhttp/Detail/RetireCtrl.hpp>
#include <Prism/Transport/Encrypted.hpp>
#include <Prism/Transport/ByteStream.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Xhttp::Detail
{

    /** @brief XHTTP Stream-one 服务端接受请求；TLS 上下文由外部持有。 */
    struct XhttpAcceptRequest final
    {
        /** @brief 等待完成 TLS 握手的原始载体；运行时须非空。 */
        SharedIoCarrier Raw;

        /** @brief 外部持有的 TLS 上下文；须存活至 Run 返回。 */
        Net::ssl::context& SslContext;

        /** @brief 本次 Stream-one 接入使用的配置副本。 */
        Config Configuration;
    };

    /** @brief 持有 Stream-one 服务端的协议流、驱动和关闭状态。 */
    struct ServerState final
    {
        /** @brief 服务端握手后的加密载体。 */
        std::shared_ptr<Prism::Transport::Encrypted> Encrypted;

        /** @brief 共享的 HTTP/2 服务端会话。 */
        SharedH2Session Session;

        /** @brief HTTP/2 wire 写下泵。 */
        std::shared_ptr<h2detail::WirePump> Wire;

        /** @brief Stream-one 逻辑传输。 */
        std::shared_ptr<StreamIo> Transport;

        /** @brief 驱动协程的单槽完成通道。 */
        std::shared_ptr<DriverCompletionChannel> DriverDone;

        /** @brief 驱动协程是否已经发起。 */
        bool DriverStarted{false};

        /** @brief 驱动完成回执是否已经领取。 */
        bool DriverCompleted{false};

        /** @brief 驱动循环记录的首个失败。 */
        Prism::Fault::Failure DriverFailure;

        /** @brief 匹配请求所需的路径前缀。 */
        std::string Path;

        /** @brief 匹配请求所需的 authority；空值表示不校验。 */
        std::string Host;

        /** @brief 是否已开始关闭服务端 owner。 */
        std::atomic_bool Closing{false};

        /**
         * @brief 查询逻辑传输是否已有 close failure。
         * @return Transport 存在且记录失败时返回 true，否则返回 false。
         */
        [[nodiscard]] auto HasCloseFailure() const noexcept
            -> bool
        {
            return Transport && Transport->CloseFailure().Failed();
        }

        /**
         * @brief 读取逻辑传输记录的首个 close failure。
         * @return 已有失败时返回首因；Transport 缺失或未失败时返回成功值。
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
         * @brief 关闭并排空服务端状态。
         * @return 等待后交付完整性和首个退休失败。
         * @details 等待期间禁用调用方取消。
         */
        [[nodiscard]] auto CloseAndDrain()
            -> Net::awaitable<FactoryRetirementReceipt>;
    };

    /** @brief 保存服务端请求头事件；头字段须有效至同步处理返回。 */
    struct ServerHeadersEvent final
    {
        /** @brief 接收请求头的流标识。 */
        std::int32_t StreamId;

        /** @brief 同步处理期间借用的请求头列表。 */
        const h2::HeaderList& Headers;

        /** @brief 对端是否随请求头结束流。 */
        bool EndStream;
    };

    /**
     * @brief 在服务端执行器封止写入并启动底层关闭。
     * @param State 非空服务端状态。
     * @return 首个真实失败；本地关闭取消会转换为成功值。
     * @note 应在加密载体的执行器上调用。
     */
    auto CloseServerOwnerOnExecutor(const std::shared_ptr<ServerState>& State) noexcept
        -> Prism::Fault::Failure;

    /**
     * @brief 至多一次启动服务端 owner 关闭。
     * @param WeakState 弱持有的服务端状态；失效时直接成功。
     * @return 首次关闭的首因；重复调用返回当前 close failure 或成功值。
     * @note 仅由 Encrypted executor 调用；不等待物理退休。
     */
    auto CloseServerOwner(const std::weak_ptr<ServerState>& WeakState) noexcept
        -> Prism::Fault::Failure;

    /**
     * @brief 记录控制面失败并请求关闭服务端。
     * @param State 非空服务端状态。
     * @param Failure 控制面失败；成功值按 ProtocolError 处理。
     */
    auto FailServerControl(const std::shared_ptr<ServerState>& State, Prism::Fault::Failure Failure) noexcept
        -> void;

    /**
     * @brief 提交当前流写方向的 END_STREAM。
     * @param WeakState 弱持有的服务端状态。
     * @param StreamId 要结束写方向的流标识。
     * @return 等待 wire 写泵处理 END_STREAM；失败返回原因，状态失效返回 broken_pipe。
     */
    auto FinishServerStream(const std::weak_ptr<ServerState>& WeakState, std::int32_t StreamId)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

    /**
     * @brief 处理匹配流的请求头事件。
     * @param WeakState 弱持有的服务端状态。
     * @param Event 流标识和同步借用的请求头。
     * @details 不匹配请求会 reset；有效 POST 绑定并应答。
     */
    auto HandleServerHeaders(const std::weak_ptr<ServerState>& WeakState, const ServerHeadersEvent& Event)
        -> void;

    /**
     * @brief 将匹配流的 DATA 交给逻辑传输。
     * @param WeakState 弱持有的服务端状态。
     * @param StreamId 数据所属流标识。
     * @param Data 同步借用的 DATA；函数返回后不再持有。
     */
    auto HandleServerData(const std::weak_ptr<ServerState>& WeakState, const std::int32_t StreamId,
                          std::span<const std::byte> Data)
        -> void;

    /**
     * @brief 将匹配流的 H2 关闭事件映射到读取终态。
     * @param WeakState 弱持有的服务端状态。
     * @param Closure 关闭类别与 H2 错误码。
     * @details EndStream 交付 EOF；其他关闭映射错误。
     */
    auto HandleServerClose(const std::weak_ptr<ServerState>& WeakState,
                           const h2::StreamReceiveClosure& Closure)
        -> void;

    /**
     * @brief 运行服务端 HTTP/2 驱动并按终态关闭 owner。
     * @param State 按值持有的非空服务端状态。
     * @return 等待驱动循环和所需关闭尝试结束；终态写入 State。
     */
    auto RunServerDriver(std::shared_ptr<ServerState> State)
        -> Net::awaitable<void>;

    /** @brief 记录服务端驱动的失败状态和原因。 */
    struct ServerDriverOutcome final
    {
        /** @brief 驱动循环记录的终态；成功值表示未发现错误。 */
        Prism::Fault::Failure Failure;

        /** @brief 驱动是否以非正常 EOF 结束。 */
        bool Failed{false};
    };

    /**
     * @brief 驱动 HTTP/2 读取直到 EOF、错误或需要产出控制帧。
     * @param State 非空服务端状态。
     * @param Buffer 借用至等待结束的临时读取缓冲。
     * @param[out] Outcome 接收终态和失败标志，须保持有效至等待结束。
     * @return 等待本轮驱动和必要的控制帧 flush 结束。
     */
    [[nodiscard]] auto DriveServerSession(const std::shared_ptr<ServerState>& State,
                                          std::span<std::byte> Buffer, ServerDriverOutcome& Outcome)
        -> Net::awaitable<void>;

    /**
     * @brief 接收驱动协程完成并发布单槽回执。
     * @param State 非空服务端状态。
     * @param Exception 驱动未捕获异常；为空表示正常完成。
     */
    auto CompleteServerDriver(const std::shared_ptr<ServerState>& State, std::exception_ptr Exception)
        -> void;

    /**
     * @brief 在加密载体执行器上发起服务端驱动。
     * @param State 非空服务端状态。
     * @details 启动后标记已发起，完成经单槽通道发布。
     */
    auto StartServerDriver(const std::shared_ptr<ServerState>& State)
        -> void;

    /**
     * @class XhttpAccept
     * @brief 编排 XHTTP Stream-one 服务端 TLS、HTTP/2 与 POST 匹配。
     * @note TLS 上下文由外部持有，数据面状态由返回的传输和驱动共享。
     */
    class XhttpAccept final : public std::enable_shared_from_this<XhttpAccept>
    {
    public:
        /**
         * @brief 保存 Stream-one 接入参数。
         * @param Request 按值移交的原始载体、TLS 上下文和配置。
         */
        explicit XhttpAccept(XhttpAcceptRequest Request);

        /**
         * @brief 执行 TLS、HTTP/2 和 POST 匹配以接纳连接。
         * @param[in,out] Admission 接收、释放或退休原始接入资源。
         * @return 等待接纳结束；成功交付共享传输，失败返回退休后的首因。
         * @details 构造和握手异常会进入统一退休路径。
         */
        [[nodiscard]] auto Run(Prism::Contract::InboundAdm& Admission)
            -> Net::awaitable<ServerAcceptResult>;

    private:
        /**
         * @brief 执行 Stream-one 握手和数据面装配。
         * @param[in,out] Admission 接收、释放或退休原始接入资源。
         * @param Retirement 接纳期间借用且须保持的退休 owner。
         * @return 等待装配结束；成功交付传输和 TLS 协商结果，失败返回原因。
         */
        [[nodiscard]] auto RunCore(Prism::Contract::InboundAdm& Admission,
                                   RetireCtrl<ServerState>& Retirement)
            -> Net::awaitable<ServerAcceptResult>;

    private:
        /** @brief 等待进行 TLS 握手的原始共享载体。 */
        SharedIoCarrier Raw_;

        /** @brief 外部持有的 TLS 上下文。 */
        Net::ssl::context& SslCtx_;

        /** @brief 本次服务端接入配置。 */
        Config Cfg_;
    };

} // namespace Prism::Xhttp::Detail
