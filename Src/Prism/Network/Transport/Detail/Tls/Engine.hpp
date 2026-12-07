/**
 * @file Engine.hpp
 * @brief 双向 TLS engine 的私有 Asio 实现。
 */
#pragma once

#include <Prism/Network/Transport/Activity/IoActivity.hpp>
#include <Prism/Network/Transport/Activity/TrackedIo.hpp>
#include <Prism/Network/Transport/Detail/Tls/EngineIo.hpp>
#include <Prism/Network/Transport/Detail/Tls/Input.hpp>
#include <Prism/Network/Transport/Io/Callback.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Stream/Connector.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/associated_allocator.hpp>
#include <boost/asio/associated_executor.hpp>
#include <boost/asio/bind_allocator.hpp>
#include <boost/asio/bind_executor.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/cancellation_type.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/ssl/detail/handshake_op.hpp>
#include <boost/asio/ssl/detail/io.hpp>
#include <boost/asio/ssl/detail/shutdown_op.hpp>
#include <boost/asio/ssl/detail/stream_core.hpp>
#include <boost/asio/ssl/stream_base.hpp>
#include <boost/asio/strand.hpp>
#include <openssl/ssl.h>

#include <array>
#include <atomic>
#include <cstddef>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <tuple>
#include <type_traits>
#include <utility>

namespace Prism::Transport
{
    /** @brief 持有 TLS engine 的公开双向流。 */
    class TlsStream;
} // namespace Prism::Transport

namespace Prism::Transport::Detail
{
    /** @brief TLS 一次性结果交付请求，Carrier 保活到最终 handler 退栈。 */
    struct TlsResultRequest final
    {
        /** @brief 接收结果交付任务的执行器。 */
        Net::any_io_executor QueueExecutor;
        /** @brief 交付期间保活的 TLS 流，可为空。 */
        std::shared_ptr<TlsStream> Carrier;
        /** @brief 接收结果的完成处理器。 */
        IoCallback Handler;
        /** @brief 待交付的字节数和失败原因。 */
        Prism::IoResult Result;
    };

    /**
     * @brief TLS 异步结果先排入 engine executor，再由原 handler 的 associated executor 完成。
     * @param Request 待投递的结果和保活上下文。
     */
    auto PostTlsResult(TlsResultRequest Request)
        -> void;

    /**
     * @brief 持有并驱动双向 TLS 引擎。
     * @details 引擎状态在绑定的 strand 上串行推进。
     * @note 预约保活公开流及底层载体，原生操作退出后才可退休。
     *       可见纯字节链可按需借用直写能力；最终关闭仍由底层载体负责。
     */
    class TlsEngine final
    {
    public:
        /** @brief TLS 引擎串行执行器的类型。 */
        using executor_type = Net::any_io_executor;
        /** @brief 载体链最底层接口的类型。 */
        using lowest_layer_type = Prism::IoTransport;

        /**
         * @brief 使用底层连接和 TLS 上下文创建引擎。
         * @param Next 按值持有的底层连接。
         * @param Context 创建 TLS 引擎的上下文。
         */
        TlsEngine(Connector Next, Net::ssl::context& Context);

        /** @brief 销毁 TLS 引擎及其持有的资源。 */
        ~TlsEngine();

        /**
         * @brief 获取普通 TLS 操作的活动句柄。
         * @return 共享的活动句柄。
         */
        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::TransportAction>;

        /**
         * @brief 查询普通 TLS 操作是否空闲。
         * @return 活动空闲时为 true，否则为 false。
         */
        [[nodiscard]] auto IsIdle() const noexcept
            -> bool;

        /**
         * @brief 获取中继操作的活动句柄。
         * @return 共享的中继活动句柄。
         */
        [[nodiscard]] auto RelayActivity() const noexcept
            -> std::shared_ptr<IoActivity>;

        /**
         * @brief 获取数据面操作的活动句柄。
         * @return 共享的数据面活动句柄。
         */
        [[nodiscard]] auto PlaneActivity() const noexcept
            -> std::shared_ptr<IoActivity>;

        /**
         * @brief 获取 TLS 引擎的串行执行器。
         * @return 执行器句柄。
         */
        [[nodiscard]] auto get_executor() const noexcept
            -> executor_type;

        /**
         * @brief 借用底层连接。
         * @return 引擎存活期间有效的连接引用。
         */
        [[nodiscard]] auto next_layer() noexcept
            -> Connector&;

        /**
         * @brief 只读借用底层连接。
         * @return 引擎存活期间有效的连接引用。
         */
        [[nodiscard]] auto next_layer() const noexcept
            -> const Connector&;

        /**
         * @brief 借用底层载体链的最底层接口。
         * @return 底层载体保持有效期间可用的引用。
         */
        [[nodiscard]] auto lowest_layer() noexcept
            -> Prism::IoTransport&;

        /**
         * @brief 借用 TLS 原生句柄。
         * @return TLS 引擎持有的 SSL 指针，可能为空。
         */
        [[nodiscard]] auto native_handle() noexcept
            -> SSL*;

        /**
         * @brief 在 TLS 串行域认领已完成的握手。
         * @return 首次认领成功时为 true，条件不满足时为 false。
         */
        [[nodiscard]] auto TryClaimHandshake() noexcept
            -> bool;

        /**
         * @brief 发起一次 TLS 明文读取。
         * @param Carrier 操作期间保活的 TLS 流。
         * @param Input 借用的输出缓冲，须保持有效至回调开始。
         * @param Handler 接收读取字节数和失败原因。
         */
        auto ReadSome(std::shared_ptr<TlsStream> Carrier, std::span<std::byte> Input, IoCallback Handler)
            -> void;

        /**
         * @brief 使用已绑定的处理器发起 TLS 明文读取。
         * @param Carrier 操作期间保活的 TLS 流。
         * @param Input 借用的输出缓冲，须保持有效至回调开始。
         * @param Handler 接收读取字节数和失败原因。
         */
        auto ReadSomeBound(std::shared_ptr<TlsStream> Carrier, std::span<std::byte> Input, IoCallback Handler)
            -> void;

        /**
         * @brief 发起一次 TLS 明文写入。
         * @param Carrier 操作期间保活的 TLS 流。
         * @param Input 借用的输入缓冲，须保持有效且不变至回调开始。
         * @param Handler 接收写入字节数和失败原因。
         */
        auto WriteSome(std::shared_ptr<TlsStream> Carrier, std::span<const std::byte> Input,
            IoCallback Handler)
            -> void;

        /**
         * @brief 使用已绑定的处理器发起 TLS 明文写入。
         * @param Carrier 操作期间保活的 TLS 流。
         * @param Input 借用的输入缓冲，须保持有效且不变至回调开始。
         * @param Handler 接收写入字节数和失败原因。
         */
        auto WriteSomeBound(std::shared_ptr<TlsStream> Carrier, std::span<const std::byte> Input,
            IoCallback Handler)
            -> void;

        /**
         * @brief 发起 TLS 写半关闭。
         * @param Carrier 操作期间保活的 TLS 流。
         * @param Handler 接收操作结果。
         */
        auto WriteShutdown(std::shared_ptr<TlsStream> Carrier, IoCallback Handler)
            -> void;

        /**
         * @brief 使用已绑定的处理器发起 TLS 写半关闭。
         * @param Carrier 操作期间保活的 TLS 流。
         * @param Handler 接收操作结果。
         */
        auto WriteShutdownBound(std::shared_ptr<TlsStream> Carrier, IoCallback Handler)
            -> void;

        /**
         * @brief 在中继期间读取 TLS 明文。
         * @param Carrier 操作期间保活的 TLS 流。
         * @param Input 借用的输出缓冲，须保持有效至操作结束。
         * @return 等待读取结束，返回字节数及失败原因。
         */
        [[nodiscard]] auto ReadRelay(std::shared_ptr<TlsStream> Carrier, std::span<std::byte> Input)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 在中继期间写入 TLS 明文。
         * @param Carrier 操作期间保活的 TLS 流。
         * @param Input 借用的输入缓冲，须保持有效且不变至操作结束。
         * @return 等待写入结束，返回字节数及失败原因。
         */
        [[nodiscard]] auto WriteRelay(std::shared_ptr<TlsStream> Carrier, std::span<const std::byte> Input)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 在中继期间发起 TLS 写半关闭。
         * @param Carrier 操作期间保活的 TLS 流。
         * @return 等待半关闭结束；成功无值，失败时返回原因。
         */
        [[nodiscard]] auto WriteShutdownRelay(std::shared_ptr<TlsStream> Carrier)
            -> Net::awaitable<Prism::IoTransport::ControlResult>;

        /**
         * @brief 发起 TLS 握手。
         * @param Carrier 操作期间保活的 TLS 流。
         * @param Side 客户端或服务端握手角色。
         * @param Handler 接收握手结果。
         */
        auto Handshake(std::shared_ptr<TlsStream> Carrier, Net::ssl::stream_base::handshake_type Side,
            IoCallback Handler)
            -> void;

        /**
         * @brief 发起 TLS 双向关闭。
         * @param Carrier 操作期间保活的 TLS 流。
         * @param Handler 接收关闭结果。
         */
        auto Shutdown(std::shared_ptr<TlsStream> Carrier, IoCallback Handler)
            -> void;

        /**
         * @brief 数据面接管时借用的引擎和缓冲。
         * @details 调用方须在同一调用链内复制剩余输入。
         */
        struct DataPlaneDriver final
        {
            /** @brief 借用的 TLS 引擎。 */
            SslDetail::engine& Engine;
            /** @brief 借用的引擎剩余输入，不得跨挂起点保存。 */
            boost::asio::const_buffer PendingInput;
            /** @brief 接管期间借用的引擎缓冲。 */
            std::array<boost::asio::mutable_buffer, 2> Scratch;
        };

        /**
         * @brief 在 TLS 串行域开启单向数据面交接。
         * @return 首次开启成功时为 true，条件不满足时为 false。
         */
        [[nodiscard]] auto BeginOneWayDataPlane() noexcept
            -> bool;

        /**
         * @brief 在引擎执行域尝试取得数据面驱动权。
         * @return 成功返回引擎及缓冲视图；执行域、握手或空闲条件不满足时为空。
         * @details 成功后旧中继操作被封止。
         */
        [[nodiscard]] auto TryAcquireDataPlaneDriver() noexcept
            -> std::optional<DataPlaneDriver>;

        /**
         * @brief 移交已升级的递归双向密文租约；失败后保持单向封止。
         * @param Leaf 租约预期的底层可靠载体，不能为空。
         * @return 成功时返回租约，失败时为空。
         */
        [[nodiscard]] auto TakeDataPlaneLease(Reliable* Leaf) noexcept
            -> std::unique_ptr<ByteStream>;

        /** @brief 原生数据面取得租约后禁止旧的延迟探测重新进入。 */
        auto SealNativeDataPlane() noexcept
            -> void;

        /** @brief 仅在数据面构造成功后提交预读密文所有权。 */
        auto CommitDataPlaneDriver() noexcept
            -> void;

    private:
        /** @brief 保存 TLS 读取缓冲的发起器。 */
        struct ReadStart;
        /** @brief 保存 TLS 写入缓冲的发起器。 */
        struct WriteStart;
        /** @brief 保存握手角色的发起器。 */
        struct HandshakeStart;
        /** @brief 发起 TLS 双向关闭的发起器。 */
        struct ShutdownStart;
        /** @brief 发起 TLS 写半关闭的发起器。 */
        struct WriteShutdownStart;

        /**
         * @brief 在完成回调退栈前保活 TLS 流并交付结果。
         * @tparam Handler 结果处理器的类型。
         * @tparam Args 结果参数的类型列表。
         */
        template <class Handler, class... Args>
        class Delivery;
        /**
         * @brief 把底层 TLS 完成结果投递到引擎执行域。
         * @tparam Handler 外围完成处理器的类型。
         */
        template <class Handler>
        class StreamCompletion;
        /**
         * @brief 保存待发起的普通 TLS 操作和取消状态。
         * @tparam Start 操作发起器的类型。
         */
        template <class Start>
        struct Pending;
        /**
         * @brief 保存普通操作的排队状态、流和引擎。
         * @tparam Start 操作发起器的类型。
         */
        template <class Start>
        struct LaunchRequest;
        /**
         * @brief 在引擎执行域启动已预约的普通 TLS 操作。
         * @tparam Start 操作发起器的类型。
         */
        template <class Start>
        struct Launch;
        /** @brief 共同持有中继预约、子资源和 TLS 流。 */
        struct RelayOwnership;
        /**
         * @brief 交付中继结果并归还预约资源。
         * @tparam Handler 外围完成处理器的类型。
         */
        template <class Handler>
        class RelayCompletion;
        /**
         * @brief 保存中继操作发起器及预约资源。
         * @tparam Start 中继操作发起器的类型。
         */
        template <class Start>
        struct RelayRequest;
        /**
         * @brief 在引擎执行域启动中继操作。
         * @tparam Start 中继操作发起器的类型。
         * @tparam Handler 完成处理器的类型。
         */
        template <class Start, class Handler>
        class RelayLaunch;
        /**
         * @brief 预约中继资源并提交 TLS 操作。
         * @tparam Start 中继操作发起器的类型。
         */
        template <class Start>
        struct RelayInitiation;
        /**
         * @brief 预约普通 TLS 操作并按执行器绑定策略投递。
         * @tparam Start 操作发起器的类型。
         * @tparam ExecutorBound 是否沿用已绑定的完成处理器。
         */
        template <class Start, bool ExecutorBound>
        struct Initiation;

        /**
         * @brief 按执行器绑定方式发起 TLS 操作。
         * @tparam Start 操作发起器的类型。
         * @tparam ExecutorBound 是否使用已绑定的执行器。
         * @param Carrier 操作期间保活的 TLS 流。
         * @param Work 待发起的操作。
         * @param Handler 接收字节数和失败原因的处理器。
         */
        template <class Start, bool ExecutorBound>
        auto Initiate(std::shared_ptr<TlsStream> Carrier, Start Work, IoCallback Handler)
            -> void;

        /** @brief 引擎持有的底层连接。 */
        Connector Next_;
        /** @brief 串行推进 TLS 引擎的执行器。 */
        executor_type Executor_;
        /** @brief 引擎使用的底层输入和租约适配器。 */
        TlsInput Input_;
        /** @brief TLS 引擎及其收发缓冲。 */
        SslDetail::stream_core Core_;

        /** @brief 跟踪普通 TLS 操作的活动。 */
        std::shared_ptr<IoActivity> Activity_;
        /** @brief 跟踪中继操作的活动。 */
        std::shared_ptr<IoActivity> RelayActivity_;
        /** @brief 跟踪数据面操作的活动。 */
        std::shared_ptr<IoActivity> PlaneActivity_;

        /** @brief 是否已取得独占数据面驱动权。 */
        bool DataPlaneActive_{false};
        /** @brief 是否已开始单向数据面交接。 */
        bool DataPlaneOneWay_{false};
        /** @brief 已完成的握手是否已被认领。 */
        bool HandshakeClaimed_{false};
    };
} // namespace Prism::Transport::Detail
