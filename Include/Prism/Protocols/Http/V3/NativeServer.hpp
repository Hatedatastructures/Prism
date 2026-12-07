/**
 * @file NativeServer.hpp
 * @brief 原生 QUIC streams 上的 HTTP/3 服务端会话能力。
 */
#pragma once

#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Http/V3/Server.hpp>
#include <Prism/Protocols/Transport/Quic/StreamLink.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <string_view>

namespace Prism::Http3
{
    namespace Net = boost::asio;

    /** @brief 原生 HTTP/3 服务端会话的观察阶段。 */
    enum class NativeServerSessionStage : std::uint8_t
    {
        /** @brief 开始运行会话。 */
        RunStarted,
        /** @brief 创建 HTTP/3 单向流。 */
        OpenHttp3Streams,
        /** @brief 初始化 HTTP/3 帧会话。 */
        InitializeHttp3,
        /** @brief 接收或处理新流。 */
        NewStream,
        /** @brief 接收或处理数据事件。 */
        DataEvent,
        /** @brief 分发请求事件。 */
        RequestEvent,
        /** @brief 提交响应。 */
        SubmitResponse,
        /** @brief 提取并发送会话输出。 */
        DrainOutput,
        /** @brief 观察到错误。 */
        Error,
        /** @brief 会话处理循环结束。 */
        RunFinished,
    };

    /** @brief 服务端会话阶段观察事件。 */
    struct NativeServerSessionEvent final
    {
        /** @brief 观察到的阶段。 */
        NativeServerSessionStage Stage{NativeServerSessionStage::RunStarted};
        /** @brief 阶段结果的领域状态码。 */
        Prism::Fault::Code Status{Prism::Fault::Code::Success};
        /** @brief 关联的流编号；无特定流时为 -1。 */
        std::int64_t StreamId{-1};
    };

    /** @brief 接收服务端会话观察事件的回调。 */
    using NativeServerSessionObserver = std::function<void(NativeServerSessionEvent)>;

    /**
     * @brief 获取服务端会话阶段的名称。
     * @param Stage 要查询的阶段。
     * @return 对应静态名称；无法识别时返回 Unknown。
     */
    [[nodiscard]] constexpr auto NativeServerSessionStageName(const NativeServerSessionStage Stage) noexcept
        -> std::string_view
    {
        switch (Stage)
        {
        case NativeServerSessionStage::RunStarted:
            return "RunStarted";
        case NativeServerSessionStage::OpenHttp3Streams:
            return "OpenHttp3Streams";
        case NativeServerSessionStage::InitializeHttp3:
            return "InitializeHttp3";
        case NativeServerSessionStage::NewStream:
            return "NewStream";
        case NativeServerSessionStage::DataEvent:
            return "DataEvent";
        case NativeServerSessionStage::RequestEvent:
            return "RequestEvent";
        case NativeServerSessionStage::SubmitResponse:
            return "SubmitResponse";
        case NativeServerSessionStage::DrainOutput:
            return "DrainOutput";
        case NativeServerSessionStage::Error:
            return "Error";
        case NativeServerSessionStage::RunFinished:
            return "RunFinished";
        }
        return "Unknown";
    }

    /** @brief 单个 QUIC owner 的 HTTP/3 流准入、事件处理与生命周期观察配置。 */
    struct NativeServerSessionOptions final
    {
        /** @brief 驱动会话和流操作的执行器。 */
        Net::any_io_executor Executor{};
        /** @brief HTTP/3 帧会话的配置。 */
        ServerOptions Http{};
        /** @brief 在 Executor 上创建单向控制流；成功时须返回非空 provider。 */
        std::function<
            Net::awaitable<std::expected<Prism::Quic::SharedStreamProvider, Prism::Fault::Failure>>()>
            OpenUnidirectional;
        /** @brief 在 Executor 上接收 peer 单向流；成功时须移交非空 provider。 */
        std::function<
            Net::awaitable<std::expected<Prism::Quic::SharedStreamProvider, Prism::Fault::Failure>>()>
            AcceptUnidirectional;
        /** @brief 在 Executor 上接收 peer 双向流；成功时须移交非空 provider。 */
        std::function<
            Net::awaitable<std::expected<Prism::Quic::SharedStreamProvider, Prism::Fault::Failure>>()>
            AcceptBidirectional;
        /** @brief 处理会话事件并返回流处理动作的回调。 */
        EventHandler OnEvent{};
        /** @brief 会话阶段观察回调；抛出的异常会被忽略。 */
        NativeServerSessionObserver Observer{};
        /** @brief 对端同方向并发流的接纳上限；单向流至少允许三条。 */
        std::size_t MaxConcurrentStreams{64};
        /** @brief 创建 HTTP/3 帧会话的工厂。 */
        std::shared_ptr<ServerFactory> Factory{std::make_shared<ServerFactory>()};
    };

    namespace Detail
    {
        class SrvOwner;
    }

    /**
     * @brief 拥有单个 HTTP/3 会话的 QUIC 流收发与类型化事件分发。
     * @note 调用方须保持会话对象存活，直到发起的异步操作结束。
     */
    class NativeSrv final
    {
    public:
        /**
         * @brief 创建原生 HTTP/3 服务端会话。
         * @param Options 按值持有的执行器、流工厂和事件回调。
         */
        explicit NativeSrv(NativeServerSessionOptions Options);

        /** @brief 请求关闭会话；不等待活动排空。 */
        ~NativeSrv() noexcept;

        /**
         * @brief 禁止复制原生服务端会话。
         * @param 1 不可复制的会话。
         */
        NativeSrv(const NativeSrv&) = delete;

        /**
         * @brief 禁止复制赋值原生服务端会话。
         * @param 1 不可复制的会话。
         * @return 此赋值操作被禁用，不返回结果。
         */
        auto operator=(const NativeSrv&) -> NativeSrv& = delete;

        /**
         * @brief 禁止移动构造原生服务端会话。
         * @param 1 不可移动的会话。
         */
        NativeSrv(NativeSrv&&) = delete;

        /**
         * @brief 禁止移动赋值原生服务端会话。
         * @param 1 不可赋值的会话。
         * @return 此赋值操作被禁用，不返回结果。
         */
        auto operator=(NativeSrv&&) -> NativeSrv& = delete;

        /**
         * @brief 在 options executor 上处理 HTTP/3 控制、请求和 stream 事件。
         * @return 正常结束时成功；协议、I/O 或回调失败时返回首个原因。
         * @note 取消或异常会请求关闭会话；单流 FIN 只结束该流读取。
         *       Close 和 Drain 处理受管流，QUIC 连接由外层 owner 负责。
         */
        [[nodiscard]] auto Run()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 请求在所属执行器上关闭会话和受管流。
         * @return 成功表示关闭命令已接管，不表示资源已退休。
         */
        [[nodiscard]] auto Close()
            -> Prism::IoTransport::ControlResult;

        /** @brief 等待 Run 和受管流活动退栈，并释放会话资源。
         * @return 成功表示会话资源已退休；失败时返回首个错误，可能尚未退休。
         * @note 并发调用会串行收口；不能由本 session 自己的 Run 或事件回调调用。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 查询 HTTP/3 帧会话是否就绪。
         * @return 帧会话已打开且未关闭时为 true，否则为 false。
         */
        [[nodiscard]] auto ProtocolReady() const noexcept
            -> bool;

        /**
         * @brief 查询会话资源是否退休。
         * @return 已完成会话资源退休时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool;

    private:
        /** @brief 共享持有的服务端会话状态。 */
        std::shared_ptr<Detail::SrvOwner> Owner_;
    };
} // namespace Prism::Http3
