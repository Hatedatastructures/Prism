/**
 * @file RunContext.hpp
 * @brief Session 运行阶段的 owner-held 输入、服务和中间结果
 * @details 该结构把识别/admission 与 data-plane/relay 之间的共享状态收敛为
 *          一个有领域语义的 request context，避免跨模块传递长参数列表。
 */

#pragma once
#include <Prism/Contract/Ingress/StreamFactory.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/system/error_code.hpp>

#include <chrono>
#include <cstdint>
#include <memory>
#include <string>

#include <Prism/Account/Authenticator.hpp>
#include <Prism/Foundation/Utility/TrafficSink.hpp>
#include <Prism/Runtime/ActiveTransports.hpp>
#include <Prism/Runtime/Middleware/Builtin/Dial.hpp>
#include <Prism/Runtime/Middleware/Context.hpp>
#include <Prism/Runtime/Recognition/Recognition.hpp>
#include <Prism/Runtime/Session/Control.hpp>
#include <Prism/Runtime/Session/Registry.hpp>
#include <Prism/Runtime/Session/Services.hpp>
#include <Prism/Runtime/Session/Trace/Ring.hpp>
#include <Prism/Runtime/Session/RecognitionLogging.hpp>
#include <Prism/Transport/Transmission.hpp>

namespace Prism::Transport
{
    class NativeStreamRetirement;
    class RelaySessionRetirement;
}

namespace Prism::Runtime
{

    namespace Net = boost::asio;
    using SessionCancellationChannel =
        Net::experimental::channel<void(boost::system::error_code)>;

    /**
     * @struct SessionRunContext
     * @brief 一个 Session 运行实例的稳定执行上下文
     * @details Control、Active 与 Cancellation 由 Session owner 持有；其余字段
     *          是启动时解析好的服务快照，热路径不再按名称查找服务。
     */
    struct SessionRunContext final
    {
        SharedSessionServices Services{};
        // 借用 Session owner 的唯一 token；RunSession 按值持有 Session 至最终关闭及错误投递结束。
        SessionRegistry::Registration *Registration{nullptr};
        std::shared_ptr<SessionControl> Control{};
        std::shared_ptr<SessionTraceWriter> TraceWriter{};
        std::shared_ptr<ActiveTransports> Active{};
        std::shared_ptr<SessionSupport::SessionLogState> LogState{};
        std::shared_ptr<SessionCancellationChannel> Cancellation{};
        Net::any_io_executor Executor{};

        std::chrono::milliseconds RelayIdleTimeout{std::chrono::seconds(60)};
        std::shared_ptr<Prism::Contract::StreamFactory> AcceptProtocol{};
        Prism::Recognition::SharedProfile Profile{};
        SessionServices::ResolveCandidateFn ResolveCandidate{};
        const Prism::Middleware::Context::PadConfig *Pad{nullptr};
        Prism::Middleware::Builtin::DialMiddleware::DialFn Dial{};
        std::shared_ptr<Prism::Foundation::TrafficSink> Traffic{};
        std::shared_ptr<Prism::Foundation::RecognitionLatencySink> RecognitionLatency{};
        std::string SourceIp;

        Prism::SharedTransmission Inbound{};
        Prism::Recognition::RecognizeResult Recognition{};
        Prism::Middleware::Context Context;
        /// 指向 Session 的退休槽；原生流创建后立即登记，异常退出时仍保留实际关闭者。
        std::shared_ptr<Prism::Transport::NativeStreamRetirement>* NativeRetirement{nullptr};
        std::shared_ptr<Prism::Transport::RelaySessionRetirement>* InboundRetirement{nullptr};
        SessionSupport::SessionLogWriter Logger{};
        bool AuthenticationInfoLogged{false};
        bool HasOutboundDecorator{false};

        /** @brief 数据面 Run 结束后释放所有借用传输 view，交由 ActiveTransports 独占最终排空。 */
        auto ReleaseCarrierViews() noexcept -> void;

    };

} // namespace Prism::Runtime
