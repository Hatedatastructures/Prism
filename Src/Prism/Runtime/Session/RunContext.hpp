/**
 * @file RunContext.hpp
 * @brief Session 协程内的接入和转发状态。
 * @details 接入和转发在会话协程中顺序借用。
 */

#pragma once
#include <Prism/Contracts/Plane/StreamFactory.hpp>
#include <Prism/Contracts/Services/PayloadBudget.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Runtime/Network/ActiveTransport.hpp>
#include <Prism/Runtime/Recognition/Candidate/Pipeline.hpp>
#include <Prism/Runtime/Session/Lifecycle/Controller.hpp>
#include <Prism/Runtime/Session/Lifecycle/Registry.hpp>
#include <Prism/Runtime/Session/Services.hpp>
#include <Prism/Runtime/Session/Trace/Ring.hpp>
#include <Prism/Runtime/Session/Trace/Writer.hpp>

#include <boost/asio/experimental/channel.hpp>
#include <boost/system/error_code.hpp>

#include <memory>
#include <string>

namespace Prism::Transport
{
    class RelaySessionRetirement;
}

namespace Prism::Runtime
{

    namespace Net = boost::asio;
    /** @brief 唤醒会话识别取消等待的 Asio 通道类型。 */
    using SessionCancellationChannel = Net::experimental::channel<void(boost::system::error_code)>;

    /**
     * @struct RunContext
     * @brief 保存一次会话运行的接入和转发状态。
     * @details 服务、控制与取消通道由本次运行共享持有。
     */
    struct RunContext final
    {
        /** @brief 本次会话使用的服务快照。 */
        SharedSessionServices Services{};
        /** @brief 借用 Session 的登记票据；RunSession 保持 Session 存活。 */
        SessionRegistry::Registration* Registration{nullptr};
        /** @brief 会话的共享控制状态。 */
        std::shared_ptr<SessionControl> Control{};
        /** @brief 会话跟踪记录器。 */
        std::shared_ptr<SessionTraceWriter> TraceWriter{};
        /** @brief 持有并排空活动载体的会话状态。 */
        std::shared_ptr<ActTrans> Active{};
        /** @brief 会话日志共享状态。 */
        std::shared_ptr<SessionSupport::LogState> LogState{};
        /** @brief 用于唤醒识别阶段取消等待的通道。 */
        std::shared_ptr<SessionCancellationChannel> Cancellation{};
        /** @brief 默认的协议接入工厂。 */
        std::shared_ptr<Prism::Contract::StreamFactory> AcceptProtocol{};
        /** @brief 本次运行使用的识别配置快照。 */
        Prism::Recognition::SharedProfile Profile{};
        /** @brief 根据识别候选查找接入工厂的回调。 */
        SessionServices::ResolveCandidateFn ResolveCandidate{};
        /** @brief 接入阶段当前使用的入站载体。 */
        Prism::SharedIoTransport Inbound{};
        /** @brief 本次入站识别结果。 */
        Prism::Recognition::RecognizeResult Recognition{};
        /** @brief 识别和协议接入交付的唯一业务数据。 */
        Prism::Contract::ProtocolDataPlane DataPlane;
        /** @brief 根租约移交给 Session 前取得的流式传输预算。 */
        Prism::Contract::PayloadAccess Budget{};
        /** @brief 本次接入使用的值身份。 */
        Prism::Lifecycle::TaskIdentity TaskIdentity{};
        /** @brief 会话对端地址，用于接入和日志。 */
        std::string SourceIp;
        /** @brief 接入错误时供日志回退的协议名称。 */
        std::string ProtocolNameForLog;
        /** @brief 借用 Session 的入站退休槽，提交前用于保留关闭所有者。 */
        std::shared_ptr<Prism::Transport::RelaySessionRetirement>* InboundRetirement{nullptr};
        /** @brief 借用 Session 的出站退休槽，提交前用于保留关闭所有者。 */
        std::shared_ptr<Prism::Transport::RelaySessionRetirement>* OutboundRetirement{nullptr};
        /** @brief 本次运行的日志写入器。 */
        SessionSupport::LogWriter Logger{};

        /** @brief 释放接入和数据面持有的载体及会话引用，不执行最终关闭。 */
        auto ReleaseCarrierViews() noexcept
            -> void;
    };

} // namespace Prism::Runtime
