/**
 * @file Services.hpp
 * @brief 会话运行时服务的共享所有权上下文
 * @details 会话持有共享快照至关闭完成。
 */

#pragma once
#include <Prism/Account/Auth/Port.hpp>
#include <cstdint>
#include <Prism/Contracts/Plane/StreamFactory.hpp>
#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Infra/Support/FlowSink.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Network/Dialer/Stream.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Relay/BufferPool.hpp>
#include <Prism/Runtime/Recognition/Profile/Profile.hpp>
#include <Prism/Telemetry/Diagnostic/LogContext.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ssl/context.hpp>

#include <chrono>
#include <cstddef>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>

namespace Prism::Runtime
{

    namespace Net = boost::asio;
    struct ListenerRecognitionCatalog;

} // namespace Prism::Runtime

namespace Prism::Recognition
{

    struct RecognizeResult;

} // namespace Prism::Recognition

namespace Prism::Runtime
{

    /**
     * @struct SessionServices
     * @brief 协议子会话所需服务的值快照；所有 shared owner 随快照保活。
     */
    struct SessionServices
    {
        /** @brief 按候选标识取得协议流工厂的回调。 */
        using ResolveCandidateFn =
            std::function<std::shared_ptr<Prism::Contract::StreamFactory>(Prism::Recognition::CandidateId)>;

        /** @brief 流量观察入口的共享所有权。 */
        std::shared_ptr<Prism::Foundation::FlowSink> Traffic{};
        /** @brief 识别准入延迟观察入口；为空时不读取测量时钟。 */
        std::shared_ptr<Prism::Foundation::RecognitionLatencySink> RecognitionLatency{};
        /** @brief 保留配置代次，使对应认证和协议 profile 随会话存活。 */
        Prism::Foundation::GenerationPin Generation{};
        /** @brief 本代多路复用根共享的准入计数状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> GenerationUseState{};
        /** @brief 持有运行时快照，随载体和活动退休释放。 */
        std::shared_ptr<const void> RuntimeSnapshotPin{};
        /** @brief 供会话派生工作线程和会话身份的进程诊断上下文。 */
        Prism::Diagnose::LogContext ProcessContext{Prism::Diagnose::LogContext::Empty()};
        /** @brief 原生 TLS 上下文；为空时会话不走此上下文对应的原生 TLS 探测。 */
        std::shared_ptr<Net::ssl::context> NativeTls{};
        /** @brief 进程创建并在工作线程间共享的字节池。 */
        std::shared_ptr<Prism::Memory::BytePool> Bytes{};
        /**
         * @brief 跨代次共享的工作线程中继缓冲池。
         * @note 使用和归还限所属执行器；句柄不保活执行器，I/O 须在工作线程停止前排空。
         */
        std::shared_ptr<Prism::Transport::BufferPool> RelayBuffers{};
        /** @brief 原生中继每连接使用的缓冲大小，单位为字节。 */
        std::size_t NativeRelayBufferSize{Prism::Transport::BufferPool::BlockSize};

        /** @brief 入站载体探测和握手的总时限。 */
        std::chrono::milliseconds HandshakeTimeout{std::chrono::seconds(5)};
        /** @brief 中继空闲超时。 */
        std::chrono::milliseconds RelayIdleTimeout{std::chrono::seconds(60)};
        /** @brief 协议接入工厂。 */
        std::shared_ptr<Prism::Contract::StreamFactory> AcceptProtocol{};
        /** @brief 仅为获胜识别候选解析工厂的回调。 */
        ResolveCandidateFn ResolveCandidate{};

        /** @brief 把工作线程拨出的端点按值交给会话。 */
        Prism::Network::DialStreamFn Dial{};
        /** @brief 不可变的识别 profile。 */
        Prism::Recognition::SharedProfile Profile{};
        /** @brief 按监听器标识选择的同代识别 profile 与解析器表。 */
        std::shared_ptr<const ListenerRecognitionCatalog> ListenerProfiles{};
        /** @brief TCP 监听配置序号，从 1 开始，零表示未归属。 */
        std::uint64_t IngressSlot{0};
    };

    /** @brief 一个 listener 的识别 Profile 与 winner resolver 成对发布。 */
    struct ListenerRecognitionBinding final
    {
        /** @brief 当前监听器使用的识别 profile。 */
        Prism::Recognition::SharedProfile Profile{};
        /** @brief 当前监听器的获胜候选解析回调。 */
        SessionServices::ResolveCandidateFn ResolveCandidate{};
    };

    /** @brief 不可变 listener 识别绑定表；generation 内所有 worker services 共用。 */
    struct ListenerRecognitionCatalog final
    {
        /** @brief 按监听器标识索引的识别绑定。 */
        std::unordered_map<std::string, ListenerRecognitionBinding> Entries;
    };

    /** @brief 共享持有的会话服务快照。 */
    using SharedSessionServices = std::shared_ptr<SessionServices>;

} // namespace Prism::Runtime
