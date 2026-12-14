/**
 * @file AdmissionService.hpp
 * @brief TUIC 连接准入的配置、请求、报告和服务端口。
 */
#pragma once

#include <Prism/Account/Auth/Credential.hpp>
#include <Prism/Account/Auth/Lease.hpp>
#include <Prism/Account/Auth/Port.hpp>
#include <Prism/Contracts/Packet/Association.hpp>
#include <Prism/Contracts/Plane/RequestMetadata.hpp>
#include <Prism/Contracts/Services/Quic.hpp>
#include <Prism/Contracts/Transport/QuicConnection.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/Task/State.hpp>
#include <Prism/Infra/Support/FlowSink.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Proxy/Tuic/Session/Session.hpp>
#include <Prism/Protocols/Proxy/Tuic/Types.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <string>

namespace Prism::Tuic
{
    namespace Net = boost::asio;

    /** @brief 连接 admission 的静态 TUIC 认证材料与生命周期 owner。 */
    struct AdmissionOptions final
    {
        /** @brief 创建准入串行执行域所用的执行器。 */
        Net::any_io_executor Executor{};
        /** @brief 认证连接使用的 UUID。 */
        std::array<std::uint8_t, UuidLen> Uuid{};
        /** @brief TLS exporter 认证材料使用的上下文。 */
        std::string ExporterContext{};
        /** @brief 共享持有的认证凭据。 */
        std::shared_ptr<const Prism::Account::Credential> Credential{};
        /** @brief 共享持有的账户认证器。 */
        Prism::SharedAuthenticator AuthenticatorOwner{};
        /** @brief 认证完成前允许等待准入的双向流数量上限。 */
        std::size_t MaxPendingBidiStreams{0};
        /** @brief 在 admission strand 上请求唯一 QUIC owner 关闭并返回 typed 回执。 */
        std::function<std::expected<void, Prism::Fault::Failure>()> CloseOwner{};
        /** @brief admission 对象销毁后调用的可选通知。 */
        std::function<void()> OnFinalized{};
        /** @brief 当前连接的请求上下文。 */
        Prism::Contract::RequestMetadata Metadata{};
        /** @brief 向入口反馈有效的认证结果，可为空。 */
        Prism::Contract::QuicAuthenticationObserver OnAuthentication;
    };

    /** @brief 拨号所需的 TUIC 目标地址。 */
    struct DialRequest final
    {
        /** @brief 目标地址及端口。 */
        Address Target;
    };

    /**
     * @brief TCP 转发请求；Lease 由 admission 在 bidi 接入时获取并贯穿握手、拨号与 relay。
     * @note 装配适配器须转交该租约，不要重复获取流配额。
     */
    struct StreamRelayRequest final
    {
        /** @brief 已解析的 TUIC 连接请求。 */
        Message Request{};
        /** @brief 共享持有的入站连接。 */
        SharedConn Inbound{};
        /** @brief 共享持有的出站载体。 */
        Prism::SharedIoTransport Outbound{};
        /** @brief 认证账户标识。 */
        Prism::AccountId AccountId{};
        /** @brief 认证身份。 */
        std::string Identity{};
        /** @brief 随转发请求移交的流租约。 */
        Prism::Account::StreamLease Lease{};
        /** @brief 当前连接的请求上下文。 */
        Prism::Contract::RequestMetadata Metadata{};
    };

    /** @brief 已完成 stream 业务操作的 typed 失败观察，不表示连接清理失败。 */
    struct StreamFailureReport final
    {
        /** @brief admission 分配的连接内流任务标识。 */
        std::uint64_t ConnectionStreamId{0};
        /** @brief 所属连接的任务上下文。 */
        Prism::Lifecycle::TaskIdentity TaskIdentity{};
        /** @brief 拨号或转发观察到的失败。 */
        Prism::Fault::Failure Failure{};
    };

    /** @brief 一条 TUIC 连接的包流量事件或包含全部 association 的会话汇总。 */
    struct DatagramSessionReport final
    {
        /** @brief 认证账户标识。 */
        Prism::AccountId AccountId{};
        /** @brief 会话汇总中成功接收的包数。 */
        std::uint64_t DatagramCount{0};
        /** @brief Bytes 事件的上行增量或会话汇总的上行总字节数。 */
        std::uint64_t UploadedBytes{0};
        /** @brief Bytes 事件的下行增量或会话汇总的下行总字节数。 */
        std::uint64_t DownloadedBytes{0};
        /** @brief 解析、排队、出站、回复或关闭时丢弃的包数。 */
        std::uint64_t DroppedDatagrams{0};
        /** @brief 首个不可重试的失败，保留原生身份。 */
        Prism::Fault::Failure Failure{};
        /** @brief 当前连接的请求上下文。 */
        Prism::Contract::RequestMetadata Metadata{};
        /** @brief 区分流量增量和会话完成事件。 */
        Prism::Foundation::TrafficEventKind Kind{Prism::Foundation::TrafficEventKind::Completed};
    };

    /**
     * @brief TUIC 的协议到外部网络能力端口；每个操作仅接收一个 typed request。
     * @details 包会话负责关联的创建、取消、关闭和排空。
     */
    struct AdmissionServices final
    {
        /** @brief 根据目标地址拨号并返回出站载体。 */
        std::function<Net::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>>(
            DialRequest)>
            Dial{};
        /** @brief 接管流转发请求及其流租约。 */
        std::function<Net::awaitable<std::expected<void, Prism::Fault::Failure>>(StreamRelayRequest)>
            RelayStream{};
        /** @brief 观察已完成的拨号或转发失败；回调异常被忽略。 */
        std::function<void(StreamFailureReport)> ReportStreamFailure{};
        /** @brief 创建包 association 的共享工厂。 */
        std::shared_ptr<Prism::Contract::DatagramAssociationFactory> Associations{};
        /** @brief 接收流量增量，以及入口退出并排空关联后的会话汇总。 */
        std::function<void(DatagramSessionReport)> ReportDatagramSession{};
        /** @brief 可用于运行包 association 的共享执行器池。 */
        Prism::Contract::SharedQuicExecutorPool AssociationExecutors{};
    };

} // namespace Prism::Tuic
