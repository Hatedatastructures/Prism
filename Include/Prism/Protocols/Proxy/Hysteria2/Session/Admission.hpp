/**
 * @file Admission.hpp
 * @brief Hysteria2 admission 契约与连接 owner 声明。
 */

#pragma once

#include <Prism/Account/Auth/Lease.hpp>
#include <Prism/Contracts/Packet/Association.hpp>
#include <Prism/Contracts/Plane/RequestMetadata.hpp>
#include <Prism/Contracts/Services/Quic.hpp>
#include <Prism/Contracts/Transport/QuicConnection.hpp>
#include <Prism/Infra/Executor/FatalState.hpp>
#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>
#include <Prism/Infra/Support/FlowSink.hpp>
#include <Prism/Network/Target.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Http/V3/Auth.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Http3Auth.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Types.hpp>
#include <Prism/Protocols/Quic/PacketLink.hpp>
#include <Prism/Protocols/Quic/StreamLink.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/unordered/unordered_flat_map.hpp>

#include <atomic>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace Prism::Hysteria2
{

    namespace Net = boost::asio;

    /** @brief 单条原始流的子会话。 */
    class StreamSess;
    /** @brief QUIC 包对应的子会话。 */
    class DatagramSession;

    /** @brief 连接准入阶段记录的错误分类。 */
    enum class AdmissionError : std::uint8_t
    {
        /** @brief 准入已关闭。 */
        Closed,
        /** @brief 认证未通过或仍需认证。 */
        AuthenticationRequired,
        /** @brief 请求格式无效。 */
        InvalidRequest,
        /** @brief 待处理流或流配额达到限制。 */
        StreamQuota,
        /** @brief 待处理包或会话配额达到限制。 */
        DatagramQuota,
        /** @brief 准入操作已取消。 */
        Canceled,
        /** @brief 所需服务发生失败。 */
        ServiceFailure,
    };

    /** @brief 向出站服务提交的拨号请求。 */
    struct DialRequest final
    {
        /** @brief 目标地址。 */
        Prism::Network::Target Target;
    };

    /** @brief 请求将已认证的原始流接入双向转发。 */
    struct StreamRelayRequest final
    {
        /** @brief 入站流提供者。 */
        Prism::Quic::SharedStreamProvider Inbound;
        /** @brief 已连接的出站载体。 */
        Prism::SharedIoTransport Outbound;
        /** @brief 转发目标。 */
        Prism::Network::Target Target;
        /** @brief 解析请求后尚未转发的字节。 */
        std::vector<std::byte> InitialPayload;
        /** @brief 初始载荷后是否应关闭出站写向。 */
        bool InitialFin{false};
        /** @brief 已认证的账户标识。 */
        Prism::AccountId AccountId{};
        /** @brief 转发使用的身份标识。 */
        std::string Identity;
        /** @brief 移交给转发服务的流租约。 */
        Prism::Account::StreamLease Lease;
        /** @brief 请求跟踪元数据。 */
        Prism::Contract::RequestMetadata Metadata{};
        /** @brief 随完整 TCPRequest 同次返回的 EOF；初始 payload 写入后由适配器交 Relay 半关闭上游写向。 */
        std::optional<Prism::Fault::Failure> InitialReadTerminal{};
    };

    /** @brief 单条流结束时的报告。 */
    struct StreamReport final
    {
        /** @brief 流所属账户。 */
        Prism::AccountId AccountId{};
        /** @brief 流处理结果。 */
        Prism::Fault::Code Status{Prism::Fault::Code::Success};
        /** @brief 请求跟踪元数据。 */
        Prism::Contract::RequestMetadata Metadata{};
    };

    /** @brief 包会话的计数、流量和结束结果。 */
    struct DatagramSessionReport final
    {
        /** @brief 会话所属账户。 */
        Prism::AccountId AccountId{};
        /** @brief 已解析的有效包数量。 */
        std::uint64_t ValidDatagrams{0};
        /** @brief 格式无效的包数量。 */
        std::uint64_t MalformedDatagrams{0};
        /** @brief 被丢弃的包数量。 */
        std::uint64_t DroppedDatagrams{0};
        /** @brief 本次报告的上行字节数。 */
        std::uint64_t UploadedBytes{0};
        /** @brief 本次报告的下行字节数。 */
        std::uint64_t DownloadedBytes{0};
        /** @brief 首个包、收发或关闭失败，保留原生原因。 */
        Prism::Fault::Failure Failure{};
        /** @brief 请求跟踪元数据。 */
        Prism::Contract::RequestMetadata Metadata{};
        /** @brief 流量增量或完成事件类型。 */
        Prism::Foundation::TrafficEventKind Kind{Prism::Foundation::TrafficEventKind::Completed};
    };

    /** @brief 原始流和包准入所需的外部服务。 */
    struct AdmissionServices final
    {
        /** @brief 按目标建立出站流的服务。 */
        std::function<Net::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>>(
            DialRequest)>
            Dial;
        /** @brief 接收流资源并执行双向转发的服务。 */
        std::function<Net::awaitable<std::expected<void, Prism::Fault::Failure>>(StreamRelayRequest)>
            RelayStream;
        /** @brief 会话共享持有的包关联工厂。 */
        std::shared_ptr<Prism::Contract::DatagramAssociationFactory> Associations;
        /** @brief 包关联使用的不可变执行器池。 */
        Prism::Contract::SharedQuicExecutorPool AssociationExecutors;
        /** @brief 接收流结束报告的回调。 */
        std::function<void(StreamReport)> ReportStream;
        /** @brief 接收包流量或结束报告的回调。 */
        std::function<void(DatagramSessionReport)> ReportDatagram;
    };

    /** @brief 连接准入的执行器、认证状态和配额。 */
    struct AdmissionOptions final
    {
        /** @brief 准入活动使用的执行器。 */
        Net::any_io_executor Executor{};
        /** @brief 处理 HTTP/3 认证请求的会话。 */
        std::shared_ptr<Http3Auth> AuthSession{};
        /** @brief 认证前允许等待的双向流数量。 */
        std::size_t MaxPendingBidiStreams{64};
        /** @brief 认证前包提供者的配置上限；实现另限制最多保存一个。 */
        std::size_t MaxPendingDatagrams{1};
        /** @brief 在 admission strand 请求 QUIC owner 关闭；未设置时按请求已受理处理。 */
        std::function<std::expected<void, Prism::Fault::Failure>()> CloseOwner;
        /** @brief 连接请求的跟踪元数据。 */
        Prism::Contract::RequestMetadata Metadata{};
        /** @brief 向入口反馈有效的认证结果，可为空。 */
        Prism::Contract::QuicAuthenticationObserver OnAuthentication;
    };

    /**
     * @brief 协调连接认证及原始流、包子会话的准入与关闭。
     * @note 状态查询须在准入执行域内，或在相关状态更新结束后进行。
     */
    class ConnAdmit final : public std::enable_shared_from_this<ConnAdmit>
    {
    public:
        /**
         * @brief 创建连接准入状态。
         * @param Options 执行器、认证会话和配额。
         * @param Services 流与包处理服务。
         * @return 成功返回共享准入对象；参数无效或资源不足时返回错误。
         * @note 非分配异常可能沿调用栈传播。
         */
        [[nodiscard]] static auto Create(AdmissionOptions Options, AdmissionServices Services)
            -> std::expected<std::shared_ptr<ConnAdmit>, Prism::Fault::Failure>;

        /** @brief 销毁准入状态；位于执行域时执行关闭处理。 */
        ~ConnAdmit() noexcept;

        /**
         * @brief 禁止复制准入状态。
         * @param 1 不可复制的准入对象。
         */
        ConnAdmit(const ConnAdmit&) = delete;
        /**
         * @brief 禁止复制赋值。
         * @param 1 不可复制的准入对象。
         * @return 此操作已禁用。
         */
        auto operator=(const ConnAdmit&) -> ConnAdmit& = delete;

        /**
         * @brief 处理 HTTP/3 认证或原始流事件。
         * @param Event 按值移交的服务端事件。
         * @return 等待事件处理结束后返回 HTTP/3 会话动作。
         * @note 调用者须保持准入对象存活，直到协程结束。
         */
        [[nodiscard]] auto HandleEvent(Prism::Http3::ServerEvent Event)
            -> Net::awaitable<Prism::Http3::SessionAction>;

        /**
         * @brief 接收包提供者并投递准入处理。
         * @param Provider 按值接收的包提供者；空值无需处理。
         * @return 提交或无需处理时返回空结果；已有失败、冲突或投递失败时返回错误。
         * @note 返回成功不代表准入或子会话处理已经结束。
         * @note 已有失败会先于重复提供者检查返回。
         */
        [[nodiscard]] auto OnDatagram(Prism::Quic::SharedDatagramProvider Provider)
            -> std::expected<void, Prism::Fault::Failure>;
        /** @brief 请求在原 executor 上关闭；去重标志置位不代表关闭或排空已完成。 */
        auto Close()
            -> void;
        /** @brief 收到连接关闭通知时请求准入关闭。 */
        auto OnClosed()
            -> void;
        /**
         * @brief 在原执行域关闭并等待流和包子任务。
         * @return 排空结束且资源已归还、无记录失败时成功；否则返回失败或排空错误。
         * @note 失败后由调用方保留准入对象，以便处理或重试。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 查询当前认证状态。
         * @return 准入和认证会话均已认证时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Authenticated() const noexcept
            -> bool;
        /**
         * @brief 查询是否已执行准入关闭。
         * @return 已关闭返回 true，否则返回 false。
         */
        [[nodiscard]] auto Closed() const noexcept
            -> bool;
        /**
         * @brief 查询最近记录的准入错误。
         * @return 有记录时返回错误分类，否则返回空值。
         */
        [[nodiscard]] auto LastError() const noexcept
            -> std::optional<AdmissionError>;

    private:
        /**
         * @brief 接管准入选项和服务，并建立串行执行域及子任务屏障。
         * @param Options 已校验的执行器、认证会话及配额。
         * @param Services 按值接管的流和包服务。
         */
        ConnAdmit(AdmissionOptions Options, AdmissionServices Services);

        /** @brief 在未记录失败时依次启动待处理的流和包。 */
        auto StartPendingChildren()
            -> void;
        /**
         * @brief 移除指定编号的待处理流。
         * @param StreamId 待移除的流编号。
         */
        auto RemovePendingStream(std::int64_t StreamId)
            -> void;
        /**
         * @brief 尝试取得租约并启动流子会话。
         * @param Provider 按值接收的流提供者。
         */
        auto StartStream(Prism::Quic::SharedStreamProvider Provider)
            -> void;
        /**
         * @brief 尝试取得租约并启动唯一包子会话。
         * @param Provider 按值接收的包提供者。
         */
        auto StartDatagram(Prism::Quic::SharedDatagramProvider Provider)
            -> void;
        /**
         * @brief 按认证及配额状态接纳、暂存或请求关闭提供者。
         * @param Provider 按值接收的包提供者。
         */
        auto AdmitDatagram(Prism::Quic::SharedDatagramProvider Provider)
            -> void;
        /** @brief 取出跨执行域提交的提供者并执行准入；异常记为致命失败。 */
        auto AdmitPendingDatagram()
            -> void;
        /**
         * @brief 完成流子任务登记并归还屏障预约。
         * @param Id 本地子任务编号。
         * @param Status 子任务状态；GenericError 写入持久失败。
         */
        auto FinishStream(std::uint64_t Id, Prism::Fault::Code Status) noexcept
            -> void;
        /**
         * @brief 完成包子任务登记，保留尚未退休的 owner 并归还预约。
         * @param Error 子任务异常；为空表示无异常。
         */
        auto FinishDatagram(std::exception_ptr Error) noexcept
            -> void;
        /**
         * @brief 检查是否达到请求最终 owner 关闭的条件。
         * @return 已关闭、无活动流和包且无失败包 owner 时为 true，否则为 false。
         */
        [[nodiscard]] auto IsReadyToFinishClose() const noexcept
            -> bool;
        /** @brief 条件满足时关闭认证会话并请求 QUIC owner 关闭；不等待物理关闭。 */
        auto MaybeFinishClose() noexcept
            -> void;
        /** @brief 在准入执行域封止子任务并请求关闭待处理及活动资源。 */
        auto CloseOnExecutor() noexcept
            -> void;
        /**
         * @brief 忽略可重试的生命周期失败，其余交给持久失败处理。
         * @param Failure 本次失败。
         */
        auto RecordAttemptFailure(Prism::Fault::Failure Failure) noexcept
            -> void;
        /**
         * @brief 保存首个持久失败、阻塞子任务屏障并请求关闭。
         * @param Failure 待记录的失败。
         */
        auto RecordFailure(Prism::Fault::Failure Failure) noexcept
            -> void;
        /**
         * @brief 发布异常并记录 Blocked 失败。
         * @param Error 待发布的异常。
         */
        auto RecordFatal(std::exception_ptr Error) noexcept
            -> void;
        /**
         * @brief 请求 QUIC owner 关闭，并保留失败以供排空路径重试。
         * @return 已受理、回调为空或本次成功时返回空结果；否则返回保存的失败。
         * @note 受理不代表底层资源已物理关闭。
         */
        [[nodiscard]] auto RequestOwnerClose() noexcept
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 将认证错误映射为准入错误。
         * @param Error 认证错误。
         * @return 流配额、关闭或无效请求分别映射对应分类，其余映射 AuthenticationRequired。
         */
        [[nodiscard]] static auto MapAuthError(AuthError Error) noexcept
            -> AdmissionError;

        /** @brief 串行执行认证、准入和关闭的执行域。 */
        Net::any_io_executor Executor_;
        /** @brief 准入选项及 owner 关闭回调。 */
        AdmissionOptions Options_;
        /** @brief 流、包和报告服务。 */
        AdmissionServices Services_;
        /** @brief 接收不可恢复异常的执行域状态。 */
        std::shared_ptr<Prism::Executor::FatalState> Fatal_;
        /** @brief 当前连接的认证会话。 */
        std::shared_ptr<Http3Auth> AuthSession_;
        /** @brief 认证前暂存的双向流提供者。 */
        std::vector<Prism::Quic::SharedStreamProvider> PendingStreams_;
        /** @brief 认证前暂存的包提供者，最多一个。 */
        Prism::Quic::SharedDatagramProvider PendingDatagram_;
        /** @brief 已接收提供者的身份，用于去重和冲突检测。 */
        std::atomic<std::shared_ptr<Prism::Quic::DatagramProvider>> DatagramIdentity_{};
        /** @brief 等待在准入执行域接纳的包提供者。 */
        std::atomic<std::shared_ptr<Prism::Quic::DatagramProvider>> DatagramIngress_{};
        /** @brief 按本地子任务编号管理的活动流。 */
        boost::unordered_flat_map<std::uint64_t, std::shared_ptr<StreamSess>> ActiveStreams_;
        /** @brief 当前活动的包子会话。 */
        std::shared_ptr<DatagramSession> ActiveDatagram_;
        /** @brief 失败路径保留的流提供者。 */
        Prism::Quic::SharedStreamProvider FailedStreamProvider_{};
        /** @brief 失败路径保留的流子会话 owner。 */
        std::shared_ptr<StreamSess> FailedStreamOwner_{};
        /** @brief 失败路径保留的包提供者。 */
        Prism::Quic::SharedDatagramProvider FailedDatagramProvider_{};
        /** @brief 失败或尚未退休的包子会话 owner。 */
        std::shared_ptr<DatagramSession> FailedDatagramOwner_{};
        /** @brief 当前暂存的包提供者数，为零或一。 */
        std::size_t PendingDatagrams_{0};
        /** @brief 下一个流子任务的本地编号。 */
        std::uint64_t NextChildId_{1};
        /** @brief 最近一次准入错误分类。 */
        std::optional<AdmissionError> LastError_;
        /** @brief 保存的首个持久故障。 */
        Prism::Fault::FailState Failure_;
        /** @brief Close 请求的投递去重标志；置位不表示关闭动作已执行。 */
        std::atomic<bool> CloseQueued_{false};
        /** @brief 认证请求处理是否已成功。 */
        bool Authenticated_{false};
        /** @brief 准入关闭动作是否已在执行域执行。 */
        bool Closed_{false};
        /** @brief owner 关闭请求已受理，或未设置关闭回调。 */
        bool CloseOwnerAccepted_{false};
        /** @brief 允许重试先前失败的 owner 关闭请求。 */
        bool RetryOwnerClose_{false};
        /** @brief owner 关闭的首个失败，成功重试后清除。 */
        std::optional<Prism::Fault::Failure> OwnerCloseFailure_{};
        /** @brief 跟踪已接纳子任务退出并保存阻塞状态的屏障。 */
        Prism::Lifecycle::DrainFence Children_;
    };

} // namespace Prism::Hysteria2
