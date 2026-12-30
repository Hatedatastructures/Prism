/**
 * @file Candidate.hpp
 * @brief Prism 识别候选的数据模型与回调上下文。
 */

#pragma once

#include <Prism/Contracts/Ingress/Protocol.hpp>
#include <Prism/Contracts/Plane/StreamFactory.hpp>
#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Runtime/Recognition/Types.hpp>
#include <Prism/Telemetry/Diagnostic/Logger.hpp>

#include <boost/asio/awaitable.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Recognition
{

    namespace Net = boost::asio;

    /** @brief 候选的 wire 和认证特征类别。 */
    enum class CandidateKind : std::uint8_t
    {
        /** @brief 可通过明文结构探测的候选。 */
        Cleartext,
        /** @brief 需要准备阶段处理的非明文候选。 */
        Opaque,
        /** @brief 需要提前响应的候选。 */
        EarlyResponse,
        /** @brief TLS 载体候选。 */
        TlsCarrier,
        /** @brief QUIC 载体候选。 */
        QuicCarrier,
    };

    /**
     * @struct PrepareContext
     * @brief 候选认证准备输入。
     */
    struct PrepareContext
    {
        /** @brief 正在准备的候选编号。 */
        CandidateId Candidate{InvalidCandidate};
        /** @brief 按值持有的预读快照，可跨挂起保活。 */
        ProbeSnapshot Snapshot{};
        /** @brief 本次识别使用的预算快照。 */
        RecognitionBudget Budget{};
    };

    /**
     * @struct PrepareResult
     * @brief 候选认证准备结果。
     */
    struct PrepareResult
    {
        /** @brief 对应的候选编号。 */
        CandidateId Candidate{InvalidCandidate};
        /** @brief 认证准备阶段的识别状态。 */
        RecognitionStatus Status{RecognitionStatus::NoMatch};
        /** @brief 准备阶段的原生错误。 */
        std::error_code Error{};
        /** @brief 是否已标记连接受到污染。 */
        bool Polluted{false};
        /** @brief 是否需要更多预读数据才能决定。 */
        bool NeedMore{false};
        /** @brief 后续提交使用的准备状态。 */
        std::shared_ptr<const void> PreparedState{};
        /** @brief 认证准备产生的类型化入站状态。 */
        std::shared_ptr<const Prism::Contract::PreparedIngress> PreparedIngress{};
        /** @brief NeedMore 时下一次可能改变认证结果所需的总字节数；未知时为空。 */
        std::optional<std::size_t> RequiredBytes{};
    };

    /**
     * @struct CommitContext
     * @brief 候选一次性提交输入。
     * @note 提交回调不得借用可增长缓冲区的裸视图。
     */
    struct CommitContext
    {
        /** @brief 待提交的候选编号。 */
        CandidateId Candidate{InvalidCandidate};
        /** @brief 准备阶段保留的状态。 */
        std::shared_ptr<const void> PreparedState{};
        /** @brief 按共享 owner 保活的入站载体。 */
        SharedIoTransport Inbound{};
        /** @brief 提交阶段使用的共享字节池。 */
        std::shared_ptr<Prism::Memory::BytePool> Bytes{};
        /** @brief 提交前连接是否已标记污染。 */
        bool Polluted{false};
        /** @brief 当前 inbound generation 的固定诊断上下文。 */
        Prism::Diagnose::LogContext Trace{};
    };

    /**
     * @struct CarrierAcceptInput
     * @brief 载体接入输入及运行时共享字节池句柄。
     * @note Inbound 由选定 worker 处理；接入回调不得新建池。
     */
    struct CarrierAcceptInput final
    {
        /** @brief 待接入的入站载体。 */
        SharedIoTransport Inbound{};
        /** @brief Process 提供的共享字节池。 */
        std::shared_ptr<Prism::Memory::BytePool> Bytes{};
        /** @brief 载体 accept 协程持有的 generation 上下文。 */
        Prism::Diagnose::LogContext Trace{};
    };

    /**
     * @struct CarrierAcceptPreparedInput
     * @brief 带认证准备状态的载体接入输入
     */
    struct CarrierAcceptPreparedInput final
    {
        /** @brief 待接入的入站载体。 */
        SharedIoTransport Inbound{};
        /** @brief 认证准备阶段产生的状态。 */
        std::shared_ptr<const void> PreparedState{};
        /** @brief Process 提供的共享字节池。 */
        std::shared_ptr<Prism::Memory::BytePool> Bytes{};
        /** @brief 载体 accept 协程持有的 generation 上下文。 */
        Prism::Diagnose::LogContext Trace{};
    };

    /**
     * @struct CarrierMetadata
     * @brief TLS 传输 握手产生的可观测元数据。
     */
    struct CarrierMetadata final
    {
        /** @brief 载体名称。 */
        std::string Carrier;
        /** @brief 观察到的服务器名称；ECH 被接受时为 inner 值。 */
        std::string Sni;
        /** @brief 协商的应用层协议。 */
        std::string Alpn;
        /** @brief 协商的 TLS 版本。 */
        std::string TlsVersion;
        /** @brief BoringSSL 实际接受并解密 ECH inner ClientHello。 */
        bool EchAccepted{false};
        /** @brief 协商快照来自已完成的 Native SSL_CTX 服务端握手。 */
        bool NativeTlsEstablished{false};
        /** @brief 外层 ClientHello 包含 ECH 扩展，不代表服务端已接受。 */
        bool EchOffered{false};
    };

    /**
     * @struct TransportAcceptResult
     * @brief Facade 传输 的 owner-held 接入结果。
     */
    struct TransportAcceptResult final
    {
        /** @brief 载体接入的状态码。 */
        Prism::Fault::Code Code{Prism::Fault::Code::Success};
        /** @brief 接入结果持有的载体，可为空。 */
        SharedIoTransport Transport{};
        /** @brief 接入阶段得到的载体元数据。 */
        CarrierMetadata Metadata{};
        /** @brief 接入阶段保留的原生错误。 */
        std::error_code NativeError{};
    };

    /**
     * @struct CommitResult
     * @brief 候选一次性提交结果。
     */
    struct CommitResult
    {
        /** @brief 对应的候选编号。 */
        CandidateId Candidate{InvalidCandidate};
        /** @brief 提交阶段的识别状态。 */
        RecognitionStatus Status{RecognitionStatus::NoMatch};
        /** @brief 提交阶段的错误。 */
        std::error_code Error{};
        /** @brief 连接是否已标记污染。 */
        bool Polluted{false};
        /** @brief 提交结果持有的载体，可为空。 */
        SharedIoTransport Transport{};
        /** @brief 提交阶段保留的类型化状态码。 */
        Prism::Fault::Code FaultCode{Prism::Fault::Code::Success};
        /** @brief 提交阶段保留的原生错误。 */
        std::error_code NativeError{};
        /** @brief 提交阶段得到的载体元数据。 */
        CarrierMetadata Metadata{};
    };

    /**
     * @brief 对预读快照执行纯结构检查的回调。
     * @param 1 调用期间借用的预读快照。
     * @return 当前前缀的匹配状态。
     * @note 回调不得执行 I/O 或修改连接状态。
     */
    using InspectFn = std::function<MatchState(const ProbeSnapshot&)>;
    /**
     * @brief 返回 NeedMore 时下一处可能改变检查结论的最小字节边界。
     * @param 1 借用至回调返回的预读快照。
     * @return 所需总字节数；未知时为零，协调器仍按 MaxProbeBytes 截断。
     * @note 禁止 I/O、状态变更和跳过可能成功或拒绝的前缀。
     */
    using NextBoundaryFn = std::function<std::size_t(const ProbeSnapshot&)>;
    /**
     * @brief 异步候选准备回调。
     * @param 1 按值接收的准备输入。
     * @return 等待准备完成并交付结果。
     */
    using PrepareFn = std::function<Net::awaitable<PrepareResult>(PrepareContext)>;
    /**
     * @brief 同步候选准备回调。
     * @param 1 调用期间借用的准备输入。
     * @return 本次准备结果。
     * @note Configured 模式可直接调用，跳过异步准备和控制竞速。
     */
    using SyncPrepareFn = std::function<PrepareResult(const PrepareContext&)>;
    /**
     * @brief 异步候选提交回调；提交时机由识别协调器负责。
     * @param 1 按值接收的提交输入。
     * @return 等待提交完成并交付结果。
     */
    using CommitFn = std::function<Net::awaitable<CommitResult>(CommitContext)>;

    /**
     * @struct CandidateSpec
     * @brief 启动阶段的候选声明。
     * @note 不保存 Settings、handler 或可增长缓冲区的裸引用。
     */
    struct CandidateSpec
    {
        /** @brief 识别 profile 中的候选编号。 */
        CandidateId Id{InvalidCandidate};
        /** @brief 候选名称。 */
        std::string Name;
        /** @brief 载体或协议使用的 scheme。 */
        std::string Scheme;
        /** @brief 同一代中载体实例的稳定身份，用于握手后路由隔离。 */
        std::string CarrierId;
        /** @brief 候选对应的协议类型。 */
        Prism::Contract::ProtocolType Protocol{Prism::Contract::ProtocolType::Unknown};
        /** @brief 候选的结构和载体类别。 */
        CandidateKind Kind{CandidateKind::Cleartext};
        /** @brief Profile 在同一 tier 内按数值升序排序；MixedTrial 选胜者时取较大值。 */
        std::uint16_t Priority{0};
        /** @brief 候选排序层级，数值较小者靠前。 */
        std::uint8_t Tier{0};
        /** @brief 用于候选筛选的可能首字节集合。 */
        std::vector<std::uint8_t> FirstBytes;
        /** @brief 为 true 时强制加入回落集合；推导后的首字节集合为空时也会加入。 */
        bool Fallback{false};
        /** @brief 该载体使用 Native TLS 握手并可在握手后读取协商身份。 */
        bool UsesNativeTls{false};
        /** @brief 候选是否需要认证准备。 */
        bool RequiresAuthentication{false};
        /** @brief 结构检查是否覆盖准备步骤；不代替后续入站认证。 */
        bool InspectSatisfiesPrepare{false};
        /** @brief 配置模式是否可按当前可用窗口推进增量探测。 */
        bool UseAvailableWindow{false};
        /** @brief 提交阶段是否只做无副作用前缀回放，可走零协程同步提交路径。 */
        bool DirectReplayCommit{false};
        /** @brief 首次结构检查需要的最少字节数。 */
        std::size_t MinimumBytes{1};
        /** @brief 纯结构检查回调。 */
        InspectFn Inspect;
        /** @brief 可选的下一个探测边界回调。 */
        NextBoundaryFn NextBoundary;
        /** @brief 异步认证准备回调。 */
        PrepareFn Prepare;
        /** @brief 可选的同步准备回调。 */
        SyncPrepareFn SyncPrepare;
        /** @brief 一次性提交回调。 */
        CommitFn Commit;
    };

    /**
     * @class CandidateStore
     * @brief 候选列表的不可变 owner。
     * @note Profile 和 CandidateHandle 共享 owner，句柄不跨协程借用 Profile 内部地址。
     */
    class CandidateStore final
    {
    public:
        /**
         * @brief 按值接管候选列表。
         * @param Candidates 待保存的候选；调用方负责所需排序。
         */
        explicit CandidateStore(std::vector<CandidateSpec> Candidates) : Candidates_(std::move(Candidates))
        {
            IndexById_.fill(-1);
            for (std::size_t Index = 0; Index < Candidates_.size(); ++Index)
            {
                const auto Id = static_cast<std::size_t>(Candidates_[Index].Id);
                if (Id < IndexById_.size() && IndexById_[Id] < 0)
                {
                    IndexById_[Id] = static_cast<std::int16_t>(Index);
                }
            }
        }

        /**
         * @brief 借用全部候选。
         * @return 候选列表的常量引用；有效期不超过本对象。
         */
        [[nodiscard]] auto Values() const noexcept
            -> const std::vector<CandidateSpec>&
        {
            return Candidates_;
        }

        /**
         * @brief 读取候选数量。
         * @return 当前候选数。
         */
        [[nodiscard]] auto Size() const noexcept
            -> std::size_t
        {
            return Candidates_.size();
        }

        /**
         * @brief 按编号 O(1) 查找候选。
         * @param Id 待查找的候选编号。
         * @return 匹配的候选指针；不存在时为空，有效期不超过本对象。
         */
        [[nodiscard]] auto Find(CandidateId Id) const noexcept
            -> const CandidateSpec*;

    private:
        /** @brief 本存储拥有的候选列表。 */
        std::vector<CandidateSpec> Candidates_;
        /** @brief 按候选编号直查索引的表；未登记时为 -1。 */
        std::array<std::int16_t, CandidateBitmap::Capacity> IndexById_{};
    };

    /** @brief 不可变候选存储的共享 owner。 */
    using SharedCandidateStore = std::shared_ptr<const CandidateStore>;

} // namespace Prism::Recognition
