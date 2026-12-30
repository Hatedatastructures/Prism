/**
 * @file State.hpp
 * @brief generic mux 根持真实 lease、子流与独立 frame/child scopes。
 */
#pragma once
#include <Prism/Contracts/Plane/StreamCatalog.hpp>
#include <Prism/Contracts/Services/Stream.hpp>
#include <Prism/Contracts/Transport/MuxRootTicket.hpp>
#include <Prism/Contracts/Transport/MuxSession.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/TaskRegistry.hpp>
#include <Prism/Network/Relay.hpp>
#include <Prism/Protocols/Multiplex/Root/Options.hpp>

#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/strand.hpp>
#include <boost/system/system_error.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <string_view>
#include <system_error>
#include <unordered_map>
#include <utility>
#include <vector>

namespace Prism::Mux::Detail
{
    namespace Net = boost::asio;

    /** @brief 接收根会话退休结果的接口。 */
    class RootRetirementOwner
    {
    public:
        /** @brief 销毁根会话退休结果接收接口。 */
        virtual ~RootRetirementOwner() = default;

        /**
         * @brief 接收根会话退休结果。
         * @param Failure 根会话保留的首个失败；成功时为空失败值。
         */
        virtual auto Retire(Prism::Fault::Failure Failure) noexcept
            -> void = 0;
    };
    /** @brief 根会话的前置声明。 */
    class RootSession;

    /** @brief RootSession 冷创建时预留、Register 时转交到 registry 的强 owner 节点。 */
    struct RootRegistryNode final
    {
        /** @brief 登记后保活的根会话。 */
        std::shared_ptr<RootSession> Owner;
        /** @brief 登记链中的下一个节点。 */
        std::atomic<std::shared_ptr<RootRegistryNode>> Next;
        /** @brief 节点是否已登记。 */
        std::atomic_bool Registered{false};
    };
    /** @brief 根会话共享状态的前置声明。 */
    struct RootState;

    /**
     * @brief RootState 对当前类型化 mux 引擎的唯一关闭持有者。
     * @details 关闭请求与实际退休分别确认。
     * @note 调用发生在 RootState 执行域；具体引擎可派发至自身执行域。
     */
    class RootEngineControl
    {
    public:
        /** @brief 销毁根引擎关闭接口。 */
        virtual ~RootEngineControl() = default;

        /**
         * @brief 请求关闭引擎和取消任务。
         * @return 成功表示关闭请求已接管；失败返回原因，不代表资源已退休。
         */
        [[nodiscard]] virtual auto RequestClose() noexcept
            -> std::expected<void, Prism::Fault::Failure> = 0;

        /**
         * @brief 等待引擎活动排空。
         * @return 排空结果；失败时返回原因，退休状态须另行查询。
         */
        [[nodiscard]] virtual auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> = 0;

        /**
         * @brief 查询引擎是否退休。
         * @return 已退休返回 true，否则返回 false。
         */
        [[nodiscard]] virtual auto IsRetired() const noexcept
            -> bool = 0;
    };

    /** @brief 子流及其关闭、取消和退休状态的共享所有者。 */
    struct ChildState final : std::enable_shared_from_this<ChildState>
    {
        /** @brief 阻止子流数据面提前启动的单次通知通道。 */
        using StartSignal = Net::experimental::concurrent_channel<void(boost::system::error_code)>;

        /** @brief 子流关联的根状态。 */
        std::shared_ptr<RootState> Root;
        /** @brief 子流入向与出向载体。 */
        Prism::SharedIoTransport Inbound, Outbound;
        /** @brief 子流持有的账户流额度。 */
        Prism::Account::StreamLease Lease;
        /** @brief 预留的子流退休槽索引。 */
        std::optional<std::size_t> RetirementSlot;
        /** @brief 子流是否已退休。 */
        std::atomic_bool Retired{false};
        /** @brief 子流关联的任务身份。 */
        Prism::Lifecycle::TaskIdentity Identity;
        /** @brief 子流的出站目标。 */
        Prism::Network::Target Target;
        /** @brief 子流任务使用的取消信号。 */
        Net::cancellation_signal Cancellation;
        /** @brief 区分显式 child 取消与根 owner 的正常 close，两者都仍需完成物理退休。 */
        std::atomic_bool NormalCloseCancellation{false}, ExplicitCancellation{false};
        /** @brief 是否已请求子流取消。 */
        std::atomic_bool CancelIssued{false};
        /** @brief 拒绝尚未完成接入的子流。 */
        std::function<void()> Reject;
        /** @brief 请求重置子流并返回提交结果。 */
        std::function<std::expected<void, Prism::Fault::Failure>()> Reset;
        /** @brief 等待子流结束操作并交付结果。 */
        std::function<Net::awaitable<std::expected<void, Prism::Fault::Failure>>()> Finish;
        /** @brief 子流控制操作共享的首个失败。 */
        std::shared_ptr<Prism::Fault::FailState> ControlFailure;
        /** @brief H2 在 catalog 注册完成并提交 200 之前阻止 child 数据面启动。 */
        std::shared_ptr<StartSignal> StartGate;
        /** @brief 子流准入是否允许继续。 */
        bool Admitted{true};
        /** @brief 请求取消并关闭子流两端；不等待活动退休。 */
        auto Cancel() noexcept
            -> void;
    };

    /** @brief 持有根会话资源并协调子流、引擎和载体退休。 */
    struct RootState final : std::enable_shared_from_this<RootState>
    {
        /** @brief 根会话的取消、结果发布与资源退休阶段。 */
        enum class RunPhase : std::uint8_t
        {
            /** @brief 运行结果尚未发布，可以接收取消。 */
            AcceptingCancellation,
            /** @brief 根级取消请求已经胜出。 */
            CancellationRequested,
            /** @brief 运行结果已发布。 */
            OutcomePublished,
            /** @brief 已进入资源退休阶段。 */
            ResourcesRetired
        };

        /** @brief 保存待退休子流及空闲槽链接。 */
        struct ChildRetirementSlot final
        {
            /** @brief 未完成退休时保留的子流。 */
            std::shared_ptr<ChildState> Retained;
            /** @brief 空闲槽链中的下一个索引。 */
            std::optional<std::size_t> NextFree;
            /** @brief 槽是否已预约。 */
            bool Reserved{false};
        };

        /**
         * @brief 创建根状态、串行执行域和任务域。
         * @param Transport 根连接载体，按值接收共享所有权。
         * @param Value 根会话选项，按值接收。
         */
        RootState(Prism::SharedIoTransport Transport, RootOpts Value);

        /**
         * @brief 预约一个子流退休槽。
         * @return 成功返回槽索引；达到上限或分配失败时返回空值。
         */
        [[nodiscard]] auto ReserveChildRetirementSlot() noexcept
            -> std::optional<std::size_t>;

        /**
         * @brief 释放已预约的子流退休槽，供后续复用。
         * @param Index 槽索引；越界或未预约时不操作。
         */
        auto ReleaseChildRetirementSlot(std::size_t Index) noexcept
            -> void;

        /**
         * @brief 查询是否还有已预约的子流退休槽。
         * @return 存在已预约槽时返回 true，否则返回 false。
         */
        [[nodiscard]] auto HasOutstandingChildRetirement() const noexcept
            -> bool;

        /**
         * @brief 将子流移入其已预约的根退休槽。
         * @param Child 按值接收的子流；槽不可用时不保留。
         */
        auto RetainChildUntilRootRetired(std::shared_ptr<ChildState> Child) noexcept
            -> void;

        /** @brief 仅在取消阶段设置或补齐终态；结果发布或退休后不覆盖。 */
        auto RequestCancel() noexcept
            -> void;

        /**
         * @brief 查询是否处于非显式取消的关闭阶段。
         * @return 正在停止且未进入取消或资源退休阶段时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsClosingNormally() const noexcept
            -> bool;

        /**
         * @brief 查询是否已请求根级显式取消，以保留历史取消。
         * @return 当前处于取消阶段或退出状态为 Canceled 时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsExplicitlyCanceled() const noexcept
            -> bool;

        /**
         * @brief 判断失败是否为正常关闭且已退休时的取消结果。
         * @param Failure 待检查的失败值。
         * @param Retired 对应资源是否已退休。
         * @return 三个条件均满足时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsExpectedRetirementCancellation(const Prism::Fault::Failure& Failure,
            bool Retired) const noexcept
            -> bool;

        /**
         * @brief 原子发布 Run 结果或观察此前的取消请求。
         * @return 此前取消请求已胜出时返回 true；发布成功或处于其他阶段时返回 false。
         */
        [[nodiscard]] auto PublishRunOutcome() noexcept
            -> bool;

        /**
         * @brief 保存根 Run 子任务最先返回的 typed 首因及 Native。
         * @param Failure 要保存的失败值；成功值或后续失败不覆盖首因。
         */
        auto RecordTerminalFailure(Prism::Fault::Failure Failure) noexcept
            -> void;

        /**
         * @brief 将异常映射为根会话失败值。
         * @param Failure 待映射的异常指针。
         * @return 系统异常对应的原生失败；其他异常或空指针映射为 I/O 错误。
         */
        [[nodiscard]] static auto FailureFromException(std::exception_ptr Failure) noexcept
            -> Prism::Fault::Failure;

        /**
         * @brief 尝试排空任务域并记录持久失败。
         * @param Scope 非空任务域的共享句柄，须保持有效至协程结束。
         * @return 任务域已物理退休时成功；否则返回排空错误或 Blocked。
         * @note 排空失败即使在任务域已退休时也可能被记录到根状态。
         */
        [[nodiscard]] auto DrainTaskScope(const std::shared_ptr<Prism::Lifecycle::TaskRegistry>& Scope)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 在依赖资源退休后释放根会话持有的资源。
         * @return 已释放返回 true；仍有活动或其他调用正在释放时返回 false。
         */
        auto ReleaseResources()
            -> bool;

        /** @brief 请求在根执行域停止会话；不等待资源退休。 */
        auto Stop() noexcept
            -> void;

        /** @brief 在根执行域请求引擎、子任务和载体关闭。 */
        auto StopOnExecutor() noexcept
            -> void;
        /** @brief 根会话共享持有的入站载体。 */
        Prism::SharedIoTransport Inbound;
        /** @brief 根会话选项及其关联服务。 */
        RootOpts Options;
        /** @brief 子流退休预约槽及其保留的子流。 */
        std::vector<ChildRetirementSlot> ChildRetirementSlots;
        /** @brief 空闲退休槽链的首个索引。 */
        std::optional<std::size_t> FreeChildRetirementSlot;
        /** @brief 根会话使用的串行执行域。 */
        Net::any_io_executor Executor;
        /** @brief 分别跟踪子流任务和根循环的任务域。 */
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Children, Loops;
        /** @brief 根会话活动的排空屏障。 */
        Prism::Lifecycle::DrainFence Lifetime;
        /** @brief 根运行和退休过程中记录的首个失败。 */
        Prism::Fault::FailState TerminalFailure;
        /** @brief 只交付本次会话的对端读取终态，不写入跨连接的排空历史。 */
        Prism::Fault::FailState PeerReadFailure;
        /** @brief 控制根协议引擎关闭和排空的共享所有者。 */
        std::shared_ptr<RootEngineControl> EngineControl;
        /** @brief 根会话持有的账户连接租约。 */
        Prism::Account::AccountLease Lease;
        /** @brief 嵌套根会话持有的祖先流租约。 */
        Prism::Account::StreamLease ParentStreamLease;
        /** @brief 根会话持有的配置代次使用租约。 */
        Prism::Foundation::GenerationUseLease GenerationLease;
        /** @brief 接收根退休结果的弱引用。 */
        std::weak_ptr<RootRetirementOwner> RetirementOwner;
        /** @brief 子流准入使用的账户能力。 */
        Prism::Account::StreamAdmission Admission;
        /** @brief 根会话的请求身份和观察上下文。 */
        Prism::Contract::RequestMetadata Metadata;
        /** @brief 登记和退休子流的目录所有者。 */
        std::shared_ptr<Prism::Contract::Ingress::StreamCatalog> StreamCatalogOwner;
        /** @brief 接收根退休通知的创建票据弱引用。 */
        std::weak_ptr<Prism::Contract::MuxRootCreateOwner> CreateOwner;
        /** @brief 按流标识保留的子流重置所有者。 */
        std::unordered_map<std::uint64_t, std::shared_ptr<Prism::Contract::Ingress::StreamResetOwner>>
            StreamResetOwners;
        /** @brief 当前选定的多路复用 wire 模式。 */
        Mode SelectedWire{Mode::Auto};
        /** @brief 根运行是否已启动以及是否已请求停止。 */
        std::atomic_bool Started{false}, Stopping{false};
        /** @brief 串行化 Run 与 Activity::Drain 的最终资源回收，保证只释放一次。 */
        std::shared_ptr<Net::experimental::concurrent_channel<void(boost::system::error_code)>> DrainGate;
        /** @brief 是否已有调用者正在释放根资源。 */
        std::atomic_bool ReleaseInProgress{false};
        /** @brief 根运行的取消、结果发布和退休阶段。 */
        std::atomic<RunPhase> Phase{RunPhase::AcceptingCancellation};
        /** @brief 根资源是否已实际释放。 */
        std::atomic_bool ResourcesRetired{false};
        /** @brief 依赖是否已满足根资源最终释放的条件。 */
        std::atomic_bool ResourcesReadyForFinalization{false};
        /** @brief 根运行发布的退出状态码。 */
        std::atomic<Prism::Fault::Code> ExitStatus{Prism::Fault::Code::Success};
    };

    /**
     * @brief 将控制操作的异常映射为失败值。
     * @param Exception 待映射的异常指针。
     * @return 映射后的领域及原生失败。
     */
    [[nodiscard]] auto ControlFailureFromException(std::exception_ptr Exception) noexcept
        -> Prism::Fault::Failure;

    /**
     * @brief 记录控制操作返回的失败。
     * @param Owner 可选的子流控制失败保存者。
     * @param Result 控制操作结果。
     * @param Root 可选的根状态，用于记录失败。
     * @note 正常关闭期间的取消不会记录为根失败。
     */
    auto RecordControlResult(const std::shared_ptr<Prism::Fault::FailState>& Owner,
        const std::expected<void, Prism::Fault::Failure>& Result,
        const std::shared_ptr<RootState>& Root) noexcept
        -> void;

    /**
     * @brief 映射并记录控制操作抛出的异常。
     * @param Owner 可选的子流控制失败保存者。
     * @param Exception 待记录的异常。
     * @param Root 可选的根状态，用于记录失败。
     * @note 正常关闭期间的取消不会记录为根失败。
     */
    auto RecordControlException(const std::shared_ptr<Prism::Fault::FailState>& Owner,
        std::exception_ptr Exception, const std::shared_ptr<RootState>& Root) noexcept
        -> void;

    /**
     * @brief 尝试取消并关闭载体，分别记录返回失败或异常。
     * @tparam Transport 载体类型。
     * @param Value 调用期间借用的共享载体句柄；为空时不操作。
     * @param Owner 可选的子流控制失败保存者。
     * @param Root 可选的根状态，用于记录失败。
     */
    template <class Transport>
    inline auto CancelAndClose(const std::shared_ptr<Transport>& Value,
        const std::shared_ptr<Prism::Fault::FailState>& Owner,
        const std::shared_ptr<RootState>& Root) noexcept
        -> void
    {
        if (!Value)
            return;
        try
        {
            RecordControlResult(Owner, Value->Cancel(), Root);
        }
        catch (...)
        {
            RecordControlException(Owner, std::current_exception(), Root);
        }
        try
        {
            RecordControlResult(Owner, Value->Close(), Root);
        }
        catch (...)
        {
            RecordControlException(Owner, std::current_exception(), Root);
        }
    }

} // namespace Prism::Mux::Detail
