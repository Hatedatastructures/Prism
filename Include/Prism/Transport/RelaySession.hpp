/** @file RelaySession.hpp @brief 原执行域独占中继的有界 socket 预约。 */
#pragma once

#include <Prism/Foundation/Executor/ClosingStorage.hpp>
#include <Prism/Foundation/Fault/FailureState.hpp>
#include <Prism/Transport/Activity/Io.hpp>
#include <Prism/Transport/IByteStream.hpp>
#include <Prism/Transport/Reliable.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <expected>
#include <memory>
#include <optional>
#include <span>

namespace Prism::Executor
{
    class ContextOwner;
    class ExecutorReclaimer;
} // namespace Prism::Executor

namespace Prism::Transport
{
    class ConnectionLifetime;
    class TlsStream;
    /** @brief socket 等待的实际错误及空闲缓冲回收时机。 */
    struct RelayWaitResult final
    {
        Fault::Failure Failure;
        bool Idle{false};
    };

    /**
     * @brief 在单一 strand 上借用已确认透传的载体链，并直接驱动 TCP socket。
     * @details Open 不消费输入；成功后逐层保留操作预约和底层 socket 所有者，读取先按外层到内层交付预读。
     *          调用者必须独占两方向数据面，各方向同时最多一项 I/O；span 借用至操作完成。
     *          读取返回完整 IoResult，写入错误写入调用者提供的 error_code；
     *          调用者须在发起前检查协程取消状态；
     *          操作发起后的取消由 awaitable 和载体 Cancel/Close 交付。
     *          Windows 上可使用非阻塞尝试，未就绪或设置失败时回退异步 I/O。
     *          写半关闭可经确认透传的链交付到底层 socket；未移交时最终关闭仍通过原载体。
     *          双向操作及其 completion 退栈后调用 Finish；未关闭的 socket 会恢复原非阻塞状态，
     *          恢复失败须由调用者关闭载体并处理返回的错误。
     *          移交后本会话只保留原链预约，Lane 排空后通过 FinishTransferred 完成实际关闭和归还。
     *          然后等待原载体 Activity::Drain。未 Finish 即销毁会阻止虚假退休。
     *          Open、读写及 Finish 必须在传入的载体原 strand 上串行调用。
     */
    class RelaySession final
    {
    public:
        /**
         * @brief 为直接读取和唯一流移交预约载体链，包括带粘滞终态的预读层。
         * @param Root 按值持有原载体；调用者停止其他 I/O 发起者并保留原 owner。
         * @param Executor 载体固定的原 strand executor。
         * @return 成功返回预约；不支持的层返回空，不消费原载体。
         * @details 所有操作在原 strand 进行；后续的原载体预约由返回的会话保留。
         *          本入口不消费状态；直接读取与移交使用同一份各层读取事实。
         *          取消仍沿原载体交付，实际退出由 FinishTransferred 和 Activity::Drain 确认。
         */
        [[nodiscard]] static auto Open(SharedTransmission Root, Net::any_io_executor Executor)
            -> Net::awaitable<std::unique_ptr<RelaySession>>;

        ~RelaySession();
        RelaySession(const RelaySession&) = delete;
        auto operator=(const RelaySession&) -> RelaySession& = delete;

        /** @brief 只有未移交的纯 TCP 会话可由混合泵直接驱动 socket；TLS 必须经过加解密层。 */
        [[nodiscard]] auto CanPumpDirect() const noexcept -> bool
        {
            return Active_ && !Transferred_ && !Tls_;
        }
        /** @brief 该预约是否包含 TLS 层；用于选择不透明字节泵或旧回退泵。 */
        [[nodiscard]] auto HasTls() const noexcept -> bool
        {
            return Tls_ != nullptr;
        }

        /** @brief 顺序读取预读和 socket；同时保留字节数、领域终态与 Native。 */
        [[nodiscard]] auto Read(std::span<std::byte> Buffer) -> Net::awaitable<Prism::IoResult>;
        /** @brief 非阻塞读取；未就绪或不可用时返回空。 */
        [[nodiscard]] auto TryRead(std::span<std::byte> Buffer) -> std::optional<Prism::IoResult>;
        /** @brief 写入 socket；Buffer、Error 和本会话须保持到异步操作完成。 */
        [[nodiscard]] auto Write(std::span<const std::byte> Buffer, boost::system::error_code& Error)
            -> Net::awaitable<std::size_t>;
        /** @brief 非阻塞写入；未就绪或不可用时返回空。 */
        [[nodiscard]] auto TryWrite(std::span<const std::byte> Buffer) -> std::optional<Prism::IoResult>;
        /** @brief 在原域交付写半关闭；读取方向及最终关闭权不变。 */
        [[nodiscard]] auto ShutdownSend() -> Prism::Transmission::ControlResult;
        /** @brief 检查预读、终态或接收队列是否可立即读取；socket 查询失败时保守返回 false。 */
        [[nodiscard]] auto HasBufferedInput() const noexcept -> bool;
        /** @brief 无等待数据时不借用接收缓冲；非零间隔到期只报告空闲，不关闭连接。 */
        [[nodiscard]] auto WaitReadable(std::chrono::milliseconds IdleAfter)
            -> Net::awaitable<RelayWaitResult>;

        /**
         * @brief 为唯一 socket 移交准备全部分配，不消费预读。
         * @details 按层复制预读和终态，保留每层读取边界；不支持完整快照的层返回 NotSupported，
         *          不消费任何状态。两端必须共享同一个 Lifetime。
         *          调用者须已停止旧链的其他 I/O 发起者并保持本会话直到退休，所有操作在原 strand 执行。
         *          失败保持原 socket 和预读；已有取消首因、错误和容量耗尽按原值返回。
         */
        [[nodiscard]] auto PrepareStream(std::shared_ptr<ConnectionLifetime> Lifetime)
            -> std::expected<void, Prism::Fault::Failure>;
        /**
         * @brief 在原 strand 依次收取预读并一次性移交 socket；成功后旧会话不可再驱动数据 I/O。
         * @details 所有潜在分配均在 PrepareStream 完成；先验证所有快照，再无失败地提交。
         *          第二端提交失败时须取消共享 Lifetime 并关闭已提交流，
         *          已移动 socket 不回滚；原 Reliable 的取消与关闭改为通知同一 Lifetime。
         *          使用者须将流 I/O 绑定到 Lifetime 的方向取消槽，并在真实操作退栈后销毁流；
         *          RelayLane 已负责该绑定与排空，随后由 FinishTransferred 归还原链预约。
         */
        [[nodiscard]] auto CommitStream()
            -> std::expected<std::unique_ptr<IByteStream>, Prism::Fault::Failure>;
        /**
         * @brief 关闭未移交的底层并等待控制交付，再归还预约；供放弃未提交端使用。
         * @details 调用前须停止其他 I/O；外层载体仍由调用方 Close 和 Drain。失败保留本会话及预约，
         *          调用方须继续保活并处理错误；已提交的端不能调用本方法。
         */
        [[nodiscard]] auto AbortUncommitted() -> Net::awaitable<Prism::Transmission::ControlResult>;
        /**
         * @brief 检查流销毁回执并实际关闭 socket，再归还原链预约；本函数不发起 Lifetime drain。
         * @details RelayLane 运行后，调用方须先等待它独自完成两个泵及 I/O 的排空；Lane 未启动时，
         *          调用方先取消 Lifetime 并销毁已提交的流，确保从未启动任何泵。两端应顺序调用。
         *          回执尚未到达时返回 Blocked；调用者必须保活本会话和原 strand 到返回。
         *          等待或关闭失败时保留预约与可重试的 socket owner；成功重试后仍报告关闭首因。
         *          普通 Finish 不可退休已移交流。
         */
        [[nodiscard]] auto FinishTransferred() -> Net::awaitable<Prism::Transmission::ControlResult>;
        [[nodiscard]] auto Finish() noexcept -> Prism::Transmission::ControlResult;
        /** @brief 本会话仍需归还预约；false 仅表示已提交归还，不代替 Activity::Drain。 */
        [[nodiscard]] auto HasPendingRetirement() const noexcept -> bool
        {
            return Active_;
        }

    private:
        friend class RelaySessionRetirement;
        struct PreparedStream;
        RelaySession();
        /** @brief 不消费各层状态地检查终态顺序并复制预读。 */
        [[nodiscard]] auto PrepareTransferRead(PreparedStream& Prepared)
            -> std::expected<void, Prism::Fault::Failure>;
        /** @brief 检查准备后的字节、终态和交付方式均未变化。 */
        [[nodiscard]] auto MatchesTransferRead(const PreparedStream& Prepared) const noexcept -> bool;
        /** @brief 逐层消费预读及其终态；无待交付数据时返回空。 */
        [[nodiscard]] auto ReadPrefix(std::span<std::byte> Buffer) noexcept -> std::optional<Prism::IoResult>;
        /** @brief 检查有序预读或粘滞终态是否可立即交付。 */
        [[nodiscard]] auto HasPendingRead() const noexcept -> bool;
        /** @brief 判断仍打开的 socket 是否需要恢复原有非阻塞设置。 */
        [[nodiscard]] auto RequiresNonBlockingRestore() const noexcept -> bool;
        [[nodiscard]] auto OnWorker() const noexcept -> bool;
        static constexpr std::size_t MaxLayers = 8;
        std::array<std::optional<Detail::IoActivity::Operation>, MaxLayers> Reservations_{};
        std::array<Transmission*, MaxLayers> Prefixes_{};
        std::size_t PrefixCount_{0};
        std::size_t PrefixIndex_{0};
        std::shared_ptr<Reliable> Socket_;
        std::shared_ptr<TlsStream> Tls_;
        std::unique_ptr<IByteStream> TlsPlane_;
        std::unique_ptr<PreparedStream> Prepared_;
        bool TlsPlanePrepared_{false};
        bool NonBlocking_{false};
        bool RestoreNonBlocking_{false};
        bool OriginalNativeNonBlocking_{false};
        bool Active_{false};
        bool Transferred_{false};
        bool TransferDrained_{false};
        bool Finishing_{false};
    };

    /** @brief 会话预约的实际归还状态及首个失败；Retired 不代替原 Activity::Drain。 */
    struct RelaySessionRetirementResult final
    {
        Prism::Fault::Failure Failure{};
        bool Retired{false};
    };

    /**
     * @brief 在 socket 提交前唯一接管 RelaySession，并由 ClosingStorage 保留直至真实归还预约。
     * @details Create 失败保留调用者的 unique_ptr；成功后 Session 借用只在原 worker 有效。
     *          Lane 是唯一方向 guard 与 drain owner；Retire 必须在 Lane 返回或确认 Lane 从未启动且流已销毁后调用。
     *          失败时返回首因及 Retired=false，不能等待原 Activity::Drain；ClosingStorage::Retry 可事件驱动重试。
     *          executor 不可投递或真实操作完成未知时保留 owner 与预约，不在其他线程关闭 socket。
     *          自定义 ClosingStorage 通过进程存储中的独立锚点保活；owner 对两个存储和锚点只持弱引用。
     */
    class RelaySessionRetirement final : public Prism::Executor::ClosingResource,
                                         public std::enable_shared_from_this<RelaySessionRetirement>
    {
    public:
        [[nodiscard]] static auto Create(std::unique_ptr<RelaySession>& Session)
            -> std::expected<std::shared_ptr<RelaySessionRetirement>, Prism::Fault::Failure>;
        /** @brief 原 worker 临时借用；返回空表示预约已提交归还。 */
        [[nodiscard]] auto Session() const noexcept -> RelaySession*
        {
            return Session_.get();
        }
        /**
         * @brief 原 worker 无分配地允许后续重试；不提交或执行退休。
         * @details 调用方须先确认 Lane 已结束，或 Lane 从未启动且已销毁提交的流；错误执行域返回 false。
         */
        [[nodiscard]] auto Arm() noexcept -> bool;
        /**
         * @brief 原 worker 在流尚未提交时归还预约并解除存储保活。
         * @details 不关闭载体；仅当预约已交还时标记退休。错误保留首因，后续 Activity drain
         *          仍须等待已投递的预约退休；未能归还时由调用方关闭并驱动 Retire。
         */
        [[nodiscard]] auto ReleaseUncommitted() noexcept -> Prism::Transmission::ControlResult;
        /** @brief 先允许重试，再创建本次关闭协程；分配失败记录首因并将异常交给调用方。 */
        [[nodiscard]] auto Retire() -> Net::awaitable<RelaySessionRetirementResult>;
        /** @brief 接收 ClosingStorage 的显式重试事件；仅投递至原 worker。 */
        auto RequestRetirement() -> void override;
        [[nodiscard]] auto IsRetired() const noexcept -> bool override;
        [[nodiscard]] auto IsDispatchUnavailable() const noexcept -> bool override;
        /** @brief 获取首个实际失败；成功值不表示预约已归还。 */
        [[nodiscard]] auto Failure() const noexcept -> Prism::Fault::Failure
        {
            return Failure_.Load();
        }

    private:
        struct AttemptLease;
        struct RetryDelivery;
        struct RetryCompletion;
        struct StorageAnchor;
        RelaySessionRetirement(std::shared_ptr<Prism::Executor::ContextOwner> Context,
            std::weak_ptr<Prism::Executor::ClosingStorage> Storage,
            std::shared_ptr<Prism::Executor::ExecutorReclaimer> Reclaimer) noexcept;
        [[nodiscard]] static auto Attempt(std::shared_ptr<RelaySessionRetirement> Owner, bool Claimed)
            -> Net::awaitable<RelaySessionRetirementResult>;
        auto StartClaimed() noexcept -> void;
        auto FailedDelivery(Prism::Fault::Failure Failure, bool Unknown) noexcept -> void;
        auto Record(Prism::Fault::Failure Failure) noexcept -> void;
        auto Collect() noexcept -> void;

        std::shared_ptr<Prism::Executor::ContextOwner> Context_;
        std::weak_ptr<Prism::Executor::ClosingStorage> Storage_;
        std::weak_ptr<Prism::Executor::ClosingStorage> ProcessStorage_;
        std::weak_ptr<Prism::Executor::ClosingResource> Anchor_;
        std::shared_ptr<Prism::Executor::ExecutorReclaimer> Reclaimer_;
        std::unique_ptr<RelaySession> Session_;
        Prism::Fault::FailureState Failure_;
        std::atomic<bool> Armed_{false};
        std::atomic<bool> Running_{false};
        std::atomic<bool> Retired_{false};
        std::atomic<bool> Unknown_{false};
    };
} // namespace Prism::Transport
