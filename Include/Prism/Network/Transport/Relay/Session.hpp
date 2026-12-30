/**
 * @file Session.hpp
 * @brief 原执行域独占中继的有界 socket 预约。
 */
#pragma once

#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/Activity/IoActivity.hpp>
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>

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
    class IoContextOwner;
    class ExecutorReaper;
} // namespace Prism::Executor

namespace Prism::Transport
{
    class ConnLifetime;
    class Encrypted;

    /** @brief socket 等待的实际错误及空闲缓冲回收时机。 */
    struct RelayWaitResult final
    {
        /** @brief 等待读取时的失败原因；未失败时为成功值。 */
        Fault::Failure Failure;
        /** @brief 是否因空闲计时到期而返回。 */
        bool Idle{false};
    };

    /**
     * @brief 在原 strand 上借用可透传的载体链并驱动 TCP socket。
     * @details 每个方向同时最多一项 I/O。
     * @note 调用方须独占数据面，在原 strand 上操作并保持本会话至退休。
     *       移交后由 Lane 排空，再通过 FinishTransferred 归还预约；随后等待原载体活动排空。
     */
    class RelaySession final
    {
    public:
        /**
         * @brief 为直接读取和唯一流移交预约载体链，包括带粘滞终态的预读层。
         * @param Root 按值持有原载体；调用者停止其他 I/O 发起者并保留原 owner。
         * @param Executor 载体固定的原 strand executor。
         * @return 等待预约尝试；成功返回会话，不支持或条件不满足时返回空。
         * @details 不消费原载体的读取状态。
         */
        [[nodiscard]] static auto Open(SharedIoTransport Root, Net::any_io_executor Executor)
            -> Net::awaitable<std::unique_ptr<RelaySession>>;

        /** @brief 释放 TLS 数据面，并在会话未激活时尝试清理。 */
        ~RelaySession();

        /**
         * @brief 禁止复制会话。
         * @param 1 被禁止复制的会话。
         */
        RelaySession(const RelaySession&) = delete;

        /**
         * @brief 禁止复制赋值会话。
         * @param 1 被禁止复制的会话。
         * @return 此操作已禁用。
         */
        auto operator=(const RelaySession&) -> RelaySession& = delete;

        /**
         * @brief 检查是否可以直接驱动纯 TCP 会话。
         * @return 会话活动、未移交且无 TLS 层时为 true，否则为 false。
         */
        [[nodiscard]] auto CanPumpDirect() const noexcept
            -> bool
        {
            return Active_ && !Transferred_ && !TlsOwner_;
        }

        /**
         * @brief 检查预约是否包含 TLS 层。
         * @return 包含时为 true，否则为 false。
         */
        [[nodiscard]] auto HasTls() const noexcept
            -> bool
        {
            return TlsOwner_ != nullptr;
        }

        /**
         * @brief 顺序读取预读和 socket。
         * @param Buffer 调用方持有的可写缓冲，保持有效至操作完成。
         * @return 等待读取结束，返回字节数和同次终态或错误。
         */
        [[nodiscard]] auto Read(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 尝试非阻塞读取。
         * @param Buffer 同步借用的可写缓冲。
         * @return 完成时返回字节数和错误；未就绪或不支持非阻塞尝试时返回空值。
         */
        [[nodiscard]] auto TryRead(std::span<std::byte> Buffer)
            -> std::optional<Prism::IoResult>;

        /**
         * @brief 向 socket 写入一批字节。
         * @param Buffer 借用的只读缓冲，保持有效且不变至操作完成。
         * @param[out] Error 接收写入错误，须保持有效至操作完成。
         * @return 等待写入结束，返回实际写入字节数。
         */
        [[nodiscard]] auto Write(std::span<const std::byte> Buffer, boost::system::error_code& Error)
            -> Net::awaitable<std::size_t>;

        /**
         * @brief 尝试非阻塞写入。
         * @param Buffer 同步借用的只读缓冲。
         * @return 完成时返回字节数和错误；未就绪或不支持非阻塞尝试时返回空值。
         */
        [[nodiscard]] auto TryWrite(std::span<const std::byte> Buffer)
            -> std::optional<Prism::IoResult>;

        /**
         * @brief 在原执行域半关闭写方向。
         * @return 成功无值，失败时返回原因；读取方向和最终关闭权不变。
         */
        [[nodiscard]] auto ShutdownSend()
            -> Prism::IoTransport::ControlResult;

        /**
         * @brief 检查是否存在可立即读取的预读、终态或接收数据。
         * @return 存在时为 true；不存在或 socket 查询失败时为 false。
         */
        [[nodiscard]] auto HasBufferedInput() const noexcept
            -> bool;

        /**
         * @brief 等待可读或空闲期限到达。
         * @param IdleAfter 空闲间隔；非正值只等待可读。
         * @return 等待结束后返回错误或空闲状态；空闲不关闭连接。
         */
        [[nodiscard]] auto WaitReadable(std::chrono::milliseconds IdleAfter)
            -> Net::awaitable<RelayWaitResult>;

        /**
         * @brief 准备唯一 socket 移交所需的分配和预读快照。
         * @param Lifetime 按值持有的连接生命周期；两端须共享同一对象。
         * @return 成功无值，状态无效、不支持快照或分配失败时返回原因。
         * @details 准备不消费预读或 socket。
         * @note 调用前须停止旧链的其他 I/O；失败后已激活的 TLS 仍保持封止。
         */
        [[nodiscard]] auto PrepareStream(std::shared_ptr<ConnLifetime> Lifetime)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 在选定双向移交后封止并激活 TLS。
         * @return 等待激活结束；无 TLS 或激活成功时无值，失败时返回原因。
         * @details 失败时调用方须关闭整条连接。
         */
        [[nodiscard]] auto ActivateTls()
            -> Net::awaitable<Prism::IoTransport::ControlResult>;

        /**
         * @brief 校验预读快照并一次性移交数据流。
         * @return 成功返回独占流；状态、取消或快照校验失败时返回原因。
         * @details 成功后旧会话不能再驱动数据 I/O。
         * @note 第二端提交失败时须取消共享 Lifetime 并关闭已提交流；已移交的 socket 不回滚。
         *       调用方须绑定方向取消槽，并在实际 I/O 退出后销毁流并归还原链预约。
         */
        [[nodiscard]] auto CommitStream()
            -> std::expected<std::unique_ptr<ByteStream>, Prism::Fault::Failure>;

        /**
         * @brief 关闭未移交的底层并尝试归还预约。
         * @return 等待关闭处理；成功无值，失败时返回原因。
         * @details 调用前须停止其他 I/O。
         * @note 外层载体仍由调用方关闭并排空；未归还时须继续保活本会话。
         */
        [[nodiscard]] auto AbortUncommitted()
            -> Net::awaitable<Prism::IoTransport::ControlResult>;

        /**
         * @brief 检查流退休回执、关闭 socket 并归还原链预约。
         * @return 等待退休尝试；成功无值，回执未到或关闭失败时返回原因。
         * @details 本方法不发起 Lifetime 排空。
         * @note 调用方须先等待 Lane 排空；Lane 未启动时先取消 Lifetime 并销毁已提交流。
         *       未归还时须保活会话及原执行域；重试成功后仍保留关闭首因。
         */
        [[nodiscard]] auto FinishTransferred()
            -> Net::awaitable<Prism::IoTransport::ControlResult>;

        /**
         * @brief 在原 worker 上同步关闭已移交 socket 并归还会话预约，跳过额外协程分配。
         * @return 成功无值；状态无效、仍有直连活动或关闭失败时返回原因。
         */
        [[nodiscard]] auto FinishTransferredSync() noexcept
            -> Prism::IoTransport::ControlResult;

        /**
         * @brief 尝试恢复未移交 socket 的状态并归还会话预约。
         * @return 成功无值，退休条件未满足或恢复失败时返回原因。
         * @details 调用前须确认相关 I/O 已退出。
         * @note 失败也可能已归还，应另查 HasPendingRetirement。
         */
        [[nodiscard]] auto Finish() noexcept
            -> Prism::IoTransport::ControlResult;

        /**
         * @brief 本会话仍需归还预约；false 仅表示已提交归还，不代替 Activity::Drain。
         * @return 会话仍持有预约时为 true，否则为 false。
         */
        [[nodiscard]] auto HasPendingRetirement() const noexcept
            -> bool
        {
            return Active_;
        }

    private:
        friend class RelaySessionRetirement;

        /** @brief 保存流移交前准备的资源和读取快照。 */
        struct PreparedStream;

        /** @brief 构造尚未激活的会话。 */
        RelaySession();

        /**
         * @brief 不消费各层状态地复制预读及终态。
         * @param[out] Prepared 接收读取快照及起始层下标。
         * @return 成功无值；不支持快照或长度溢出时返回原因。
         */
        [[nodiscard]] auto PrepareTransferRead(PreparedStream& Prepared)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 检查准备后的字节、终态和交付方式是否变化。
         * @param Prepared 待对照的读取快照。
         * @return 快照与当前各层状态一致时为 true，否则为 false。
         */
        [[nodiscard]] auto MatchesTransferRead(const PreparedStream& Prepared) const noexcept
            -> bool;

        /**
         * @brief 逐层消费预读及其终态。
         * @param Buffer 同步借用的可写缓冲。
         * @return 返回本次读取或错误；无待交付数据时返回空，空缓冲返回零字节。
         */
        [[nodiscard]] auto ReadPrefix(std::span<std::byte> Buffer) noexcept
            -> std::optional<Prism::IoResult>;

        /**
         * @brief 检查是否需要处理预读层。
         * @return 存在预读、终态或无法取得快照时为 true，否则为 false。
         */
        [[nodiscard]] auto HasPendingRead() const noexcept
            -> bool;

        /**
         * @brief 判断是否需要恢复 socket 的非阻塞设置。
         * @return 会话活动、需要恢复且 socket 仍打开时为 true，否则为 false。
         */
        [[nodiscard]] auto RequiresNonBlockingRestore() const noexcept
            -> bool;

        /**
         * @brief 检查当前是否运行在 socket 的原 strand 上。
         * @return 存在 socket 且其 strand 正在当前线程运行时为 true，否则为 false。
         */
        [[nodiscard]] auto OnWorker() const noexcept
            -> bool;

        /** @brief 一次预约支持的载体链最大层数。 */
        static constexpr std::size_t MaxLayers = 8;

        /** @brief 载体链上需要归还的 I/O 活动预约。 */
        std::array<std::optional<Detail::IoActivity::Operation>, MaxLayers> Reservations_{};
        /** @brief 按读取顺序借用的预读层。 */
        std::array<IoTransport*, MaxLayers> Prefixes_{};
        /** @brief 预读层数量。 */
        std::size_t PrefixCount_{0};
        /** @brief 下一个需要读取的预读层下标。 */
        std::size_t PrefixIndex_{0};

        /** @brief 持有的原可靠传输载体。 */
        std::shared_ptr<Reliable> Socket_;
        /** @brief 载体链中的 TLS 层；无 TLS 时为空。 */
        std::shared_ptr<Encrypted> TlsOwner_;
        /** @brief TLS 激活后准备移交的数据面。 */
        std::shared_ptr<ByteStream> TlsPlane_;
        /** @brief 本次流移交准备的资源和快照。 */
        std::unique_ptr<PreparedStream> Prepared_;

        /** @brief 当前是否可执行非阻塞尝试。 */
        bool NonBlocking_{false};
        /** @brief 归还未移交的 socket 时是否需要恢复模式。 */
        bool RestoreNonBlocking_{false};
        /** @brief 修改前原生 socket 的非阻塞状态。 */
        bool OriginalNativeNonBlocking_{false};
        /** @brief 会话是否仍持有需要归还的预约。 */
        bool Active_{false};
        /** @brief 数据流是否已经移交。 */
        bool Transferred_{false};
        /** @brief 已移交流的退休关闭步骤是否成功。 */
        bool TransferDrained_{false};
        /** @brief 是否正在执行归还预约的异步操作。 */
        bool Finishing_{false};
    };

    /** @brief 会话预约的实际归还状态及首个失败；Retired 不代替原 Activity::Drain。 */
    struct RelaySessionRetirementResult final
    {
        /** @brief 退休过程记录的首个失败；未记录失败时为成功值。 */
        Prism::Fault::Failure Failure{};
        /** @brief 会话预约是否已归还。 */
        bool Retired{false};
    };

    class RelaySessionRetirementAttempt;

    /**
     * @brief 在 socket 提交前接管会话，并在预约归还前保留其所有权。
     * @details 未退休时由关闭存储保留 owner。
     * @note 调用退休前须确认 Lane 已排空，或确认其从未启动且已销毁流。
     *       真实操作完成状态未知时继续保留预约，不跨线程关闭 socket。
     */
    class RelaySessionRetirement final : public Prism::Executor::ClosingResource,
                                         public std::enable_shared_from_this<RelaySessionRetirement>
    {
    public:
        /**
         * @brief 在原 worker 上为活动会话创建退休 owner。
         * @param[in,out] Session 待接管的会话；成功时移出，失败时保留。
         * @return 成功返回共享 owner，状态无效、无法投递或分配失败时返回原因。
         */
        [[nodiscard]] static auto Create(std::unique_ptr<RelaySession>& Session)
            -> std::expected<std::shared_ptr<RelaySessionRetirement>, Prism::Fault::Failure>;

        /**
         * @brief 在原 worker 临时借用会话。
         * @return 会话指针；会话已释放时为空，调用方不得跨退休保存指针。
         */
        [[nodiscard]] auto Session() const noexcept
            -> RelaySession*
        {
            return Session_.get();
        }

        /**
         * @brief 无 TLS 且未提交时归还预约，不关闭原载体。
         * @return 成功无值，状态不允许或归还失败时返回原因。
         * @details 仅原 worker 可在启用重试前调用。
         * @note 调用前须停止其他 I/O；失败也可能已归还，应另查 IsRetired。
         */
        [[nodiscard]] auto ReleaseUncommitted() noexcept
            -> Prism::IoTransport::ControlResult;

        /**
         * @brief 原 worker 无分配地允许后续重试；不提交或执行退休。
         * @return 已退休或成功启用时为 true，执行域或会话无效时为 false。
         * @details 调用前须确认 Lane 已排空或从未启动。
         */
        [[nodiscard]] auto Arm() noexcept
            -> bool;

        /**
         * @brief 在原 worker 执行或加入退休尝试。
         * @return 等待尝试结束，返回首因与会话预约是否已归还。
         * @details 已投递的尝试可以由原 worker 认领。
         * @note 在途等待遵循 AwaitRetirement 的执行域规则；协程创建失败会记录首因并抛出。
         */
        [[nodiscard]] auto Retire()
            -> Net::awaitable<RelaySessionRetirementResult>;

        /**
         * @brief 发起或加入退休尝试。
         * @return 成功时返回尝试回执，无法创建或认领时返回原因。
         * @details 取得回执不表示退休已经完成。
         * @note 投递失败也可能通过返回的回执报告。
         */
        [[nodiscard]] auto RequestRetirementReceipt() noexcept
            -> std::expected<std::shared_ptr<RelaySessionRetirementAttempt>, Prism::Fault::Failure>;

        /**
         * @brief 等待指定退休尝试结束。
         * @param Attempt 按值持有的尝试回执；为空时返回阻断结果。
         * @return 等待结束后返回首因和实际归还状态。
         * @details 未退休时关闭存储继续保留 owner。
         * @note 未完成的跨域等待要求已登记的执行域；已完成回执可在存活的执行域读取。
         */
        [[nodiscard]] static auto AwaitRetirement(std::shared_ptr<RelaySessionRetirementAttempt> Attempt)
            -> Net::awaitable<RelaySessionRetirementResult>;

        /** @brief 接收 CloseStore 的显式重试事件；仅投递至原 worker。 */
        auto RequestRetirement()
            -> void override;

        /**
         * @brief 查询会话预约是否已归还。
         * @return 已归还时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override;

        /**
         * @brief 查询退休操作是否无法安全投递。
         * @return 结果未知或执行域无法投递时为 true，否则为 false。
         */
        [[nodiscard]] auto IsDispatchUnavailable() const noexcept
            -> bool override;

        /**
         * @brief 会话退休不依赖其他资源先行退休。
         * @return 恒为 false。
         */
        [[nodiscard]] auto SupportsDependentRetry() const noexcept
            -> bool override
        {
            return false;
        }

        /**
         * @brief 真实操作结果可判定时允许显式重试；投递暂不可用本身不改变此事实。
         * @return 底层操作结果未被标记为未知时为 true，否则为 false。
         */
        [[nodiscard]] auto CanRetry() const noexcept
            -> bool
        {
            return !Unknown_.load(std::memory_order_acquire);
        }

        /**
         * @brief 获取首个实际失败；成功值不表示预约已归还。
         * @return 退休过程记录的首个失败；尚无失败时返回成功值。
         */
        [[nodiscard]] auto Failure() const noexcept
            -> Prism::Fault::Failure
        {
            return Failure_.Load();
        }

    private:
        /** @brief 在尝试未正常交付时保留退休 owner 并记录失败。 */
        struct AttemptLease;
        /** @brief 在执行域接收退休重试投递。 */
        struct RetryDelivery;
        /** @brief 接收退休协程的完成结果。 */
        struct RetryCompletion;
        /** @brief 将 worker 的关闭存储挂接到进程关闭存储。 */
        struct StorageAnchor;

        /** @brief 退休尝试回执及是否需要启动该尝试。 */
        struct AttemptClaim final
        {
            /** @brief 可供调用方等待的尝试回执。 */
            std::shared_ptr<RelaySessionRetirementAttempt> Receipt;
            /** @brief 是否由本次申请启动新尝试。 */
            bool Start{false};
        };

        /**
         * @brief 保存退休操作的执行域和关闭存储。
         * @param Context 原执行域的 owner。
         * @param Storage 原执行域的关闭存储。
         * @param Reclaimer 向原执行域投递工作的入口。
         */
        RelaySessionRetirement(std::shared_ptr<Prism::Executor::IoContextOwner> Context,
            std::weak_ptr<Prism::Executor::CloseStore> Storage,
            std::shared_ptr<Prism::Executor::ExecutorReaper> Reclaimer) noexcept;

        /**
         * @brief 在原 worker 执行一次会话退休。
         * @param Owner 按值持有的退休 owner。
         * @param Receipt 按值持有的本次尝试回执。
         * @return 等待退休尝试结束，返回首因和预约归还状态。
         */
        [[nodiscard]] static auto Attempt(std::shared_ptr<RelaySessionRetirement> Owner,
            std::shared_ptr<RelaySessionRetirementAttempt> Receipt)
            -> Net::awaitable<RelaySessionRetirementResult>;

        /**
         * @brief 启用或加入退休尝试，并等待其结果。
         * @param Owner 按值持有的退休 owner。
         * @return 等待尝试或取消处理，返回错误和预约归还状态。
         */
        [[nodiscard]] static auto RetireOwned(std::shared_ptr<RelaySessionRetirement> Owner)
            -> Net::awaitable<RelaySessionRetirementResult>;

        /**
         * @brief 取得在途尝试，或为新尝试创建回执。
         * @return 成功返回尝试回执及启动标志；无法认领时返回原因。
         */
        [[nodiscard]] auto ClaimAttempt() noexcept
            -> std::expected<AttemptClaim, Prism::Fault::Failure>;

        /**
         * @brief 认领并向原执行域提交退休尝试。
         * @param Receipt 按值持有的尝试回执。
         */
        auto StartClaimed(std::shared_ptr<RelaySessionRetirementAttempt> Receipt) noexcept
            -> void;

        /**
         * @brief 记录投递失败并完成对应回执。
         * @param Receipt 尝试回执；为空或已被其他完成路径认领时不处理。
         * @param Failure 本次投递失败原因。
         * @param Unknown 是否无法判断底层操作结果。
         */
        auto FailedDelivery(const std::shared_ptr<RelaySessionRetirementAttempt>& Receipt,
            Prism::Fault::Failure Failure, bool Unknown) noexcept
            -> void;

        /**
         * @brief 记录退休结果并完成对应回执。
         * @param Receipt 尝试回执；为空或已被其他完成路径认领时不处理。
         * @param Result 本次尝试的失败和预约归还状态。
         */
        auto CompleteAttempt(const std::shared_ptr<RelaySessionRetirementAttempt>& Receipt,
            RelaySessionRetirementResult Result) noexcept
            -> void;

        /**
         * @brief 记录首个失败并请求关闭存储保留 owner。
         * @param Failure 待记录的失败。
         */
        auto Record(Prism::Fault::Failure Failure) noexcept
            -> void;

        /** @brief 在进入异步或失败路径时将本对象及锚点登记到关闭存储。 */
        auto EnsureRetained() noexcept
            -> void;

        /** @brief 请求关联的关闭存储回收已退休资源。 */
        auto Collect() noexcept
            -> void;

        /** @brief 持有的原执行域 owner。 */
        std::shared_ptr<Prism::Executor::IoContextOwner> Context_;
        /** @brief 原执行域的关闭存储。 */
        std::weak_ptr<Prism::Executor::CloseStore> Storage_;
        /** @brief 进程级关闭存储。 */
        std::weak_ptr<Prism::Executor::CloseStore> ProcessStorage_;
        /** @brief 保护 Anchor_ 并发读写的轻量自旋锁。 */
        mutable Prism::Executor::SpinMutex AnchorGate_;
        /** @brief 挂接进程关闭存储的资源锚点。 */
        std::weak_ptr<Prism::Executor::ClosingResource> Anchor_;
        /** @brief 向原执行域投递退休工作的入口。 */
        std::shared_ptr<Prism::Executor::ExecutorReaper> Reclaimer_;
        /** @brief 当前或最近一次退休尝试的回执。 */
        std::atomic<std::shared_ptr<RelaySessionRetirementAttempt>> CurrentAttempt_;
        /** @brief 预约归还前持有的会话。 */
        std::unique_ptr<RelaySession> Session_;
        /** @brief 退休过程中记录的首个失败。 */
        Prism::Fault::FailState Failure_;
        /** @brief 是否已启用后续退休重试。 */
        std::atomic<bool> Armed_{false};
        /** @brief 会话预约是否已归还。 */
        std::atomic<bool> Retired_{false};
        /** @brief 底层操作结果是否未知。 */
        std::atomic<bool> Unknown_{false};
    };
} // namespace Prism::Transport
