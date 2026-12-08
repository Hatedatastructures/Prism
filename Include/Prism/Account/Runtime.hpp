/** @file Runtime.hpp
 * @brief 唯一账户活动/字节/速率账本；不保存或两次发布当前策略。
 */
#pragma once
#include <Prism/Account/Failure.hpp>
#include <Prism/Account/Policy/Config.hpp>
#include <Prism/Account/Policy/TransferBudget.hpp>
#include <Prism/Contracts/Services/AdmissionAuth.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Support/EntityId.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/system/error_code.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace Prism::Account
{
    namespace Net = boost::asio;
    class CredentialIndexView;
    class StreamAdmission;
    class AccountLease;
    class StreamLease;
    class ByteLease;
    class RuntimeReg;
    class PolicySource;
    class PolicySnapshot;

    namespace Detail
    {
        class RateLedger;
        struct RootLeaseSlot;
    } // namespace Detail

    /** @brief 区分同一 AccountId 的不同 AccountRuntime owner，不持有 runtime 本身。 */
    class AccountRuntimeIdentity final
    {
        /** @brief 用共享所有权区分不同运行时实例的标记。 */
        struct Token final
        {
        };
        friend class AccountRuntime;

        /**
         * @brief 使用实例标记创建身份。
         * @param TokenValue 此身份共享的实例标记。
         */
        explicit AccountRuntimeIdentity(std::shared_ptr<const Token> TokenValue) noexcept;

    public:
        /** @brief 创建无效身份。 */
        AccountRuntimeIdentity() = default;

        /**
         * @brief 查询身份是否持有实例标记。
         * @return 持有标记时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsValid() const noexcept
            -> bool;

        /**
         * @brief 检查身份是否有效。
         * @return 持有实例标记时返回 true，否则返回 false。
         */
        [[nodiscard]] explicit operator bool() const noexcept;

        /**
         * @brief 比较两个身份的实例标记所有权。
         * @param Left 左侧身份。
         * @param Right 右侧身份。
         * @return 标记所有权相同时返回 true，否则返回 false。
         */
        friend auto operator==(const AccountRuntimeIdentity& Left,
            const AccountRuntimeIdentity& Right) noexcept -> bool;
        /**
         * @brief 按实例标记的所有权顺序比较身份。
         * @param Left 左侧身份。
         * @param Right 右侧身份。
         * @return 左侧所有权排在右侧之前时返回 true。
         */
        friend auto operator<(const AccountRuntimeIdentity& Left,
            const AccountRuntimeIdentity& Right) noexcept
            -> bool;

    private:
        /** @brief 身份标记；不持有账户运行时。 */
        std::shared_ptr<const Token> Token_;
    };

    /** @brief runtime 不拥有 I/O；策略更新只生成 Binding，活动计数保持原实例。 */
    class AccountRuntime final : public std::enable_shared_from_this<AccountRuntime>
    {
        /** @brief 账户运行时使用的失败结果。 */
        using Failure = Fault::Failure;
        /** @brief 账户运行时使用的失败代码。 */
        using Code = Fault::Code;
        /** @brief 通知连接额度变化的等待通道。 */
        using DrainSignal = Net::experimental::concurrent_channel<void(boost::system::error_code)>;
        /** @brief 对各等待通道的弱引用列表。 */
        using DrainSignalList = std::vector<std::weak_ptr<DrainSignal>>;
        /** @brief 连接和流计数在各自位段内的掩码。 */
        static constexpr std::uint64_t CountMask = (std::uint64_t{1U} << 31U) - 1U;
        /** @brief 流计数在准入状态中的起始位。 */
        static constexpr unsigned StreamShift = 31U;

    public:
        /**
         * @brief 为账户创建活动额度和速率账本。
         * @param Id 账户标识。
         * @param Workers 速率账本使用的工作线程数量。
         */
        AccountRuntime(const Prism::AccountId Id, const std::uint32_t Workers);

        /**
         * @brief 查询账户标识。
         * @return 构造时指定的账户标识。
         */
        [[nodiscard]] auto AccountId() const noexcept
            -> Prism::AccountId;

        /**
         * @brief 获取当前运行时实例的身份。
         * @return 可独立持有的身份值，不保活运行时。
         */
        [[nodiscard]] auto RuntimeIdentity() const noexcept
            -> AccountRuntimeIdentity;

        /**
         * @brief 借用账户的速率账本句柄。
         * @return 共享指针的只读引用，有效期不超过本对象。
         */
        [[nodiscard]] auto RateLedger() const noexcept
            -> const std::shared_ptr<Detail::RateLedger>&;

        /**
         * @brief 查询账户是否应视为已撤销。
         * @return 已撤销或准入权威不可用时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRevoked() const noexcept
            -> bool;

        /**
         * @brief 查询当前活动连接额度。
         * @return 尚未释放的连接数。
         */
        [[nodiscard]] auto ActiveConnections() const noexcept
            -> std::uint32_t;

        /**
         * @brief 查询当前活动流额度。
         * @return 尚未释放的流数量。
         */
        [[nodiscard]] auto ActiveStreams() const noexcept
            -> std::uint32_t;

        /**
         * @brief 查询已预约但尚未释放的字节额度。
         * @return 当前预约的字节数。
         */
        [[nodiscard]] auto UsedBytes() const noexcept
            -> std::uint64_t;

        /**
         * @brief 获取正式发布使用的策略源。
         * @return 策略源的共享句柄；来源已失效时为空。
         */
        [[nodiscard]] auto ResourcePolicySource() const noexcept
            -> std::shared_ptr<PolicySource>;

        /**
         * @brief 获取当前流量预算。
         * @return 预算的共享句柄；未绑定时为空。
         */
        [[nodiscard]] auto Transfer() const noexcept
            -> std::shared_ptr<XferBudget>;

        /**
         * @brief 获取账户的持久化键。
         * @return 当前键的副本。
         */
        [[nodiscard]] auto StableKey() const
            -> std::string;

        /** @brief 等待账户租约排空的绝对截止时间。 */
        using LeaseDrainDeadline = std::chrono::steady_clock::time_point;
        /** @brief 等待账户租约排空的结果。 */
        using LeaseDrainOutcome = std::expected<void, Fault::Failure>;

        /**
         * @brief 在账户已撤销后等待所有 root lease 与其 child 引用真实归零。
         * @param Limit 调用方共享的停机绝对 deadline，不在本函数中延长。
         * @return 等待后归零则成功；未撤销、owner 无效、超时或通知失败时返回错误。
         * @details 只观察额度，不取消会话或关闭 socket。
         * @note 调用者先取消对应会话；创建协程前尝试保活 runtime。
         */
        [[nodiscard]] auto WaitForNoActiveConnections(const LeaseDrainDeadline Limit) const
            -> Net::awaitable<LeaseDrainOutcome>;

    private:
        friend class CredentialIndexView;
        friend class StreamAdmission;
        friend class AccountLease;
        friend class StreamLease;
        friend class ByteLease;
        friend class RuntimeReg;
        friend class AccountStore;
        friend struct Detail::RootLeaseSlot;

        /**
         * @brief 绑定账户准入权威的弱引用。
         * @param Authority 用于检查和预约准入的权威对象。
         */
        auto AttachAuthority(const std::weak_ptr<Prism::Contract::AdmissionAuth>& Authority) noexcept
            -> void;

        /**
         * @brief 绑定已发布策略源的弱引用。
         * @param Source 用于查询资源策略的来源。
         */
        auto AttachPolicySource(const std::weak_ptr<PolicySource>& Source) noexcept
            -> void;

        /**
         * @brief 替换账户使用的流量预算。
         * @param Budget 按值接收的新预算。
         */
        auto AttachTransfer(std::shared_ptr<XferBudget> Budget) noexcept
            -> void;

        /**
         * @brief 同步替换持久化键和流量预算。
         * @param StableKey 新的持久化键。
         * @param Transfer 按值接收的新预算。
         */
        auto ApplyStableKeyAndTransfer(std::string StableKey, std::shared_ptr<XferBudget> Transfer) noexcept
            -> void;

        /**
         * @brief 持有运行时并等待活动连接额度归零。
         * @param Runtime 等待期间保活的运行时。
         * @param Limit 共享的绝对截止时间。
         * @return 等待结束后返回成功或失败原因。
         */
        [[nodiscard]] static auto WaitForNoActiveConnectionsOwned(
            std::shared_ptr<const AccountRuntime> Runtime, const LeaseDrainDeadline Limit)
            -> Net::awaitable<LeaseDrainOutcome>;

        /**
         * @brief 创建唯一的运行时实例身份。
         * @return 持有新实例标记的身份值。
         */
        [[nodiscard]] static auto CreateIdentity()
            -> AccountRuntimeIdentity;

        /**
         * @brief 将异常映射为账户排空失败。
         * @param ExceptionValue 待转换的异常指针。
         * @return 对应失败；空指针或未知异常映射为阻断。
         */
        [[nodiscard]] static auto FailureFromException(const std::exception_ptr& ExceptionValue) noexcept
            -> Failure;

        /**
         * @brief 等待指定的绝对截止时间。
         * @param Limit 定时器截止时间。
         * @return 等待结束时的底层错误码。
         */
        [[nodiscard]] static auto WaitUntil(const LeaseDrainDeadline Limit)
            -> Net::awaitable<boost::system::error_code>;

        /**
         * @brief 登记一个等待连接额度变化的通道。
         * @param Signal 调用方持有的等待通道。
         */
        auto RegisterDrainSignal(const std::shared_ptr<DrainSignal>& Signal) const
            -> void;

        /** @brief 通知仍存活的排空等待方，并记录通知失败。 */
        auto NotifyDrainSignals() noexcept
            -> void;

        /**
         * @brief 预约一个连接额度并取得准入许可。
         * @param Limit 连接数上限；空值表示不限制。
         * @return 成功返回许可；准入或额度不足时返回失败。
         * @note 准入许可覆盖额度登记至租约提交。
         */
        [[nodiscard]] auto TryAcquireConnection(const std::optional<std::uint32_t> Limit) noexcept
            -> std::expected<Prism::Contract::AccountAdmissionPermit, Failure>;

        /**
         * @brief 预约一个流额度并取得准入许可。
         * @param Limit 流数量上限；空值表示不限制。
         * @return 成功返回许可；准入或额度不足时返回失败。
         * @note 准入许可覆盖额度登记至流租约提交。
         */
        [[nodiscard]] auto TryAcquireStream(const std::optional<std::uint32_t> Limit) noexcept
            -> std::expected<Prism::Contract::AccountAdmissionPermit, Failure>;

        /** @brief 归还一个连接额度，最后一个连接释放时通知等待方。 */
        auto ReleaseConnection() noexcept
            -> void;

        /** @brief 归还一个流额度。 */
        auto ReleaseStream() noexcept
            -> void;

        /**
         * @brief 按冻结额度预约字节数。
         * @param Amount 待预约的字节数。
         * @param Limit 字节上限；零表示不限制。
         * @return 预约成功时无值；超过上限或计数溢出时返回失败。
         */
        [[nodiscard]] auto ReserveBytes(const std::uint64_t Amount, const std::uint64_t Limit) noexcept
            -> std::expected<void, Failure>;

        /**
         * @brief 归还已预约的字节额度。
         * @param Amount 待归还的字节数，不能超过已有预约。
         */
        auto ReleaseBytes(const std::uint64_t Amount) noexcept
            -> void;

        /**
         * @brief 按指定计数位段预约账户准入额度。
         * @param Limit 计数上限；空值表示不限制。
         * @param Shift 连接或流计数的起始位。
         * @return 成功返回准入许可；权威不可用、撤销或额度不足时返回失败。
         */
        [[nodiscard]] auto Acquire(const std::optional<std::uint32_t> Limit, const unsigned Shift) noexcept
            -> std::expected<Prism::Contract::AccountAdmissionPermit, Failure>;

        /** @brief 此运行时所属的账户标识。 */
        const Prism::AccountId AccountId_;
        /** @brief 区分同一账户不同运行时实例的身份。 */
        const AccountRuntimeIdentity Identity_;
        /** @brief 账户共享的速率账本。 */
        const std::shared_ptr<Detail::RateLedger> Rate_;
        /** @brief 用于账户准入检查的权威对象。 */
        std::weak_ptr<Prism::Contract::AdmissionAuth> Authority_;
        /** @brief 正式发布的策略源。 */
        std::weak_ptr<PolicySource> PolicySource_;
        /** @brief 保护持久化键和流量预算的互斥锁。 */
        mutable std::mutex MutableStateGate_;
        /** @brief 当前持久化账户键。 */
        std::string StableKey_;
        /** @brief 当前绑定的流量预算。 */
        std::shared_ptr<XferBudget> Transfer_;
        /** @brief 分位段保存连接和流的活动额度。 */
        std::atomic<std::uint64_t> Admission_{0U};
        /** @brief 已预约且尚未归还的字节额度。 */
        std::atomic<std::uint64_t> Bytes_{0U};
        /** @brief 连接额度排空等待方的弱引用快照。 */
        mutable std::atomic<std::shared_ptr<const DrainSignalList>> DrainSignals_{};
        /** @brief 是否曾注册排空等待方；未注册时跳过全局 atomic<shared_ptr> 锁。 */
        mutable std::atomic<bool> HasDrainSignals_{false};
        /** @brief 通知排空等待方时记录的失败。 */
        mutable Prism::Fault::FailState DrainFailure_;
    };
} // namespace Prism::Account
