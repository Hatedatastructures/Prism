/**
 * @file GenerationPublish.hpp
 * @brief 以单次原子交换发布 generation 与账户准入权威状态。
 */
#pragma once

#include <Prism/Contracts/Services/AdmissionAuth.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace Prism::Runtime
{

    /** @brief 一次原子 publication 读取到的代次 owner 与账户 admission 事实。 */
    struct GenerationPublicationView final
    {
        /** @brief 当前发布的代次；尚未发布时为空。 */
        Prism::Foundation::GenerationPin Active;
        /** @brief 与代次同时读取的账户准入快照。 */
        Prism::Contract::AdmissionAuth::SnapshotPin Accounts;
    };

    /** @brief 单一运行时发布器；generation 与账户准入事实属于同一个原子状态。 */
    class GenPublish final : public Prism::Contract::AdmissionAuth
    {
        /** @brief 账户准入快照类型。 */
        using AccountSnapshot = Prism::Contract::AccountAdmissionSnapshot;
        /** @brief 共享持有的不可变账户快照。 */
        using AccountSnapshotPin = Prism::Contract::AdmissionAuth::SnapshotPin;
        /** @brief 准入和发布操作使用的失败类型。 */
        using Failure = Prism::Fault::Failure;

        /** @brief 记录已替换代次的标识及其弱引用。 */
        struct Retired final
        {
            /** @brief 被替换的代次标识。 */
            Prism::GenerationId Id{};
            /** @brief 被替换代次仍有使用者时可锁定的弱引用。 */
            std::weak_ptr<const Prism::Foundation::GenerationLifetime> Owner;
        };

        /** @brief 保存当前发布代次、已替换代次和账户快照。 */
        struct Published final
        {
            /** @brief 当前发布的代次 owner。 */
            std::shared_ptr<const Prism::Foundation::GenerationLifetime> Active;
            /** @brief 曾发布且可能仍被使用的旧代次。 */
            std::vector<Retired> RetiredGenerations;
            /** @brief 与当前代次一起发布的账户准入快照。 */
            AccountSnapshotPin Accounts;
        };

    public:
        /** @brief 当前及仍被引用的旧代次总数上限。 */
        inline static constexpr std::size_t MaxRetainedGenerations{8U};

        /** @brief 可提交 token 固定唯一 expected state 与唯一 next state。 */
        class PrepareToken final
        {
            friend class GenPublish;

            /**
             * @brief 固定一次发布期望的原状态和候选状态。
             * @param ExpectedValue 准备时观察到的发布状态。
             * @param NextValue 待原子发布的新状态。
             */
            PrepareToken(std::shared_ptr<const Published> ExpectedValue,
                std::shared_ptr<const Published> NextValue) noexcept
                : Expected_(std::move(ExpectedValue)), Next_(std::move(NextValue))
            {
            }

            /** @brief 提交时要求仍然匹配的状态。 */
            std::shared_ptr<const Published> Expected_;
            /** @brief 尚待提交的新发布状态。 */
            std::shared_ptr<const Published> Next_;
        };

        /** @brief 准备代次和账户快照时可能遇到的错误。 */
        enum class PrepareError : std::uint8_t
        {
            /** @brief 候选代次为空或没有有效标识。 */
            MissingGeneration,
            /** @brief 期望的基准已不是当前发布代次。 */
            StaleBase,
            /** @brief 候选代次标识未大于基准标识。 */
            NonMonotonicGeneration,
            /** @brief 加入候选后仍被保留的代次超过上限。 */
            RetentionLimit,
            /** @brief 账户标识为空或重复。 */
            InvalidAccount,
            /** @brief 账户成员数量超过上限。 */
            AccountLimit,
            /** @brief 已撤销账户的记录超过上限。 */
            RevocationLimit,
            /** @brief 账户准入已经关闭。 */
            Closed,
        };

        /** @brief 提交已准备发布状态时可能遇到的错误。 */
        enum class PublishError : std::uint8_t
        {
            /** @brief 无法取得账户准入发布门。 */
            AdmissionBusy,
            /** @brief 提交前发布状态已经变化。 */
            StaleBase,
            /** @brief 准备令牌无效或已被消费。 */
            InvalidToken,
        };

        /** @brief 创建未发布代次的空账户准入状态。 */
        GenPublish();

        /**
         * @brief 读取当前发布的代次 owner。
         * @return 当前代次的共享句柄；尚未发布或已清理时为空。
         */
        [[nodiscard]] auto Current() const noexcept
            -> std::shared_ptr<const Prism::Foundation::GenerationLifetime>;

        /**
         * @brief 同一次原子加载读取代次和账户准入快照。
         * @return 同一发布状态中的代次 owner 和账户快照。
         */
        [[nodiscard]] auto Read() const noexcept
            -> GenerationPublicationView;

        /**
         * @brief 查询代次是否为当前代次或仍被引用的旧代次。
         * @param Id 待查询的代次标识。
         * @return 查询时当前代次匹配或旧代次的弱引用可锁定且身份匹配时为 true，否则为 false。
         * @note 此次查询不为旧代次保活，返回后状态可能变化。
         */
        [[nodiscard]] auto Contains(const Prism::GenerationId Id) const noexcept
            -> bool;

        /**
         * @brief 统计当前及仍被引用的旧代次数量。
         * @return 当前代次与检查时尚未过期的旧代次总数；返回后可能变化。
         */
        [[nodiscard]] auto RetainedCount() const noexcept
            -> std::size_t;

        /**
         * @brief 账户模块单次读取与 generation 同一发布记录中的不可变准入快照。
         * @return 当前发布记录的账户准入快照共享句柄。
         */
        [[nodiscard]] auto Load() const noexcept
            -> AccountSnapshotPin override;

        /**
         * @brief 在同一 CAS 前后以读 gate 固定账户准入线性区。
         * @param Id 要检查准入的账户标识。
         * @return 准入成功返回 permit；身份无效为 InvalidArgument，门繁忙为 WouldBlock，封止为 Canceled，
         *         非成员或已撤销为 Forbidden；预约交付失败为 ResourceUnavailable。
         * @note permit 提交或析构时归还准入预约；持有期间发布门不能取得排他权。
         */
        [[nodiscard]] auto BeginAdmission(const Prism::AccountId Id) noexcept
            -> std::expected<Prism::Contract::AccountAdmissionPermit, Failure> override;

        /**
         * @brief 撤销墓碑经唯一发布 CAS 可见，不触碰账户 runtime 的第二撤销位。
         * @param Ids 同步借用的待撤销账户标识；空列表成功。
         * @return 列表为空或撤销已处理时成功；身份无效为 InvalidArgument，门繁忙或发布竞争为 WouldBlock，
         *         准入已关闭为 Canceled，非成员为 AuthFailed，资源不足为 ResourceUnavailable。
         */
        [[nodiscard]] auto RevokeAccounts(const std::span<const Prism::AccountId> Ids) noexcept
            -> std::expected<void, Failure> override;

        /**
         * @brief process shutdown 将全账户封止状态并入同一不可变 publication。
         * @return 已封止或本次发布成功时成功；门繁忙或发布竞争为 WouldBlock，资源不足为 ResourceUnavailable。
         */
        [[nodiscard]] auto CloseAllAccounts() noexcept
            -> std::expected<void, Failure> override;

        /**
         * @brief 验证候选代次、账户成员和撤销记录并准备发布。
         * @param Expected 调用期间借用的基准代次句柄；初次发布可为空。
         * @param Candidate 按值接收的候选代次。
         * @param CandidateAccounts 按值接收的候选账户标识。
         * @return 成功返回发布令牌；候选或基准无效、容量不足或准入关闭时返回准备错误。
         * @note 此步骤不改变当前发布状态；分配等未捕获异常向调用方传播。
         */
        [[nodiscard]] auto Prepare(
            const std::shared_ptr<const Prism::Foundation::GenerationLifetime>& Expected,
            std::shared_ptr<const Prism::Foundation::GenerationLifetime> Candidate,
            std::vector<Prism::AccountId> CandidateAccounts) const
            -> std::expected<PrepareToken, PrepareError>;

        /**
         * @brief 原子发布令牌中的代次和账户准入状态。
         * @param[in,out] Token 待提交的令牌；发布成功后清空，失败时本令牌保持原状。
         * @return 成功表示状态已发布；令牌无效、准入繁忙或基准变化时返回错误。
         */
        [[nodiscard]] auto Publish(PrepareToken& Token) noexcept
            -> std::expected<void, PublishError>;

        /**
         * @brief 在活动 owner 排空后关闭准入并清除发布的代次。
         * @return 清理成功或状态已清理时为 true；发布门繁忙或分配失败时为 false。
         * @note 不等待活动 owner 排空；调用方须在清理前完成资源退休。
         */
        [[nodiscard]] auto Clear() noexcept
            -> bool;

    private:
        /**
         * @brief 根据候选成员生成账户快照并保留撤销记录。
         * @param Current 调用期间借用的当前账户准入快照。
         * @param Members 按值接收的候选账户标识。
         * @return 成功返回新快照；成员无效或容量不足时返回准备错误。
         * @note 快照构造的分配异常向调用方传播。
         */
        [[nodiscard]] static auto PrepareAccounts(const AccountSnapshot& Current,
            std::vector<Prism::AccountId> Members)
            -> std::expected<AccountSnapshotPin, PrepareError>;

        /**
         * @brief 持有发布门期间将账户撤销写入发布状态。
         * @param Ids 待撤销的账户标识。
         * @return 成功表示撤销已发布或无需更改；失败时返回原因。
         */
        [[nodiscard]] auto RevokeWhileExclusive(const std::span<const Prism::AccountId> Ids) noexcept
            -> std::expected<void, Failure>;

        /**
         * @brief 持有发布门期间封止全部账户准入。
         * @return 成功表示关闭已发布或无需更改；失败时返回原因。
         */
        [[nodiscard]] auto CloseAccountsWhileExclusive() noexcept
            -> std::expected<void, Failure>;

        /** @brief 协调账户准入与发布的共享排他门。 */
        const std::shared_ptr<Prism::Contract::AccountAdmissionGate> AdmissionGate_;
        /** @brief 当前不可变发布状态的原子共享句柄。 */
        std::atomic<std::shared_ptr<const Published>> State_;
        /** @brief 当前发布状态的只读快路径指针；仅在独占 AdmissionGate 期间更新，读门内可无锁读取。 */
        std::atomic<const Published*> FastState_{nullptr};
        /** @brief 当前活跃代次 ID 快路径缓存；避免 Contains 命中全局 atomic<shared_ptr> 自旋锁。 */
        std::atomic<std::uint64_t> FastActiveGenerationId_{0U};
    };

} // namespace Prism::Runtime
