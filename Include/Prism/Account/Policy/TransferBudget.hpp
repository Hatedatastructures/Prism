/** @file TransferBudget.hpp
 * @brief 单账户跨 Worker 流量信用与双向带宽执行；数据库只通过异步端口调用。
 */
#pragma once

#include <Prism/Account/Failure.hpp>
#include <Prism/Account/Policy/Policy.hpp>
#include <Prism/Account/Usage/Port.hpp>
#include <Prism/Contracts/Services/PayloadBudget.hpp>
#include <Prism/Infra/Support/EntityId.hpp>

#include <boost/asio/awaitable.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace Prism::Account
{
    namespace Net = boost::asio;

    namespace Detail
    {
        /** @brief 记录方向带宽桶本次可授权字节数及等待时间。 */
        struct BandwidthDecision final
        {
            /** @brief 本次可授权的字节数。 */
            std::uint64_t Bytes{0};
            /** @brief 未能授权时建议等待的时间。 */
            std::chrono::milliseconds Wait{0};
        };

        /** @brief 账户内嵌的方向桶状态；实现留在 XferBudget.cpp。 */
        class alignas(64) BandwidthBucket final
        {
        public:
            /**
             * @brief 尝试按方向带宽限制授权字节。
             * @param Limit 每秒字节上限；空值表示不限带宽。
             * @param Request 申请的字节数和包标志。
             * @return 成功返回授权字节数或建议等待时间；门被占用时返回忙错误。
             */
            [[nodiscard]] auto TryTake(const std::optional<std::uint64_t> Limit,
                const Contract::PayloadRequest& Request) noexcept
                -> std::expected<BandwidthDecision, Fault::Failure>;

            /**
             * @brief 尝试将未使用的字节返还带宽桶。
             * @param Bytes 要返还的字节数。
             * @note 门被占用时直接放弃本次返还。
             */
            auto Refund(const std::uint64_t Bytes) noexcept
                -> void;

        private:
            /**
             * @brief 按经过时间补充令牌并更新计时点。
             * @param Now 本次更新使用的单调时钟时间。
             * @note 调用方须持有带宽桶的门。
             */
            auto Refill(const std::chrono::steady_clock::time_point Now) noexcept
                -> void;

            /** @brief 保护桶内速率和令牌状态的原子门。 */
            std::atomic_flag Gate_ = ATOMIC_FLAG_INIT;
            /** @brief 上次使用的每秒字节上限；空值表示不限带宽。 */
            std::optional<std::uint64_t> Limit_;
            /** @brief 当前可分配的带宽令牌，单位为字节。 */
            long double Tokens_{0};
            /** @brief 上次更新令牌时的单调时钟时间。 */
            std::chrono::steady_clock::time_point Updated_{};
            /** @brief 是否已按带宽限制初始化桶状态。 */
            bool Initialized_{false};
        };

        /** @brief 持久预约对应的内部流量信用状态。 */
        class UsageCredit;
    } // namespace Detail

    /** @brief 应用装配输入持有正式存储和发布源，账户 Key 必须来自稳定配置身份。 */
    struct XferBudgetOptions final
    {
        /** @brief 用于读取策略的账户标识。 */
        Prism::AccountId Id;
        /** @brief 持久化使用的稳定账户键。 */
        std::string AccountKey;
        /** @brief 账户策略发布源。 */
        std::shared_ptr<PolicySource> Policies;
        /** @brief 流量预约与结算的持久化端口。 */
        std::shared_ptr<UsagePort> Persistence;
        /** @brief 持久请求键的进程标识；调用方须保证跨进程唯一。 */
        std::string Incarnation;
    };

    /**
     * @brief 为单账户执行流量信用预约、结算与双向带宽限制。
     * @details 数据面退休后由 Application 最终结算。
     */
    class XferBudget final : public Contract::PayloadBudget, public std::enable_shared_from_this<XferBudget>
    {
        /** @brief 预算操作使用的失败值。 */
        using Failure = Fault::Failure;
        /** @brief 有效载荷传输的授权对象。 */
        using Permit = Contract::PayPermit;
        /** @brief 单次请求及持久预约块的字节上限。 */
        static constexpr std::uint64_t BlockBytes{1024U * 1024U};

        /** @brief 尝试独占预算慢路径操作的守卫。 */
        class Gate;
        /** @brief 结合方向带宽返还与流量信用结算的对象。 */
        class DirectionSettlement;

    public:
        /**
         * @brief 接管账户预算的配置和端口。
         * @param Options 按值接收的账户标识、策略和持久化端口。
         */
        explicit XferBudget(XferBudgetOptions Options);

        /**
         * @brief 禁止复制账户预算。
         * @param 1 被禁止复制的预算。
         */
        XferBudget(const XferBudget&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的预算。
         * @return 此操作已禁用。
         */
        auto operator=(const XferBudget&) -> XferBudget& = delete;

        /** @brief 销毁预算对象；析构不会自动执行最终结算。 */
        ~XferBudget() override;

        /**
         * @brief 快速检查当前活动策略是否设置了流量额度或速率限制。
         * @return 存在限额、限速或策略已失效时返回 true；明确无限制时返回 false。
         */
        [[nodiscard]] auto IsLimited() const noexcept
            -> bool override;

        /**
         * @brief 请求一次有效载荷传输的额度。
         * @param Request 按值接收的方向、字节数和包标记；字节数须为 1 字节至 1 MiB，包不超过 65535 字节。
         * @return 等待后返回授权；请求无效、限额、存储或等待失败时返回错误。
         * @details 等待期间须保持本对象有效。
         * @note 等待可取消；字节流可获部分授权，包要求完整授权。
         */
        [[nodiscard]] auto Acquire(Contract::PayloadRequest Request)
            -> Net::awaitable<std::expected<Permit, Failure>> override;

        /**
         * @brief 按当前策略和已知信用检查准入。
         * @return 有策略且不限流量，或信用或账本余量非零时返回 true，否则返回 false。
         */
        [[nodiscard]] auto AdmissionAllowed() const noexcept
            -> bool;

        /**
         * @brief 结算当前进度并读取持久化流量快照。
         * @return 等待后返回快照；策略、存储或结算失败时返回错误。
         * @details 等待期间须保持本对象有效。
         */
        [[nodiscard]] auto Read()
            -> Net::awaitable<std::expected<UsageSnapshot, Failure>>;

        /**
         * @brief 核对当前周期后在持久账本上执行有修订保护的调整。
         * @param Request 携带周期起点、预期修订、幂等键和原因，额度上限由活动策略提供。
         * @return 等待账本提交。周期或修订不符、额度无效、存储失败时返回错误。
         * @details 等待期间须保持本对象有效。
         */
        [[nodiscard]] auto Adjust(UsageAdjustmentRequest Request)
            -> Net::awaitable<std::expected<void, Failure>>;

        /**
         * @brief 将当前信用的消耗量结算到持久存储。
         * @param Final 为 true 时封止当前信用并尝试最终结算。
         * @return 等待后成功无值；在途授权或存储失败时返回错误。
         * @details 等待期间须保持本对象有效。
         */
        [[nodiscard]] auto Flush(const bool Final = false)
            -> Net::awaitable<std::expected<void, Failure>>;

        /**
         * @brief 借用持久化使用的账户键。
         * @return 账户键视图，有效期不超过本对象。
         */
        [[nodiscard]] auto AccountKey() const noexcept
            -> std::string_view;

    private:
        /**
         * @brief 读取当前正式发布的账户策略。
         * @return 策略共享指针；来源为空或无匹配策略时为空。
         */
        [[nodiscard]] auto CurrentPolicy() const noexcept
            -> std::shared_ptr<const PolicySnapshot>;

        /**
         * @brief 读取系统时钟当前时间。
         * @return 自系统时钟纪元起的毫秒数。
         */
        [[nodiscard]] static auto Now() noexcept
            -> std::int64_t;

        /**
         * @brief 在当前协程执行器上等待指定时长。
         * @param Duration 等待时长。
         * @return 等待结束后成功无值；定时等待失败或取消时返回错误。
         */
        [[nodiscard]] static auto Delay(const std::chrono::milliseconds Duration)
            -> Net::awaitable<std::expected<void, Failure>>;

        /**
         * @brief 按账户键和策略解析当前持久结算周期。
         * @param Policy 等待期间须保持有效的非空策略句柄。
         * @return 等待后返回结算周期；持久化端口失败时返回错误。
         */
        [[nodiscard]] auto Resolve(const std::shared_ptr<const PolicySnapshot>& Policy)
            -> Net::awaitable<std::expected<UsageCycle, Failure>>;

        /**
         * @brief 从当前信用或新预约中获取传输授权。
         * @param Request 按值接收的授权请求。
         * @param Policy 等待期间须保持有效的非空策略句柄。
         * @return 等待后返回授权；额度、策略变更或持久化失败时返回错误。
         */
        [[nodiscard]] auto AcquireCredit(Contract::PayloadRequest Request,
            const std::shared_ptr<const PolicySnapshot>& Policy)
            -> Net::awaitable<std::expected<Permit, Failure>>;

        /**
         * @brief 尝试结算旧信用并预约新信用块。
         * @param Policy 等待期间须保持有效的非空策略句柄。
         * @param Request 等待期间须保持有效的授权请求。
         * @return 本次处理或等待完成时成功无值；预约、结算或等待失败时返回错误。
         */
        [[nodiscard]] auto Refill(const std::shared_ptr<const PolicySnapshot>& Policy,
            const Contract::PayloadRequest& Request)
            -> Net::awaitable<std::expected<void, Failure>>;

        /**
         * @brief 将当前信用的累计用量提交持久化端口。
         * @param Final 为 true 时封止信用并尝试最终结算。
         * @return 等待后成功无值；最终结算时授权仍在途或持久化失败时返回错误。
         */
        [[nodiscard]] auto CheckpointCredit(const bool Final)
            -> Net::awaitable<std::expected<void, Failure>>;

        /** @brief 账户标识、策略来源和持久化端口配置。 */
        const XferBudgetOptions Options_;
        /** @brief 持久请求的进程内编号；零表示不可用。 */
        const std::uint64_t RequestNamespace_;
        /** @brief 上传和下载各自使用的带宽桶。 */
        alignas(64) std::array<Detail::BandwidthBucket, 2> Bandwidth_;
        /** @brief 当前持久预约对应的共享流量信用。 */
        alignas(64) std::atomic<std::shared_ptr<Detail::UsageCredit>> Credit_;
        /** @brief 最近发布的信用块对应的策略版本。 */
        std::atomic<std::uint64_t> Version_{0};
        /** @brief 最近读取或结算得到的账本剩余字节缓存；预约失败时清零。 */
        alignas(64) std::atomic<std::uint64_t> Available_{0};
        /** @brief 生成持久预约请求键时使用的递增序号。 */
        std::atomic<std::uint64_t> Sequence_{1};
        /** @brief 保护信用预约、读取与结算慢路径的原子门。 */
        std::atomic_flag Gate_ = ATOMIC_FLAG_INIT;
    };
} // namespace Prism::Account
