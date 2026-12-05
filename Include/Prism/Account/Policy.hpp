/** @file Policy.hpp
 * @brief Binding 一次发布的不可变额度/速率策略，lease 保留原代次。
 */
#pragma once
#include <Prism/Account/QuotaCfg.hpp>
#include <Prism/Account/RateGate.hpp>
#include <Prism/Account/PolicyVer.hpp>
#include <Prism/Account/PolicyCfg.hpp>
#include <Prism/Foundation/Identifier/Id.hpp>

#include <memory>
#include <utility>

namespace Prism::Account
{
    /** @brief 账户额度、速率和流量策略的配置值。 */
    struct PolicySettings final
    {
        /** @brief 并发额度和字节预约限制。 */
        QuotaCfg Quota;
        /** @brief 速率限制配置。 */
        RatePolicy Rate;
        /** @brief 流量与带宽配置。 */
        TransferPolicy Transfer;
    };

    /** @brief 保留一次发布的账户策略与对应限速器。 */
    class PolicySnapshot final
    {
    public:
        /** @brief 账户策略快照的构造参数。 */
        struct CreateRequest final
        {
            /** @brief 策略版本。 */
            Prism::Account::PolicyVer Version;
            /** @brief 本次发布的策略配置。 */
            PolicySettings Settings;
            /** @brief 本次策略使用的限速器。 */
            std::shared_ptr<const RateGate> Rate;
        };

        /**
         * @brief 根据构造参数创建不可变策略快照。
         * @param Request 按值接管的版本、配置及限速器。
         */
        explicit PolicySnapshot(CreateRequest Request)
            : Version_(Request.Version), Settings_(std::move(Request.Settings)),
              Rate_(std::move(Request.Rate))
        {
        }

        /**
         * @brief 获取策略版本。
         * @return 保存的账户策略版本。
         */
        [[nodiscard]] auto Version() const noexcept
            -> Prism::Account::PolicyVer
        {
            return Version_;
        }

        /**
         * @brief 获取额度配置。
         * @return 借用的配置引用，有效期不超过本快照。
         */
        [[nodiscard]] auto Quota() const noexcept
            -> const QuotaCfg&
        {
            return Settings_.Quota;
        }

        /**
         * @brief 获取限速器句柄。
         * @return 借用的共享指针引用，有效期不超过本快照；句柄可以为空。
         */
        [[nodiscard]] auto Rate() const noexcept
            -> const std::shared_ptr<const RateGate>&
        {
            return Rate_;
        }

        /**
         * @brief 获取完整策略配置。
         * @return 借用的配置引用，有效期不超过本快照。
         */
        [[nodiscard]] auto Settings() const noexcept
            -> const PolicySettings&
        {
            return Settings_;
        }

    private:
        /** @brief 本次快照的版本。 */
        const Prism::Account::PolicyVer Version_;
        /** @brief 本次快照的配置。 */
        const PolicySettings Settings_;
        /** @brief 本次快照持有的限速器。 */
        const std::shared_ptr<const RateGate> Rate_;
    };

    /** @brief 只读取当前正式发布的策略；实现不得在候选准备阶段改变事实。 */
    class PolicySource
    {
    public:
        /** @brief 销毁策略读取接口。 */
        virtual ~PolicySource() = default;

        /**
         * @brief 读取账户当前发布的策略。
         * @param Id 要查询的账户标识。
         * @return 匹配的策略共享指针；策略不可用或没有匹配账户时为空。
         */
        [[nodiscard]] virtual auto Load(Prism::AccountId Id) const noexcept
            -> std::shared_ptr<const PolicySnapshot> = 0;
    };
} // namespace Prism::Account
