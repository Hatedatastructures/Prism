/**
 * @file PublishPolicy.hpp
 * @brief 从唯一 generation publication 读取账户策略的内部适配。
 */
#pragma once

#include <Prism/Account/Policy/Policy.hpp>

#include <memory>

namespace Prism::Runtime
{
    class GenPublish;
}

namespace Prism::Application
{

    /** @brief 通过发布器弱引用读取账户策略，避免进程服务图形成强引用环。 */
    class PubPolicy final : public Prism::Account::PolicySource
    {
    public:
        /**
         * @brief 保存发布器的弱引用。
         * @param Publisher 发布器句柄；本对象不延长发布器寿命。
         */
        explicit PubPolicy(std::shared_ptr<Prism::Runtime::GenPublish> Publisher);

        /**
         * @brief 查询当前发布代次中的账户策略。
         * @param Id 要查询的账户标识。
         * @return 找到时返回共享策略；发布器、代次、存储或账户不可用时为空。
         */
        [[nodiscard]] auto Load(Prism::AccountId Id) const noexcept
            -> std::shared_ptr<const Prism::Account::PolicySnapshot> override;

    private:
        /** @brief 不保活发布器的弱引用。 */
        const std::weak_ptr<Prism::Runtime::GenPublish> Publisher_;
    };

} // namespace Prism::Application
