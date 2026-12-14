/** @file Binding.hpp
 * @brief 唯一发布的材料、冻结策略与运行账本组合。
 */
#pragma once
#include <Prism/Account/Material.hpp>
#include <Prism/Account/Policy/Policy.hpp>
#include <Prism/Account/Runtime.hpp>
#include <Prism/Contracts/Services/PayloadBudget.hpp>

#include <memory>
#include <utility>

namespace Prism::Account
{
    class AccountStore;

    /** @brief 将认证材料、冻结策略和共享运行账本绑定为不可变组合。 */
    class AccountBinding final
    {
    public:
        /**
         * @brief 查询绑定的账户标识。
         * @return 认证材料中的账户标识。
         */
        [[nodiscard]] auto AccountId() const noexcept
            -> Prism::AccountId
        {
            return Materials_->AccountId();
        }

        /**
         * @brief 借用绑定的认证材料句柄。
         * @return 共享指针的只读引用，有效期不超过本对象。
         */
        [[nodiscard]] auto Materials() const noexcept
            -> const std::shared_ptr<const AccountMaterial>&
        {
            return Materials_;
        }

        /**
         * @brief 借用绑定时冻结的策略句柄。
         * @return 共享指针的只读引用，有效期不超过本对象。
         */
        [[nodiscard]] auto Policy() const noexcept
            -> const std::shared_ptr<const PolicySnapshot>&
        {
            return Policy_;
        }

        /**
         * @brief 借用绑定的账户运行时句柄。
         * @return 共享指针的只读引用，有效期不超过本对象。
         */
        [[nodiscard]] auto Runtime() const noexcept
            -> const std::shared_ptr<AccountRuntime>&
        {
            return Runtime_;
        }

        /**
         * @brief 获取当前发布的活动资源策略。
         * @return 发布源中的策略；没有发布源时返回绑定的冻结策略，未找到时可为空。
         */
        [[nodiscard]] auto ResourcePolicy() const noexcept
            -> std::shared_ptr<const PolicySnapshot>;

    private:
        friend class AccountStore;

        /** @brief 创建账户绑定所需的认证材料、策略和运行时。 */
        struct CreateRequest final
        {
            /** @brief 不可变的账户认证材料。 */
            std::shared_ptr<const AccountMaterial> Materials;
            /** @brief 绑定时冻结的账户策略。 */
            std::shared_ptr<const PolicySnapshot> Policy;
            /** @brief 账户共享的运行时账本。 */
            std::shared_ptr<AccountRuntime> Runtime;
        };

        /**
         * @brief 接管创建绑定所需的句柄。
         * @param Request 按值接收的材料、策略和运行时。
         */
        explicit AccountBinding(CreateRequest Request)
            : Materials_(std::move(Request.Materials)), Policy_(std::move(Request.Policy)),
              Runtime_(std::move(Request.Runtime))
        {
        }

        /** @brief 绑定的认证材料。 */
        const std::shared_ptr<const AccountMaterial> Materials_;
        /** @brief 绑定时冻结的策略。 */
        const std::shared_ptr<const PolicySnapshot> Policy_;
        /** @brief 共享的账户运行时账本。 */
        const std::shared_ptr<AccountRuntime> Runtime_;
    };

    /**
     * @brief 在逻辑传输开始时取得账户共享的有效载荷预算。
     * @param Binding 同步借用的根连接或子流绑定，匿名传输可为空。
     * @return 有运行时账本时始终返回共享预算以感知重载策略；无账本且无限制时返回空指针，否则返回错误。
     */
    [[nodiscard]] auto TransferFor(const std::shared_ptr<const AccountBinding>& Binding) noexcept
        -> Contract::PayloadAccess;
} // namespace Prism::Account
