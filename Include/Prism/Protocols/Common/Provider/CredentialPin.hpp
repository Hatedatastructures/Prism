/**
 * @file CredentialPin.hpp
 * @brief 已选凭据材料及其账户绑定的持有句柄。
 */
#pragma once
#include <Prism/Account/Binding.hpp>
#include <Prism/Infra/Fault/Failure.hpp>

#include <expected>
#include <memory>
#include <utility>

namespace Prism::Protocols
{
    /** @brief 持有账户绑定，并借用其中选定的凭据材料。 */
    class CredentialPin final
    {
    public:
        /** @brief 构造空句柄。 */
        CredentialPin() = default;

        /**
         * @brief 固定账户绑定并选择其中的凭据材料。
         * @param Binding 待持有的账户绑定。
         * @param Material 须为该绑定凭据集合中的元素。
         * @return 成功返回持有句柄；绑定为空或材料不属于该集合时返回 InvalidArgument。
         */
        [[nodiscard]] static auto Pin(std::shared_ptr<const Prism::Account::AccountBinding> Binding,
            const Prism::Account::CredentialMaterial& Material)
            -> std::expected<CredentialPin, Prism::Fault::Failure>;

        /**
         * @brief 判断句柄是否持有绑定和材料。
         * @return 两者均存在时返回 true，否则返回 false。
         */
        explicit operator bool() const noexcept
        {
            return Binding_ && Material_;
        }

        /**
         * @brief 获取持有的账户绑定。
         * @return 随本句柄存续的绑定指针引用；移动或赋值可能改变其内容。
         */
        [[nodiscard]] auto Binding() const noexcept
            -> const std::shared_ptr<const Prism::Account::AccountBinding>&
        {
            return Binding_;
        }

        /**
         * @brief 获取所选凭据材料。
         * @return 材料引用；调用前须确认句柄非空，并在使用期间保持绑定存活。
         */
        [[nodiscard]] auto Material() const noexcept
            -> const Prism::Account::CredentialMaterial&
        {
            return *Material_;
        }

    private:
        /**
         * @brief 组合绑定与已核实属于该绑定的材料。
         * @param Binding 要持有的账户绑定。
         * @param Material 指向绑定凭据集合元素的指针。
         */
        CredentialPin(std::shared_ptr<const Prism::Account::AccountBinding> Binding,
            const Prism::Account::CredentialMaterial* Material)
            : Binding_(std::move(Binding)), Material_(Material)
        {
        }

        /** @brief 保持凭据集合存活的账户绑定。 */
        std::shared_ptr<const Prism::Account::AccountBinding> Binding_;
        /** @brief 借用的绑定凭据元素；空句柄时为空。 */
        const Prism::Account::CredentialMaterial* Material_{nullptr};
    };
} // namespace Prism::Protocols
