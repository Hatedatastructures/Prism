/**
 * @file Generation.hpp
 * @brief 不可变的 Prism 配置代次。
 */
#pragma once

#include <Prism/Application/Composition/Builtin/Snapshot.hpp>
#include <Prism/Application/Configuration/Check/SecretSet.hpp>
#include <Prism/Application/Configuration/Model/Document.hpp>
#include <Prism/Infra/Support/EntityId.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>

#include <cstddef>
#include <memory>
#include <string_view>
#include <utility>

namespace Prism::Application::Configuration
{

    class GenBuilder;

    /** @brief 构造配置代次所需的数据。 */
    struct ConfigurationGenerationData final
    {
        /** @brief 配置代次标识。 */
        Prism::GenerationId Id{};
        /** @brief 已准备的配置。 */
        PrismConfig Configuration{};
        /** @brief 此代次可用的能力集合。 */
        Prism::Composition::Builtin::CapabilitySet Capabilities{};
        /** @brief 此代次持有的内建组件快照。 */
        std::shared_ptr<const Prism::Composition::Builtin::BuiltSnap> Builtins{};
        /** @brief 此代次持有的已解析秘密。 */
        std::shared_ptr<const SecretSet> SecretStore{};
    };

    /** @brief 已校验且可由会话持有的配置代次。 */
    class ConfigGen final : public Prism::Foundation::GenerationLifetime
    {
    public:
        /**
         * @brief 禁止复制配置代次。
         * @param 1 被禁止复制的配置代次。
         */
        ConfigGen(const ConfigGen&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的配置代次。
         * @return 此操作已禁用。
         */
        auto operator=(const ConfigGen&) -> ConfigGen& = delete;

        /**
         * @brief 禁止移动配置代次。
         * @param 1 被禁止移动的配置代次。
         */
        ConfigGen(ConfigGen&&) = delete;

        /**
         * @brief 禁止移动赋值。
         * @param 1 被禁止移动的配置代次。
         * @return 此操作已禁用。
         */
        auto operator=(ConfigGen&&) -> ConfigGen& = delete;

        /**
         * @brief 读取配置代次标识。
         * @return 当前代次标识。
         */
        [[nodiscard]] auto Id() const noexcept
            -> Prism::GenerationId override
        {
            return Id_;
        }

        /**
         * @brief 读取配置代次标识。
         * @return 当前代次标识。
         */
        [[nodiscard]] auto Generation() const noexcept
            -> Prism::GenerationId
        {
            return Id();
        }

        /**
         * @brief 读取代次配置。
         * @return 配置的只读引用，有效期不超过此对象。
         */
        [[nodiscard]] auto Configuration() const noexcept
            -> const PrismConfig&
        {
            return Configuration_;
        }

        /**
         * @brief 读取代次的能力集合。
         * @return 可用能力的副本。
         */
        [[nodiscard]] auto Capabilities() const noexcept
            -> Prism::Composition::Builtin::CapabilitySet
        {
            return Capabilities_;
        }

        /**
         * @brief 读取代次的可用能力集合。
         * @return 可用能力的副本。
         */
        [[nodiscard]] auto AvailableCapabilities() const noexcept
            -> Prism::Composition::Builtin::CapabilitySet
        {
            return Capabilities();
        }

        /**
         * @brief 读取内建组件快照。
         * @return 快照共享指针的只读引用，有效期不超过此对象。
         */
        [[nodiscard]] auto Builtins() const noexcept
            -> const std::shared_ptr<const Prism::Composition::Builtin::BuiltSnap>&
        {
            return Builtins_;
        }

        /**
         * @brief 查找代次持有的已解析秘密。
         * @param Reference SecretRef 名称。
         * @return 只读秘密字节，未找到时为空；视图有效期不超过此对象。
         */
        [[nodiscard]] auto LookupSecret(std::string_view Reference) const
            -> SecretSet::View
        {
            if (SecretStore_)
            {
                return SecretStore_->Lookup(Reference);
            }
            return {};
        }

    private:
        friend class GenBuilder;

        /**
         * @brief 接管构造器提供的配置代次数据。
         * @param Data 已准备的配置、能力和秘密数据。
         */
        explicit ConfigGen(ConfigurationGenerationData Data)
            : Id_(Data.Id), Configuration_(std::move(Data.Configuration)), Capabilities_(Data.Capabilities),
              Builtins_(std::move(Data.Builtins)), SecretStore_(std::move(Data.SecretStore))
        {
        }

        /** @brief 配置代次标识。 */
        const Prism::GenerationId Id_;
        /** @brief 已校验的配置。 */
        const PrismConfig Configuration_;
        /** @brief 当前代次可用的能力集合。 */
        const Prism::Composition::Builtin::CapabilitySet Capabilities_;
        /** @brief 当前代次的内建组件快照。 */
        const std::shared_ptr<const Prism::Composition::Builtin::BuiltSnap> Builtins_;
        /** @brief 当前代次持有的已解析秘密。 */
        const std::shared_ptr<const SecretSet> SecretStore_;
    };

    /** @brief 共享持有的只读配置代次。 */
    using ConfigurationGenerationPtr = std::shared_ptr<const ConfigGen>;
    /** @brief 共享持有的只读配置代次。 */
    using SharedConfigurationGeneration = ConfigurationGenerationPtr;

} // namespace Prism::Application::Configuration
