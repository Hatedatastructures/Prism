/**
 * @file Protocols.hpp
 * @brief Prism 协议与 传输 的静态 builtin 元数据；注册阶段不执行协议 I/O 或认证。
 */

#pragma once

#include <Prism/Application/Composition/Builtin/Registry.hpp>
#include <Prism/Application/Composition/ProtocolCatalog.hpp>

#include <array>
#include <cstddef>
#include <expected>
#include <string_view>
#include <vector>

namespace Prism::Composition::Builtin
{

    /** @brief 借用名称文本的 builtin 注册键。 */
    struct BuiltinKey
    {
        /** @brief 借用的类别名称。 */
        std::string_view Kind;
        /** @brief 借用的 builtin 名称。 */
        std::string_view Name;

        /**
         * @brief 比较两个注册键。
         * @param 1 左侧注册键。
         * @param 2 右侧注册键。
         * @return 类别和名称均相同时返回 true，否则返回 false。
         */
        friend constexpr auto operator==(const BuiltinKey&, const BuiltinKey&) noexcept -> bool = default;
    };

    /** @brief 静态 builtin 注册选项。 */
    struct StaticBuiltinOptions
    {
        /** @brief 注册调用期间有效的禁用键；键内文本由调用方保活。 */
        std::vector<BuiltinKey> Disabled;
    };

    /** @brief 静态 builtin 注册统计。 */
    struct StaticBuiltinReport
    {
        /** @brief 成功注册的项目数。 */
        std::size_t Registered{0};
        /** @brief 因配置禁用而跳过的项目数。 */
        std::size_t Disabled{0};
    };

    /** @brief 不包含回调的编译期描述项。 */
    struct StaticBuiltinSpec
    {
        /** @brief 静态存储中的类别名称。 */
        std::string_view Kind;
        /** @brief 静态存储中的内建项名称。 */
        std::string_view Name;
        /** @brief 内建项提供的能力。 */
        CapabilitySet Provides;
        /** @brief 注册此内建项需要的能力。 */
        CapabilitySet Requires;
    };

    /**
     * @brief 所有协议/传输 所需的启动能力闭包。
     * @return 可直接传给 Registry 的初始能力集合。
     */
    [[nodiscard]] auto ProtocolBuiltinCapabilities() noexcept
        -> CapabilitySet;

    /**
     * @brief 创建已经装配静态协议能力的启动注册表。
     * @return 新的可变注册表。
     */
    [[nodiscard]] auto MakeStaticBuiltinRegistry()
        -> Registry;

    namespace Detail
    {

        /**
         * @brief 编译期由唯一 ProtocolCatalog 派生，名称/能力不再维护第二表。
         * @return 按协议目录顺序生成的内建组件静态描述数组。
         */
        [[nodiscard]] constexpr auto DeriveBuiltins()
            -> std::array<StaticBuiltinSpec, Prism::Composition::Protocol::ProtocolCatalog::All().size()>
        {
            std::array<StaticBuiltinSpec, Prism::Composition::Protocol::ProtocolCatalog::All().size()>
                Result{};
            std::size_t Index = 0;
            for (const auto& Descriptor : Prism::Composition::Protocol::ProtocolCatalog::All())
            {
                const auto IsProtocol =
                    Descriptor.Kind == Prism::Composition::Protocol::DescriptorKind::Protocol;
                auto BootstrapRequires =
                    CapabilitySet{Capability::Core, Capability::Transport, Capability::Tls};
                auto ExtraCapabilities = CapabilitySet{Capability::Tls};
                auto Category = "carrier";
                if (IsProtocol)
                {
                    BootstrapRequires =
                        CapabilitySet{Capability::Core, Capability::Request, Capability::Transport};
                    ExtraCapabilities = {};
                    Category = "protocol";
                }
                Result[Index++] = {Category, Descriptor.Name, Descriptor.Provides | ExtraCapabilities,
                    Descriptor.Requires | BootstrapRequires};
            }
            return Result;
        }

        /** @brief 从协议目录生成的静态描述表。 */
        inline constexpr auto Builtins = DeriveBuiltins();

    } // namespace Detail

    /**
     * @brief 按固定顺序注册所有协议和 传输 builtin。
     * @param RegistryValue 启动阶段可变注册表。
     * @param Options 调用期间借用的禁用项；禁用只跳过注册，不改变其余顺序。
     * @return 注册及禁用数量；注册失败时返回错误，已注册项不会自动回滚。
     */
    [[nodiscard]] auto RegisterStaticBuiltins(Registry& RegistryValue, const StaticBuiltinOptions& Options)
        -> Prism::Foundation::Expected<StaticBuiltinReport>;

} // namespace Prism::Composition::Builtin
