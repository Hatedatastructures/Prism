/**
 * @file ValCompare.hpp
 * @brief Preview 配置 Parser/Validator 基线对照入口。
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>

namespace Prism::Application::Configuration::Perf
{

    /** @brief 选择配置校验对照场景。 */
    enum class ScenarioKind
    {
        /** @brief 使用有效配置。 */
        Valid,
        /** @brief 使用存在载体路由冲突的配置。 */
        CarrierRouteConflict,
        /** @brief 依次运行全部场景。 */
        All
    };

    /** @brief 标记性能对照运行的变体。 */
    enum class VariantKind
    {
        /** @brief 对照变体 A。 */
        A,
        /** @brief 对照变体 B。 */
        B
    };

    /** @brief 保存配置校验对照工具的运行选项。 */
    struct Options final
    {
        /** @brief 单场景运行时生成的节点数。 */
        std::size_t Nodes{64};
        /** @brief 每个场景的测量轮数。 */
        std::size_t Rounds{5};
        /** @brief 计算输入场景指纹时混入的种子。 */
        std::uint64_t Seed{0xC11A5EEDULL};
        /** @brief 要运行的场景。 */
        ScenarioKind Scenario{ScenarioKind::All};
        /** @brief 输出中使用的对照变体标签。 */
        VariantKind Variant{VariantKind::A};
        /** @brief 可选的已有输入文件路径。 */
        std::filesystem::path InputPath{};
        /** @brief 可选的生成输入文件输出路径。 */
        std::filesystem::path EmitInputPath{};
        /** @brief 是否只运行语义校验。 */
        bool ValidateOnly{false};
    };

} // namespace Prism::Application::Configuration::Perf
