/**
 * @file ValMeasure.hpp
 * @brief 配置校验对照工具的逐轮构图、解析和校验测量。
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "../Cases/ValAlloc.hpp"
#include "../Cases/ValCase.hpp"
#include "ValCompare.hpp"

namespace Prism::Application::Configuration::Perf::Measure
{

    /** @brief 保存一轮场景的耗时、分配量和正确性结果。 */
    struct RoundMeasurement final
    {
        /** @brief 从一开始的轮次。 */
        std::size_t Round{0};
        /** @brief 输入场景的节点数。 */
        std::size_t Nodes{0};
        /** @brief 输入场景的跟踪指纹。 */
        std::uint64_t TraceHash{Scenario::FnvOffset};
        /** @brief 本轮场景类型。 */
        ScenarioKind Kind{ScenarioKind::Valid};
        /** @brief 场景预期的校验结果。 */
        Scenario::ExpectedError Expected{};
        /** @brief 构造场景耗时，单位为纳秒；使用外部输入时为零。 */
        std::uint64_t ConstructionNanoseconds{0};
        /** @brief 解析耗时，单位为纳秒。 */
        std::uint64_t ParserNanoseconds{0};
        /** @brief 校验耗时，单位为纳秒。 */
        std::uint64_t ValidatorNanoseconds{0};
        /** @brief 场景构造窗口中的分配统计。 */
        Allocation::Stats ConstructionAllocations{};
        /** @brief 解析窗口中的分配统计。 */
        Allocation::Stats ParserAllocations{};
        /** @brief 校验窗口中的分配统计。 */
        Allocation::Stats ValidatorAllocations{};
        /** @brief 测量前的进程常驻内存字节数，不可用时为空。 */
        std::optional<std::uint64_t> RssBefore;
        /** @brief 测量后的进程常驻内存字节数，不可用时为空。 */
        std::optional<std::uint64_t> RssAfter;
        /** @brief 解析得到的错误视图。 */
        Scenario::ErrorView ParserError{};
        /** @brief 校验得到的错误视图。 */
        Scenario::ErrorView ValidatorError{};
        /** @brief 结果是否不符合预期或解析与校验不一致。 */
        bool CorrectnessInvalid{false};
        /** @brief 首次发现的正确性失败原因。 */
        std::string InvalidReason{"none"};
    };

    /** @brief 借用运行选项、快照指针和可选场景，借用值须在计划执行期间有效。 */
    struct RunPlan final
    {
        /** @brief 运行期间由调用方持有的选项。 */
        const Options& Settings;
        /** @brief 运行期间由调用方持有的内建快照指针。 */
        const Scenario::SnapshotPointer& Builtins;
        /** @brief 要测量的场景类型。 */
        ScenarioKind Kind{ScenarioKind::Valid};
        /** @brief 调用方持有的输入场景；为空时逐轮生成。 */
        const Scenario::Scenario* Input{nullptr};
    };

    /** @brief 借用运行计划并指定轮次，计划及其借用值须在本轮测量期间有效。 */
    struct RoundRequest final
    {
        /** @brief 由调用方持有的场景运行计划。 */
        const RunPlan& Plan;
        /** @brief 从一开始的轮次。 */
        std::size_t Round{0};
    };

} // namespace Prism::Application::Configuration::Perf::Measure
