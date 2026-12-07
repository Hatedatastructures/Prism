/**
 * @file OwnTypes.hpp
 * @brief owner 对照测量使用的私有值类型。
 */
#pragma once

#include <cstddef>
#include <string_view>
#include <vector>

#include "OwnMeasure.hpp"

namespace
{
    using Prism::Recognition::Perf::OwnerCaseResult;
    using Prism::Recognition::Perf::OwnerPreflight;
    using Prism::Recognition::Perf::OwnerTrace;

    /** @brief 保存预检名称、操作数与借用结果；名称和结果须在检查期间有效。 */
    struct OwnerTraceCheck final
    {
        /** @brief 借用的 owner 场景名称。 */
        std::string_view Owner;
        /** @brief 预检遍历的操作种类数。 */
        std::size_t Operations;
        /** @brief 借用的预检结果输出。 */
        OwnerPreflight& Result;
    };

    /** @brief 保存测量上下文；借用的 trace、顺序文本和结果须在测量期间有效。 */
    struct OwnerMeasurementContext final
    {
        /** @brief 借用的输入轨迹。 */
        const OwnerTrace& Trace;
        /** @brief 当前对照轮次。 */
        std::size_t Round;
        /** @brief 本轮并发工作项数量。 */
        std::size_t Concurrency;
        /** @brief 是否测量基线路径。 */
        bool Baseline;
        /** @brief 借用的本轮执行顺序文本。 */
        std::string_view Order;
        /** @brief 借用的正确性结果输出。 */
        std::vector<OwnerCaseResult>& Correctness;
        /** @brief 当前测量的所有检查是否通过。 */
        bool AllPassed{true};
    };

    /** @brief 保存测量的 owner 名称和操作种类数；名称须在使用期间有效。 */
    struct OwnerMeasurementOperation final
    {
        /** @brief 借用的 owner 场景名称。 */
        std::string_view Owner;
        /** @brief 场景中操作种类数。 */
        std::size_t Operations;
    };

    /** @brief 保存对照轮次与并发度；借用的 trace 和结果须在比较期间有效。 */
    struct OwnerCompareCaseRequest final
    {
        /** @brief 借用的输入轨迹。 */
        const OwnerTrace& Trace;
        /** @brief 当前对照轮次。 */
        std::size_t Round;
        /** @brief 本轮并发工作项数量。 */
        std::size_t Concurrency;
        /** @brief 是否运行基线路径。 */
        bool Baseline;
        /** @brief 借用的正确性结果输出。 */
        std::vector<OwnerCaseResult>& Correctness;
    };
} // namespace
