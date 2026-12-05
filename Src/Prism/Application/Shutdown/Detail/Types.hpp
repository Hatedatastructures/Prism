/**
 * @file Types.hpp
 * @brief Prism 应用 shutdown 阶段共享的 typed 结果与 deadline 类型。
 */
#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>

#include <chrono>
#include <expected>

namespace Prism::Application::Shutdown
{

    /** @brief 停机操作的成功结果或 typed failure。 */
    using ShutdownOutcome = std::expected<void, Prism::Fault::Failure>;
    /** @brief 以稳态时钟表示的停机绝对期限。 */
    using ShutdownDeadline = std::chrono::steady_clock::time_point;

} // namespace Prism::Application::Shutdown
