/** @file WorkerFailure.hpp @brief worker 致命异常的安全诊断。 */
#pragma once

#include <Prism/Application/Definition.hpp>

#include <exception>
#include <iosfwd>
#include <memory>
#include <string_view>

namespace Prism::Application::Startup::Detail
{
    /** @brief 从仍由进程持有的 worker 中取得首个真实致命异常。 */
    [[nodiscard]] auto FindWorkerFailure(const std::shared_ptr<Application::RuntimeState>& State) noexcept
        -> std::exception_ptr;

    /** @brief 返回异常类别，不公开可能包含敏感信息的异常文本。 */
    [[nodiscard]] auto FailureKind(const std::exception_ptr& Error) noexcept -> std::string_view;

    /** @brief 向输出流记录异常类别和数值错误码，不记录异常文本。 */
    auto ReportWorkerFailure(std::ostream& Output, const std::exception_ptr& Error) noexcept -> void;
} // namespace Prism::Application::Startup::Detail
