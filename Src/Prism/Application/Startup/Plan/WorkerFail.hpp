/**
 * @file WorkerFail.hpp
 * @brief worker 致命异常的安全诊断。
 */
#pragma once

#include <Prism/Application/App.hpp>

#include <exception>
#include <iosfwd>
#include <memory>
#include <string_view>

namespace Prism::Application::Startup::Detail
{
    /**
     * @brief 从仍由进程持有的 worker 中查找致命异常。
     * @param State 同步借用的应用运行时，可为空。
     * @return 按 worker 顺序找到的首个异常；未找到或运行时为空时返回空指针。
     */
    [[nodiscard]] auto FindWorkerFailure(const std::shared_ptr<App::AppState>& State) noexcept
        -> std::exception_ptr;

    /**
     * @brief 获取异常类别，不公开异常文本。
     * @param Error 同步借用的异常指针，可为空。
     * @return 指向静态类别文本的视图；空指针对应 none。
     */
    [[nodiscard]] auto FailureKind(const std::exception_ptr& Error) noexcept
        -> std::string_view;

    /**
     * @brief 向输出流记录异常类别和数值错误码，不记录异常文本。
     * @param Output 同步借用的输出流。
     * @param Error 要报告的异常；为空时不输出。
     * @note 输出流失败及报告期间的异常被忽略。
     */
    auto ReportWorkerFailure(std::ostream& Output, const std::exception_ptr& Error) noexcept
        -> void;
} // namespace Prism::Application::Startup::Detail
