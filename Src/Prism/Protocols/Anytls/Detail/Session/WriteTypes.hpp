/**
 * @file WriteTypes.hpp
 * @brief AnyTLS 帧写入结果和异常到故障的转换。
 */
#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>

#include <boost/system/system_error.hpp>

#include <cstddef>
#include <exception>
#include <system_error>

namespace Prism::Anytls::Detail
{
    /** @brief 一次帧写入或入队的结果。 */
    struct WriteResult final
    {
        /** @brief 成功写出或接纳的载荷字节数。 */
        std::size_t PayloadBytes{0};
        /** @brief 本次操作的成功或失败原因。 */
        Prism::Fault::Failure Failure{};
    };

    /**
     * @brief 选择已有写入失败或备用错误码。
     * @param Failure 已观察到的失败值。
     * @param Fallback 没有失败时使用的错误码。
     * @return 原失败；原值成功时返回由备用码组成的值。
     */
    [[nodiscard]] inline auto WriterFailureOr(const Prism::Fault::Failure& Failure,
                                               const Prism::Fault::Code Fallback) noexcept
        -> Prism::Fault::Failure
    {
        if (Failure.Failed())
        {
            return Failure;
        }
        return {Fallback};
    }

    /**
     * @brief 选择冲刷任务或排空的失败原因。
     * @param TaskFailure 任务结果中的失败值。
     * @param DrainFailure 排空失败值。
     * @return 优先返回任务失败，其次返回排空失败；均无失败时返回 Blocked。
     */
    [[nodiscard]] inline auto SelectFlushFailure(const Prism::Fault::Failure& TaskFailure,
                                                  const Prism::Fault::Failure& DrainFailure) noexcept
        -> Prism::Fault::Failure
    {
        if (TaskFailure.Failed())
        {
            return TaskFailure;
        }
        return WriterFailureOr(DrainFailure, Prism::Fault::Code::Blocked);
    }

    /**
     * @brief 转换写入任务异常并保留可用的原生原因。
     * @param Exception 待转换的异常，可为空。
     * @return 可转换的原生故障；其他异常或空值返回通用 I/O 错误。
     */
    [[nodiscard]] inline auto WriterFailureFromException(std::exception_ptr Exception) noexcept
        -> Prism::Fault::Failure
    {
        try
        {
            if (Exception)
            {
                std::rethrow_exception(Exception);
            }
        }
        catch (const boost::system::system_error& Error)
        {
            return Prism::Fault::FromNative(static_cast<std::error_code>(Error.code()));
        }
        catch (const std::system_error& Error)
        {
            return Prism::Fault::FromNative(Error.code());
        }
        catch (...)
        {
            return {Prism::Fault::Code::IoError};
        }
        return {Prism::Fault::Code::IoError};
    }
} // namespace Prism::Anytls::Detail
