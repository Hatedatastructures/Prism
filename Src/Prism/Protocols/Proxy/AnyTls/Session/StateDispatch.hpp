/**
 * @file StateDispatch.hpp
 * @brief AnyTLS 根状态的执行域和异常分类工具。
 */
#pragma once

#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Protocols/Proxy/AnyTls/AnyTls.hpp>

#include <boost/asio/strand.hpp>
#include <boost/system/system_error.hpp>

#include <exception>
#include <new>
#include <system_error>
#include <utility>

namespace Prism::Anytls::Detail
{
    /**
     * @brief 复用已有 strand，否则为根状态创建串行执行域。
     * @param Value 底层连接执行器。
     * @return 原 strand 或包装后的新 strand。
     */
    [[nodiscard]] inline auto MakeStateExecutor(Net::any_io_executor Value)
        -> Net::any_io_executor
    {
        return Prism::Executor::MakeStrand(std::move(Value));
    }

    /**
     * @brief 将会话边界异常转换为 typed failure。
     * @param Exception 待分类异常。
     * @return 保留原生错误的 failure；内存不足返回 ResourceUnavailable。
     */
    [[nodiscard]] inline auto FailureFromException(std::exception_ptr Exception) noexcept
        -> Prism::Fault::Failure
    {
        return Prism::Fault::FromException(std::move(Exception), Prism::Fault::Code::IoError,
            Prism::Fault::Code::IoError);
    }

    /**
     * @brief 将子流异常转换为 typed failure。
     * @param Exception 待分类异常。
     * @return 保留原生错误的 failure；其余异常返回 IoError。
     */
    [[nodiscard]] inline auto StateFailureFromException(std::exception_ptr Exception) noexcept
        -> Prism::Fault::Failure
    {
        return Prism::Fault::FromException(std::move(Exception), Prism::Fault::Code::IoError,
            Prism::Fault::Code::IoError);
    }
} // namespace Prism::Anytls::Detail
