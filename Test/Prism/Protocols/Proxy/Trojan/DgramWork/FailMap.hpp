/**
 * @file FailMap.hpp
 * @brief Trojan 数据报测试的协程完成结果转换。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>

#include <exception>

namespace Prism::Testing::TrojanDatagram
{
    /**
     * @brief 把协程完成异常或 typed 结果投影为测试故障。
     * @tparam Result 可以转换为布尔值并提供 `error()` 的结果类型。
     * @param Exception 协程完成回调携带的异常。
     * @param ResultValue 协程完成回调携带的结果。
     * @return 存在异常时返回 I/O 错误，失败结果返回自身故障，成功返回默认故障。
     */
    template <typename Result>
    [[nodiscard]] auto CompletionFailure(std::exception_ptr Exception, const Result& ResultValue)
        -> Prism::Fault::Failure
    {
        if (Exception)
        {
            return {Prism::Fault::Code::IoError};
        }
        if (!ResultValue)
        {
            return ResultValue.error();
        }
        return {};
    }
} // namespace Prism::Testing::TrojanDatagram
