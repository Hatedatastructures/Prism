/**
 * @file DgramFail.hpp
 * @brief 数据报 pump 与退休 owner 共有的原生异常投影。
 */
#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>

#include <exception>
#include <optional>

namespace Prism::Protocols
{
    /**
     * @brief 合并数据报操作的失败原因并转换异常。
     * @details 只投影错误，不负责关闭资源。
     */
    class DgramFail final
    {
    public:
        /**
         * @brief 保留已存结果，并用后续失败补全原生错误。
         * @param[in,out] First 已存结果；为空时接收首个失败，否则保留原有错误码。
         * @param Next 待合并的结果，成功结果会被忽略。
         */
        static auto Preserve(std::optional<Prism::Fault::Failure>& First, Prism::Fault::Failure Next) noexcept
            -> void;

        /**
         * @brief 将数据报操作中的异常转换为失败结果。
         * @param Exception 待转换的异常，可以为空。
         * @return 系统异常返回对应错误；空指针或其他异常返回 IoError。
         */
        [[nodiscard]] static auto FromException(std::exception_ptr Exception) noexcept
            -> Prism::Fault::Failure;
    };
} // namespace Prism::Protocols
