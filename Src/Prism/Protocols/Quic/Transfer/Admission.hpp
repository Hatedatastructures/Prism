/**
 * @file Admission.hpp
 * @brief QUIC Native 原生错误类别与流准入映射的私有声明。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>

#include <system_error>

namespace Prism::Quic::Detail
{
    /**
     * @brief 获取 ngtcp2 原生错误类别。
     * @return 进程生命周期内有效的错误类别引用。
     */
    [[nodiscard]] auto NgTcp2ErrorCategory() noexcept
        -> const std::error_category&;

    /**
     * @brief 将 ngtcp2 原生错误包装为 I/O 失败。
     * @param NativeValue ngtcp2 错误值。
     * @return 保留原生错误值和类别的 IoError。
     */
    [[nodiscard]] auto NgTcp2IoFailure(const int NativeValue) noexcept
        -> Prism::Fault::Failure;

    /**
     * @brief 构造流取消结果。
     * @param Native 可选的原生错误码。
     * @return Canceled 失败及提供的原生错误。
     */
    [[nodiscard]] auto StreamCanceled(std::error_code Native = {}) noexcept
        -> Prism::Fault::Failure;

    /**
     * @brief 构造流准入被阻止的结果。
     * @return Blocked 失败。
     */
    [[nodiscard]] auto StreamBlocked() noexcept
        -> Prism::Fault::Failure;

    /**
     * @brief 映射 ngtcp2 流准入失败。
     * @param NativeValue ngtcp2 错误值。
     * @return 流 ID 阻塞映射为 WouldBlock、缓冲不足映射为 ResourceUnavailable，
     *         其他值映射为 IoError；结果保留原生错误。
     */
    [[nodiscard]] auto NgTcp2Failure(const int NativeValue) noexcept
        -> Prism::Fault::Failure;

} // namespace Prism::Quic::Detail
