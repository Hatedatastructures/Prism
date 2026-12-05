/** @file PeerClose.hpp @brief Hysteria2 数据报载体的对端关闭识别。 */
#pragma once

#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>

#include <system_error>

namespace Prism::Hysteria2
{
    /**
     * @brief 识别数据报载体表示对端关闭的终态。
     * @param Failure 待检查的失败信息。
     * @return 分类为 IoError 且原生错误为 BrokenPipe 时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto IsDatagramPeerClose(const Prism::Fault::Failure Failure) noexcept
        -> bool
    {
        return Failure.Code == Prism::Fault::Code::IoError &&
            Failure.Native == static_cast<std::error_code>(Prism::make_error_code(Prism::Error::BrokenPipe));
    }
} // namespace Prism::Hysteria2
