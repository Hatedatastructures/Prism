/**
 * @file RootWork.hpp
 * @brief 真实 Mux root 测量场景的固定负载契约。
 */
#pragma once

#include <cstddef>
#include <string_view>

namespace Prism::Testing::MuxRealRoot
{
    /** @brief 真实根会话测量中批量传输部分的字节数。 */
    inline constexpr std::size_t RealTotalBytes = 64U * 1024U * 1024U;
    /** @brief 测量负载的单块字节数。 */
    inline constexpr std::size_t RealBlockBytes = 64U * 1024U;
    /** @brief 批量负载前发送并校验的固定文本。 */
    inline constexpr std::string_view RealLiteral{"T4-REAL-ROOT-LITERAL"};
} // namespace Prism::Testing::MuxRealRoot
