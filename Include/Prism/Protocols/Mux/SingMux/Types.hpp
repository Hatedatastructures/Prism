/** @file Types.hpp @brief sing-mux 会话协商的公开请求类型。 */
#pragma once

#include <Prism/Protocols/Mux/Types.hpp>

#include <cstdint>

namespace Prism::Mux::SingMux
{
    /** @brief 已解析的 sing-mux 会话协商；Wire 不会是 Auto。 */
    struct SessionRequest final
    {
        /** @brief 请求中的协商版本。 */
        std::uint8_t Version{0};
        /** @brief 请求选择的多路复用协议。 */
        Prism::Mux::Mode Wire{Prism::Mux::Mode::Smux};
        /** @brief 请求是否启用填充。 */
        bool Padding{false};
    };
}
