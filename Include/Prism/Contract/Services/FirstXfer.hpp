/** @file FirstXfer.hpp @brief 中继首次成功转发通知的中立契约。 */
#pragma once

#include <cstddef>

namespace Prism::Contract::Services
{
    /** @brief 接收中继方向首次写出非零字节的通知。 */
    class FirstXfer
    {
    public:
        /** @brief 销毁首次转发观察者。 */
        virtual ~FirstXfer() = default;

        /**
         * @brief 通知一个方向首次写出字节。
         * @param Direction 0 表示入站到出站，1 表示出站到入站。
         * @details 每个方向最多通知一次。
         */
        virtual auto OnFirstTransfer(std::size_t Direction) noexcept
            -> void = 0;
    };
} // namespace Prism::Contract::Services
