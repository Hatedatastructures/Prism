/**
 * @file SingCodec.hpp
 * @brief AnyTLS sing-mux 的 bootstrap 与 StreamRequest wire 解析辅助。
 */
#pragma once

#include <Prism/Foundation/Error.hpp>
#include <Prism/Net/Target.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>

namespace Prism::Mux::Detail::SingMux
{

    /** @brief 解析得到的 sing-mux 会话引导字段。 */
    struct Bootstrap final
    {
        /** @brief 请求携带的版本字节。 */
        std::uint8_t Version{0};
        /** @brief 请求携带的协议字节。 */
        std::uint8_t Protocol{0};
        /** @brief 引导字段和填充占用的字节数。 */
        std::size_t Consumed{0};
    };

    /** @brief 解析得到的 sing-mux 子流请求。 */
    struct StreamRequest final
    {
        /** @brief 子流转发目标。 */
        Prism::Network::Target Target;
        /** @brief 请求携带的标志位。 */
        std::uint16_t Flags{0};
        /** @brief 是否设置 UDP 标志。 */
        bool Udp{false};
        /** @brief 是否设置包地址标志。 */
        bool PacketAddress{false};
        /** @brief 请求占用的字节数。 */
        std::size_t Consumed{0};
    };

    /**
     * @brief 解析会话引导字段及可选填充。
     * @param Data 待解析的字节，调用期间保持有效。
     * @return 成功返回解析字段；数据不足时返回 NeedMore。
     */
    [[nodiscard]] auto ParseBootstrap(std::span<const std::byte> Data)
        -> std::expected<Bootstrap, Prism::Error>;

    /**
     * @brief 解析子流标志和目标地址。
     * @param Data 待解析的字节，调用期间保持有效。
     * @return 成功返回子流请求；数据不足或地址无效时返回对应错误。
     */
    [[nodiscard]] auto ParseStreamRequest(std::span<const std::byte> Data)
        -> std::expected<StreamRequest, Prism::Error>;

} // namespace Prism::Mux::Detail::SingMux
