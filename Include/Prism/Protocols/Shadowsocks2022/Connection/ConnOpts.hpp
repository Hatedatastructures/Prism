/**
 * @file ConnOpts.hpp
 * @brief Shadowsocks 2022 连接构造配置。
 * @details 绑定上游前使用配置的执行器。
 */
#pragma once

#include <Prism/Account/AuthPort.hpp>
#include <Prism/Protocols/Shadowsocks2022/Types.hpp>

#include <boost/asio/any_io_executor.hpp>

#include <array>
#include <cstdint>

namespace Prism::Shadowsocks2022
{

    /** @brief Shadowsocks 2022 连接所需的认证和执行配置。 */
    struct ConnOpts final
    {
        /** @brief 未绑定上游时使用的执行器。 */
        boost::asio::any_io_executor Executor;
        /** @brief 连接使用的 16 字节预共享密钥。 */
        std::array<std::uint8_t, 16> Psk{};
        /** @brief 握手时间戳允许的误差（秒），超过 30 秒时按 30 秒核验。 */
        std::uint64_t TimeWindow{MaxTimestampSkewSeconds};
        /** @brief 连接持有的共享认证器句柄。 */
        Prism::SharedAuthenticator AuthenticatorOwner;
    };

} // namespace Prism::Shadowsocks2022
