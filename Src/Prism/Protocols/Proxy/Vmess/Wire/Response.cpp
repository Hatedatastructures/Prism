/**
 * @file Response.cpp
 * @brief VMess 响应头构建与解析实现。
 */

#include <Prism/Protocols/Proxy/Vmess/Auth/Crypto.hpp>
#include <Prism/Protocols/Proxy/Vmess/Auth/Header.hpp>
#include <Prism/Protocols/Proxy/Vmess/Auth/Id.hpp>
#include <Prism/Protocols/Proxy/Vmess/Auth/Kdf.hpp>
#include <Prism/Protocols/Proxy/Vmess/Wire/Response.hpp>

#include <cstring>

namespace Prism::Vmess
{
    [[nodiscard]] auto SealResponseHeader(std::span<const std::uint8_t, 16> RespKey,
        const RespHeaderInput& Input)
        -> std::vector<std::uint8_t>
    {
        return detail::AesGcmSeal(detail::SealInput{RespKey, Input.iv, Input.v, {}});
    }

    [[nodiscard]] auto OpenResponseHeader(std::span<const std::uint8_t, 16> RespKey,
        const RespHeaderParseInput& Input, ResponseHeader& Output)
        -> Error
    {
        constexpr auto AeadTagLength = std::size_t{16};
        if (Input.Data.size() < AeadTagLength)
        {
            return Error::NeedMore;
        }
        const auto Plain = detail::AesGcmOpen(detail::OpenInput{RespKey, Input.iv, Input.Data, {}});
        if (Plain.empty())
        {
            return Error::BadAuth;
        }
        if (Plain.size() != 4)
        {
            return Error::BadLength;
        }
        Output.Version = Plain[0];
        std::memcpy(Output.v.data(), Plain.data(), 4);
        return Error::None;
    }

} // namespace Prism::Vmess
