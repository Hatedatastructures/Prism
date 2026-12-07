/**
 * @file Prepare.cpp
 * @brief Reality 私钥与 ShortId 材料准备实现。
 */
#include <Prism/Protocols/Transport/Reality.hpp>
#include <Prism/Protocols/Transport/Reality/Crypto/KeyMaterial.hpp>
#include <Prism/Protocols/Transport/Reality/Crypto/SessionId.hpp>

namespace Prism::Reality
{
    auto Prepare(PrepRequest Request)
        -> std::expected<PreparedConfig, PrepError>
    {
        if (Request.PrivateKey.empty())
        {
            return std::unexpected(PrepError::MissingPrivateKey);
        }
        PreparedConfig Result;
        if (Detail::ParsePrivateKey(Request.PrivateKey, Result.PrivateKey))
        {
            return std::unexpected(PrepError::InvalidPrivateKey);
        }
        if (Request.ShortIds.empty())
        {
            return std::unexpected(PrepError::MissingShortIds);
        }
        Result.ShortIds.reserve(Request.ShortIds.size());
        for (const auto& Text : Request.ShortIds)
        {
            std::array<std::uint8_t, MaxShortIdLen> Value{};
            if (Detail::ParseShortId(Text, Value))
            {
                return std::unexpected(PrepError::InvalidShortId);
            }
            Result.ShortIds.push_back(Value);
        }
        Result.ServerNames.assign(Request.ServerNames.begin(), Request.ServerNames.end());
        return Result;
    }
} // namespace Prism::Reality
