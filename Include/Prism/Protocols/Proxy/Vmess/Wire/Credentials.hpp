/**
 * @file Credentials.hpp
 * @brief VMess 冷 credential trial 的 owning UUID 候选材料。
 */
#pragma once
#include <Prism/Account/Auth/Credential.hpp>
#include <Prism/Account/Usage/Index.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace Prism::Vmess::Credentials
{
    /**
     * @brief 复制一条 UUID 凭据。
     * @param Credential 调用期间借用的凭据视图。
     * @return 类型为 UUID 且长度为 16 字节时返回副本，否则返回空。
     */
    [[nodiscard]] auto CopyUuid(const Prism::Account::CredentialView Credential)
        -> std::optional<std::array<std::uint8_t, 16>>;

    /**
     * @brief 枚举当前凭据范围中的 UUID 材料并复制。
     * @param Credentials 调用期间借用的凭据索引视图。
     * @return 16 字节 UUID 副本；索引为空或枚举失败时返回空列表。
     */
    [[nodiscard]] auto UuidsForScope(const Prism::Account::CredentialIndexView& Credentials)
        -> std::vector<std::array<std::uint8_t, 16>>;

} // namespace Prism::Vmess::Credentials
