/**
 * @file Kdf.hpp
 * @brief VMess AEAD 链式密钥派生。
 */

#pragma once

#include <Prism/Protocols/Proxy/Vmess/Auth/Crypto.hpp>
#include <Prism/Protocols/Proxy/Vmess/Types.hpp>

#include <array>
#include <cstdint>
#include <span>

namespace Prism::Vmess
{

    namespace Detail
    {

        /**
         * @brief 在栈缓冲上执行 VMess 链式 KDF，避免 std::function 与堆分配。
         * @param Key 初始密钥字节视图。
         * @param Paths 按顺序排列的路径切片列表。
         * @return 32 字节派生密钥。
         */
        [[nodiscard]] auto EvalKdf(std::span<const std::uint8_t> Key,
            std::span<const std::span<const std::uint8_t>> Paths)
            -> std::array<std::uint8_t, 32>;

    } // namespace Detail

    /**
     * @brief 执行 VMess AEAD KDF 链式哈希
     * @tparam Path KDF 路径类型
     * @param Key 初始密钥
     * @param Paths KDF 路径列表
     * @return 32 字节派生密钥
     */
    template <typename... Path>
    [[nodiscard]] auto Kdf(std::span<const std::uint8_t> Key, const Path&... Paths)
        -> std::array<std::uint8_t, 32>
    {
        const std::array<std::span<const std::uint8_t>, sizeof...(Path)> PathList{
            detail::AsBytes(Paths)...};
        return Detail::EvalKdf(Key, PathList);
    }

} // namespace Prism::Vmess
