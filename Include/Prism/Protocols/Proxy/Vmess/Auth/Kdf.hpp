/**
 * @file Kdf.hpp
 * @brief VMess AEAD 链式密钥派生。
 */

#pragma once

#include <Prism/Protocols/Proxy/Vmess/Auth/Crypto.hpp>
#include <Prism/Protocols/Proxy/Vmess/Types.hpp>

#include <array>
#include <cstdint>
#include <functional>
#include <span>

namespace Prism::Vmess
{

    namespace Detail
    {

        /** @brief 从输入字节计算 32 字节结果的派生阶段。 */
        using KdfFunction = std::function<std::array<std::uint8_t, 32>(std::span<const std::uint8_t>)>;

        /** @brief 按值持有前一阶段的 VMess KDF 路径阶段。 */
        struct KdfStage final
        {
            /** @brief 前一派生阶段。 */
            KdfFunction Previous;
            /** @brief 当前路径生成的内层填充。 */
            std::array<std::uint8_t, 64> Ipad{};
            /** @brief 当前路径生成的外层填充。 */
            std::array<std::uint8_t, 64> Opad{};

            /**
             * @brief 通过内外两层计算当前阶段。
             * @param Message 调用期间借用的输入字节。
             * @return 32 字节阶段结果。
             */
            [[nodiscard]] auto operator()(std::span<const std::uint8_t> Message) const
                -> std::array<std::uint8_t, 32>;
        };

        /**
         * @brief 计算 VMess KDF 的基础阶段。
         * @param Message 调用期间借用的输入字节。
         * @return 32 字节基础阶段结果。
         */
        [[nodiscard]] auto BaseKdf(std::span<const std::uint8_t> Message)
            -> std::array<std::uint8_t, 32>;

        /**
         * @brief 按路径追加一个派生阶段。
         * @param[in,out] Chain 接收新阶段的派生链。
         * @param Path 调用期间借用的路径字节。
         */
        auto AppendKdfStage(KdfFunction& Chain, std::span<const std::uint8_t> Path)
            -> void;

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
        Detail::KdfFunction Chain = Detail::BaseKdf;
        (Detail::AppendKdfStage(Chain, detail::AsBytes(Paths)), ...);
        return Chain(Key);
    }

} // namespace Prism::Vmess
