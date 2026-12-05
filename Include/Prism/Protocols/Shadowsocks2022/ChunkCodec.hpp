/**
 * @file ChunkCodec.hpp
 * @brief Shadowsocks 2022 分块 AEAD 编解码状态机
 * @details 维护长度块、载荷块和 Nonce 状态。
 * @note 也支持裸 AEAD 块；地址 wire 和握手状态分别位于 ReqWire.hpp 与 ReqState.hpp。
 * @note 密钥派生位于 KeyDerive.hpp，UDP 响应编解码位于 RespCodec.hpp。
 */

#pragma once

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <vector>

#include <Prism/Foundation/Utility/Crypto/AeadCtx.hpp>
#include <Prism/Protocols/Shadowsocks2022/Types.hpp>

namespace Prism::Shadowsocks2022
{

    namespace detail
    {

        inline constexpr std::size_t AesKeyLen = 16;
        inline constexpr std::size_t AesNonceLen = 12;

        /** @brief 一次同步 AEAD 操作借用的输入。 */
        struct AeadInput final
        {
            /** @brief AES 密钥字节。 */
            std::span<const std::uint8_t> Key;
            /** @brief 本次操作使用的 nonce。 */
            std::span<const std::uint8_t> Nonce;
            /** @brief 待加密或解密的数据。 */
            std::span<const std::uint8_t> Data;
        };

        /**
         * @brief 检查 AES-GCM 输入长度。
         * @param Input 借用的密钥、nonce 和数据。
         * @return 输入长度可用时返回 true，否则返回 false。
         */
        [[nodiscard]] auto ValidAeadInput(const AeadInput& Input) noexcept
            -> bool;

        /**
         * @brief 使用调用方管理的 EVP context 加密。
         * @param Input 同步借用的密钥、nonce 和明文。
         * @param Ctx 可用的 EVP 上下文。
         * @param Output 接收密文及认证标签的缓冲。
         * @return 加密成功返回 true，否则返回 false；失败时输出可能已被写入。
         */
        [[nodiscard]] inline auto AeadEncrypt(const AeadInput Input, EVP_CIPHER_CTX* Ctx,
                                              std::span<std::uint8_t> Output)
            -> bool
        {
            constexpr auto MaxSize = (std::numeric_limits<std::size_t>::max)();
            if (!Ctx || !ValidAeadInput(Input) || Input.Data.size() > MaxSize - AeadTagLen ||
                Output.size() < Input.Data.size() + AeadTagLen)
            {
                return false;
            }
            int Len = 0;
            bool Ok = EVP_EncryptInit_ex(Ctx, EVP_aes_128_gcm(), nullptr, Input.Key.data(),
                                         Input.Nonce.data()) == 1;
            if (Ok)
            {
                Ok = EVP_EncryptUpdate(Ctx, Output.data(), &Len, Input.Data.data(),
                                       static_cast<int>(Input.Data.size())) == 1;
            }
            int OutLen = 0;
            if (Ok)
            {
                OutLen = Len;
            }
            if (Ok)
            {
                Ok = EVP_EncryptFinal_ex(Ctx, Output.data() + OutLen, &Len) == 1;
                OutLen += Len;
            }
            if (Ok)
            {
                Ok = EVP_CIPHER_CTX_ctrl(Ctx, EVP_CTRL_GCM_GET_TAG, static_cast<int>(AeadTagLen),
                                         Output.data() + OutLen) == 1;
            }
            return Ok && OutLen == static_cast<int>(Input.Data.size());
        }

        /**
         * @brief Nonce 小端 +1
         * @param Nonce Nonce（原地递增）
         */
        auto IncNonce(std::span<std::uint8_t> Nonce)
            -> void;

        /**
         * @brief AEAD 加密并写入新缓冲
         * @tparam Alloc 输出缓冲的分配器类型。
         * @param Input 密钥、nonce 和明文；三者只借用至同步返回。
         * @param Out 接收密文和认证标签；失败时清空。
         * @return 输出字节数，失败返回 0。
         */
        template <typename Alloc>
        [[nodiscard]] inline auto AeadSeal(const AeadInput Input, std::vector<std::uint8_t, Alloc>& Out)
            -> std::size_t
        {
            Out.clear();
            if (!ValidAeadInput(Input) ||
                Input.Data.size() > (std::numeric_limits<std::size_t>::max)() - AeadTagLen)
            {
                return 0;
            }
            Out.resize(Input.Data.size() + AeadTagLen);
            auto Ctx = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>(EVP_CIPHER_CTX_new(),
                                                                                       EVP_CIPHER_CTX_free);
            if (!Ctx)
            {
                Out.clear();
                return 0;
            }
            if (!AeadEncrypt(Input, Ctx.get(), std::span<std::uint8_t>(Out)))
            {
                Out.clear();
                return 0;
            }
            return Out.size();
        }

        /**
         * @brief AEAD 加密并返回独立缓冲。
         * @param Input 同步借用的密钥、nonce 和明文。
         * @return 密文和认证标签；加密失败时返回空缓冲。
         */
        [[nodiscard]] auto AeadSeal(const AeadInput Input)
            -> std::vector<std::uint8_t>;

        /**
         * @brief AEAD 解密并返回独立缓冲
         * @param Input 密钥、Nonce 和含 tag 的密文；输入只借用至同步返回
         * @return 明文；认证失败和合法空明文均返回空缓冲。
         */
        [[nodiscard]] auto AeadOpen(const AeadInput Input)
            -> std::vector<std::uint8_t>;

        /**
         * @brief AEAD 解密到调用方复用缓冲。
         * @param Input 同步借用的密钥、nonce 和含认证标签的密文。
         * @param Out 与明文等长的输出缓冲；失败时内容可能已被写入。
         * @return 认证解密成功返回 true，否则返回 false。
         */
        [[nodiscard]] inline auto AeadOpen(const AeadInput Input, std::span<std::uint8_t> Out)
            -> bool
        {
            if (Input.Data.size() < AeadTagLen ||
                !ValidAeadInput(AeadInput{
                    Input.Key, Input.Nonce,
                    std::span<const std::uint8_t>(Input.Data).subspan(0, Input.Data.size() - AeadTagLen)}))
            {
                return false;
            }
            const auto CipherLen = Input.Data.size() - AeadTagLen;
            if (Out.size() != CipherLen)
            {
                return false;
            }
            auto Ctx = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>(EVP_CIPHER_CTX_new(),
                                                                                       EVP_CIPHER_CTX_free);
            if (!Ctx)
            {
                return false;
            }
            int Len = 0;
            bool Ok = EVP_DecryptInit_ex(Ctx.get(), EVP_aes_128_gcm(), nullptr, Input.Key.data(),
                                         Input.Nonce.data()) == 1;
            if (Ok && CipherLen > 0)
            {
                Ok = EVP_DecryptUpdate(Ctx.get(), Out.data(), &Len, Input.Data.data(),
                                       static_cast<int>(CipherLen)) == 1;
            }
            int OutLen = 0;
            if (CipherLen > 0)
            {
                OutLen = Len;
            }
            if (Ok)
            {
                Ok = EVP_CIPHER_CTX_ctrl(Ctx.get(), EVP_CTRL_GCM_SET_TAG, static_cast<int>(AeadTagLen),
                                         const_cast<std::uint8_t*>(Input.Data.data()) + CipherLen) == 1;
            }
            if (Ok)
            {
                std::uint8_t EmptyOutput = 0;
                auto* FinalOutput = &EmptyOutput;
                if (!Out.empty())
                {
                    FinalOutput = Out.data() + OutLen;
                }
                Ok = EVP_DecryptFinal_ex(Ctx.get(), FinalOutput, &Len) == 1;
                OutLen += Len;
            }
            if (!Ok || OutLen != static_cast<int>(CipherLen))
            {
                return false;
            }
            return true;
        }

        /**
         * @brief AEAD 解密到向量。
         * @tparam Alloc 输出缓冲的分配器类型。
         * @param Input 同步借用的密钥、nonce 和含认证标签的密文。
         * @param Out 接收明文；失败时清空。
         * @return 认证解密成功返回 true，否则返回 false。
         */
        template <typename Alloc>
        [[nodiscard]] inline auto AeadOpen(const AeadInput Input, std::vector<std::uint8_t, Alloc>& Out)
            -> bool
        {
            Out.clear();
            if (Input.Data.size() < AeadTagLen)
            {
                return false;
            }
            const auto CipherLen = Input.Data.size() - AeadTagLen;
            if (!ValidAeadInput(AeadInput{Input.Key, Input.Nonce,
                                          std::span<const std::uint8_t>(Input.Data).first(CipherLen)}))
            {
                return false;
            }
            Out.resize(CipherLen);
            if (!AeadOpen(Input, std::span<std::uint8_t>(Out)))
            {
                Out.clear();
                return false;
            }
            return true;
        }

    } // namespace detail

    /**
     * @brief SS2022 AEAD 分块编解码器（状态机）
     */
    class ChunkCodec
    {
    public:
        /**
         * @brief 创建分块编解码状态。
         * @param Key 复制到编解码器中的会话密钥。
         * @param StartNonce 从零开始递增 nonce 的次数。
         */
        explicit ChunkCodec(std::span<const std::uint8_t> Key, std::size_t StartNonce = 0);

        /**
         * @brief 加密长度和载荷块到复用缓冲。
         * @tparam Alloc 输出缓冲的分配器类型。
         * @param Plain 同步借用的明文。
         * @param Out 接收完整密文记录；失败时清空。
         * @return 写入字节数；输入过长或加密失败时返回 0。
         * @note 成功时 nonce 推进两次，失败时不推进。
         */
        template <typename Alloc>
        [[nodiscard]] auto Seal(std::span<const std::uint8_t> Plain, std::vector<std::uint8_t, Alloc>& Out)
            -> std::size_t
        {
            Out.clear();
            if (Plain.size() > MaxChunkSize)
            {
                return 0;
            }
            auto* Cipher = Context();
            if (!Cipher)
            {
                return 0;
            }
            auto PayloadNonce = Nonce_;
            detail::IncNonce(PayloadNonce);
            const std::array<std::uint8_t, 2> LenPlain{static_cast<std::uint8_t>((Plain.size() >> 8) & 0xFF),
                                                       static_cast<std::uint8_t>(Plain.size() & 0xFF)};
            Out.resize(LenBlockSize + Plain.size() + AeadTagLen);
            auto Wire = std::span<std::uint8_t>(Out);
            if (Cipher->Seal(Prism::Crypto::SealInput{Wire.first(LenBlockSize), LenPlain, Nonce_, {}}) !=
                    Prism::Fault::Code::Success ||
                Cipher->Seal(Prism::Crypto::SealInput{Wire.subspan(LenBlockSize), Plain, PayloadNonce, {}}) !=
                    Prism::Fault::Code::Success)
            {
                Out.clear();
                return 0;
            }
            detail::IncNonce(Nonce_);
            detail::IncNonce(Nonce_);
            return Out.size();
        }

        /**
         * @brief 加密单块并返回独立缓冲。
         * @param Plain 同步借用的明文。
         * @return 完整密文记录；输入过长或加密失败时返回空缓冲。
         */
        [[nodiscard]] auto Seal(std::span<const std::uint8_t> Plain)
            -> std::vector<std::uint8_t>;

        /**
         * @brief 认证并解密长度块。
         * @param Head 包含长度块的输入；多余字节不参与解密。
         * @return 载荷字节数；输入不足、长度超限或认证失败时返回空值。
         * @note 成功时 nonce 推进一次，失败时不推进。
         */
        [[nodiscard]] auto OpenLen(std::span<const std::uint8_t> Head)
            -> std::optional<std::size_t>;

        /**
         * @brief 认证载荷并直接写入等长缓冲。
         * @param Data 含认证标签的密文。
         * @param Out 与明文等长的输出缓冲；认证失败时清零，尺寸无效时不写入。
         * @return 成功返回 true 并推进 nonce；失败返回 false 且不推进。
         */
        [[nodiscard]] auto OpenPayloadTo(std::span<const std::uint8_t> Data, std::span<std::uint8_t> Out)
            -> bool
        {
            if (Data.size() < AeadTagLen || Data.size() - AeadTagLen != Out.size())
                return false;
            if (!OpenBlock(Data, Out))
            {
                std::fill(Out.begin(), Out.end(), std::uint8_t{});
                return false;
            }
            detail::IncNonce(Nonce_);
            return true;
        }

        /**
         * @brief 解密载荷块到复用缓冲。
         * @tparam Alloc 输出缓冲的分配器类型。
         * @param Data 含认证标签的密文。
         * @param Out 接收明文；失败时清空。
         * @return 明文字节数；失败和合法空明文均返回 0。
         */
        template <typename Alloc>
        [[nodiscard]] auto OpenPayload(std::span<const std::uint8_t> Data,
                                       std::vector<std::uint8_t, Alloc>& Out)
            -> std::size_t
        {
            Out.clear();
            if (Data.size() < AeadTagLen ||
                !detail::ValidAeadInput(
                    detail::AeadInput{Key_, Nonce_, Data.first(Data.size() - AeadTagLen)}))
            {
                return 0;
            }
            Out.resize(Data.size() - AeadTagLen);
            if (!OpenPayloadTo(Data, std::span<std::uint8_t>(Out)))
            {
                Out.clear();
                return 0;
            }
            return Out.size();
        }

        /**
         * @brief 解密载荷块并返回独立缓冲。
         * @param Data 含认证标签的密文。
         * @return 明文；失败和合法空明文均返回空缓冲。
         */
        [[nodiscard]] auto OpenPayload(std::span<const std::uint8_t> Data)
            -> std::vector<std::uint8_t>;

        /**
         * @brief 解密单个完整分块
         * @param Data 完整块
         * @param Consumed 输出消耗字节数；失败时为零，成功的空载荷仍消耗完整记录。
         * @return 明文；空载荷和失败均返回空，以 Consumed 区分。
         */
        [[nodiscard]] auto Open(std::span<const std::uint8_t> Data, std::size_t& Consumed)
            -> std::vector<std::uint8_t>;

        /**
         * @brief 加密握手使用的裸块。
         * @param Plain 同步借用的明文。
         * @return 含认证标签的密文；失败时返回空缓冲。
         * @note 成功时 nonce 推进一次。
         */
        [[nodiscard]] auto SealRaw(std::span<const std::uint8_t> Plain)
            -> std::vector<std::uint8_t>;

        /**
         * @brief 解密裸块并返回独立缓冲。
         * @param Data 含认证标签的密文。
         * @return 明文；失败和合法空明文均返回空缓冲。
         * @note 仅返回非空明文时推进 nonce；空明文请使用输出参数重载。
         */
        [[nodiscard]] auto OpenRaw(std::span<const std::uint8_t> Data)
            -> std::vector<std::uint8_t>;

        /**
         * @brief 解密裸块到复用缓冲。
         * @tparam Alloc 输出缓冲的分配器类型。
         * @param Data 含认证标签的密文。
         * @param Out 接收明文；失败时清空。
         * @return 认证成功返回 true 并推进 nonce；失败返回 false 且不推进。
         */
        template <typename Alloc>
        [[nodiscard]] auto OpenRaw(std::span<const std::uint8_t> Data, std::vector<std::uint8_t, Alloc>& Out)
            -> bool
        {
            if (!detail::AeadOpen(detail::AeadInput{Key_, Nonce_, Data}, Out))
            {
                return false;
            }
            detail::IncNonce(Nonce_);
            return true;
        }

    private:
        /**
         * @brief 首次记录操作时创建密钥上下文，后续块复用。
         * @return 借用本对象持有的上下文，有效期不超过本对象；移动对象后不可依赖。
         *         密钥长度不符或分配失败时为空。
         */
        [[nodiscard]] auto Context()
            -> Prism::Crypto::AeadCtx*;

        /**
         * @brief 使用当前 nonce 认证解密，成功或失败均不推进 nonce。
         * @param Data 密文和认证标签，调用期间借用。
         * @param[out] Out 明文缓冲；长度须等于密文长度，失败时内容不保证。
         * @return 校验和解密成功返回 true，参数、上下文或认证失败返回 false。
         */
        [[nodiscard]] auto OpenBlock(std::span<const std::uint8_t> Data, std::span<std::uint8_t> Out)
            -> bool;

        /** @brief 编解码器拥有的会话密钥。 */
        std::vector<std::uint8_t> Key_;
        /** @brief 下一次 AEAD 操作使用的 nonce。 */
        std::array<std::uint8_t, 12> Nonce_{};
        /** @brief 延迟创建并复用的密钥上下文。 */
        std::optional<Prism::Crypto::AeadCtx> Context_{};
    };

} // namespace Prism::Shadowsocks2022
