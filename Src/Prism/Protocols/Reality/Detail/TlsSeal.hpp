/**
 * @file TlsSeal.hpp
 * @brief Reality TLS record 的分段 AES-GCM 密封。
 */
#pragma once

#include <Prism/Protocols/Reality/Detail/Tls13.hpp>

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>

namespace Prism::Reality::Detail
{
    /**
     * @brief 分别密封载荷和内容类型，写出完整 record。
     * @param Input 借用的密钥、序列号和明文输入，调用期间须保持有效。
     * @param[out] Record 接收密文 record 的缓冲，失败时可能已部分写入。
     * @return 成功时返回 record 字节数，缓冲或加密失败时返回零。
     */
    [[nodiscard]] inline auto SealRecordParts(Tls13RecordSealInput Input, std::span<std::uint8_t> Record)
        -> std::size_t
    {
        const auto Key = Input.Key;
        const auto Iv = Input.Iv;
        const auto Sequence = Input.Sequence;
        const auto ContentType = Input.ContentType;
        const auto Data = Input.Data;
        const auto PlaintextLength = Data.size() + 1U;
        const auto CiphertextLength = PlaintextLength + 16U;
        const auto RecordLength = 5U + CiphertextLength;
        if (Record.size() < RecordLength || Key.size() != 16U)
        {
            return 0U;
        }
        const auto Nonce = TlsDetail::Tls13Nonce(Iv, Sequence);
        std::array<std::uint8_t, 5> Header{0x17, 0x03, 0x03, 0, 0};
        Header[3] = static_cast<std::uint8_t>(CiphertextLength >> 8);
        Header[4] = static_cast<std::uint8_t>(CiphertextLength);
        // 每线程复用上下文，并在线程退出时释放。
        thread_local std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>
            CachedPartsContext(nullptr, &EVP_CIPHER_CTX_free);
        if (!CachedPartsContext)
        {
            CachedPartsContext.reset(EVP_CIPHER_CTX_new());
            if (!CachedPartsContext)
            {
                return 0U;
            }
        }
        auto* Context = CachedPartsContext.get();
        int Length = 0;
        int Written = 0;
        bool Ok = EVP_EncryptInit_ex(Context, EVP_aes_128_gcm(), nullptr, nullptr, nullptr) == 1;
        if (Ok)
        {
            Ok = EVP_CIPHER_CTX_ctrl(Context, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1;
        }
        if (Ok)
        {
            Ok = EVP_EncryptInit_ex(Context, nullptr, nullptr, Key.data(), Nonce.data()) == 1;
        }
        if (Ok)
        {
            Ok = EVP_EncryptUpdate(Context, nullptr, &Length, Header.data(),
                                   static_cast<int>(Header.size())) == 1;
        }
        auto* Out = Record.data() + 5U;
        if (Ok && !Data.empty())
        {
            Ok = EVP_EncryptUpdate(Context, Out, &Written, Data.data(), static_cast<int>(Data.size())) == 1;
        }
        if (Ok)
        {
            int TypeWritten = 0;
            Ok = EVP_EncryptUpdate(Context, Out + Written, &TypeWritten, &ContentType, 1) == 1;
            Written += TypeWritten;
        }
        if (Ok)
        {
            Ok = EVP_EncryptFinal_ex(Context, Out + Written, &Length) == 1;
            Written += Length;
        }
        if (Ok && Written == static_cast<int>(PlaintextLength))
        {
            Ok = EVP_CIPHER_CTX_ctrl(Context, EVP_CTRL_GCM_GET_TAG, 16, Out + PlaintextLength) == 1;
        }
        if (!Ok)
        {
            return 0U;
        }
        std::copy(Header.begin(), Header.end(), Record.begin());
        return RecordLength;
    }

} // namespace Prism::Reality::Detail
