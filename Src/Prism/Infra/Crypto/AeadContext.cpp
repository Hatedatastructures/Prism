/**
 * @file AeadContext.cpp
 * @brief AEAD 加密解密实现。
 */
#include <Prism/Infra/Crypto/AeadContext.hpp>

#include <openssl/aead.h>
#include <openssl/evp.h>
#include <openssl/mem.h>

#include <cstring>
#include <new>
#include <utility>

namespace Prism::Crypto
{
    auto AeadContext::ResetCtx() noexcept
        -> void
    {
        if (Initialized_)
        {
            EVP_AEAD_CTX_cleanup(CtxPtr());
            OPENSSL_cleanse(Storage_.data(), sizeof(EVP_AEAD_CTX));
            Initialized_ = false;
        }
    }

    auto AeadContext::CtxPtr() noexcept
        -> evp_aead_ctx_st*
    {
        return std::launder(reinterpret_cast<EVP_AEAD_CTX*>(Storage_.data()));
    }

    auto AeadContext::CtxPtr() const noexcept
        -> const evp_aead_ctx_st*
    {
        return std::launder(reinterpret_cast<const EVP_AEAD_CTX*>(Storage_.data()));
    }

    AeadContext::AeadContext(const AeadCipher Cipher, const std::span<const std::uint8_t> Key)
        : KeyLength_(Key.size())
    {
        static_assert(sizeof(EVP_AEAD_CTX) <= sizeof(Storage_));
        static_assert(alignof(EVP_AEAD_CTX) <= alignof(std::max_align_t));
        const EVP_AEAD* Aead = nullptr;
        switch (Cipher)
        {
        case AeadCipher::Aes128Gcm:
            Aead = EVP_aead_aes_128_gcm();
            NonceLen_ = 12;
            break;
        case AeadCipher::Aes256Gcm:
            Aead = EVP_aead_aes_256_gcm();
            NonceLen_ = 12;
            break;
        case AeadCipher::Chacha20Poly1305:
            Aead = EVP_aead_chacha20_poly1305();
            NonceLen_ = 12;
            break;
        case AeadCipher::Xchacha20Poly1305:
            Aead = EVP_aead_xchacha20_poly1305();
            NonceLen_ = 24;
            break;
        default:
            return;
        }

        if (!Aead)
        {
            return;
        }

        auto* RawCtx = ::new (static_cast<void*>(Storage_.data())) EVP_AEAD_CTX;
        EVP_AEAD_CTX_zero(RawCtx);
        if (!EVP_AEAD_CTX_init(RawCtx, Aead, Key.data(), Key.size(), EVP_AEAD_DEFAULT_TAG_LENGTH, nullptr))
        {
            EVP_AEAD_CTX_cleanup(RawCtx);
            OPENSSL_cleanse(Storage_.data(), sizeof(EVP_AEAD_CTX));
            return;
        }
        Initialized_ = true;
    }

    AeadContext::~AeadContext() noexcept
    {
        ResetCtx();
    }

    AeadContext::AeadContext(AeadContext&& Other) noexcept
        : Nonce_(Other.Nonce_), KeyLength_(Other.KeyLength_), NonceLen_(Other.NonceLen_)
    {
        if (Other.Initialized_)
        {
            auto* Dst = ::new (static_cast<void*>(Storage_.data())) EVP_AEAD_CTX;
            std::memcpy(Dst, Other.CtxPtr(), sizeof(EVP_AEAD_CTX));
            Initialized_ = true;
            OPENSSL_cleanse(Other.Storage_.data(), sizeof(EVP_AEAD_CTX));
            Other.Initialized_ = false;
        }
        Other.Nonce_.fill(0);
    }

    auto AeadContext::operator=(AeadContext&& Other) noexcept -> AeadContext&
    {
        if (this != &Other)
        {
            ResetCtx();
            if (Other.Initialized_)
            {
                auto* Dst = ::new (static_cast<void*>(Storage_.data())) EVP_AEAD_CTX;
                std::memcpy(Dst, Other.CtxPtr(), sizeof(EVP_AEAD_CTX));
                Initialized_ = true;
                OPENSSL_cleanse(Other.Storage_.data(), sizeof(EVP_AEAD_CTX));
                Other.Initialized_ = false;
            }
            Nonce_ = Other.Nonce_;
            KeyLength_ = Other.KeyLength_;
            NonceLen_ = Other.NonceLen_;
            Other.Nonce_.fill(0);
        }
        return *this;
    }

    auto AeadContext::ClearOutput(const std::span<std::uint8_t> Out) noexcept
        -> void
    {
        if (!Out.empty())
        {
            OPENSSL_cleanse(Out.data(), Out.size());
        }
    }

    auto AeadContext::Seal(std::span<std::uint8_t> Out, const std::span<const std::uint8_t> Plaintext,
        const std::span<const std::uint8_t> AdditionalData)
        -> Fault::Code
    {
        constexpr auto MaxSize = std::numeric_limits<std::size_t>::max();
        if (!Initialized_ || IsNonceExhausted() || Plaintext.size() > MaxSize - TagLength())
        {
            return Fault::Code::CryptoError;
        }

        const auto RequiredSize = SealSize(Plaintext.size());
        if (Out.size() < RequiredSize)
        {
            return Fault::Code::CryptoError;
        }

        std::size_t OutLen = 0;
        const auto Result = EVP_AEAD_CTX_seal(CtxPtr(), Out.data(), &OutLen, Out.size(), Nonce_.data(),
            NonceLen_, Plaintext.data(), Plaintext.size(), AdditionalData.data(), AdditionalData.size());

        if (!Result)
        {
            return Fault::Code::CryptoError;
        }

        if (OutLen != RequiredSize)
        {
            ClearOutput(Out);
            return Fault::Code::CryptoError;
        }

        IncrementNonce();
        return Fault::Code::Success;
    }

    auto AeadContext::Open(std::span<std::uint8_t> Out, const std::span<const std::uint8_t> Ciphertext,
        const std::span<const std::uint8_t> AdditionalData)
        -> Fault::Code
    {
        if (!Initialized_ || IsNonceExhausted() || Ciphertext.size() < TagLength())
        {
            return Fault::Code::CryptoError;
        }

        const auto RequiredSize = OpenSize(Ciphertext.size());
        if (Out.size() < RequiredSize)
        {
            return Fault::Code::CryptoError;
        }

        std::uint8_t EmptyOutput = 0;
        auto* OutputData = Out.data();
        if (Out.empty())
        {
            OutputData = &EmptyOutput;
        }
        std::size_t OutLen = 0;
        const auto Result = EVP_AEAD_CTX_open(CtxPtr(), OutputData, &OutLen, Out.size(), Nonce_.data(),
            NonceLen_, Ciphertext.data(), Ciphertext.size(), AdditionalData.data(), AdditionalData.size());

        if (!Result)
        {
            return Fault::Code::CryptoError;
        }

        if (OutLen != RequiredSize)
        {
            ClearOutput(Out);
            return Fault::Code::CryptoError;
        }

        IncrementNonce();
        return Fault::Code::Success;
    }

    auto AeadContext::Seal(const SealInput Input)
        -> Fault::Code
    {
        constexpr auto MaxSize = std::numeric_limits<std::size_t>::max();
        if (!Initialized_ || Input.Nonce.size() != NonceLen_ || Input.Plaintext.size() > MaxSize - TagLength())
        {
            return Fault::Code::CryptoError;
        }

        const auto RequiredSize = SealSize(Input.Plaintext.size());
        if (Input.Out.size() < RequiredSize)
        {
            return Fault::Code::CryptoError;
        }

        std::size_t OutLen = 0;
        const auto Result = EVP_AEAD_CTX_seal(CtxPtr(), Input.Out.data(), &OutLen, Input.Out.size(),
            Input.Nonce.data(), Input.Nonce.size(), Input.Plaintext.data(), Input.Plaintext.size(),
            Input.AdditionalData.data(), Input.AdditionalData.size());

        if (!Result)
        {
            return Fault::Code::CryptoError;
        }

        if (OutLen != RequiredSize)
        {
            ClearOutput(Input.Out);
            return Fault::Code::CryptoError;
        }

        return Fault::Code::Success;
    }

    auto AeadContext::Open(const OpenInput Input)
        -> Fault::Code
    {
        if (!Initialized_ || Input.Nonce.size() != NonceLen_ || Input.Ciphertext.size() < TagLength())
        {
            return Fault::Code::CryptoError;
        }

        const auto RequiredSize = OpenSize(Input.Ciphertext.size());
        if (Input.Out.size() < RequiredSize)
        {
            return Fault::Code::CryptoError;
        }

        std::uint8_t EmptyOutput = 0;
        auto* OutputData = Input.Out.data();
        if (Input.Out.empty())
        {
            OutputData = &EmptyOutput;
        }
        std::size_t OutLen = 0;
        const auto Result = EVP_AEAD_CTX_open(CtxPtr(), OutputData, &OutLen, Input.Out.size(),
            Input.Nonce.data(), Input.Nonce.size(), Input.Ciphertext.data(), Input.Ciphertext.size(),
            Input.AdditionalData.data(), Input.AdditionalData.size());

        if (!Result)
        {
            return Fault::Code::CryptoError;
        }

        if (OutLen != RequiredSize)
        {
            ClearOutput(Input.Out);
            return Fault::Code::CryptoError;
        }

        return Fault::Code::Success;
    }

    auto AeadContext::IncrementNonce() noexcept
        -> void
    {
        for (std::size_t I = 0; I < NonceLen_; ++I)
        {
            Nonce_[I]++;
            if (Nonce_[I] != 0)
            {
                return;
            }
        }
    }

    auto AeadContext::IsNonceExhausted() const noexcept
        -> bool
    {
        for (std::size_t I = 0; I < NonceLen_; ++I)
        {
            if (Nonce_[I] != 0xFF)
            {
                return false;
            }
        }
        return true;
    }
} // namespace Prism::Crypto
