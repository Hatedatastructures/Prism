/**
 * @file SecretBuf.cpp
 * @brief 账户秘密材料的安全存储实现。
 */
#include <Prism/Account/SecretBuf.hpp>

#include <Prism/Foundation/Utility/Crypto/SecretWipe.hpp>

#include <cstring>
#include <utility>

namespace Prism::Account
{
    SecretBuf::SecretBuf(const std::string_view Value) : Bytes_(Value.size())
    {
        if (!Value.empty())
        {
            std::memcpy(Bytes_.data(), Value.data(), Value.size());
        }
    }

    SecretBuf::SecretBuf(const std::span<const std::byte> Value) : Bytes_(Value.begin(), Value.end())
    {
    }

    SecretBuf::~SecretBuf()
    {
        Clear();
    }

    SecretBuf::SecretBuf(SecretBuf&& Other) noexcept : Bytes_(std::move(Other.Bytes_))
    {
    }

    auto SecretBuf::operator=(SecretBuf&& Other) noexcept
        -> SecretBuf&
    {
        if (this != &Other)
        {
            Clear();
            Bytes_ = std::move(Other.Bytes_);
        }
        return *this;
    }

    auto SecretBuf::Clear() noexcept
        -> void
    {
        const Crypto::SecretWipe Cleanup(
            std::span(reinterpret_cast<std::uint8_t*>(Bytes_.data()), Bytes_.size()));
        Bytes_.clear();
    }
} // namespace Prism::Account
