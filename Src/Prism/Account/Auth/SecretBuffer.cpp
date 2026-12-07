/**
 * @file SecretBuffer.cpp
 * @brief 账户秘密材料的安全存储实现。
 */
#include <Prism/Account/Auth/SecretBuffer.hpp>
#include <Prism/Infra/Crypto/Operation.hpp>

#include <cstring>
#include <utility>

namespace Prism::Account
{
    SecretBuffer::SecretBuffer(const std::string_view Value) : Bytes_(Value.size())
    {
        if (!Value.empty())
        {
            std::memcpy(Bytes_.data(), Value.data(), Value.size());
        }
    }

    SecretBuffer::SecretBuffer(const std::span<const std::byte> Value) : Bytes_(Value.begin(), Value.end())
    {
    }

    SecretBuffer::~SecretBuffer()
    {
        Clear();
    }

    SecretBuffer::SecretBuffer(SecretBuffer&& Other) noexcept : Bytes_(std::move(Other.Bytes_))
    {
    }

    auto SecretBuffer::operator=(SecretBuffer&& Other) noexcept -> SecretBuffer&
    {
        if (this != &Other)
        {
            Clear();
            Bytes_ = std::move(Other.Bytes_);
        }
        return *this;
    }

    auto SecretBuffer::Clear() noexcept
        -> void
    {
        const Crypto::SecretWipe Cleanup(
            std::span(reinterpret_cast<std::uint8_t*>(Bytes_.data()), Bytes_.size()));
        Bytes_.clear();
    }
} // namespace Prism::Account
