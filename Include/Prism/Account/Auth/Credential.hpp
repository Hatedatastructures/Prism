/**
 * @file Credential.hpp
 * @brief 账户凭据视图与秘密材料的所有权。
 */
#pragma once

#include <Prism/Account/Auth/SecretBuffer.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace Prism::Account
{

    /** @brief 账户凭据材料的类型。 */
    enum class CredentialKind : std::uint8_t
    {
        /** @brief 未指定的无效类型。 */
        Unknown = 0,
        /** @brief 密码字节。 */
        Password,
        /** @brief 16 字节 UUID。 */
        Uuid,
        /** @brief 预共享密钥字节。 */
        Psk,
        /** @brief 令牌字节。 */
        Token,
        /** @brief 扩展凭据字节。 */
        Extension,
    };

    /** @brief UUID 凭据的 16 字节存储。 */
    using UuidBytes = std::array<std::byte, 16>;

    /** @brief 借用凭据材料的只读视图；调用方负责维持底层字节的有效期。 */
    class CredentialView final
    {
    public:
        /** @brief 构造类型未知且不含字节的无效视图。 */
        CredentialView() = default;

        /**
         * @brief 构造凭据视图，不校验材料。
         * @param Kind 凭据类型。
         * @param Bytes 借用的字节，使用视图期间须保持有效。
         */
        CredentialView(CredentialKind Kind, std::span<const std::byte> Bytes) noexcept
            : Kind_(Kind), Bytes_(Bytes)
        {
        }

        /**
         * @brief 借用密码文本。
         * @param Value 密码文本，使用视图期间须保持有效。
         * @return 密码凭据视图；空文本对应无效凭据。
         */
        [[nodiscard]] static auto Password(std::string_view Value) noexcept
            -> CredentialView
        {
            return FromText(CredentialKind::Password, Value);
        }

        /**
         * @brief 借用 UUID 字节。
         * @param Value UUID 字节，使用视图期间须保持有效。
         * @return UUID 凭据视图。
         */
        [[nodiscard]] static auto Uuid(const UuidBytes& Value) noexcept
            -> CredentialView
        {
            return {CredentialKind::Uuid, std::span<const std::byte>(Value)};
        }

        /**
         * @brief 借用预共享密钥文本。
         * @param Value 密钥文本，使用视图期间须保持有效。
         * @return 预共享密钥视图；空文本对应无效凭据。
         */
        [[nodiscard]] static auto Psk(std::string_view Value) noexcept
            -> CredentialView
        {
            return FromText(CredentialKind::Psk, Value);
        }

        /**
         * @brief 借用令牌文本。
         * @param Value 令牌文本，使用视图期间须保持有效。
         * @return 令牌凭据视图；空文本对应无效凭据。
         */
        [[nodiscard]] static auto Token(std::string_view Value) noexcept
            -> CredentialView
        {
            return FromText(CredentialKind::Token, Value);
        }

        /**
         * @brief 借用扩展凭据文本。
         * @param Value 凭据文本，使用视图期间须保持有效。
         * @return 扩展凭据视图；空文本对应无效凭据。
         */
        [[nodiscard]] static auto Extension(std::string_view Value) noexcept
            -> CredentialView
        {
            return FromText(CredentialKind::Extension, Value);
        }

        /**
         * @brief 查询凭据类型。
         * @return 构造时指定的类型。
         */
        [[nodiscard]] auto Kind() const noexcept
            -> CredentialKind
        {
            return Kind_;
        }

        /**
         * @brief 借用凭据字节。
         * @return 字节视图，有效期由底层存储决定。
         */
        [[nodiscard]] auto Bytes() const noexcept
            -> std::span<const std::byte>
        {
            return Bytes_;
        }

        /**
         * @brief 查询凭据长度。
         * @return 凭据的字节数。
         */
        [[nodiscard]] auto Size() const noexcept
            -> std::size_t
        {
            return Bytes_.size();
        }

        /**
         * @brief 检查类型与字节长度。
         * @return UUID 恰为 16 字节或其他已知类型非空时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsValid() const noexcept
            -> bool;

        /**
         * @brief 获取脱敏描述。
         * @return 固定的脱敏文本，不含凭据材料。
         */
        [[nodiscard]] auto Redacted() const noexcept
            -> std::string_view
        {
            return "[redacted]";
        }

    private:
        /**
         * @brief 把文本借用为指定类型的凭据视图。
         * @param Kind 凭据类型。
         * @param Value 借用的文本，使用视图期间须保持有效。
         * @return 对应的凭据视图。
         */
        [[nodiscard]] static auto FromText(CredentialKind Kind, std::string_view Value) noexcept
            -> CredentialView
        {
            const auto* Data = reinterpret_cast<const std::byte*>(Value.data());
            return {Kind, std::span<const std::byte>(Data, Value.size())};
        }

        /** @brief 借用材料的凭据类型。 */
        CredentialKind Kind_{CredentialKind::Unknown};
        /** @brief 调用方持有的凭据字节。 */
        std::span<const std::byte> Bytes_{};
    };

    /** @brief 独占持有账户凭据及其类型。 */
    class Credential final
    {
    public:
        /**
         * @brief 接管并校验凭据材料。
         * @param Kind 凭据类型。
         * @param Bytes 按值接收的秘密字节。
         * @throw std::invalid_argument 类型或材料长度无效。
         */
        Credential(CredentialKind Kind, SecretBuffer Bytes);

        /**
         * @brief 复制密码文本并构造凭据。
         * @param Value 非空密码文本。
         * @return 持有密码副本的凭据。
         * @throw std::invalid_argument 文本为空。
         */
        [[nodiscard]] static auto Password(std::string_view Value)
            -> Credential
        {
            return Credential(CredentialKind::Password, SecretBuffer(Value));
        }

        /**
         * @brief 复制 UUID 字节并构造凭据。
         * @param Value UUID 字节。
         * @return 持有 UUID 副本的凭据。
         */
        [[nodiscard]] static auto Uuid(const UuidBytes& Value)
            -> Credential
        {
            return Credential(CredentialKind::Uuid, SecretBuffer(std::span<const std::byte>(Value)));
        }

        /**
         * @brief 复制预共享密钥文本并构造凭据。
         * @param Value 非空密钥文本。
         * @return 持有密钥副本的凭据。
         * @throw std::invalid_argument 文本为空。
         */
        [[nodiscard]] static auto Psk(std::string_view Value)
            -> Credential
        {
            return Credential(CredentialKind::Psk, SecretBuffer(Value));
        }

        /**
         * @brief 复制令牌文本并构造凭据。
         * @param Value 非空令牌文本。
         * @return 持有令牌副本的凭据。
         * @throw std::invalid_argument 文本为空。
         */
        [[nodiscard]] static auto Token(std::string_view Value)
            -> Credential
        {
            return Credential(CredentialKind::Token, SecretBuffer(Value));
        }

        /**
         * @brief 复制扩展凭据文本并构造凭据。
         * @param Value 非空凭据文本。
         * @return 持有材料副本的凭据。
         * @throw std::invalid_argument 文本为空。
         */
        [[nodiscard]] static auto Extension(std::string_view Value)
            -> Credential
        {
            return Credential(CredentialKind::Extension, SecretBuffer(Value));
        }

        /**
         * @brief 禁止复制凭据。
         * @param 1 被禁止复制的凭据。
         */
        Credential(const Credential&) = delete;

        /**
         * @brief 禁止通过复制替换凭据。
         * @param 1 被禁止复制的凭据。
         * @return 此操作已禁用。
         */
        auto operator=(const Credential&) -> Credential& = delete;

        /**
         * @brief 移交凭据类型与材料。
         * @param 1 被移交的凭据。
         */
        Credential(Credential&&) noexcept = default;

        /**
         * @brief 移交凭据类型与材料，替换当前内容。
         * @param 1 被移交的凭据。
         * @return 当前凭据的引用。
         */
        auto operator=(Credential&&) noexcept -> Credential& = default;

        /**
         * @brief 查询凭据类型。
         * @return 保存的凭据类型。
         */
        [[nodiscard]] auto Kind() const noexcept
            -> CredentialKind
        {
            return Kind_;
        }

        /**
         * @brief 借用凭据类型与材料。
         * @return 凭据视图；在材料被移动、替换或销毁前有效。
         */
        [[nodiscard]] auto View() const noexcept
            -> CredentialView
        {
            return {Kind_, Bytes_.View()};
        }

        /**
         * @brief 检查当前凭据的类型与长度。
         * @return 满足对应类型的长度要求时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsValid() const noexcept
            -> bool
        {
            return View().IsValid();
        }

        /**
         * @brief 比较候选凭据与当前凭据。
         * @param Candidate 借用的候选凭据。
         * @return 两者均有效且类型、长度和内容相同时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Matches(CredentialView Candidate) const noexcept
            -> bool
        {
            return ConstantTimeEqual(View(), Candidate);
        }

        /**
         * @brief 获取脱敏描述。
         * @return 固定的脱敏文本，不含凭据材料。
         */
        [[nodiscard]] auto Redacted() const noexcept
            -> std::string_view
        {
            return Bytes_.Redacted();
        }

        /**
         * @brief 比较两个凭据视图。
         * @param Left 借用的左侧凭据。
         * @param Right 借用的右侧凭据。
         * @return 两者均有效且类型、长度和内容相同时返回 true，否则返回 false。
         * @details 循环次数取决于较长的长度。
         */
        [[nodiscard]] static auto ConstantTimeEqual(CredentialView Left, CredentialView Right) noexcept
            -> bool;

    private:
        /** @brief 持有材料的凭据类型。 */
        CredentialKind Kind_;
        /** @brief 独占持有的秘密材料。 */
        SecretBuffer Bytes_;
    };

} // namespace Prism::Account
