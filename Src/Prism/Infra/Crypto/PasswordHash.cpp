/**
 * @file PasswordHash.cpp
 * @brief BoringSSL scrypt 管理员密码哈希与校验实现。
 */

#include <Prism/Infra/Crypto/PasswordHash.hpp>
#include <Prism/Infra/Crypto/Random.hpp>
#include <Prism/Infra/Text/Ascii.hpp>
#include <Prism/Infra/Text/Hex.hpp>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/mem.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <system_error>

namespace Prism::Crypto
{

    namespace
    {

        /** @brief 常见示例或弱管理员口令拒绝表。 */
        constexpr std::array<std::string_view, 10> BlockedPasswords{
            "password",
            "password1234",
            "administrator",
            "admin12345678",
            "change-me",
            "changeme",
            "changeme1234",
            "local-token",
            "123456789012",
            "qwertyuiopas",
        };

        /** @brief 判断字符是否为 ASCII 控制字符。 */
        [[nodiscard]] auto HasControlChar(const std::string_view Text) noexcept
            -> bool
        {
            for (const auto Character : Text)
            {
                const auto Byte = static_cast<unsigned char>(Character);
                if (Byte < 0x20U || Byte == 0x7fU)
                {
                    return true;
                }
            }
            return false;
        }

        /** @brief 判断密码是否全部由单一字符重复构成。 */
        [[nodiscard]] auto IsAllSameByte(const std::string_view Text) noexcept
            -> bool
        {
            if (Text.empty())
            {
                return true;
            }
            const char First = Text.front();
            for (const auto Character : Text)
            {
                if (Character != First)
                {
                    return false;
                }
            }
            return true;
        }

        /** @brief 判断文本是否匹配拒绝表中的弱口令。 */
        [[nodiscard]] auto MatchesBlockedPassword(const std::string_view Password) noexcept
            -> bool
        {
            for (const auto Sample : BlockedPasswords)
            {
                if (Prism::Text::EqualsInsensitive(Password, Sample))
                {
                    return true;
                }
            }
            return false;
        }

        /** @brief 检查整数是否为非零 2 的幂。 */
        [[nodiscard]] auto IsPowerOfTwo(const std::uint64_t Value) noexcept
            -> bool
        {
            if (Value == 0ULL)
            {
                return false;
            }
            return (Value & (Value - 1ULL)) == 0ULL;
        }

        /** @brief 解析无前导零或单个零的十进制正整数。 */
        [[nodiscard]] auto ParseStrictUint64(const std::string_view Text, std::uint64_t& Output) noexcept
            -> bool
        {
            if (Text.empty() || Text.front() == '0')
            {
                return false;
            }
            std::uint64_t Parsed = 0ULL;
            const auto [End, Error] = std::from_chars(Text.data(), Text.data() + Text.size(), Parsed, 10);
            if (Error != std::errc{} || End != Text.data() + Text.size())
            {
                return false;
            }
            Output = Parsed;
            return true;
        }

        /** @brief 严格解析小写十六进制字符串到目标字节缓冲。 */
        [[nodiscard]] auto DecodeStrictLowerHex(const std::string_view Text,
            const std::span<std::uint8_t> Output) noexcept
            -> bool
        {
            if (Text.size() != Output.size() * 2U)
            {
                return false;
            }
            for (std::size_t Index = 0U; Index < Output.size(); ++Index)
            {
                const char HighChar = Text[Index * 2U];
                const char LowChar = Text[Index * 2U + 1U];
                const bool HighUpper = HighChar >= 'A' && HighChar <= 'F';
                const bool LowUpper = LowChar >= 'A' && LowChar <= 'F';
                if (HighUpper || LowUpper)
                {
                    return false;
                }
                const int High = Prism::Text::HexNibble(HighChar);
                const int Low = Prism::Text::HexNibble(LowChar);
                if (High < 0 || Low < 0)
                {
                    return false;
                }
                Output[Index] = static_cast<std::uint8_t>((High << 4) | Low);
            }
            return true;
        }

        /** @brief 检查 6 段 `$` 切分是否成功且无多余字段。 */
        [[nodiscard]] auto SplitSixFields(const std::string_view Encoded,
            std::array<std::string_view, 6>& Parts) noexcept
            -> bool
        {
            std::size_t Offset = 0U;
            for (std::size_t Index = 0U; Index < 5U; ++Index)
            {
                const auto Next = Encoded.find('$', Offset);
                if (Next == std::string_view::npos)
                {
                    return false;
                }
                Parts[Index] = Encoded.substr(Offset, Next - Offset);
                Offset = Next + 1U;
            }
            if (Encoded.find('$', Offset) != std::string_view::npos)
            {
                return false;
            }
            Parts[5] = Encoded.substr(Offset);
            return true;
        }

        /** @brief 检查内存计算 128 * N * r 是否在允许上限内。 */
        [[nodiscard]] auto IsWithinScryptMemory(const ScryptParams Params) noexcept
            -> bool
        {
            constexpr std::uint64_t MaxLimit = static_cast<std::uint64_t>(MaxScryptMemoryBytes);
            if (Params.Cost > MaxLimit / 128ULL)
            {
                return false;
            }
            const std::uint64_t Step = Params.Cost * 128ULL;
            if (Params.BlockSize > MaxLimit / Step)
            {
                return false;
            }
            return Step * Params.BlockSize <= MaxLimit;
        }

        /** @brief 检查候选密码是否超出单次校验允许范围。 */
        [[nodiscard]] auto IsValidCandidateLength(const std::string_view Candidate) noexcept
            -> bool
        {
            if (Candidate.empty())
            {
                return false;
            }
            return Candidate.size() <= MaxAdminPasswordBytes;
        }

        /** @brief 包装 scrypt 派生所需的借用输入参数。 */
        struct ScryptInput final
        {
            /** @brief 借用的密码文本。 */
            std::string_view Password;
            /** @brief 借用的随机盐值。 */
            std::span<const std::uint8_t> Salt;
            /** @brief 工作因子参数。 */
            ScryptParams Params;
        };

        /** @brief 执行 BoringSSL EVP_PBE_scrypt 密钥派生。 */
        [[nodiscard]] auto DeriveScryptKey(const ScryptInput& Input,
            std::array<std::uint8_t, ScryptKeyBytes>& Output) noexcept
            -> bool
        {
            constexpr std::size_t MaxMemAllowance = MaxScryptMemoryBytes + (4U * 1024U * 1024U);
            const int Result = EVP_PBE_scrypt(Input.Password.data(), Input.Password.size(),
                Input.Salt.data(), Input.Salt.size(), Input.Params.Cost, Input.Params.BlockSize,
                Input.Params.Parallelism, MaxMemAllowance, Output.data(), Output.size());
            return Result == 1;
        }

    } // namespace

    PasswordVerifier::PasswordVerifier(const ScryptParams Params, const std::span<const std::uint8_t> Salt,
        const std::array<std::uint8_t, ScryptKeyBytes>& DerivedKey) noexcept
        : Params_(Params), Key_(DerivedKey)
    {
        const bool ValidSize = Salt.size() >= MinScryptSaltBytes && Salt.size() <= MaxScryptSaltBytes;
        if (IsValidScryptParams(Params) && ValidSize)
        {
            std::copy(Salt.begin(), Salt.end(), Salt_.begin());
            SaltSize_ = Salt.size();
            Valid_ = true;
        }
        else
        {
            Cleanse();
        }
    }

    PasswordVerifier::~PasswordVerifier() noexcept
    {
        Cleanse();
    }

    PasswordVerifier::PasswordVerifier(PasswordVerifier&& Other) noexcept
        : Params_(Other.Params_), Salt_(Other.Salt_), SaltSize_(Other.SaltSize_), Key_(Other.Key_),
          Valid_(Other.Valid_)
    {
        Other.Cleanse();
    }

    auto PasswordVerifier::operator=(PasswordVerifier&& Other) noexcept -> PasswordVerifier&
    {
        if (this == &Other)
        {
            return *this;
        }
        Cleanse();
        Params_ = Other.Params_;
        Salt_ = Other.Salt_;
        SaltSize_ = Other.SaltSize_;
        Key_ = Other.Key_;
        Valid_ = Other.Valid_;
        Other.Cleanse();
        return *this;
    }

    auto PasswordVerifier::Valid() const noexcept
        -> bool
    {
        return Valid_;
    }

    auto PasswordVerifier::Params() const noexcept
        -> ScryptParams
    {
        return Params_;
    }

    auto PasswordVerifier::Salt() const noexcept
        -> std::span<const std::uint8_t>
    {
        return std::span<const std::uint8_t>(Salt_.data(), SaltSize_);
    }

    auto PasswordVerifier::Key() const noexcept
        -> std::span<const std::uint8_t>
    {
        return std::span<const std::uint8_t>(Key_.data(), Key_.size());
    }

    auto PasswordVerifier::Encode() const
        -> std::string
    {
        if (!Valid_)
        {
            return {};
        }
        std::string Output;
        Output.reserve(160U);
        Output.append("scrypt$");
        Output.append(std::to_string(Params_.Cost));
        Output.push_back('$');
        Output.append(std::to_string(Params_.BlockSize));
        Output.push_back('$');
        Output.append(std::to_string(Params_.Parallelism));
        Output.push_back('$');
        Output.append(Prism::Text::EncodeHexLower(Salt()));
        Output.push_back('$');
        Output.append(Prism::Text::EncodeHexLower(Key()));
        return Output;
    }

    auto PasswordVerifier::Cleanse() noexcept
        -> void
    {
        OPENSSL_cleanse(Salt_.data(), Salt_.size());
        OPENSSL_cleanse(Key_.data(), Key_.size());
        SaltSize_ = 0U;
        Valid_ = false;
    }

    auto IsWeakAdminPassword(const std::string_view Password) noexcept
        -> bool
    {
        if (Password.size() < MinAdminPasswordBytes || Password.size() > MaxAdminPasswordBytes)
        {
            return true;
        }
        if (HasControlChar(Password) || IsAllSameByte(Password))
        {
            return true;
        }
        return MatchesBlockedPassword(Password);
    }

    auto IsValidScryptParams(const ScryptParams Params) noexcept
        -> bool
    {
        if (!IsPowerOfTwo(Params.Cost) || Params.Cost < MinScryptN || Params.Cost > MaxScryptN)
        {
            return false;
        }
        if (Params.BlockSize < MinScryptR || Params.BlockSize > MaxScryptR)
        {
            return false;
        }
        if (Params.Parallelism < MinScryptP || Params.Parallelism > MaxScryptP)
        {
            return false;
        }
        return IsWithinScryptMemory(Params);
    }

    auto ParsePasswordHash(const std::string_view Encoded)
        -> std::expected<PasswordVerifier, Prism::Fault::Failure>
    {
        std::array<std::string_view, 6> Parts{};
        if (!SplitSixFields(Encoded, Parts) || Parts[0] != "scrypt")
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        ScryptParams Params{};
        if (!ParseStrictUint64(Parts[1], Params.Cost) || !ParseStrictUint64(Parts[2], Params.BlockSize) ||
            !ParseStrictUint64(Parts[3], Params.Parallelism) || !IsValidScryptParams(Params))
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        const std::size_t SaltHexSize = Parts[4].size();
        const bool EvenSalt = (SaltHexSize % 2U) == 0U;
        const std::size_t SaltBytes = SaltHexSize / 2U;
        if (!EvenSalt || SaltBytes < MinScryptSaltBytes || SaltBytes > MaxScryptSaltBytes)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        std::array<std::uint8_t, MaxScryptSaltBytes> Salt{};
        std::array<std::uint8_t, ScryptKeyBytes> Key{};
        const bool Decoded = DecodeStrictLowerHex(Parts[4], std::span<std::uint8_t>(Salt.data(), SaltBytes)) &&
            DecodeStrictLowerHex(Parts[5], Key);
        if (!Decoded)
        {
            OPENSSL_cleanse(Salt.data(), Salt.size());
            OPENSSL_cleanse(Key.data(), Key.size());
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        PasswordVerifier Result(Params, std::span<const std::uint8_t>(Salt.data(), SaltBytes), Key);
        OPENSSL_cleanse(Salt.data(), Salt.size());
        OPENSSL_cleanse(Key.data(), Key.size());
        if (!Result.Valid())
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        return Result;
    }

    auto MakePasswordVerifier(const std::string_view Password, const ScryptParams Params)
        -> std::expected<PasswordVerifier, Prism::Fault::Failure>
    {
        if (IsWeakAdminPassword(Password) || !IsValidScryptParams(Params))
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        std::array<std::uint8_t, DefaultScryptSaltBytes> Salt{};
        if (const auto Randomized = FillRandom(Salt); !Randomized)
        {
            OPENSSL_cleanse(Salt.data(), Salt.size());
            return std::unexpected(Randomized.error());
        }
        std::array<std::uint8_t, ScryptKeyBytes> Derived{};
        const bool Ok = DeriveScryptKey({Password, Salt, Params}, Derived);
        if (!Ok)
        {
            OPENSSL_cleanse(Salt.data(), Salt.size());
            OPENSSL_cleanse(Derived.data(), Derived.size());
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::CryptoError});
        }
        PasswordVerifier Verifier(Params, Salt, Derived);
        OPENSSL_cleanse(Salt.data(), Salt.size());
        OPENSSL_cleanse(Derived.data(), Derived.size());
        if (!Verifier.Valid())
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::CryptoError});
        }
        return Verifier;
    }

    auto HashPassword(const std::string_view Password, const ScryptParams Params)
        -> std::expected<std::string, Prism::Fault::Failure>
    {
        const auto Verifier = MakePasswordVerifier(Password, Params);
        if (!Verifier)
        {
            return std::unexpected(Verifier.error());
        }
        return Verifier->Encode();
    }

    auto VerifyPassword(const PasswordVerifier& Verifier, const std::string_view Candidate) noexcept
        -> bool
    {
        if (!Verifier.Valid() || !IsValidCandidateLength(Candidate))
        {
            return false;
        }
        std::array<std::uint8_t, ScryptKeyBytes> Derived{};
        const bool Ok = DeriveScryptKey({Candidate, Verifier.Salt(), Verifier.Params()}, Derived);
        const bool Equal = Ok && CRYPTO_memcmp(Derived.data(), Verifier.Key().data(), Derived.size()) == 0;
        OPENSSL_cleanse(Derived.data(), Derived.size());
        return Equal;
    }

} // namespace Prism::Crypto
