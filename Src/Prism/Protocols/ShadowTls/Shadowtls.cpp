/**
 * @file Shadowtls.cpp
 * @brief ShadowTLS 公开工厂与服务端会话实现。
 */
#include <Prism/Infra/Fault/Handling.hpp>
#include <Prism/Protocols/ShadowTls.hpp>
#include <Prism/Protocols/ShadowTls/ServerSession.hpp>

#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <limits>
#include <memory>
#include <utility>

namespace Prism::Shadowtls::Detail
{
    auto RecProtect::InitializeChain(const RecordProtectionOptions& Options, Sha1Chain& Chain)
        -> bool
    {
        const auto Password = Options.Password;
        const auto ServerRandom = Options.ServerRandom;
        const auto IncludeDirection = Options.ChainSeed == RecordSeed::Directional;
        const auto Direction = Options.Tag;
        // 逐位复刻 BoringSSL HMAC_Init_ex(key=Password, EVP_sha1())：
        // key 先规整为 64B block（>64B 先 SHA1，再零填充），ipad/opad 一次性吸入。
        constexpr std::size_t BlockSize = SHA_CBLOCK;
        std::array<std::uint8_t, BlockSize> KeyBlock{};
        if (Password.size() > BlockSize)
        {
            SHA_CTX KeyHash{};
            if (SHA1_Init(&KeyHash) != 1 ||
                (!Password.empty() && SHA1_Update(&KeyHash, Password.data(), Password.size()) != 1))
            {
                return false;
            }
            std::array<std::uint8_t, SHA_DIGEST_LENGTH> Hashed{};
            if (SHA1_Final(Hashed.data(), &KeyHash) != 1)
            {
                return false;
            }
            std::copy(Hashed.begin(), Hashed.end(), KeyBlock.begin());
        }
        else if (!Password.empty())
        {
            std::copy_n(Password.data(), Password.size(), KeyBlock.begin());
        }
        std::array<std::uint8_t, BlockSize> Pad{};
        for (std::size_t Index = 0; Index < BlockSize; ++Index)
        {
            Pad[Index] = static_cast<std::uint8_t>(0x36U ^ KeyBlock[Index]);
        }
        if (SHA1_Init(&Chain.Inner) != 1 || SHA1_Update(&Chain.Inner, Pad.data(), Pad.size()) != 1)
        {
            return false;
        }
        for (std::size_t Index = 0; Index < BlockSize; ++Index)
        {
            Pad[Index] = static_cast<std::uint8_t>(0x5cU ^ KeyBlock[Index]);
        }
        if (SHA1_Init(&Chain.Outer) != 1 || SHA1_Update(&Chain.Outer, Pad.data(), Pad.size()) != 1)
        {
            return false;
        }
        if (SHA1_Update(&Chain.Inner, ServerRandom.data(), ServerRandom.size()) != 1)
        {
            return false;
        }
        if (IncludeDirection)
        {
            const auto TagByte = static_cast<std::uint8_t>(Direction);
            if (SHA1_Update(&Chain.Inner, &TagByte, 1) != 1)
            {
                return false;
            }
        }
        OPENSSL_cleanse(KeyBlock.data(), KeyBlock.size());
        OPENSSL_cleanse(Pad.data(), Pad.size());
        return true;
    }

    RecProtect::RecProtect(RecordProtectionOptions Options) : Direction_(Options.Tag), Mode_(Options.Mode)
    {
        constexpr auto MaxInt = static_cast<std::size_t>((std::numeric_limits<int>::max)());
        const auto ValidMode = Mode_ == ProtectionMode::Application || Mode_ == ProtectionMode::ServerFlight;
        const auto ValidSeed =
            (Mode_ == ProtectionMode::Application && Options.ChainSeed == RecordSeed::Directional) ||
            (Mode_ == ProtectionMode::ServerFlight && Options.ChainSeed == RecordSeed::ServerRandomOnly);
        if (Options.ServerRandom.size() != TlsRndSize ||
            (Options.Tag != TagClient && Options.Tag != TagServer) || Options.Password.size() > MaxInt ||
            !ValidMode || !ValidSeed)
        {
            return;
        }
        if (!InitializeChain(Options, Chain_))
        {
            return;
        }
        if (Mode_ == ProtectionMode::ServerFlight)
        {
            Key_ = Kdf(Options.Password, Options.ServerRandom);
        }
        ChainValid_ = true;
        Valid_ = true;
    }

    SrvSession::SrvSession(ServerOptions Options) : Options_(std::move(Options))
    {
    }
} // namespace Prism::Shadowtls::Detail

namespace Prism::Shadowtls
{
    auto FailureFromError(const Prism::Error ErrorCode, const std::size_t Bytes) noexcept
        -> Failure
    {
        const auto Native = static_cast<std::error_code>(Prism::make_error_code(ErrorCode));
        return {Prism::Fault::ToCode(Native), Native, Bytes};
    }

    auto FailureFromFault(const Prism::Fault::Failure& Value, const std::size_t Bytes) noexcept
        -> Failure
    {
        return {Value.Code, Value.Native, Bytes};
    }

    auto ToFaultFailure(const Failure& Value) noexcept
        -> Prism::Fault::Failure
    {
        return {Value.Code, Value.Native};
    }

    auto ToProtocolError(const Prism::Fault::Code Code) noexcept
        -> Prism::Error
    {
        switch (Code)
        {
        case Prism::Fault::Code::Success:
            return Prism::Error::None;
        case Prism::Fault::Code::Eof:
            return Prism::Error::UnexpectedEof;
        case Prism::Fault::Code::AuthFailed:
            return Prism::Error::BadAuth;
        case Prism::Fault::Code::Canceled:
            return Prism::Error::Canceled;
        case Prism::Fault::Code::Timeout:
            return Prism::Error::Timeout;
        case Prism::Fault::Code::NotSupported:
            return Prism::Error::Unsupported;
        case Prism::Fault::Code::BadMessage:
            return Prism::Error::BadMessage;
        default:
            return Prism::Error::IoError;
        }
    }

    ServerSession::ServerSession(ServerOptions Options)
        : Owner_(std::make_unique<Detail::SrvSession>(std::move(Options)))
    {
    }

    ServerSession::~ServerSession() noexcept = default;

    auto ServerSession::Run(SharedIoTransport Inbound, ServerConfig Config)
        -> Net::awaitable<Result<SharedConn>>
    {
        co_return co_await Owner_->Run(std::move(Inbound), std::move(Config));
    }
} // namespace Prism::Shadowtls
