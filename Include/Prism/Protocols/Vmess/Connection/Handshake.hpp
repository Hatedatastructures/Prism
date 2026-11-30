/**
 * @file Handshake.hpp
 * @brief VMess 客户端/服务端认证握手 owner。
 * @details 负责认证头、请求头和响应头的状态机，以及握手后的账户租约
 *          归属；底层精确读写和数据 chunk 编解码由专用 owner 提供。
 */
#pragma once

#include <boost/asio/awaitable.hpp>
#include <boost/asio/buffer.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <expected>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include <cstddef>
#include <system_error>

#include <Prism/Account/Authenticator.hpp>
#include <Prism/Account/AuthenticationRetry.hpp>
#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Utility/Crypto/Random.hpp>
#include <Prism/Protocols/Common/ExactIo.hpp>
#include <Prism/Protocols/Vmess/AuthCrypto.hpp>
#include <Prism/Protocols/Vmess/AuthKdf.hpp>
#include <Prism/Protocols/Vmess/AuthId.hpp>
#include <Prism/Protocols/Vmess/AuthHeader.hpp>
#include <Prism/Protocols/Vmess/Connection/Chunk.hpp>
#include <Prism/Protocols/Vmess/Connection/Io.hpp>
#include <Prism/Protocols/Vmess/RequestCodec.hpp>
#include <Prism/Protocols/Vmess/ResponseCodec.hpp>
#include <Prism/Transport/Transmission.hpp>

namespace Prism::Vmess::detail
{

    namespace Net = boost::asio;

    /** @brief 客户端握手期间保留的随机量和响应方向密钥。 */
    struct ClientHandshakeState final
    {
        std::array<std::uint8_t, 16> Iv{};
        std::array<std::uint8_t, 16> Key{};
        std::array<std::uint8_t, 4> AuthRandom{};
        std::array<std::uint8_t, 16> AuthId{};
        std::array<std::uint8_t, 16> ResponseKey{};
        std::array<std::uint8_t, 16> ResponseNonce{};
        std::uint8_t Version{0};
    };

    /**
     * @brief VMess 认证和请求/响应头握手 owner。
     * @tparam Memory 会话内存策略
     * @details 只改变握手阶段的 session 状态，认证租约和身份始终留在
     *          ConnSession，避免握手对象析构导致账户所有权丢失。
     */
    template <Prism::Memory::Restrict Memory>
    class ConnHandshake final
    {
    public:
        using Session = ConnSession<Memory>;

        explicit ConnHandshake(
            Session &SessionValue,
            ConnIo<Memory> &IoValue,
            ConnChunk<Memory> &ChunkValue)
            : Session_(SessionValue), Io_(IoValue), Chunk_(ChunkValue)
        {
        }

        [[nodiscard]] auto WriteHandshake(
            Prism::SharedTransmission Upstream,
            const Address &Target,
            std::uint8_t CommandValue = static_cast<std::uint8_t>(Command::Tcp))
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            Session_.Reset(std::move(Upstream), false);
            Io_.ResetReadTerminal();
            Chunk_.Reset();

            ClientHandshakeState State;
            if (!FillRandomBytes(State.Iv) || !FillRandomBytes(State.Key) ||
                !FillRandomBytes(State.AuthRandom))
            {
                co_return std::unexpected(Prism::Protocol::Common::FailureFromProtocolError(Error::IoError));
            }
            std::array<std::uint8_t, 2> MetadataRandom{};
            if (!FillRandomBytes(MetadataRandom))
            {
                co_return std::unexpected(Prism::Protocol::Common::FailureFromProtocolError(Error::IoError));
            }
            State.Version = MetadataRandom[0];
            const auto PaddingLength = static_cast<std::uint8_t>(MetadataRandom[1] % 16);
            const auto TimeSec = std::chrono::duration_cast<std::chrono::seconds>(
                                      std::chrono::system_clock::now().time_since_epoch())
                                      .count();

            RequestHeader RequestValue;
            RequestValue.Version = ProtocolVersion;
            RequestValue.Cmd = CommandValue;
            RequestValue.opt = static_cast<std::uint8_t>(Option::ChunkStream) |
                               static_cast<std::uint8_t>(Option::ChunkMasking) |
                               static_cast<std::uint8_t>(Option::AuthenticatedLength);
            RequestValue.sec = Security::Aes128Gcm;
            RequestValue.Target = Target;
            const auto Plain = BuildRequestHeader(
                RequestValue,
                RequestMeta{State.Iv, State.Key, State.Version, PaddingLength});
            const auto CmdKey = CmdKeyFromUuid(Session_.Uuid_);
            const auto Sealed = SealAuthHeader(
                CmdKey,
                AuthHeaderInput{Plain, TimeSec, State.AuthRandom},
                Session_.Random_);
            State.AuthId = CreateAuthId(CmdKey, TimeSec, State.AuthRandom);
            if (Sealed.empty())
            {
                co_return std::unexpected(Prism::Protocol::Common::FailureFromProtocolError(Error::CryptoError));
            }
            const auto Written = co_await Io_.WriteAllIo(Sealed);
            if (Written.Failure.Failed())
            {
                co_return std::unexpected(Written.Failure);
            }

            const auto ResponseResult = co_await ReadClientResponse(State);
            if (!ResponseResult)
            {
                co_return std::unexpected(ResponseResult.error());
            }

            ChunkKeys Keys;
            Keys.EncryptKey = State.Key;
            Keys.EncryptNonce = State.Iv;
            Keys.DecryptKey = State.ResponseKey;
            Keys.DecryptNonce = State.ResponseNonce;
            Keys.Options = RequestValue.opt;
            Chunk_.Configure(std::move(Keys));
            Session_.Handshaken_ = true;
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        [[nodiscard]] auto ReadHandshake(
            Prism::SharedTransmission Upstream,
            bool EnableUdp = true,
            bool EnableMux = true)
            -> Net::awaitable<std::expected<Message, Prism::Fault::Failure>>
        {
            Session_.Reset(std::move(Upstream), true);
            Io_.ResetReadTerminal();
            Chunk_.Reset();

            Message RequestValue;
            auto RequestResult = co_await ReadRequest(RequestValue);
            if (!RequestResult)
            {
                co_return std::unexpected(RequestResult.error());
            }

            const auto Cmd = static_cast<Command>(RequestValue.Cmd);
            if (Cmd != Command::Tcp && Cmd != Command::Udp && Cmd != Command::Mux)
            {
                co_return std::unexpected(
                    Prism::Protocol::Common::FailureFromProtocolError(Error::BadMessage));
            }
            if (Cmd == Command::Mux && !EnableMux)
            {
                co_return std::unexpected(
                    Prism::Protocol::Common::FailureFromProtocolError(Error::Unsupported));
            }
            if (Cmd == Command::Udp && !EnableUdp)
            {
                co_return std::unexpected(
                    Prism::Protocol::Common::FailureFromProtocolError(Error::Unsupported));
            }

            const auto ResponseResult = co_await SendSuccess(RequestValue);
            if (!ResponseResult)
            {
                co_return std::unexpected(ResponseResult.error());
            }

            const auto ResponseBodyKey = detail::Sha256(RequestValue.RequestKey);
            const auto ResponseBodyNonce = detail::Sha256(RequestValue.RequestNonce);
            std::array<std::uint8_t, 16> ResponseKey{};
            std::array<std::uint8_t, 16> ResponseNonce{};
            std::memcpy(ResponseKey.data(), ResponseBodyKey.data(), ResponseKey.size());
            std::memcpy(ResponseNonce.data(), ResponseBodyNonce.data(), ResponseNonce.size());

            ChunkKeys Keys;
            Keys.EncryptKey = ResponseKey;
            Keys.EncryptNonce = ResponseNonce;
            Keys.DecryptKey = RequestValue.RequestKey;
            Keys.DecryptNonce = RequestValue.RequestNonce;
            Keys.Options = RequestValue.Option;
            Chunk_.Configure(std::move(Keys));
            Session_.Handshaken_ = true;
            Session_.Parsed_ = RequestValue;
            co_return std::move(RequestValue);
        }

        [[nodiscard]] auto Parsed() const -> const Message &
        {
            return Session_.Parsed_;
        }

        auto SetPrepared(std::shared_ptr<const PreparedRequest> Prepared) -> void
        {
            Prepared_ = std::move(Prepared);
        }

        [[nodiscard]] auto TakeAuthLease() -> Prism::Account::AccountLease
        {
            return std::move(Session_.AuthLease_);
        }

        [[nodiscard]] auto AccountId() const noexcept -> Prism::AccountId
        {
            return Session_.AccountId_;
        }

        [[nodiscard]] auto Identity() const noexcept -> std::string_view
        {
            return Session_.Identity_;
        }

    private:
        [[nodiscard]] auto ReadClientResponse(ClientHandshakeState &State)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            std::array<std::uint8_t, 18> LengthEncrypted{};
            const auto LengthRead = co_await Io_.ReadExactIo(LengthEncrypted);
            if (LengthRead.Failure.Failed())
            {
                co_return std::unexpected(LengthRead.Failure);
            }

            const auto ResponseBodyKey = detail::Sha256(State.Key);
            const auto ResponseBodyNonce = detail::Sha256(State.Iv);
            std::array<std::uint8_t, 16> ResponseKey16{};
            std::array<std::uint8_t, 16> ResponseNonce16{};
            std::memcpy(ResponseKey16.data(), ResponseBodyKey.data(), ResponseKey16.size());
            std::memcpy(ResponseNonce16.data(), ResponseBodyNonce.data(), ResponseNonce16.size());

            const auto LengthKeyPath = Kdf(ResponseKey16, KdfRespLenKey);
            const auto LengthNoncePath = Kdf(ResponseNonce16, KdfRespLenIv);
            std::array<std::uint8_t, 16> LengthKey{};
            std::array<std::uint8_t, 12> LengthNonce{};
            std::memcpy(LengthKey.data(), LengthKeyPath.data(), LengthKey.size());
            std::memcpy(LengthNonce.data(), LengthNoncePath.data(), LengthNonce.size());
            const auto LengthPlain = detail::AesGcmOpen(
                detail::OpenInput{LengthKey, LengthNonce, LengthEncrypted, {}});
            if (LengthPlain.size() != 2)
            {
                co_return std::unexpected(
                    Prism::Protocol::Common::FailureFromProtocolError(Error::BadAuth));
            }
            const auto ResponseLength = static_cast<std::size_t>(LengthPlain[0]) << 8 |
                                         LengthPlain[1];
            if (ResponseLength > 0xFFFF - 16)
            {
                co_return std::unexpected(
                    Prism::Protocol::Common::FailureFromProtocolError(Error::BadLength));
            }

            std::vector<std::uint8_t> ResponseEncrypted(ResponseLength + 16);
            const auto ResponseRead = co_await Io_.ReadExactIo(ResponseEncrypted);
            if (ResponseRead.Failure.Failed())
            {
                co_return std::unexpected(ResponseRead.Failure);
            }
            const auto ResponseKeyPath = Kdf(ResponseKey16, KdfRespKey);
            const auto ResponseNoncePath = Kdf(ResponseNonce16, KdfRespIv);
            std::array<std::uint8_t, 16> HeaderKey{};
            std::array<std::uint8_t, 12> HeaderNonce{};
            std::memcpy(HeaderKey.data(), ResponseKeyPath.data(), HeaderKey.size());
            std::memcpy(HeaderNonce.data(), ResponseNoncePath.data(), HeaderNonce.size());
            ResponseHeader ResponseValue;
            if (OpenResponseHeader(
                    HeaderKey,
                    RespHeaderParseInput{HeaderNonce, ResponseEncrypted},
                    ResponseValue) != Error::None)
            {
                co_return std::unexpected(
                    Prism::Protocol::Common::FailureFromProtocolError(Error::BadAuth));
            }
            if (ResponseValue.Version != State.Version)
            {
                co_return std::unexpected(
                    Prism::Protocol::Common::FailureFromProtocolError(Error::BadAuth));
            }
            State.ResponseKey = ResponseKey16;
            State.ResponseNonce = ResponseNonce16;
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        [[nodiscard]] auto ReadRequest(Message &Output)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            if (Prepared_)
            {
                auto Prepared = std::exchange(Prepared_, {});
                std::array<std::uint8_t, 1024> Discard{};
                auto Remaining = Prepared->Consumed;
                std::size_t Offset = 0;
                while (Remaining > 0U)
                {
                    const auto Count = (std::min)(Remaining, Discard.size());
                    const auto Part = co_await Io_.ReadExactIo(std::span(Discard).first(Count));
                    if (Part.Failure.Failed()) co_return std::unexpected(Part.Failure);
                    if (!std::equal(Discard.begin(), Discard.begin() + Count, Prepared->Wire.begin() + Offset))
                        co_return std::unexpected(
                            Prism::Protocol::Common::FailureFromProtocolError(Error::BadAuth));
                    Offset += Count;
                    Remaining -= Count;
                }
                const auto CmdKey = CmdKeyFromUuid(Session_.Uuid_);
                if (ValidateAuthId(CmdKey, Prepared->Request.AuthId) != Error::None)
                    co_return std::unexpected(
                        Prism::Protocol::Common::FailureFromProtocolError(Error::BadAuth));
                Output = Prepared->Request;
            }
            else
            {
                Parser RequestParser(Session_.Uuid_);
                std::error_code ParseError;
                std::array<std::uint8_t, 42> Prefix{};
                const auto PrefixRead = co_await Io_.ReadExactIo(Prefix);
                if (PrefixRead.Failure.Failed())
                {
                    co_return std::unexpected(PrefixRead.Failure);
                }
                RequestParser.Put(Net::const_buffer(Prefix.data(), Prefix.size()), ParseError);
                const auto NeedMore = make_error_code(Error::NeedMore);
                if (ParseError && ParseError != NeedMore)
                {
                    co_return std::unexpected(
                        Prism::Protocol::Common::FailureFromProtocolError(Error::BadAuth));
                }
                std::array<std::uint8_t, 1024> Chunk{};
                while (!RequestParser.IsDone())
                {
                    const auto Count = (std::min)(RequestParser.Needed(), Chunk.size());
                    if (Count == 0U)
                    {
                        co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
                    }
                    const auto Part = co_await Io_.ReadExactIo(std::span(Chunk).first(Count));
                    if (Part.Failure.Failed()) co_return std::unexpected(Part.Failure);
                    ParseError.clear();
                    RequestParser.Put(Net::const_buffer(Chunk.data(), Count), ParseError);
                    if (ParseError && ParseError != NeedMore)
                    {
                        co_return std::unexpected(
                            Prism::Protocol::Common::FailureFromProtocolError(Error::BadAuth));
                    }
                }

                Output = RequestParser.Get();
            }
            std::memcpy(Session_.AuthId_.data(), Output.AuthId.data(), Session_.AuthId_.size());
            const std::string_view GotUuid(
                reinterpret_cast<const char *>(Output.uuid.data()), Output.uuid.size());
            const std::string_view ExpectedUuid(
                reinterpret_cast<const char *>(Session_.Uuid_.data()), Session_.Uuid_.size());
            if (!Prism::ConstantTimeEqual(GotUuid, ExpectedUuid))
            {
                co_return std::unexpected(
                    Prism::Protocol::Common::FailureFromProtocolError(Error::BadAuth));
            }
            if (const auto *Authenticator = Session_.Authenticator())
            {
                auto AuthenticationResult = Authenticator->Authenticate(
                    Prism::AuthenticationRequest{
                        .AccountId = {},
                        .Identity = {},
                        .Credential = Prism::Account::CredentialView{
                            Prism::Account::CredentialKind::Uuid,
                            std::as_bytes(std::span<const std::uint8_t>(Output.uuid))},
                        .Rate = {}});
                if (!AuthenticationResult && Prism::Account::IsAuthenticationBusy(AuthenticationResult.error()))
                {
                    auto Retry = [Owner = Session_.AuthOwner_, Uuid = Output.uuid]() -> Prism::AuthenticationResult
                    {
                        return Owner->Authenticate(Prism::AuthenticationRequest{
                            .Credential = {Prism::Account::CredentialKind::Uuid,
                                std::as_bytes(std::span<const std::uint8_t>(Uuid))}});
                    };
                    AuthenticationResult = co_await Prism::Account::RetryAuthentication(
                        std::move(Retry), AuthenticationResult.error());
                }
                if (!AuthenticationResult)
                {
                    if (AuthenticationResult.error().Code == Prism::Fault::Code::Canceled ||
                        Prism::Account::IsAuthenticationBusy(AuthenticationResult.error()))
                        co_return std::unexpected(AuthenticationResult.error());
                    co_return std::unexpected(
                        Prism::Protocol::Common::FailureFromProtocolError(Error::BadAuth));
                }
                Session_.AuthLease_ = std::move(*AuthenticationResult);
                Session_.AccountId_ = Session_.AuthLease_.AccountId();
                Session_.Identity_ = std::string(Session_.AuthLease_.Identity());
            }
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        [[nodiscard]] auto SendSuccess(const Message &RequestValue) const
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            const auto ResponseBodyKey = detail::Sha256(RequestValue.RequestKey);
            const auto ResponseBodyNonce = detail::Sha256(RequestValue.RequestNonce);
            std::array<std::uint8_t, 16> ResponseKey16{};
            std::array<std::uint8_t, 16> ResponseNonce16{};
            std::memcpy(ResponseKey16.data(), ResponseBodyKey.data(), ResponseKey16.size());
            std::memcpy(ResponseNonce16.data(), ResponseBodyNonce.data(), ResponseNonce16.size());

            const std::array<std::uint8_t, 4> ResponsePlain{
                RequestValue.RespHeader,
                RequestValue.Option,
                0,
                0};
            const auto ResponseKeyPath = Kdf(ResponseKey16, KdfRespKey);
            const auto ResponseNoncePath = Kdf(ResponseNonce16, KdfRespIv);
            std::array<std::uint8_t, 16> HeaderKey{};
            std::array<std::uint8_t, 12> HeaderNonce{};
            std::memcpy(HeaderKey.data(), ResponseKeyPath.data(), HeaderKey.size());
            std::memcpy(HeaderNonce.data(), ResponseNoncePath.data(), HeaderNonce.size());
            const auto ResponseEncrypted = SealResponseHeader(
                HeaderKey,
                RespHeaderInput{HeaderNonce, ResponsePlain});
            if (ResponseEncrypted.size() != 20)
            {
                co_return std::unexpected(
                    Prism::Protocol::Common::FailureFromProtocolError(Error::CryptoError));
            }

            const auto LengthKeyPath = Kdf(ResponseKey16, KdfRespLenKey);
            const auto LengthNoncePath = Kdf(ResponseNonce16, KdfRespLenIv);
            std::array<std::uint8_t, 16> LengthKey{};
            std::array<std::uint8_t, 12> LengthNonce{};
            std::memcpy(LengthKey.data(), LengthKeyPath.data(), LengthKey.size());
            std::memcpy(LengthNonce.data(), LengthNoncePath.data(), LengthNonce.size());
            const std::array<std::uint8_t, 2> ResponseLengthPlain{0, 4};
            const auto LengthEncrypted = detail::AesGcmSeal(
                detail::SealInput{LengthKey, LengthNonce, ResponseLengthPlain, {}});
            if (LengthEncrypted.size() != 18)
            {
                co_return std::unexpected(
                    Prism::Protocol::Common::FailureFromProtocolError(Error::CryptoError));
            }

            std::vector<std::uint8_t> Response;
            Response.reserve(LengthEncrypted.size() + ResponseEncrypted.size());
            Response.insert(Response.end(), LengthEncrypted.begin(), LengthEncrypted.end());
            Response.insert(Response.end(), ResponseEncrypted.begin(), ResponseEncrypted.end());
            const auto Written = co_await Io_.WriteAllIo(Response);
            if (Written.Failure.Failed())
            {
                co_return std::unexpected(Written.Failure);
            }
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        [[nodiscard]] auto FillRandomBytes(std::span<std::uint8_t> Data) -> bool
        {
            if (Session_.Random_)
            {
                return Prism::Crypto::FillRandom(Data, Session_.Random_).has_value();
            }
            return Prism::Crypto::FillRandom(Data).has_value();
        }

        std::shared_ptr<const PreparedRequest> Prepared_;
        Session &Session_;
        ConnIo<Memory> &Io_;
        ConnChunk<Memory> &Chunk_;
    };

} // namespace Prism::Vmess::detail
