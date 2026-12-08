/**
 * @file Handshake.hpp
 * @brief VMess 客户端/服务端认证握手 owner。
 * @details 负责认证头、请求头和响应头握手。
 */
#pragma once

#include <Prism/Account/Auth/Port.hpp>
#include <Prism/Account/Auth/Retry.hpp>
#include <Prism/Infra/ByteSpan.hpp>
#include <Prism/Infra/Crypto/Random.hpp>
#include <Prism/Infra/Crypto/ReplayFilter.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Common/ExactIo.hpp>
#include <Prism/Protocols/Proxy/Vmess/Auth/Crypto.hpp>
#include <Prism/Protocols/Proxy/Vmess/Auth/Header.hpp>
#include <Prism/Protocols/Proxy/Vmess/Auth/Id.hpp>
#include <Prism/Protocols/Proxy/Vmess/Auth/Kdf.hpp>
#include <Prism/Protocols/Proxy/Vmess/Chunk/Session.hpp>
#include <Prism/Protocols/Proxy/Vmess/Session/Io.hpp>
#include <Prism/Protocols/Proxy/Vmess/Wire/Request.hpp>
#include <Prism/Protocols/Proxy/Vmess/Wire/Response.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/buffer.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Vmess::detail
{

    namespace Net = boost::asio;

    /**
     * @brief 获取 VMess 服务端共享的 AuthId 防重放过滤器。
     * @return 进程内共享的防重放过滤器引用。
     */
    [[nodiscard]] inline auto ServerAuthIdReplayFilter() noexcept
        -> Prism::Crypto::ReplayFilter&
    {
        static Prism::Crypto::ReplayFilter Filter;
        return Filter;
    }

    /** @brief 客户端握手期间保留的随机量和响应方向密钥。 */
    struct ClientHandshakeState final
    {
        /** @brief 客户端请求方向数据块使用的随机 nonce 种子。 */
        std::array<std::uint8_t, 16> Iv{};
        /** @brief 客户端请求方向数据块使用的随机密钥。 */
        std::array<std::uint8_t, 16> Key{};
        /** @brief 构造认证头使用的随机字节。 */
        std::array<std::uint8_t, 4> AuthRandom{};
        /** @brief 按凭据和随机量构造的认证标识。 */
        std::array<std::uint8_t, 16> AuthId{};
        /** @brief 从请求密钥派生的响应方向数据密钥。 */
        std::array<std::uint8_t, 16> ResponseKey{};
        /** @brief 从请求 nonce 派生的响应方向 nonce 种子。 */
        std::array<std::uint8_t, 16> ResponseNonce{};
        /** @brief 需要与服务端响应头匹配的随机响应字节。 */
        std::uint8_t Version{0};
    };

    /**
     * @brief VMess 认证和请求/响应头握手 owner。
     * @tparam Memory 会话内存策略
     * @details 认证租约和身份由会话持有。
     */
    template <Prism::Memory::Restrict Memory>
    class ConnHs final
    {
    public:
        using Session = ConnSess<Memory>;

        /**
         * @brief 借用会话、I/O 和分块构建与解析状态。
         * @param SessionValue 会话状态，须在本对象存活期间保持有效。
         * @param IoValue I/O owner，须在本对象存活期间保持有效。
         * @param ChunkValue 分块 owner，须在本对象存活期间保持有效。
         */
        explicit ConnHs(Session& SessionValue, ConnIo<Memory>& IoValue, ConnChunk<Memory>& ChunkValue)
            : Session_(SessionValue), Io_(IoValue), Chunk_(ChunkValue)
        {
        }

        /**
         * @brief 完成客户端认证和请求响应握手。
         * @param Upstream 共享持有的上游载体。
         * @param Target 借用的目标地址，须保持有效至协程结束。
         * @param CommandValue 请求命令。
         * @return 等待握手结束；成功无值，失败返回认证、协议或 I/O 错误。
         */
        [[nodiscard]] auto WriteHandshake(Prism::SharedIoTransport Upstream, const Address& Target,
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
            const auto Plain = BuildRequestHeader(RequestValue,
                RequestMeta{State.Iv, State.Key, State.Version, PaddingLength});
            const auto CmdKey = CmdKeyFromUuid(Session_.Uuid_);
            const auto Sealed =
                SealAuthHeader(CmdKey, AuthHeaderInput{Plain, TimeSec, State.AuthRandom}, Session_.Random_);
            State.AuthId = CreateAuthId(CmdKey, TimeSec, State.AuthRandom);
            if (Sealed.empty())
            {
                co_return std::unexpected(
                    Prism::Protocol::Common::FailureFromProtocolError(Error::CryptoError));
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

        /**
         * @brief 完成服务端认证、请求解析和成功回复。
         * @param Upstream 共享持有的上游载体。
         * @param EnableUdp 是否允许 UDP 命令。
         * @param EnableMux 是否允许多路复用命令。
         * @return 等待握手结束；成功返回请求，失败返回认证、协议或 I/O 错误。
         */
        [[nodiscard]] auto ReadHandshake(Prism::SharedIoTransport Upstream, bool EnableUdp = true,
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

        /**
         * @brief 获取会话保存的请求。
         * @return 借用的请求引用，有效期受会话状态限制。
         */
        [[nodiscard]] auto Parsed() const
            -> const Message&
        {
            return Session_.Parsed_;
        }

        /**
         * @brief 设置下次读取使用的预解析请求。
         * @param Prepared 共享持有的请求；为空时不使用预解析结果。
         */
        auto SetPrepared(std::shared_ptr<const PreparedRequest> Prepared)
            -> void
        {
            Prepared_ = std::move(Prepared);
        }

        /**
         * @brief 移出会话保存的认证租约。
         * @return 已保存的租约；没有租约时返回空租约。
         */
        [[nodiscard]] auto TakeAuthLease()
            -> Prism::Account::AccountLease
        {
            return std::move(Session_.AuthLease_);
        }

        /**
         * @brief 获取会话保存的账户标识。
         * @return 账户标识；没有账户时为默认值。
         */
        [[nodiscard]] auto AccountId() const noexcept
            -> Prism::AccountId
        {
            return Session_.AccountId_;
        }

        /**
         * @brief 获取会话保存的认证身份。
         * @return 借用视图；身份变更或会话销毁后失效。
         */
        [[nodiscard]] auto Identity() const noexcept
            -> std::string_view
        {
            return Session_.Identity_;
        }

    private:
        /**
         * @brief 读取并验证客户端收到的加密响应头。
         * @param[in,out] State 借用至协程结束；成功时写入响应方向密钥和 nonce。
         * @return 等待响应读取及验证；成功返回空值，失败返回错误。
         */
        [[nodiscard]] auto ReadClientResponse(ClientHandshakeState& State)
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
            const auto LengthPlain =
                detail::AesGcmOpen(detail::OpenInput{LengthKey, LengthNonce, LengthEncrypted, {}});
            if (LengthPlain.size() != 2)
            {
                co_return std::unexpected(Prism::Protocol::Common::FailureFromProtocolError(Error::BadAuth));
            }
            const auto ResponseLength = static_cast<std::size_t>(LengthPlain[0]) << 8 | LengthPlain[1];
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
            if (OpenResponseHeader(HeaderKey, RespHeaderParseInput{HeaderNonce, ResponseEncrypted},
                    ResponseValue) != Error::None)
            {
                co_return std::unexpected(Prism::Protocol::Common::FailureFromProtocolError(Error::BadAuth));
            }
            if (ResponseValue.Version != State.Version)
            {
                co_return std::unexpected(Prism::Protocol::Common::FailureFromProtocolError(Error::BadAuth));
            }
            State.ResponseKey = ResponseKey16;
            State.ResponseNonce = ResponseNonce16;
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /**
         * @brief 读取或核验预解析的服务端请求并完成认证。
         * @param[out] Output 借用至协程完成的请求输出。
         * @return 等待请求和认证处理；成功返回空值，失败返回错误。
         */
        [[nodiscard]] auto ReadRequest(Message& Output)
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
                    if (Part.Failure.Failed())
                        co_return std::unexpected(Part.Failure);
                    if (!std::equal(Discard.begin(), Discard.begin() + Count,
                            Prepared->Wire.begin() + Offset))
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
                    if (Part.Failure.Failed())
                        co_return std::unexpected(Part.Failure);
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
            const std::string_view GotUuid(reinterpret_cast<const char*>(Output.uuid.data()),
                Output.uuid.size());
            const std::string_view ExpectedUuid(reinterpret_cast<const char*>(Session_.Uuid_.data()),
                Session_.Uuid_.size());
            if (!Prism::ConstantTimeEqual(GotUuid, ExpectedUuid))
            {
                co_return std::unexpected(Prism::Protocol::Common::FailureFromProtocolError(Error::BadAuth));
            }
            constexpr std::int64_t AuthIdReplayWindowSeconds{120};
            const auto NowSec = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch())
                                    .count();
            if (!ServerAuthIdReplayFilter().CheckAndInsert(
                    std::span<const std::uint8_t, 16>(Output.AuthId), NowSec, AuthIdReplayWindowSeconds))
            {
                co_return std::unexpected(Prism::Protocol::Common::FailureFromProtocolError(Error::BadAuth));
            }
            if (const auto* Authenticator = Session_.Authenticator())
            {
                auto AuthenticationResult =
                    Authenticator->Authenticate(Prism::AuthenticationRequest{.AccountId = {},
                        .Identity = {},
                        .Credential = Prism::Account::CredentialView{Prism::Account::CredentialKind::Uuid,
                            std::as_bytes(std::span<const std::uint8_t>(Output.uuid))},
                        .Rate = {}});
                if (!AuthenticationResult &&
                    Prism::Account::IsAuthenticationBusy(AuthenticationResult.error()))
                {
                    auto Retry = [Owner = Session_.AuthOwner_,
                                     Uuid = Output.uuid]() -> Prism::AuthenticationResult
                    {
                        return Owner->Authenticate(Prism::AuthenticationRequest{
                            .Credential = {Prism::Account::CredentialKind::Uuid,
                                std::as_bytes(std::span<const std::uint8_t>(Uuid))}});
                    };
                    AuthenticationResult = co_await Prism::Account::RetryAuthentication(std::move(Retry),
                        AuthenticationResult.error());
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

        /**
         * @brief 依据请求参数生成并发送加密成功响应。
         * @param RequestValue 借用至协程完成的已解析请求。
         * @return 等待应答写入；成功返回空值，失败返回加密或 I/O 错误。
         */
        [[nodiscard]] auto SendSuccess(const Message& RequestValue) const
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            const auto ResponseBodyKey = detail::Sha256(RequestValue.RequestKey);
            const auto ResponseBodyNonce = detail::Sha256(RequestValue.RequestNonce);
            std::array<std::uint8_t, 16> ResponseKey16{};
            std::array<std::uint8_t, 16> ResponseNonce16{};
            std::memcpy(ResponseKey16.data(), ResponseBodyKey.data(), ResponseKey16.size());
            std::memcpy(ResponseNonce16.data(), ResponseBodyNonce.data(), ResponseNonce16.size());

            const std::array<std::uint8_t, 4> ResponsePlain{RequestValue.RespHeader, RequestValue.Option, 0,
                0};
            const auto ResponseKeyPath = Kdf(ResponseKey16, KdfRespKey);
            const auto ResponseNoncePath = Kdf(ResponseNonce16, KdfRespIv);
            std::array<std::uint8_t, 16> HeaderKey{};
            std::array<std::uint8_t, 12> HeaderNonce{};
            std::memcpy(HeaderKey.data(), ResponseKeyPath.data(), HeaderKey.size());
            std::memcpy(HeaderNonce.data(), ResponseNoncePath.data(), HeaderNonce.size());
            const auto ResponseEncrypted =
                SealResponseHeader(HeaderKey, RespHeaderInput{HeaderNonce, ResponsePlain});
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
            const auto LengthEncrypted =
                detail::AesGcmSeal(detail::SealInput{LengthKey, LengthNonce, ResponseLengthPlain, {}});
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

        /**
         * @brief 使用会话随机源或默认随机源填充缓冲。
         * @param[out] Data 接收随机字节的缓冲。
         * @return 成功填充返回 true，随机源失败返回 false。
         */
        [[nodiscard]] auto FillRandomBytes(std::span<std::uint8_t> Data)
            -> bool
        {
            if (Session_.Random_)
            {
                return Prism::Crypto::FillRandom(Data, Session_.Random_).has_value();
            }
            return Prism::Crypto::FillRandom(Data).has_value();
        }

        /** @brief 可选的预解析请求及其对应入站字节。 */
        std::shared_ptr<const PreparedRequest> Prepared_;
        /** @brief 借用的会话状态和认证资源。 */
        Session& Session_;
        /** @brief 借用的底层握手 I/O。 */
        ConnIo<Memory>& Io_;
        /** @brief 借用的分块构建与解析 owner。 */
        ConnChunk<Memory>& Chunk_;
    };

} // namespace Prism::Vmess::detail
