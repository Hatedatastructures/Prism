/**
 * @file Handshake.hpp
 * @brief Shadowsocks 2022 客户端/服务端连接握手 owner。
 * @details 负责握手读写、校验和响应衔接。
 * @note 握手处理 salt、固定头与变长头，校验时间窗并交接认证器及账户租约。
 */
#pragma once

#include <Prism/Account/Auth/Port.hpp>
#include <Prism/Account/Auth/Retry.hpp>
#include <Prism/Infra/Crypto/Random.hpp>
#include <Prism/Infra/Crypto/ReplayFilter.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Category.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Record/Session.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Types.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Wire/Chunk.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Wire/KeyDerive.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Wire/Parser.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Wire/Request.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/buffer.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <memory>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Shadowsocks2022::detail
{

    namespace Net = boost::asio;
    namespace ss = Prism::Shadowsocks2022;

    /**
     * @brief 获取 SS2022 服务端共享的客户端 Salt 防重放过滤器。
     * @return 进程内共享的防重放过滤器引用。
     */
    [[nodiscard]] inline auto ServerSaltReplayFilter() noexcept
        -> Prism::Crypto::ReplayFilter&
    {
        static Prism::Crypto::ReplayFilter Filter;
        return Filter;
    }

    /**
     * @brief SS2022 握手 owner。
     * @tparam Memory 会话内存策略
     * @details 只借用会话和记录对象。
     * @note 认证租约由 ConnSess 保存，上层可通过 TakeAuthLease() 移交。
     */
    template <Prism::Memory::Restrict Memory>
    class ConnHs final
    {
    public:
        using Session = ConnSess<Memory>;
        using Record = ConnRecord<Memory>;

        /**
         * @brief 借用会话状态和记录构建与解析器。
         * @param SessionValue 会话状态，须在本对象存活期间保持有效。
         * @param RecordValue 记录构建与解析器，须在本对象存活期间保持有效。
         */
        ConnHs(Session& SessionValue, Record& RecordValue) : Session_(SessionValue), Record_(RecordValue)
        {
        }

        /**
         * @brief 执行客户端握手并配置数据面记录构建与解析器。
         * @param Upstream 移交给会话的共享传输。
         * @param Target 借用的目标地址，须保持有效至协程结束。
         * @return 等待握手结束；成功返回空失败值，否则返回认证或 I/O 失败。
         */
        [[nodiscard]] auto WriteHandshake(Prism::SharedIoTransport Upstream, const ss::Address& Target)
            -> Net::awaitable<Prism::Fault::Failure>
        {
            Session_.SetUpstream(std::move(Upstream));
            std::array<std::uint8_t, 16> Salt{};
            if (!Prism::Crypto::FillRandom(std::span<std::uint8_t>(Salt)))
            {
                co_return ProtocolFailure(Error::IoError);
            }
            const auto Key = ss::SessionKey(Session_.Psk_, Salt, 16);

            std::random_device RandomDevice;
            const auto TimeSec = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch())
                    .count());
            const auto PaddingLength = static_cast<std::uint16_t>(1 + RandomDevice() % 16);
            const auto VariablePlain = ss::BuildVarHeader(Target, PaddingLength, {});
            const auto FixedPlain = ss::ParseFixedHeader(ss::HeaderTypeClient, TimeSec,
                static_cast<std::uint16_t>(VariablePlain.size()));
            ss::ChunkCodec Codec(Key);
            const auto FixedEncrypted = Codec.SealRaw(FixedPlain);
            const auto VariableEncrypted = Codec.SealRaw(VariablePlain);
            std::vector<std::uint8_t> Wire;
            Wire.reserve(Salt.size() + FixedEncrypted.size() + VariableEncrypted.size());
            Wire.insert(Wire.end(), Salt.begin(), Salt.end());
            Wire.insert(Wire.end(), FixedEncrypted.begin(), FixedEncrypted.end());
            Wire.insert(Wire.end(), VariableEncrypted.begin(), VariableEncrypted.end());
            const auto Written = co_await Record_.SendBytes(Wire);
            if (Written.Failed())
            {
                co_return Written;
            }

            std::array<std::uint8_t, 16> ServerSalt{};
            const auto SaltRead = co_await Record_.ReadExact(ServerSalt);
            if (SaltRead.Failure.Failed())
            {
                co_return SaltRead.Failure;
            }
            const auto ResponseKey = ss::SessionKey(Session_.Psk_, ServerSalt, 16);
            ss::ChunkCodec ResponseCodec(ResponseKey);
            std::array<std::uint8_t, ss::RespFixedHdrSize> ResponseEncrypted{};
            const auto HeaderRead = co_await Record_.ReadExact(ResponseEncrypted);
            if (HeaderRead.Failure.Failed())
            {
                co_return HeaderRead.Failure;
            }
            const auto ResponsePlain = ResponseCodec.OpenRaw(ResponseEncrypted);
            if (ResponsePlain.size() != ss::RespFixedHdrPlain || ResponsePlain[0] != ss::HeaderTypeServer)
            {
                co_return ProtocolFailure(Error::BadAuth);
            }
            if (std::memcmp(ResponsePlain.data() + 9, Salt.data(), Salt.size()) != 0)
            {
                co_return ProtocolFailure(Error::BadAuth);
            }

            const auto ResponsePayloadLength =
                static_cast<std::size_t>(ResponsePlain[25]) << 8 | ResponsePlain[26];
            if (ResponsePayloadLength > 0)
            {
                auto PayloadEncrypted =
                    Session_.Mem_.template MakeBuffer<std::uint8_t>(ResponsePayloadLength + ss::AeadTagLen);
                const auto PayloadRead = co_await Record_.ReadExact(PayloadEncrypted);
                if (PayloadRead.Failure.Failed())
                {
                    co_return PayloadRead.Failure;
                }
                auto Payload = ResponseCodec.OpenRaw(PayloadEncrypted);
                if (Payload.empty())
                {
                    co_return ProtocolFailure(Error::BadAuth);
                }
                Session_.PlainRx_.assign(Payload.begin(), Payload.end());
                Session_.PlainOff_ = 0;
            }
            else
            {
                std::array<std::uint8_t, ss::AeadTagLen> EmptyBlock{};
                const auto EmptyRead = co_await Record_.ReadExact(EmptyBlock);
                if (EmptyRead.Failure.Failed())
                {
                    co_return EmptyRead.Failure;
                }
                std::vector<std::uint8_t> EmptyPlain;
                if (!ResponseCodec.OpenRaw(EmptyBlock, EmptyPlain))
                {
                    co_return ProtocolFailure(Error::BadAuth);
                }
            }

            Record_.ConfigureEncoder(std::move(Codec));
            Record_.ConfigureDecoder(std::move(ResponseCodec));
            std::memcpy(Session_.SessionKey_.data(), Key.data(), Session_.SessionKey_.size());
            Session_.Handshaken_ = true;
            co_return Prism::Fault::Failure{};
        }

        /**
         * @brief 执行服务端请求解析、认证和成功回复。
         * @param Upstream 移交给会话的共享传输。
         * @return 等待握手结束；成功返回请求，失败返回协议、认证或 I/O 错误。
         */
        [[nodiscard]] auto ReadHandshake(Prism::SharedIoTransport Upstream)
            -> Net::awaitable<std::expected<ss::Message, Prism::Fault::Failure>>
        {
            Session_.SetUpstream(std::move(Upstream));
            ss::Message Parsed;
            auto Request = co_await ReadRequest();
            if (!Request)
            {
                co_return std::unexpected(Request.error());
            }
            Parsed = std::move(*Request);

            if (Session_.AuthOwner_)
            {
                auto AuthenticationResult =
                    Session_.AuthOwner_->Authenticate(Prism::AuthenticationRequest{.AccountId = {},
                        .Identity = {},
                        .Credential = Prism::Account::CredentialView{Prism::Account::CredentialKind::Psk,
                            std::as_bytes(std::span<const std::uint8_t>(Session_.Psk_))},
                        .Rate = {}});
                if (!AuthenticationResult &&
                    Prism::Account::IsAuthenticationBusy(AuthenticationResult.error()))
                {
                    auto Retry = [Owner = Session_.AuthOwner_,
                                     Psk = Session_.Psk_]() -> Prism::AuthenticationResult
                    {
                        return Owner->Authenticate(Prism::AuthenticationRequest{
                            .Credential = {Prism::Account::CredentialKind::Psk,
                                std::as_bytes(std::span<const std::uint8_t>(Psk))}});
                    };
                    AuthenticationResult = co_await Prism::Account::RetryAuthentication(std::move(Retry),
                        AuthenticationResult.error());
                }
                if (!AuthenticationResult)
                {
                    co_return std::unexpected(AuthenticationResult.error());
                }
                Session_.AuthLease_ = std::move(*AuthenticationResult);
                Session_.AccountId_ = Session_.AuthLease_.AccountId();
                Session_.Identity_ = std::string(Session_.AuthLease_.Identity());
            }

            const auto Sent = co_await SendSuccess();
            if (Sent.Failed())
            {
                co_return std::unexpected(Sent);
            }
            Session_.Handshaken_ = true;
            Session_.Parsed_ = Parsed;
            Session_.PlainRx_.assign(reinterpret_cast<const std::uint8_t*>(Parsed.InitialPayload.data()),
                reinterpret_cast<const std::uint8_t*>(Parsed.InitialPayload.data()) +
                    Parsed.InitialPayload.size());
            Session_.PlainOff_ = 0;
            co_return Parsed;
        }

        /**
         * @brief 获取会话保存的请求。
         * @return 借用的请求引用，其有效期受会话状态限制。
         */
        [[nodiscard]] auto Parsed() const
            -> const ss::Message&
        {
            return Session_.Parsed_;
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
         * @brief 获取认证账户标识。
         * @return 会话保存的账户标识；未认证账户时为默认值。
         */
        [[nodiscard]] auto AccountId() const noexcept
            -> Prism::AccountId
        {
            return Session_.AccountId_;
        }

        /**
         * @brief 获取认证身份。
         * @return 借用会话身份的视图；身份变更或会话销毁后失效。
         */
        [[nodiscard]] auto Identity() const noexcept
            -> std::string_view
        {
            return Session_.Identity_;
        }

    private:
        /**
         * @brief 写出服务端握手成功回复并配置构建器。
         * @return 等待回复写入结束；成功返回空失败值，否则返回写入或随机数失败。
         */
        [[nodiscard]] auto SendSuccess()
            -> Net::awaitable<Prism::Fault::Failure>
        {
            const auto TimeSec = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch())
                    .count());
            std::array<std::uint8_t, 16> ServerSalt{};
            if (!Prism::Crypto::FillRandom(std::span<std::uint8_t>(ServerSalt)))
            {
                co_return ProtocolFailure(Error::IoError);
            }
            std::array<std::uint8_t, 16> ResponseKey{};
            ss::SessionKey(Session_.Psk_, ServerSalt, ResponseKey);
            std::array<std::uint8_t, ss::RespFixedHdrPlain> ResponsePlain{};
            ResponsePlain[0] = ss::HeaderTypeServer;
            for (std::size_t Index = 0; Index < 8; ++Index)
            {
                ResponsePlain[1 + Index] =
                    static_cast<std::uint8_t>((TimeSec >> (56 - static_cast<unsigned>(Index) * 8)) & 0xFF);
            }
            std::memcpy(ResponsePlain.data() + 9, Session_.ClientSalt_.data(), Session_.ClientSalt_.size());
            ss::ChunkCodec ResponseCodec(ResponseKey);
            std::array<std::uint8_t, 16U + ss::RespFixedHdrSize + ss::AeadTagLen> Wire{};
            std::memcpy(Wire.data(), ServerSalt.data(), ServerSalt.size());
            const auto RespLen = ResponseCodec.SealRawTo(ResponsePlain,
                std::span<std::uint8_t>(Wire).subspan(ServerSalt.size(), ss::RespFixedHdrSize));
            const auto EmptyLen = ResponseCodec.SealRawTo({},
                std::span<std::uint8_t>(Wire).subspan(ServerSalt.size() + ss::RespFixedHdrSize, ss::AeadTagLen));
            if (RespLen != ss::RespFixedHdrSize || EmptyLen != ss::AeadTagLen)
            {
                co_return ProtocolFailure(Error::IoError);
            }
            const auto Written = co_await Record_.SendBytes(Wire);
            if (Written.Failed())
            {
                co_return Written;
            }
            Record_.ConfigureEncoder(std::move(ResponseCodec));
            co_return Prism::Fault::Failure{};
        }

        /**
         * @brief 读取并解析客户端请求，校验时间戳后配置解析器。
         * @return 等待解析结束；成功返回请求，失败返回协议或 I/O 错误。
         */
        [[nodiscard]] auto ReadRequest()
            -> Net::awaitable<std::expected<ss::Message, Prism::Fault::Failure>>
        {
            std::array<std::uint8_t, 16U + ss::FixedHdrSize> FixedWire{};
            const auto FixedRead = co_await Record_.ReadExact(FixedWire);
            if (FixedRead.Failure.Failed())
            {
                co_return std::unexpected(FixedRead.Failure);
            }
            ss::Parser RequestParser(Session_.Psk_);
            std::error_code ParseError;
            RequestParser.Put(Net::const_buffer(FixedWire.data(), FixedWire.size()), ParseError);
            const auto NeedMore = make_error_code(Error::NeedMore);
            if (ParseError && ParseError != NeedMore)
            {
                co_return std::unexpected(Prism::Fault::FromNative(ParseError));
            }
            std::array<std::uint8_t, 1024> Chunk{};
            while (!RequestParser.IsDone())
            {
                const auto Count = RequestParser.NextInputSize();
                if (Count == 0U)
                {
                    co_return std::unexpected(ProtocolFailure(Error::BadMessage));
                }
                std::size_t LargeSize{0U};
                if (Count > Chunk.size())
                {
                    LargeSize = Count;
                }
                auto LargeChunk = Session_.Mem_.template MakeBuffer<std::uint8_t>(LargeSize);
                std::span<std::uint8_t> Input;
                if (Count > Chunk.size())
                {
                    Input = std::span<std::uint8_t>(LargeChunk);
                }
                else
                {
                    Input = std::span<std::uint8_t>(Chunk).first(Count);
                }
                const auto Read = co_await Record_.ReadExact(Input);
                if (Read.Failure.Failed())
                {
                    co_return std::unexpected(Read.Failure);
                }
                ParseError.clear();
                RequestParser.Put(Net::const_buffer(Input.data(), Input.size()), ParseError);
                if (ParseError && ParseError != NeedMore)
                {
                    co_return std::unexpected(Prism::Fault::FromNative(ParseError));
                }
            }

            const auto Now = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch())
                    .count());
            const auto Timestamp = RequestParser.TimeSec();
            std::uint64_t Difference;
            if (Now >= Timestamp)
            {
                Difference = Now - Timestamp;
            }
            else
            {
                Difference = Timestamp - Now;
            }
            if (Difference > (std::min)(Session_.TimeWindow_, ss::MaxTimestampSkewSeconds))
            {
                co_return std::unexpected(ProtocolFailure(Error::BadAuth));
            }

            auto Output = RequestParser.Get();
            const auto Salt = std::span<const std::uint8_t>(FixedWire).first<16>();
            if (!ServerSaltReplayFilter().CheckAndInsert(Salt, static_cast<std::int64_t>(Now),
                    static_cast<std::int64_t>(ss::MaxTimestampSkewSeconds) * 2))
            {
                co_return std::unexpected(ProtocolFailure(Error::BadAuth));
            }
            std::memcpy(Session_.ClientSalt_.data(), Salt.data(), Salt.size());
            if (auto ReusedCodec = RequestParser.TakeCodec();
                ReusedCodec && ReusedCodec->Key().size() == Session_.SessionKey_.size())
            {
                std::memcpy(Session_.SessionKey_.data(), ReusedCodec->Key().data(),
                    Session_.SessionKey_.size());
                Record_.ConfigureDecoder(std::move(*ReusedCodec));
            }
            else
            {
                ss::SessionKey(Session_.Psk_, Salt, Session_.SessionKey_);
                Record_.ConfigureDecoder(ss::ChunkCodec(Session_.SessionKey_, 2));
            }
            co_return Output;
        }

        /**
         * @brief 将协议错误映射为失败值。
         * @param Value 协议错误。
         * @return 映射后的失败值。
         */
        [[nodiscard]] static auto ProtocolFailure(const Error Value) noexcept
            -> Prism::Fault::Failure
        {
            return {Prism::Fault::Detail::MapProtocolCategoryValue(static_cast<int>(Value)), {}};
        }

        /** @brief 借用的会话状态。 */
        Session& Session_;
        /** @brief 借用的记录构建与解析器。 */
        Record& Record_;
    };

} // namespace Prism::Shadowsocks2022::detail
