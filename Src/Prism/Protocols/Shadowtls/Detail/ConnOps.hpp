/** @file ConnOps.hpp @brief ShadowTLS 握手与记录读写实现。 */
#pragma once

#include <Prism/Protocols/Shadowtls/Detail/Conn.hpp>

namespace Prism::Shadowtls::Detail
{
    template <Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto Conn<Memory>::WriteHandshake(std::span<const std::uint8_t> ServerRandom,
                                       std::span<const std::uint8_t> ClientRandom)
        -> Net::awaitable<Result<void>>
    {
        if (!NextLayer_ || ServerRandom.size() != TlsRndSize || ClientRandom.size() != TlsRndSize)
        {
            co_return std::unexpected(FailureFromError(Error::BadLength));
        }
        Handshaken_ = false;
        WriteProtector_.reset();
        Reader_.ResetProtection();
        ServerRandom_.clear();
        ClientHelloWire_.clear();
        std::vector<std::uint8_t> Hello = Wire::BuildClientHello(ClientRandom);

        // 构造 SessionId：前 28 字节固定模式 + 末尾 4 字节 HMAC
        std::array<std::uint8_t, TlsSessionIdSz> SessionId{};
        for (std::size_t I = 0; I < TlsSessionIdSz - HmacSize; ++I)
            SessionId[I] = static_cast<std::uint8_t>(I * 7 + 3);

        const auto HmacHello = std::span<const std::uint8_t>(Hello).subspan(TlsHdrsize);
        auto Err = GenerateSessionId(SessionIdInput{Password_, HmacHello, SessionId});
        if (Err != Error::None)
        {
            co_return std::unexpected(FailureFromError(Err));
        }
        std::memcpy(Hello.data() + TlsHdrsize + SessionIdStart, SessionId.data(),
                    TlsSessionIdSz);

        auto Sent = co_await Io::SendBytes(NextLayer_, Hello);
        if (!Sent) co_return std::unexpected(Sent.error());

        // 保存会话状态
        ServerRandom_.assign(ServerRandom.begin(), ServerRandom.end());
        Handshaken_ = true;
        co_return Result<void>{};
    }

    template <Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto Conn<Memory>::ReadHandshake()
        -> Net::awaitable<Result<void>>
    {
        if (!NextLayer_)
        {
            co_return std::unexpected(FailureFromError(Error::NotOpen));
        }
        Handshaken_ = false;
        WriteProtector_.reset();
        Reader_.ResetProtection();
        ServerRandom_.clear();
        ClientHelloWire_.clear();
        // 完整 hello：TLS 头 + 握手头 + version + random + sidLen + SessionId + 尾部
        constexpr std::size_t HelloLen = TlsHdrsize + SessionIdStart + TlsSessionIdSz + 16;
        std::vector<std::uint8_t> Hello(HelloLen);
        auto Read = co_await Io::ReadExact(NextLayer_, Hello, Reader_.Terminal());
        if (!Read) co_return std::unexpected(Read.error());
        const auto HelloSpan = AsBytes(Hello);
        if (!VerifyClientHello(Password_, HelloSpan))
        {
            co_return std::unexpected(FailureFromError(Error::BadAuth, Hello.size()));
        }
        Handshaken_ = true;
        co_return Result<void>{};
    }

    template <Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto Conn<Memory>::ReadStandardHandshake()
        -> Net::awaitable<Result<void>>
    {
        ClientHelloWire_.clear();
        if (!NextLayer_)
        {
            co_return std::unexpected(FailureFromError(Error::NotOpen));
        }
        Handshaken_ = false;
        WriteProtector_.reset();
        Reader_.ResetProtection();
        ServerRandom_.clear();
        std::array<std::uint8_t, TlsHdrsize> Header{};
        auto HeaderRead = co_await Io::ReadExact(
            NextLayer_, Header, Reader_.Terminal());
        if (!HeaderRead) co_return std::unexpected(HeaderRead.error());
        const auto Length = (static_cast<std::size_t>(Header[3]) << 8) | Header[4];
        if (Length != 0U && Reader_.Terminal())
        {
            co_return std::unexpected(*Reader_.Terminal());
        }
        if (Length > MaxTlsPlaintext)
        {
            co_return std::unexpected(FailureFromError(Error::BadLength, TlsHdrsize));
        }
        ClientHelloWire_.resize(TlsHdrsize + Length);
        std::copy(Header.begin(), Header.end(), ClientHelloWire_.begin());
        auto PayloadRead = co_await Io::ReadExact(
            NextLayer_, std::span<std::uint8_t>(ClientHelloWire_).subspan(TlsHdrsize),
            Reader_.Terminal());
        if (!PayloadRead)
        {
            ClientHelloWire_.clear();
            auto Failure = PayloadRead.error();
            Failure.Bytes += TlsHdrsize;
            Reader_.Terminal() = Failure;
            co_return std::unexpected(Failure);
        }
        ClientHelloRecord Parsed;
        const auto ParseError = ParseClientHelloRecord(ClientHelloWire_, Parsed);
        if (ParseError != Error::None)
        {
            auto Failure = FailureFromError(ParseError, ClientHelloWire_.size());
            ClientHelloWire_.clear();
            co_return std::unexpected(Failure);
        }
        if (!VerifyClientHello(Password_, AsBytes(ClientHelloWire_)))
        {
            auto Failure = FailureFromError(Error::BadAuth, ClientHelloWire_.size());
            ClientHelloWire_.clear();
            co_return std::unexpected(Failure);
        }
        Handshaken_ = true;
        co_return Result<void>{};
    }

    template <Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto Conn<Memory>::ReadPartial(std::span<std::byte> Buffer,
        Prism::Transport::ByteStream* Fast)
        -> Net::awaitable<Prism::IoResult>
    {
        if (!NextLayer_ || !Handshaken_)
            co_return Prism::IoResult{0, ToFaultFailure(FailureFromError(Error::NotOpen))};
        if (Buffer.empty())
            co_return Prism::IoResult{};
        co_return co_await Reader_.Read({NextLayer_, Buffer, Fast});
    }

    template <Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto Conn<Memory>::WritePartial(std::span<const std::byte> Buffer,
                                    Prism::Transport::ByteStream *Fast)
        -> Net::awaitable<Prism::IoResult>
    {
        if (!NextLayer_ || !Handshaken_)
            co_return Prism::IoResult{0, ToFaultFailure(FailureFromError(Error::NotOpen))};
        if (Buffer.empty()) co_return Prism::IoResult{};
        if (!WriteProtector_)
            co_return co_await NextLayer_->WriteSome(Buffer);
        const auto Count = (std::min)(Buffer.size(), MaxTlsPlaintext);
        // 编码直接进复用 scratch：消除 payload 复制与 record vector 逐帧分配；
        // HMAC 链推进与 XOR 语义由 EncodeInto 保持与原路径一致。
        if (WriteScratch_.size() < TlsHdrsize + HmacSize + Count)
            WriteScratch_.resize(TlsHdrsize + HmacSize + Count);
        const auto Encoded = WriteProtector_->EncodeInto(
            std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(Buffer.data()), Count),
            WriteScratch_);
        if (Encoded.first != Error::None)
            co_return Prism::IoResult{0, ToFaultFailure(FailureFromError(Encoded.first))};
        if (!Fast)
        {
            auto Sent = co_await Io::SendBytes(NextLayer_,
                std::span<const std::uint8_t>(WriteScratch_.data(), Encoded.second));
            if (!Sent) co_return Prism::IoResult{0, ToFaultFailure(Sent.error())};
            co_return Prism::IoResult{Count, {}};
        }
        // 叶子借用路径：write-all 语义与前门 WriteAllIo 一致，
        // WouldBlock/EOF 收敛为 IoError、其余失败保留原生 cause。
        std::size_t Written = 0;
        while (Written < Encoded.second)
        {
            const auto Piece = co_await Fast->WriteSome(
                std::span<const std::byte>(
                    reinterpret_cast<const std::byte *>(WriteScratch_.data()) + Written,
                    Encoded.second - Written));
            Written += Piece.Bytes;
            if (Piece.Failure.Failed())
            {
                Failure Cause;
                if (Piece.Failure.Code == Prism::Fault::Code::WouldBlock)
                    Cause = {Prism::Fault::Code::IoError, {}, Written};
                else
                    Cause = FailureFromFault(Piece.Failure, Written);
                co_return Prism::IoResult{0, ToFaultFailure(Cause)};
            }
            if (Piece.Bytes == 0)
            {
                co_return Prism::IoResult{0,
                    ToFaultFailure(Failure{Prism::Fault::Code::IoError, {}, Written})};
            }
        }
        co_return Prism::IoResult{Count, {}};
    }
} // namespace Prism::Shadowtls::Detail
