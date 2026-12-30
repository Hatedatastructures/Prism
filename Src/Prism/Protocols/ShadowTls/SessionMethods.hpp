/**
 * @file SessionMethods.hpp
 * @brief ShadowTLS 握手与记录读写实现。
 */
#pragma once

#include <Prism/Infra/Crypto/ReplayFilter.hpp>
#include <Prism/Protocols/ShadowTls/Session.hpp>

#include <chrono>

namespace Prism::Shadowtls::Detail
{
    /**
     * @brief 获取服务端 ShadowTLS ClientHello 防重放过滤器。
     * @return 进程级防重放过滤器的引用。
     */
    [[nodiscard]] inline auto ServerHelloReplayFilter() noexcept
        -> Prism::Crypto::ReplayFilter&
    {
        static Prism::Crypto::ReplayFilter Filter;
        return Filter;
    }
    template <Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto ShadowTlsSession<Memory>::ReadStandardHandshake()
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
        auto HeaderRead = co_await Io::ReadExact(NextLayer_, Header, Reader_.Terminal());
        if (!HeaderRead)
            co_return std::unexpected(HeaderRead.error());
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
        auto PayloadRead = co_await Io::ReadExact(NextLayer_,
            std::span<std::uint8_t>(ClientHelloWire_).subspan(TlsHdrsize), Reader_.Terminal());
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
        std::array<std::uint8_t, 16> ReplayToken{};
        const auto ClientRandomOffset = TlsHdrsize + 6U;
        for (std::size_t Index = 0; Index < ReplayToken.size(); ++Index)
        {
            ReplayToken[Index] = Parsed.SessionId[Index] ^ Parsed.SessionId[Index + 16U] ^
                ClientHelloWire_[ClientRandomOffset + Index] ^
                ClientHelloWire_[ClientRandomOffset + Index + 16U];
        }
        constexpr std::int64_t ShadowTlsReplayWindowSeconds{300};
        const auto NowSeconds = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch())
                                    .count();
        if (!ServerHelloReplayFilter().CheckAndInsert(
                std::span<const std::uint8_t, 16>(ReplayToken), NowSeconds, ShadowTlsReplayWindowSeconds))
        {
            auto Failure = FailureFromError(Error::BadAuth, ClientHelloWire_.size());
            ClientHelloWire_.clear();
            co_return std::unexpected(Failure);
        }
        Handshaken_ = true;
        co_return Result<void>{};
    }

    template <Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto ShadowTlsSession<Memory>::ReadPartial(std::span<std::byte> Buffer,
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
    [[nodiscard]] inline auto ShadowTlsSession<Memory>::WritePartial(std::span<const std::byte> Buffer,
        Prism::Transport::ByteStream* Fast)
        -> Net::awaitable<Prism::IoResult>
    {
        if (!NextLayer_ || !Handshaken_)
            co_return Prism::IoResult{0, ToFaultFailure(FailureFromError(Error::NotOpen))};
        if (Buffer.empty())
            co_return Prism::IoResult{};
        if (!WriteProtector_)
            co_return co_await NextLayer_->WriteSome(Buffer);
        const auto Count = (std::min)(Buffer.size(), MaxTlsPlaintext);
        // 构建直接进复用 scratch：消除 payload 复制与 record vector 逐帧分配；
        // HMAC 链推进与 XOR 语义由 EncodeInto 保持与原路径一致。
        if (WriteScratch_.size() < TlsHdrsize + HmacSize + Count)
            WriteScratch_.resize(TlsHdrsize + HmacSize + Count);
        const auto Encoded = WriteProtector_->EncodeInto(
            std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(Buffer.data()), Count),
            WriteScratch_);
        if (Encoded.first != Error::None)
            co_return Prism::IoResult{0, ToFaultFailure(FailureFromError(Encoded.first))};
        if (!Fast)
        {
            auto Sent = co_await Io::SendBytes(NextLayer_,
                std::span<const std::uint8_t>(WriteScratch_.data(), Encoded.second));
            if (!Sent)
                co_return Prism::IoResult{0, ToFaultFailure(Sent.error())};
            co_return Prism::IoResult{Count, {}};
        }
        // 叶子借用路径：write-all 语义与前门 WriteAllIo 一致，
        // WouldBlock/EOF 收敛为 IoError、其余失败保留原生 cause。
        std::size_t Written = 0;
        while (Written < Encoded.second)
        {
            const auto Piece = co_await Fast->WriteSome(
                std::span<const std::byte>(reinterpret_cast<const std::byte*>(WriteScratch_.data()) + Written,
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
