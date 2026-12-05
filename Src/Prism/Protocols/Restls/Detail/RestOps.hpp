/** @file RestOps.hpp @brief ReSTLS 数据帧处理与明文读写实现。 */
#pragma once

#include <Prism/Protocols/Restls/Detail/Conn.hpp>

namespace Prism::Restls::Detail
{
    template <Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto Conn<Memory>::ReadPartial(std::span<std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        if (!NextLayer_ || !Handshaken_)
        {
            co_return Prism::IoResult{0, ToFaultFailure(ProtocolFailure(Error::NotOpen))};
        }
        if (Buffer.empty())
        {
            co_return Prism::IoResult{};
        }

        while (true)
        {
            if (const auto Count = DrainPendingRead(Buffer))
            {
                co_return Prism::IoResult{*Count, {}};
            }

            auto Wire = co_await ReadFrame();
            if (!Wire)
            {
                co_return Prism::IoResult{0, ToFaultFailure(Wire.error())};
            }

            auto [DecodeError, Decoded] = DecodeDataFrame(*Wire);
            if (DecodeError != Error::None)
            {
                co_return Prism::IoResult{0, ToFaultFailure(ProtocolFailure(DecodeError))};
            }

            const auto Consumed = co_await ConsumeDataFrame(std::move(Decoded));
            if (!Consumed)
            {
                co_return Prism::IoResult{0, ToFaultFailure(Consumed.error())};
            }
        }
    }

    template <Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto Conn<Memory>::WritePartial(std::span<const std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        if (!NextLayer_ || !Handshaken_)
        {
            co_return Prism::IoResult{0, ToFaultFailure(ProtocolFailure(Error::NotOpen))};
        }
        if (Buffer.empty())
        {
            co_return Prism::IoResult{};
        }

        const auto Count = (std::min)(Buffer.size(), MaxDataLength);
        std::vector<std::uint8_t> Data(Count);
        std::memcpy(Data.data(), Buffer.data(), Count);
        std::span<const std::uint8_t> ClientFinished;
        if (WriteDirection_ == FlowDirection::ToServer)
        {
            ClientFinished = std::span<const std::uint8_t>(ClientFinished_);
        }
        const auto [BuildError, Wire] = BuildFrame(FrameOptions{.Secret = Secret_,
                                                                .ServerRandom = ServerRandom_,
                                                                .Direction = WriteDirection_,
                                                                .Counter = WriteCounter_,
                                                                .ClientFinished = ClientFinished,
                                                                .Data = Data,
                                                                .PaddingLength = 0,
                                                                .Command = CmdTypeNoop,
                                                                .CommandArgument = 0});
        if (BuildError != Error::None)
        {
            co_return Prism::IoResult{0, ToFaultFailure(ProtocolFailure(BuildError))};
        }

        const auto Sent = co_await SendAll(Wire);
        if (!Sent)
        {
            co_return Prism::IoResult{0, ToFaultFailure(Sent.error())};
        }
        ++WriteCounter_;
        if (WriteDirection_ == FlowDirection::ToServer && !ClientFinished_.empty())
        {
            ClientFinished_.clear();
        }
        co_return Prism::IoResult{Count, {}};
    }

    template <Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto Conn<Memory>::DecodeDataFrame(const std::vector<std::uint8_t>& Wire)
        -> std::pair<Error, DecodedFrame>
    {
        std::span<const std::uint8_t> ClientFinished;
        if (ReadDirection_ == FlowDirection::ToServer)
        {
            ClientFinished = std::span<const std::uint8_t>(ClientFinished_);
        }
        DecodedFrame Decoded;
        auto DecodeError = DecodeFrame(Wire,
                                       DecodeOptions{.Secret = Secret_,
                                                     .ServerRandom = ServerRandom_,
                                                     .Direction = ReadDirection_,
                                                     .Counter = ReadCounter_,
                                                     .ClientFinished = ClientFinished},
                                       Decoded);
        if (DecodeError == Error::BadAuth)
        {
            // Restls clients may advance a direction counter for an empty/control write.
            for (int Delta = -5; Delta <= 5; ++Delta)
            {
                if (Delta == 0 || (Delta < 0 && ReadCounter_ < static_cast<std::uint64_t>(-Delta)))
                {
                    continue;
                }
                std::uint64_t CandidateCounter;
                if (Delta < 0)
                {
                    CandidateCounter = ReadCounter_ - static_cast<std::uint64_t>(-Delta);
                }
                else
                {
                    CandidateCounter = ReadCounter_ + static_cast<std::uint64_t>(Delta);
                }
                DecodedFrame Candidate;
                const auto CandidateError = DecodeFrame(Wire,
                                                        DecodeOptions{.Secret = Secret_,
                                                                      .ServerRandom = ServerRandom_,
                                                                      .Direction = ReadDirection_,
                                                                      .Counter = CandidateCounter,
                                                                      .ClientFinished = ClientFinished},
                                                        Candidate);
                if (CandidateError == Error::None)
                {
                    ReadCounter_ = CandidateCounter;
                    Decoded = std::move(Candidate);
                    DecodeError = Error::None;
                    break;
                }
            }
        }
        if (DecodeError == Error::BadAuth && Tls13EncryptedCloseNotify_ && ReadCounter_ > 0 &&
            Wire.size() == TlsHdrlen + 19U && Wire[0] == TlsApplicationData)
        {
            return {Error::UnexpectedEof, {}};
        }
        return {DecodeError, std::move(Decoded)};
    }

    template <Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto Conn<Memory>::ConsumeDataFrame(DecodedFrame Frame)
        -> Net::awaitable<Result<void>>
    {
        if (Frame.Command == CmdTypeResponse && Frame.CommandArgument > 0U)
        {
            for (std::uint8_t Index = 0; Index < Frame.CommandArgument; ++Index)
            {
                const auto Sent = co_await SendResponseControl();
                if (!Sent)
                    co_return std::unexpected(Sent.error());
            }
        }

        ++ReadCounter_;
        if (ReadDirection_ == FlowDirection::ToServer && !ClientFinished_.empty())
        {
            ClientFinished_.clear();
        }
        if (Frame.Data.size() == RandomResponseMagic.size() &&
            std::equal(Frame.Data.begin(), Frame.Data.end(),
                       reinterpret_cast<const std::uint8_t*>(RandomResponseMagic.data())))
        {
            co_return Result<void>{};
        }
        PendingReadPayload_ = std::move(Frame.Data);
        PendingReadOffset_ = 0;
        co_return Result<void>{};
    }
} // namespace Prism::Restls::Detail
