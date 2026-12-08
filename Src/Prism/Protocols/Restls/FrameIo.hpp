/** @file FrameIo.hpp @brief ReSTLS 数据帧处理与明文读写实现。 */
#pragma once

#include <Prism/Protocols/Restls/Detail/Session.hpp>

namespace Prism::Restls::Detail
{
    template <Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto RestlsSession<Memory>::ReadPartial(std::span<std::byte> Buffer)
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

            const auto WireResult = co_await ReadFrameInto();
            if (!WireResult)
            {
                co_return Prism::IoResult{0, ToFaultFailure(WireResult.error())};
            }

            DecodedFrameView Decoded;
            const auto DecodeError = DecodeDataFrame(ReadWireBuffer_, Decoded);
            if (DecodeError != Error::None)
            {
                co_return Prism::IoResult{0, ToFaultFailure(ProtocolFailure(DecodeError))};
            }

            const auto Consumed = co_await ConsumeDataFrame(Decoded, Buffer);
            if (!Consumed)
            {
                co_return Prism::IoResult{0, ToFaultFailure(Consumed.error())};
            }
            if (*Consumed > 0U)
            {
                co_return Prism::IoResult{*Consumed, {}};
            }
        }
    }

    template <Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto RestlsSession<Memory>::WritePartial(std::span<const std::byte> Buffer)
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
        const std::span<const std::uint8_t> Data(reinterpret_cast<const std::uint8_t*>(Buffer.data()), Count);
        std::span<const std::uint8_t> ClientFinished;
        if (WriteDirection_ == FlowDirection::ToServer)
        {
            ClientFinished = std::span<const std::uint8_t>(ClientFinished_);
        }
        const auto BuildError = BuildFrameInto(
            FrameOptions{.Secret = Secret_,
                .ServerRandom = ServerRandom_,
                .Direction = WriteDirection_,
                .Counter = WriteCounter_,
                .ClientFinished = ClientFinished,
                .Data = Data,
                .PaddingLength = 0,
                .Command = CmdTypeNoop,
                .CommandArgument = 0},
            WriteWireBuffer_, &WriteBaseHasher_);
        if (BuildError != Error::None)
        {
            co_return Prism::IoResult{0, ToFaultFailure(ProtocolFailure(BuildError))};
        }

        const auto Sent = co_await SendAll(WriteWireBuffer_);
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
    [[nodiscard]] inline auto RestlsSession<Memory>::DecodeDataFrame(std::span<const std::uint8_t> Wire,
        DecodedFrameView& Output)
        -> Error
    {
        std::span<const std::uint8_t> ClientFinished;
        if (ReadDirection_ == FlowDirection::ToServer)
        {
            ClientFinished = std::span<const std::uint8_t>(ClientFinished_);
        }
        auto DecodeError = DecodeFrameView(Wire,
            DecodeOptions{.Secret = Secret_,
                .ServerRandom = ServerRandom_,
                .Direction = ReadDirection_,
                .Counter = ReadCounter_,
                .ClientFinished = ClientFinished,
                .BaseHasher = &ReadBaseHasher_},
            Output);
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
                DecodedFrameView Candidate;
                const auto CandidateError = DecodeFrameView(Wire,
                    DecodeOptions{.Secret = Secret_,
                        .ServerRandom = ServerRandom_,
                        .Direction = ReadDirection_,
                        .Counter = CandidateCounter,
                        .ClientFinished = ClientFinished,
                        .BaseHasher = &ReadBaseHasher_},
                    Candidate);
                if (CandidateError == Error::None)
                {
                    ReadCounter_ = CandidateCounter;
                    Output = Candidate;
                    DecodeError = Error::None;
                    break;
                }
            }
        }
        if (DecodeError == Error::BadAuth && Tls13EncryptedCloseNotify_ && ReadCounter_ > 0 &&
            Wire.size() == TlsHdrlen + 19U && Wire[0] == TlsApplicationData)
        {
            return Error::UnexpectedEof;
        }
        return DecodeError;
    }

    template <Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto RestlsSession<Memory>::ConsumeDataFrame(DecodedFrameView Frame,
        std::span<std::byte> Buffer)
        -> Net::awaitable<Result<std::size_t>>
    {
        if (Frame.Command == CmdTypeResponse && Frame.CommandArgument > 0U)
        {
            for (std::uint8_t Index = 0; Index < Frame.CommandArgument; ++Index)
            {
                const auto Sent = co_await SendResponseControl();
                if (!Sent)
                {
                    co_return std::unexpected(Sent.error());
                }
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
            co_return Result<std::size_t>{0U};
        }
        if (Frame.Data.empty())
        {
            co_return Result<std::size_t>{0U};
        }

        const auto CopyCount = (std::min)(Buffer.size(), Frame.Data.size());
        std::memcpy(Buffer.data(), Frame.Data.data(), CopyCount);
        if (CopyCount < Frame.Data.size())
        {
            PendingReadPayload_.assign(Frame.Data.begin() + static_cast<std::ptrdiff_t>(CopyCount),
                Frame.Data.end());
            PendingReadOffset_ = 0;
        }
        co_return Result<std::size_t>{CopyCount};
    }
} // namespace Prism::Restls::Detail
