/** @file RecOps.hpp @brief Shadowsocks 2022 记录分块收发实现。 */
#pragma once

#include <Prism/Protocols/Shadowsocks2022/Connection/ConnRecord.hpp>

namespace Prism::Shadowsocks2022::detail
{
    template <Prism::Memory::Restrict Memory, std::size_t WindowRecordCount>
    [[nodiscard]] inline auto ConnRecord<Memory, WindowRecordCount>::SendBytes(std::span<const std::uint8_t> Data) const
        -> Net::awaitable<Prism::Fault::Failure>
    {
        if (!RelayStream_ && !Session_.NextLayer_)
        {
            co_return Prism::Fault::Failure{Prism::Fault::Code::IoError};
        }
        std::size_t Done = 0;
        while (Done < Data.size())
        {
            const auto Part = co_await WriteLower(Prism::AsBytes(Data.subspan(Done)));
            const auto Count = Part.Bytes;
            if (Count > Data.size() - Done)
            {
                co_return Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument, Part.Failure.Native};
            }
            if (Part.Failure.Failed())
                co_return Part.Failure;
            if (Count == 0)
                co_return Prism::Fault::Failure{Prism::Fault::Code::IoError};
            Done += Count;
        }
        co_return Prism::Fault::Failure{};
    }

    template <Prism::Memory::Restrict Memory, std::size_t WindowRecordCount>
    [[nodiscard]] inline auto ConnRecord<Memory, WindowRecordCount>::ReadPartial(std::span<std::byte> Buffer, Prism::Fault::Failure& Failure)
        -> Net::awaitable<std::size_t>
    {
        if (!Session_.Handshaken_)
        {
            Failure = WireFailure(Error::NotOpen);
            co_return 0;
        }
        if (!Decoder_)
        {
            Failure = WireFailure(Error::NotOpen);
            co_return 0;
        }
        if (Buffer.empty())
        {
            Failure = {};
            co_return 0;
        }
        while (Session_.PlainOff_ >= Session_.PlainRx_.size())
        {
            if (ReadFailure_)
            {
                Failure = *ReadFailure_;
                co_return 0;
            }
            if (Session_.Eof_)
            {
                Failure = Prism::Fault::Failure{Prism::Fault::Code::Eof};
                co_return 0;
            }
            std::size_t DirectBytes = 0;
            Failure = co_await ReadChunk(Buffer, DirectBytes);
            if (Failure.Failed())
            {
                co_return 0;
            }
            if (DirectBytes != 0U)
            {
                co_return DirectBytes;
            }
            if (Session_.Eof_)
            {
                Failure = Prism::Fault::Failure{Prism::Fault::Code::Eof};
                co_return 0;
            }
        }
        const auto Count = (std::min)(Buffer.size(), Session_.PlainRx_.size() - Session_.PlainOff_);
        std::memcpy(Buffer.data(), Session_.PlainRx_.data() + Session_.PlainOff_, Count);
        Session_.PlainOff_ += Count;
        Failure = {};
        co_return Count;
    }

    template <Prism::Memory::Restrict Memory, std::size_t WindowRecordCount>
    [[nodiscard]] inline auto ConnRecord<Memory, WindowRecordCount>::WritePartial(std::span<const std::byte> Buffer, CipherBuffer& Output,
                                    Prism::Fault::Failure& Failure)
        -> Net::awaitable<std::size_t>
    {
        if (!Session_.Handshaken_)
        {
            Failure = WireFailure(Error::NotOpen);
            co_return 0;
        }
        if (Buffer.empty())
        {
            Failure = {};
            co_return 0;
        }
        if (!Encoder_)
        {
            Failure = WireFailure(Error::NotOpen);
            co_return 0;
        }
        if (WriteFailure_)
        {
            Failure = *WriteFailure_;
            co_return 0;
        }

        std::size_t Done = 0;
        const auto OutputCapacity =
            (std::min)(static_cast<std::size_t>(ss::MaxChunkSize), Buffer.size()) + 2 * ss::AeadTagLen +
            2;
        if (Output.size() < OutputCapacity)
        {
            Output.resize(OutputCapacity);
        }
        while (Done < Buffer.size())
        {
            const auto Count =
                (std::min)(static_cast<std::size_t>(ss::MaxChunkSize), Buffer.size() - Done);
            const auto Encoded = Encoder_->Seal(Prism::AsU8(Buffer.subspan(Done, Count)), Output);
            if (Encoded == 0)
            {
                Failure = WireFailure(Error::BadLength);
                co_return Done;
            }
            const auto SendFailure =
                co_await SendBytes(std::span<const std::uint8_t>(Output.data(), Encoded));
            if (SendFailure.Failed())
            {
                WriteFailure_ = SendFailure;
                Failure = SendFailure;
                co_return Done;
            }
            Done += Count;
        }
        Failure = {};
        co_return Buffer.size();
    }

    template <Prism::Memory::Restrict Memory, std::size_t WindowRecordCount>
    [[nodiscard]] inline auto ConnRecord<Memory, WindowRecordCount>::ReadChunk(std::span<std::byte> Buffer, std::size_t& DirectBytes)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        std::array<std::uint8_t, ss::LenBlockSize> Header{};
        const auto HeaderResult = co_await ReadWindow_.ReceiveExact(std::span<std::uint8_t>(Header));
        if (!HeaderResult)
        {
            auto Cause = HeaderResult.error().Cause;
            if (Cause.Code == Prism::Fault::Code::Eof && HeaderResult.error().Consumed != 0U)
            {
                Cause = TruncatedFailure(Cause);
            }
            co_return RememberReadFailure(Cause);
        }
        if (*HeaderResult == RecWindow<Memory, WindowRecordCount>::Status::CleanEof)
        {
            Session_.Eof_ = true;
            co_return Prism::Fault::Failure{};
        }

        const auto Length = Decoder_->OpenLen(Header);
        if (!Length)
        {
            co_return RememberReadFailure(WireFailure(Error::BadAuth));
        }
        const auto EncodedBytes = *Length + ss::AeadTagLen;
        const auto PayloadResult = co_await ReadWindow_.Ensure(EncodedBytes);
        if (PayloadResult.Failed())
        {
            auto Cause = PayloadResult;
            if (Cause.Code == Prism::Fault::Code::Eof)
            {
                Cause = TruncatedFailure(Cause);
            }
            co_return RememberReadFailure(Cause);
        }
        const auto Encoded = ReadWindow_.Take(EncodedBytes);
        const bool Direct = Buffer.size() >= *Length;
        bool Opened;
        if (Direct)
        {
            Opened = Decoder_->OpenPayloadTo(Encoded, Prism::AsU8(Buffer.first(*Length)));
        }
        else
        {
            Opened = Decoder_->OpenPayload(Encoded, Session_.PlainRx_) != 0;
        }
        if (!Opened)
        {
            co_return RememberReadFailure(WireFailure(Error::BadAuth));
        }
        if (Direct)
        {
            DirectBytes = *Length;
            co_return Prism::Fault::Failure{};
        }
        Session_.PlainOff_ = 0;
        co_return Prism::Fault::Failure{};
    }
} // namespace Prism::Shadowsocks2022::detail
