/**
 * @file Methods.hpp
 * @brief Shadowsocks 2022 记录分块收发实现。
 */
#pragma once

#include <Prism/Protocols/Proxy/Shadowsocks2022/Record/Session.hpp>

namespace Prism::Shadowsocks2022::detail
{
    template <Prism::Memory::Restrict Memory, std::size_t WindowRecordCount>
    [[nodiscard]] inline auto ConnRecord<Memory, WindowRecordCount>::SendBytes(
        std::span<const std::uint8_t> Data) const -> Net::awaitable<Prism::Fault::Failure>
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
    [[nodiscard]] inline auto ConnRecord<Memory, WindowRecordCount>::TryReadSomeSync(
        std::span<std::byte> Buffer) -> std::optional<Prism::IoResult>
    {
        if (!Session_.Handshaken_ || !Decoder_)
            return Prism::IoResult{0, WireFailure(Error::NotOpen)};
        if (Buffer.empty())
            return Prism::IoResult{};
        if (Session_.PlainOff_ < Session_.PlainRx_.size())
        {
            const auto Count = (std::min)(Buffer.size(), Session_.PlainRx_.size() - Session_.PlainOff_);
            std::memcpy(Buffer.data(), Session_.PlainRx_.data() + Session_.PlainOff_, Count);
            Session_.PlainOff_ += Count;
            return Prism::IoResult{Count, {}};
        }
        if (ReadFailure_)
            return Prism::IoResult{0, *ReadFailure_};
        if (Session_.Eof_)
            return Prism::IoResult{0, Prism::Fault::Failure{Prism::Fault::Code::Eof}};
        if (!ReadWindow_.IsLowerReady())
            return Prism::IoResult{0, RememberReadFailure(WireFailure(Error::NotOpen))};

        std::size_t DirectBytes = 0U;
        while (DirectBytes < Buffer.size())
        {
            if (!PendingChunkLen_)
            {
                while (ReadWindow_.Available() < ss::LenBlockSize)
                {
                    if (const auto& Pending = ReadWindow_.PendingFailure())
                    {
                        if (Pending->Code == Prism::Fault::Code::Eof && ReadWindow_.Available() == 0U)
                        {
                            if (DirectBytes != 0U)
                                return Prism::IoResult{DirectBytes, {}};
                            Session_.Eof_ = true;
                            return Prism::IoResult{0, Prism::Fault::Failure{Prism::Fault::Code::Eof}};
                        }
                        auto Cause = *Pending;
                        if (Cause.Code == Prism::Fault::Code::Eof)
                            Cause = TruncatedFailure(Cause);
                        const auto Recorded = RememberReadFailure(Cause);
                        if (DirectBytes != 0U)
                            return Prism::IoResult{DirectBytes, {}};
                        return Prism::IoResult{0, Recorded};
                    }
                    if (!ReadWindow_.TryFillSync(ss::LenBlockSize))
                    {
                        if (DirectBytes != 0U)
                            return Prism::IoResult{DirectBytes, {}};
                        return std::nullopt;
                    }
                }
                const auto Header = ReadWindow_.Take(ss::LenBlockSize);
                const auto Length = Decoder_->OpenLen(Header);
                if (!Length)
                {
                    const auto Recorded = RememberReadFailure(WireFailure(Error::BadAuth));
                    if (DirectBytes != 0U)
                        return Prism::IoResult{DirectBytes, {}};
                    return Prism::IoResult{0, Recorded};
                }
                PendingChunkLen_ = *Length;
            }
            const auto ChunkLen = *PendingChunkLen_;
            if (DirectBytes != 0U && Buffer.size() - DirectBytes < ChunkLen)
                return Prism::IoResult{DirectBytes, {}};
            const auto EncodedBytes = ChunkLen + ss::AeadTagLen;
            while (ReadWindow_.Available() < EncodedBytes)
            {
                if (const auto& Pending = ReadWindow_.PendingFailure())
                {
                    auto Cause = *Pending;
                    if (Cause.Code == Prism::Fault::Code::Eof)
                        Cause = TruncatedFailure(Cause);
                    const auto Recorded = RememberReadFailure(Cause);
                    if (DirectBytes != 0U)
                        return Prism::IoResult{DirectBytes, {}};
                    return Prism::IoResult{0, Recorded};
                }
                if (!ReadWindow_.TryFillSync(EncodedBytes))
                {
                    if (DirectBytes != 0U)
                        return Prism::IoResult{DirectBytes, {}};
                    return std::nullopt;
                }
            }
            const auto Encoded = ReadWindow_.Take(EncodedBytes);
            PendingChunkLen_.reset();
            if (DirectBytes == 0U && Buffer.size() < ChunkLen)
            {
                if (Decoder_->OpenPayload(Encoded, Session_.PlainRx_) == 0U)
                    return Prism::IoResult{0, RememberReadFailure(WireFailure(Error::BadAuth))};
                Session_.PlainOff_ = 0U;
                const auto Count = (std::min)(Buffer.size(), Session_.PlainRx_.size());
                std::memcpy(Buffer.data(), Session_.PlainRx_.data(), Count);
                Session_.PlainOff_ = Count;
                return Prism::IoResult{Count, {}};
            }
            if (!Decoder_->OpenPayloadTo(Encoded, Prism::AsU8(Buffer.subspan(DirectBytes, ChunkLen))))
            {
                const auto Recorded = RememberReadFailure(WireFailure(Error::BadAuth));
                if (DirectBytes != 0U)
                    return Prism::IoResult{DirectBytes, {}};
                return Prism::IoResult{0, Recorded};
            }
            DirectBytes += ChunkLen;
        }
        return Prism::IoResult{DirectBytes, {}};
    }

    template <Prism::Memory::Restrict Memory, std::size_t WindowRecordCount>
    [[nodiscard]] inline auto ConnRecord<Memory, WindowRecordCount>::ReadPartial(std::span<std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        if (const auto Sync = TryReadSomeSync(Buffer))
            co_return *Sync;

        std::size_t DirectBytes = 0U;
        while (DirectBytes < Buffer.size())
        {
            if (!PendingChunkLen_)
            {
                while (ReadWindow_.Available() < ss::LenBlockSize)
                {
                    if (const auto& Pending = ReadWindow_.PendingFailure())
                    {
                        if (Pending->Code == Prism::Fault::Code::Eof && ReadWindow_.Available() == 0U)
                        {
                            if (DirectBytes != 0U)
                                co_return Prism::IoResult{DirectBytes, {}};
                            Session_.Eof_ = true;
                            co_return Prism::IoResult{0, Prism::Fault::Failure{Prism::Fault::Code::Eof}};
                        }
                        auto Cause = *Pending;
                        if (Cause.Code == Prism::Fault::Code::Eof)
                            Cause = TruncatedFailure(Cause);
                        const auto Recorded = RememberReadFailure(Cause);
                        if (DirectBytes != 0U)
                            co_return Prism::IoResult{DirectBytes, {}};
                        co_return Prism::IoResult{0, Recorded};
                    }
                    if (ReadWindow_.TryFillSync(ss::LenBlockSize))
                        continue;
                    if (DirectBytes != 0U)
                        co_return Prism::IoResult{DirectBytes, {}};
                    const auto Dest = ReadWindow_.PrepareFillSpace(ss::LenBlockSize);
                    if (Dest.empty())
                        continue;
                    Prism::IoResult Part;
                    if (RelayStream_)
                        Part = co_await RelayStream_->ReadSome(Dest);
                    else
                        Part = co_await Session_.NextLayer_->ReadSome(Dest);
                    ReadWindow_.CommitFillResult(Part, Dest.size());
                }
                const auto Header = ReadWindow_.Take(ss::LenBlockSize);
                const auto Length = Decoder_->OpenLen(Header);
                if (!Length)
                {
                    const auto Recorded = RememberReadFailure(WireFailure(Error::BadAuth));
                    if (DirectBytes != 0U)
                        co_return Prism::IoResult{DirectBytes, {}};
                    co_return Prism::IoResult{0, Recorded};
                }
                PendingChunkLen_ = *Length;
            }
            const auto ChunkLen = *PendingChunkLen_;
            if (DirectBytes != 0U && Buffer.size() - DirectBytes < ChunkLen)
                co_return Prism::IoResult{DirectBytes, {}};
            const auto EncodedBytes = ChunkLen + ss::AeadTagLen;
            while (ReadWindow_.Available() < EncodedBytes)
            {
                if (const auto& Pending = ReadWindow_.PendingFailure())
                {
                    auto Cause = *Pending;
                    if (Cause.Code == Prism::Fault::Code::Eof)
                        Cause = TruncatedFailure(Cause);
                    const auto Recorded = RememberReadFailure(Cause);
                    if (DirectBytes != 0U)
                        co_return Prism::IoResult{DirectBytes, {}};
                    co_return Prism::IoResult{0, Recorded};
                }
                if (ReadWindow_.TryFillSync(EncodedBytes))
                    continue;
                if (DirectBytes != 0U)
                    co_return Prism::IoResult{DirectBytes, {}};
                const auto Dest = ReadWindow_.PrepareFillSpace(EncodedBytes);
                if (Dest.empty())
                    continue;
                Prism::IoResult Part;
                if (RelayStream_)
                    Part = co_await RelayStream_->ReadSome(Dest);
                else
                    Part = co_await Session_.NextLayer_->ReadSome(Dest);
                ReadWindow_.CommitFillResult(Part, Dest.size());
            }
            const auto Encoded = ReadWindow_.Take(EncodedBytes);
            PendingChunkLen_.reset();
            if (DirectBytes == 0U && Buffer.size() < ChunkLen)
            {
                if (Decoder_->OpenPayload(Encoded, Session_.PlainRx_) == 0U)
                    co_return Prism::IoResult{0, RememberReadFailure(WireFailure(Error::BadAuth))};
                Session_.PlainOff_ = 0U;
                const auto Count = (std::min)(Buffer.size(), Session_.PlainRx_.size());
                std::memcpy(Buffer.data(), Session_.PlainRx_.data(), Count);
                Session_.PlainOff_ = Count;
                co_return Prism::IoResult{Count, {}};
            }
            if (!Decoder_->OpenPayloadTo(Encoded, Prism::AsU8(Buffer.subspan(DirectBytes, ChunkLen))))
            {
                const auto Recorded = RememberReadFailure(WireFailure(Error::BadAuth));
                if (DirectBytes != 0U)
                    co_return Prism::IoResult{DirectBytes, {}};
                co_return Prism::IoResult{0, Recorded};
            }
            DirectBytes += ChunkLen;
        }
        co_return Prism::IoResult{DirectBytes, {}};
    }

    template <Prism::Memory::Restrict Memory, std::size_t WindowRecordCount>
    [[nodiscard]] inline auto ConnRecord<Memory, WindowRecordCount>::TryWriteSomeSync(
        std::span<const std::byte> Buffer) -> std::optional<Prism::IoResult>
    {
        if (!Session_.Handshaken_ || !Encoder_)
            return Prism::IoResult{0, WireFailure(Error::NotOpen)};
        if (Buffer.empty())
            return Prism::IoResult{};
        if (WriteFailure_)
            return Prism::IoResult{0, *WriteFailure_};
        if (!RelayStream_ || PendingWriteOff_ < PendingWriteEnd_)
            return std::nullopt;

        constexpr std::size_t MaxSyncPlain = 65500U;
        constexpr std::size_t ChunkOverhead = ss::LenBlockSize + ss::AeadTagLen;
        const auto BatchPlain = (std::min)(Buffer.size(), MaxSyncPlain);
        const auto OutputCapacity = BatchPlain + ChunkOverhead;
        if (WriteEncoded_.size() < OutputCapacity)
            WriteEncoded_.resize(OutputCapacity);
        const auto BatchEncoded = Encoder_->SealTo(Prism::AsU8(Buffer.first(BatchPlain)),
            std::span<std::uint8_t>(WriteEncoded_));
        if (BatchEncoded == 0U)
            return Prism::IoResult{0, WireFailure(Error::BadLength)};

        std::size_t Sent = 0U;
        while (Sent < BatchEncoded)
        {
            const auto Slice = Prism::AsBytes(
                std::span<const std::uint8_t>(WriteEncoded_.data() + Sent, BatchEncoded - Sent));
            const auto Part = RelayStream_->TryWriteSomeSync(Slice);
            if (!Part)
            {
                PendingWriteOff_ = Sent;
                PendingWriteEnd_ = BatchEncoded;
                PendingWritePlain_ = BatchPlain;
                return std::nullopt;
            }
            if (Part->Bytes > BatchEncoded - Sent)
            {
                WriteFailure_ =
                    Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument, Part->Failure.Native};
                return Prism::IoResult{0, *WriteFailure_};
            }
            if (Part->Failure.Failed())
            {
                WriteFailure_ = Part->Failure;
                return Prism::IoResult{0, *WriteFailure_};
            }
            if (Part->Bytes == 0U)
            {
                WriteFailure_ = Prism::Fault::Failure{Prism::Fault::Code::IoError};
                return Prism::IoResult{0, *WriteFailure_};
            }
            Sent += Part->Bytes;
        }
        return Prism::IoResult{BatchPlain, {}};
    }

    template <Prism::Memory::Restrict Memory, std::size_t WindowRecordCount>
    [[nodiscard]] inline auto ConnRecord<Memory, WindowRecordCount>::DrainPendingWrite()
        -> Net::awaitable<Prism::Fault::Failure>
    {
        if (!RelayStream_ && !Session_.NextLayer_)
            co_return Prism::Fault::Failure{Prism::Fault::Code::IoError};
        while (PendingWriteOff_ < PendingWriteEnd_)
        {
            const auto Remaining = PendingWriteEnd_ - PendingWriteOff_;
            const auto Slice =
                Prism::AsBytes(std::span<const std::uint8_t>(WriteEncoded_.data() + PendingWriteOff_, Remaining));
            Prism::IoResult Part;
            if (RelayStream_)
                Part = co_await RelayStream_->WriteSome(Slice);
            else
                Part = co_await Session_.NextLayer_->WriteSome(Slice);
            if (Part.Bytes > Remaining)
                co_return Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument, Part.Failure.Native};
            if (Part.Failure.Failed())
                co_return Part.Failure;
            if (Part.Bytes == 0U)
                co_return Prism::Fault::Failure{Prism::Fault::Code::IoError};
            PendingWriteOff_ += Part.Bytes;
        }
        PendingWriteOff_ = 0U;
        PendingWriteEnd_ = 0U;
        co_return Prism::Fault::Failure{};
    }

    template <Prism::Memory::Restrict Memory, std::size_t WindowRecordCount>
    [[nodiscard]] inline auto ConnRecord<Memory, WindowRecordCount>::WritePartial(
        std::span<const std::byte> Buffer, CipherBuffer& Output) -> Net::awaitable<Prism::IoResult>
    {
        if (!Session_.Handshaken_ || !Encoder_)
            co_return Prism::IoResult{0, WireFailure(Error::NotOpen)};
        if (Buffer.empty())
            co_return Prism::IoResult{};
        if (WriteFailure_)
            co_return Prism::IoResult{0, *WriteFailure_};

        std::size_t Done = 0U;
        if (PendingWriteOff_ < PendingWriteEnd_)
        {
            const auto Flushed = co_await DrainPendingWrite();
            if (Flushed.Failed())
            {
                WriteFailure_ = Flushed;
                co_return Prism::IoResult{0, Flushed};
            }
            Done = (std::min)(Buffer.size(), std::exchange(PendingWritePlain_, 0U));
            if (Done >= Buffer.size())
                co_return Prism::IoResult{Done, {}};
        }

        constexpr std::size_t MaxBatchChunks = 2U;
        constexpr std::size_t ChunkOverhead = ss::LenBlockSize + ss::AeadTagLen;
        constexpr std::size_t MaxBatchPlain = MaxBatchChunks * static_cast<std::size_t>(ss::MaxChunkSize);
        const auto PlannedPlain = (std::min)(MaxBatchPlain, Buffer.size() - Done);
        const auto PlannedChunks =
            (PlannedPlain + static_cast<std::size_t>(ss::MaxChunkSize) - 1U) /
            static_cast<std::size_t>(ss::MaxChunkSize);
        const auto OutputCapacity = PlannedPlain + PlannedChunks * ChunkOverhead;
        if (Output.size() < OutputCapacity)
            Output.resize(OutputCapacity);

        while (Done < Buffer.size())
        {
            std::size_t BatchPlain = 0U;
            std::size_t BatchEncoded = 0U;
            std::size_t Chunks = 0U;
            bool EncodeFailed = false;
            while (Chunks < MaxBatchChunks && Done + BatchPlain < Buffer.size())
            {
                const auto Count = (std::min)(static_cast<std::size_t>(ss::MaxChunkSize),
                    Buffer.size() - Done - BatchPlain);
                const auto Encoded = Encoder_->SealTo(Prism::AsU8(Buffer.subspan(Done + BatchPlain, Count)),
                    std::span<std::uint8_t>(Output).subspan(BatchEncoded));
                if (Encoded == 0U)
                {
                    EncodeFailed = true;
                    break;
                }
                BatchPlain += Count;
                BatchEncoded += Encoded;
                ++Chunks;
            }
            if (BatchEncoded != 0U)
            {
                if (!RelayStream_ && !Session_.NextLayer_)
                {
                    WriteFailure_ = Prism::Fault::Failure{Prism::Fault::Code::IoError};
                    co_return Prism::IoResult{Done, *WriteFailure_};
                }
                std::size_t Sent = 0U;
                Prism::Fault::Failure SendFailure;
                while (Sent < BatchEncoded)
                {
                    const auto Slice = Prism::AsBytes(
                        std::span<const std::uint8_t>(Output.data() + Sent, BatchEncoded - Sent));
                    Prism::IoResult Part;
                    if (RelayStream_)
                    {
                        if (const auto SyncPart = RelayStream_->TryWriteSomeSync(Slice))
                            Part = *SyncPart;
                        else
                            Part = co_await RelayStream_->WriteSome(Slice);
                    }
                    else
                    {
                        Part = co_await Session_.NextLayer_->WriteSome(Slice);
                    }
                    const auto Count = Part.Bytes;
                    if (Count > BatchEncoded - Sent)
                    {
                        SendFailure = Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument,
                            Part.Failure.Native};
                        break;
                    }
                    if (Part.Failure.Failed())
                    {
                        SendFailure = Part.Failure;
                        break;
                    }
                    if (Count == 0U)
                    {
                        SendFailure = Prism::Fault::Failure{Prism::Fault::Code::IoError};
                        break;
                    }
                    Sent += Count;
                }
                if (SendFailure.Failed())
                {
                    WriteFailure_ = SendFailure;
                    co_return Prism::IoResult{Done, SendFailure};
                }
                Done += BatchPlain;
            }
            if (EncodeFailed)
                co_return Prism::IoResult{Done, WireFailure(Error::BadLength)};
        }
        co_return Prism::IoResult{Buffer.size(), {}};
    }
} // namespace Prism::Shadowsocks2022::detail
