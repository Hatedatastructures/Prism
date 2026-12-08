/** @file TlsReadWrite.hpp @brief Reality TLS 记录解析与明文读写实现。 */
#pragma once

#include <Prism/Protocols/Reality/Session/TlsStream.hpp>

namespace Prism::Reality::Detail
{
    [[nodiscard]] inline auto TlsStream::OpenRecord(std::span<const std::uint8_t> RecordView,
        std::span<std::uint8_t> PlaintextOut)
        -> std::pair<Prism::Error, Tls13PlaintextView>
    {
        Tls13PlaintextView View;
        if (!ReadAeadReady_)
        {
            return {Prism::Error::CryptoError, View};
        }
        if (RecordView.size() < 5U + 16U || RecordView[0] != 0x17 || RecordView[1] != 0x03 ||
            RecordView[2] != 0x03)
        {
            return {Prism::Error::BadMessage, View};
        }
        const auto Length = (static_cast<std::size_t>(RecordView[3]) << 8) | RecordView[4];
        if (Length != RecordView.size() - 5U || Length < 16U)
        {
            return {Prism::Error::BadLength, View};
        }
        const auto PlaintextLength = Length - 16U;
        if (PlaintextOut.size() < PlaintextLength || PlaintextLength == 0U)
        {
            return {Prism::Error::BadLength, View};
        }
        const auto Nonce =
            TlsDetail::Tls13Nonce(std::span<const std::uint8_t, 12>(Keys_.ClientApplicationIv), ReadSequence_);
        std::size_t OutLen = 0;
        if (EVP_AEAD_CTX_open(&ReadAead_, PlaintextOut.data(), &OutLen, PlaintextLength, Nonce.data(),
                Nonce.size(), RecordView.data() + 5U, Length, RecordView.data(), 5U) != 1 ||
            OutLen != PlaintextLength)
        {
            return {Prism::Error::CryptoError, View};
        }
        const auto Decrypted = PlaintextOut.first(PlaintextLength);
        std::size_t TypeIndex = Decrypted.size();
        while (TypeIndex > 0U && Decrypted[TypeIndex - 1U] == 0U)
        {
            --TypeIndex;
        }
        if (TypeIndex == 0U ||
            (Decrypted[TypeIndex - 1U] != 0x14 && Decrypted[TypeIndex - 1U] != 0x15 &&
                Decrypted[TypeIndex - 1U] != 0x16 && Decrypted[TypeIndex - 1U] != 0x17))
        {
            return {Prism::Error::BadMessage, View};
        }
        View.ContentType = Decrypted[TypeIndex - 1U];
        View.Data = Decrypted.first(TypeIndex - 1U);
        ++ReadSequence_;
        return {Prism::Error::None, View};
    }

    [[nodiscard]] inline auto TlsStream::SealRecord(std::span<const std::uint8_t> Data,
        std::span<std::uint8_t> Record) noexcept
        -> std::size_t
    {
        if (!WriteAeadReady_ || Data.size() > MaxTlsContentLength ||
            WriteSequence_ == (std::numeric_limits<std::uint64_t>::max)())
        {
            return 0U;
        }
        const auto PlaintextLength = Data.size() + 1U;
        const auto CiphertextLength = PlaintextLength + 16U;
        const auto RecordLength = 5U + CiphertextLength;
        if (Record.size() < RecordLength)
        {
            return 0U;
        }
        Record[0] = 0x17;
        Record[1] = 0x03;
        Record[2] = 0x03;
        Record[3] = static_cast<std::uint8_t>(CiphertextLength >> 8);
        Record[4] = static_cast<std::uint8_t>(CiphertextLength);
        const auto Nonce =
            TlsDetail::Tls13Nonce(std::span<const std::uint8_t, 12>(Keys_.ServerApplicationIv), WriteSequence_);
        const std::uint8_t ContentType = 0x17;
        std::size_t OutTagLen = 0;
        if (EVP_AEAD_CTX_seal_scatter(&WriteAead_, Record.data() + 5U, Record.data() + 5U + Data.size(),
                &OutTagLen, 17U, Nonce.data(), Nonce.size(), Data.data(), Data.size(), &ContentType, 1U,
                Record.data(), 5U) != 1 ||
            OutTagLen != 17U)
        {
            return 0U;
        }
        ++WriteSequence_;
        return RecordLength;
    }

    [[nodiscard]] inline auto TlsStream::DecodeAvailableRecords(std::span<std::byte> Buffer)
        -> std::optional<Prism::IoResult>
    {
        const auto CarryAvail = [&]() -> std::size_t { return ReadCarry_.size() - ReadCarryOffset_; };
        const auto CarryData = [&]() -> const std::uint8_t* { return ReadCarry_.data() + ReadCarryOffset_; };
        const auto ConsumeCarry = [&](std::size_t Count)
        {
            ReadCarryOffset_ += Count;
            if (ReadCarryOffset_ == ReadCarry_.size())
            {
                ReadCarry_.clear();
                ReadCarryOffset_ = 0;
            }
        };

        std::size_t Filled = 0;
        while (CarryAvail() >= 5U + 16U)
        {
            const auto* WireBytes = CarryData();
            const auto Length = (static_cast<std::size_t>(WireBytes[3]) << 8) | WireBytes[4];
            if (Length < 16U || Length > 16U + MaxTlsContentLength + 1U)
            {
                return Prism::IoResult{Filled,
                    Prism::Fault::FromNative(Prism::make_error_code(Prism::Error::BadLength))};
            }
            const auto Total = 5U + Length;
            if (CarryAvail() < Total)
            {
                break;
            }
            const auto RecordView = std::span<const std::uint8_t>(WireBytes, Total);
            const auto PlaintextBytes = Length - 16U;
            const auto FitsDirect = PlaintextBytes <= Buffer.size() - Filled;
            std::span<std::uint8_t> PlaintextTarget;
            if (FitsDirect)
            {
                PlaintextTarget = std::span<std::uint8_t>(
                    reinterpret_cast<std::uint8_t*>(Buffer.data()) + Filled, Buffer.size() - Filled);
            }
            else
            {
                if (ReadPlaintext_.size() < PlaintextBytes)
                {
                    ReadPlaintext_.resize(PlaintextBytes);
                }
                PlaintextTarget = std::span<std::uint8_t>(ReadPlaintext_);
            }
            auto [DecryptError, Plaintext] = OpenRecord(RecordView, PlaintextTarget);
            ConsumeCarry(Total);
            if (DecryptError != Prism::Error::None)
            {
                return Prism::IoResult{Filled,
                    Prism::Fault::FromNative(Prism::make_error_code(DecryptError))};
            }
            if (Plaintext.ContentType != 0x17)
            {
                auto Code = Prism::Fault::Code::ProtocolError;
                if (Plaintext.ContentType == 0x15)
                {
                    Code = Prism::Fault::Code::Eof;
                    PendingTerminal_ = Prism::Fault::Failure{Code};
                    // alert 已结束读向；同批其后的密文不能再交付。
                    ReadCarry_.clear();
                    ReadCarryOffset_ = 0;
                }
                else if (Plaintext.ContentType == 0x16)
                {
                    Code = Prism::Fault::Code::TlsHsfail;
                }
                return Prism::IoResult{Filled, {Code}};
            }
            if (FitsDirect)
            {
                Filled += Plaintext.Data.size();
                continue;
            }
            // 调用方缓冲放不下整条 record：明文已在 scratch，交给分段交付。
            Pending_.assign(ReadPlaintext_.data(),
                ReadPlaintext_.data() + static_cast<std::ptrdiff_t>(Plaintext.Data.size()));
            PendingOffset_ = 0;
            break;
        }
        if (Filled != 0U)
        {
            return Prism::IoResult{Filled, {}};
        }
        return std::nullopt;
    }

    [[nodiscard]] inline auto TlsStream::ReadPartial(std::span<std::byte> Buffer,
        Prism::Transport::ByteStream* Fast)
        -> Net::awaitable<Prism::IoResult>
    {
        if (Buffer.empty())
        {
            co_return Prism::IoResult{};
        }
        while (true)
        {
            if (PendingOffset_ < Pending_.size())
            {
                const auto Count = (std::min)(Buffer.size(), Pending_.size() - PendingOffset_);
                std::memcpy(Buffer.data(), Pending_.data() + PendingOffset_, Count);
                PendingOffset_ += Count;
                if (PendingOffset_ == Pending_.size())
                {
                    Pending_.clear();
                    PendingOffset_ = 0;
                }
                co_return Prism::IoResult{Count, {}};
            }
            // 与 ShadowTLS 同构的批量 record 泵：一次读吃尽内核密文，按序逐条解密，
            // 残卷以偏移标记留在 carry，仅容量不足时压实，消除逐帧前门往返与整体搬移。
            while (true)
            {
                if (const auto Decoded = DecodeAvailableRecords(Buffer))
                {
                    co_return *Decoded;
                }
                if (PendingOffset_ < Pending_.size())
                {
                    break;
                }
                if (PendingTerminal_)
                {
                    co_return Prism::IoResult{0, *PendingTerminal_};
                }

                // carry 不足一条完整 record：压实后追加读取，容量按四张最大 record。
                constexpr std::size_t BatchCapacity = 4U * (5U + 16U + MaxTlsContentLength + 1U);
                if (ReadCarryOffset_ != 0U)
                {
                    const auto Remaining = ReadCarry_.size() - ReadCarryOffset_;
                    std::memmove(ReadCarry_.data(), ReadCarry_.data() + ReadCarryOffset_, Remaining);
                    ReadCarry_.resize(Remaining);
                    ReadCarryOffset_ = 0;
                }
                const auto Room = BatchCapacity - ReadCarry_.size();
                if (Room == 0U)
                {
                    co_return Prism::IoResult{0,
                        Prism::Fault::FromNative(Prism::make_error_code(Prism::Error::BadLength))};
                }
                const auto WriteBase = ReadCarry_.size();
                ReadCarry_.resize(WriteBase + Room);
                const auto SocketView =
                    std::span<std::byte>(reinterpret_cast<std::byte*>(ReadCarry_.data() + WriteBase), Room);
                IoResult Chunk;
                if (Fast)
                {
                    Chunk = co_await Fast->ReadSome(SocketView);
                }
                else
                {
                    Chunk = co_await NextLayer_->ReadSome(SocketView);
                }
                if (Chunk.Bytes > Room)
                {
                    co_return Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}};
                }
                ReadCarry_.resize(WriteBase + Chunk.Bytes);
                if (Chunk.Failure.Failed())
                {
                    PendingTerminal_ = Chunk.Failure;
                    continue;
                }
                if (Chunk.Bytes == 0)
                {
                    if (ReadCarry_.empty())
                    {
                        co_return Prism::IoResult{0, {Prism::Fault::Code::WouldBlock}};
                    }
                    continue;
                }
            }
        }
    }

    [[nodiscard]] inline auto TlsStream::WritePartial(std::span<const std::byte> Buffer,
        Prism::Transport::ByteStream* Fast)
        -> Net::awaitable<Prism::IoResult>
    {
        if (Buffer.empty())
            co_return Prism::IoResult{0, {}};
        if (WriteFailure_)
            co_return Prism::IoResult{0, *WriteFailure_};
        // 单次最多聚合 4 条 record（64 KiB 明文），持久化 AEAD 零密钥重算并减少 4x 底层系统调用。
        constexpr std::size_t MaxBatchRecords = 4U;
        const auto TotalPlain = (std::min)(Buffer.size(), MaxBatchRecords * MaxTlsContentLength);
        const auto RecordCount = (TotalPlain + MaxTlsContentLength - 1U) / MaxTlsContentLength;
        const auto NeededWire = TotalPlain + (RecordCount * 22U);
        if (WriteRecord_.size() < NeededWire)
        {
            WriteRecord_.resize(NeededWire);
        }
        std::size_t PlainOffset = 0;
        std::size_t WireOffset = 0;
        while (PlainOffset < TotalPlain)
        {
            const auto ChunkLen = (std::min)(TotalPlain - PlainOffset, MaxTlsContentLength);
            const auto Data = std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(Buffer.data()) + PlainOffset, ChunkLen);
            const auto Sealed = SealRecord(
                Data, std::span<std::uint8_t>(WriteRecord_.data() + WireOffset, WriteRecord_.size() - WireOffset));
            if (Sealed == 0U)
            {
                WriteFailure_ = Prism::Fault::FromNative(Prism::make_error_code(Prism::Error::CryptoError));
                co_return Prism::IoResult{0, *WriteFailure_};
            }
            PlainOffset += ChunkLen;
            WireOffset += Sealed;
        }
        const auto Count = TotalPlain;
        const auto RecordSize = WireOffset;
        if (!Fast)
        {
            const auto WriteResult = co_await WriteAll(NextLayer_,
                std::as_bytes(std::span<const std::uint8_t>(WriteRecord_.data(), RecordSize)));
            if (WriteResult.Failure.Failed())
            {
                WriteFailure_ = WriteResult.Failure;
                co_return Prism::IoResult{0, *WriteFailure_};
            }
            co_return Prism::IoResult{Count, {}};
        }
        // 叶子借用路径：write-all 语义与前门 WriteAllIo 一致。
        std::size_t Written = 0;
        while (Written < RecordSize)
        {
            const auto Piece = co_await Fast->WriteSome(std::span<const std::byte>(
                reinterpret_cast<const std::byte*>(WriteRecord_.data()) + Written, RecordSize - Written));
            Written += Piece.Bytes;
            if (Piece.Failure.Failed() || Piece.Bytes == 0)
            {
                Prism::Fault::Failure Cause{Prism::Fault::Code::IoError};
                if (Piece.Failure.Failed())
                {
                    Cause = Piece.Failure;
                }
                WriteFailure_ = Cause;
                co_return Prism::IoResult{0, *WriteFailure_};
            }
        }
        co_return Prism::IoResult{Count, {}};
    }

    inline auto TlsStream::StartRead(std::span<std::byte> Buffer, Completion Handler)
        -> void
    {
        if (Buffer.empty())
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {});
            return;
        }
        if (!NextLayer_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                {0, {Prism::Fault::Code::InvalidArgument}});
            return;
        }
        DriveRead(std::static_pointer_cast<TlsStream>(IoTransport::shared_from_this()), Buffer,
            std::move(Handler));
    }

    inline auto TlsStream::DriveRead(std::shared_ptr<TlsStream> Owner, std::span<std::byte> Buffer,
        Completion Handler)
        -> void
    {
        if (PendingOffset_ < Pending_.size())
        {
            const auto Count = (std::min)(Buffer.size(), Pending_.size() - PendingOffset_);
            std::memcpy(Buffer.data(), Pending_.data() + PendingOffset_, Count);
            PendingOffset_ += Count;
            if (PendingOffset_ == Pending_.size())
            {
                Pending_.clear();
                PendingOffset_ = 0;
            }
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {Count, {}});
            return;
        }
        if (const auto Decoded = DecodeAvailableRecords(Buffer))
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), *Decoded);
            return;
        }
        if (PendingOffset_ < Pending_.size())
        {
            DriveRead(std::move(Owner), Buffer, std::move(Handler));
            return;
        }
        if (PendingTerminal_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0, *PendingTerminal_});
            return;
        }
        constexpr std::size_t BatchCapacity = 4U * (5U + 16U + MaxTlsContentLength + 1U);
        if (ReadCarryOffset_ != 0U)
        {
            const auto Remaining = ReadCarry_.size() - ReadCarryOffset_;
            std::memmove(ReadCarry_.data(), ReadCarry_.data() + ReadCarryOffset_, Remaining);
            ReadCarry_.resize(Remaining);
            ReadCarryOffset_ = 0;
        }
        const auto Room = BatchCapacity - ReadCarry_.size();
        if (Room == 0U)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                {0, Prism::Fault::FromNative(Prism::make_error_code(Prism::Error::BadLength))});
            return;
        }
        const auto WriteBase = ReadCarry_.size();
        ReadCarry_.resize(WriteBase + Room);
        const auto SocketView =
            std::span<std::byte>(reinterpret_cast<std::byte*>(ReadCarry_.data() + WriteBase), Room);
        NextLayer_->ReadSome(SocketView,
            ReadCallback(std::move(Owner), Buffer, WriteBase, Room, std::move(Handler)));
    }

    inline auto TlsStream::ReadCallback::operator()(Prism::IoResult Chunk)
        -> void
    {
        auto Owner = std::move(Owner_);
        if (Chunk.Bytes > Room_)
        {
            Owner->ReadCarry_.resize(WriteBase_);
            Prism::IoTransport::PostResult(Owner->Executor(), std::move(Handler_),
                {0, {Prism::Fault::Code::InvalidArgument}});
            return;
        }
        Owner->ReadCarry_.resize(WriteBase_ + Chunk.Bytes);
        if (Chunk.Failure.Failed())
        {
            Owner->PendingTerminal_ = Chunk.Failure;
        }
        else if (Chunk.Bytes == 0U && Owner->ReadCarry_.empty())
        {
            Prism::IoTransport::PostResult(Owner->Executor(), std::move(Handler_),
                {0, {Prism::Fault::Code::WouldBlock}});
            return;
        }
        auto* Self = Owner.get();
        Self->DriveRead(std::move(Owner), Buffer_, std::move(Handler_));
    }

    inline auto TlsStream::StartWrite(std::span<const std::byte> Buffer, Completion Handler)
        -> void
    {
        if (Buffer.empty())
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {});
            return;
        }
        if (WriteFailure_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0, *WriteFailure_});
            return;
        }
        if (!NextLayer_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                {0, {Prism::Fault::Code::InvalidArgument}});
            return;
        }
        constexpr std::size_t MaxBatchRecords = 4U;
        const auto TotalPlain = (std::min)(Buffer.size(), MaxBatchRecords * MaxTlsContentLength);
        const auto RecordCount = (TotalPlain + MaxTlsContentLength - 1U) / MaxTlsContentLength;
        const auto NeededWire = TotalPlain + (RecordCount * 22U);
        if (WriteRecord_.size() < NeededWire)
        {
            WriteRecord_.resize(NeededWire);
        }
        std::size_t PlainOffset = 0;
        std::size_t WireOffset = 0;
        while (PlainOffset < TotalPlain)
        {
            const auto ChunkLen = (std::min)(TotalPlain - PlainOffset, MaxTlsContentLength);
            const auto Data = std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(Buffer.data()) + PlainOffset, ChunkLen);
            const auto Sealed = SealRecord(Data,
                std::span<std::uint8_t>(WriteRecord_.data() + WireOffset, WriteRecord_.size() - WireOffset));
            if (Sealed == 0U)
            {
                WriteFailure_ = Prism::Fault::FromNative(Prism::make_error_code(Prism::Error::CryptoError));
                Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0, *WriteFailure_});
                return;
            }
            PlainOffset += ChunkLen;
            WireOffset += Sealed;
        }
        DriveWrite(std::static_pointer_cast<TlsStream>(IoTransport::shared_from_this()), TotalPlain, 0U,
            WireOffset, std::move(Handler));
    }

    inline auto TlsStream::DriveWrite(std::shared_ptr<TlsStream> Owner, std::size_t PlainBytes,
        std::size_t WireOffset, std::size_t WireTotal, Completion Handler)
        -> void
    {
        const auto WireSpan = std::span<const std::byte>(
            reinterpret_cast<const std::byte*>(WriteRecord_.data()) + WireOffset, WireTotal - WireOffset);
        NextLayer_->WriteSome(WireSpan,
            WriteCallback(std::move(Owner), PlainBytes, WireOffset, WireTotal, std::move(Handler)));
    }

    inline auto TlsStream::WriteCallback::operator()(Prism::IoResult Piece)
        -> void
    {
        auto Owner = std::move(Owner_);
        const auto Remaining = WireTotal_ - WireOffset_;
        if (Piece.Bytes > Remaining)
        {
            Owner->WriteFailure_ = {Prism::Fault::Code::InvalidArgument};
            Prism::IoTransport::PostResult(Owner->Executor(), std::move(Handler_),
                {0, *Owner->WriteFailure_});
            return;
        }
        const auto NextOffset = WireOffset_ + Piece.Bytes;
        if (Piece.Failure.Failed() || Piece.Bytes == 0U)
        {
            Prism::Fault::Failure Cause{Prism::Fault::Code::IoError};
            if (Piece.Failure.Failed())
            {
                Cause = Piece.Failure;
            }
            Owner->WriteFailure_ = Cause;
            Prism::IoTransport::PostResult(Owner->Executor(), std::move(Handler_),
                {0, *Owner->WriteFailure_});
            return;
        }
        if (NextOffset >= WireTotal_)
        {
            Prism::IoTransport::PostResult(Owner->Executor(), std::move(Handler_), {PlainBytes_, {}});
            return;
        }
        auto* Self = Owner.get();
        Self->DriveWrite(std::move(Owner), PlainBytes_, NextOffset, WireTotal_, std::move(Handler_));
    }
} // namespace Prism::Reality::Detail
