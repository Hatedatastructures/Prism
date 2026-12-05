/** @file TlsOps.hpp @brief Reality TLS 记录解码与明文读写实现。 */
#pragma once

#include <Prism/Protocols/Reality/Detail/TlsStream.hpp>

namespace Prism::Reality::Detail
{
    [[nodiscard]] inline auto TlsStream::DecodeAvailableRecords(std::span<std::byte> Buffer)
        -> std::optional<Prism::IoResult>
    {
        const auto CarryAvail = [&]() -> std::size_t { return ReadCarry_.size() - ReadCarryOffset_; };
        const auto CarryData = [&]() -> const std::uint8_t*
        { return ReadCarry_.data() + ReadCarryOffset_; };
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
                return Prism::IoResult{
                    Filled, Prism::Fault::FromNative(Prism::make_error_code(Prism::Error::BadLength))};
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
                    co_return Prism::IoResult{
                        0, Prism::Fault::FromNative(Prism::make_error_code(Prism::Error::BadLength))};
                }
                const auto WriteBase = ReadCarry_.size();
                ReadCarry_.resize(WriteBase + Room);
                const auto SocketView = std::span<std::byte>(
                    reinterpret_cast<std::byte*>(ReadCarry_.data() + WriteBase), Room);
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
        const auto Count = (std::min)(Buffer.size(), MaxTlsContentLength);
        const auto Data =
            std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(Buffer.data()), Count);
        // 两段式流式密封：payload 与 inner content type 分次进 EVP，密文直落复用 record 缓冲，
        // 消除旧的 plaintext 拼接拷贝；nonce/AAD/tag 语义与 EncryptTlsRecordInto 完全一致。
        if (WriteRecord_.size() < Count + 22U)
        {
            WriteRecord_.resize(Count + 22U);
        }
        const auto RecordSize = SealRecordParts(
            Tls13RecordSealInput{Keys_.ServerApplicationKey,
                                 std::span<const std::uint8_t, 12>(Keys_.ServerApplicationIv),
                                 WriteSequence_, 0x17, Data},
            WriteRecord_);
        ++WriteSequence_;
        auto EncryptError = Prism::Error::None;
        if (RecordSize == 0U)
        {
            EncryptError = Prism::Error::CryptoError;
        }
        if (EncryptError != Prism::Error::None)
        {
            WriteFailure_ = Prism::Fault::FromNative(Prism::make_error_code(EncryptError));
            co_return Prism::IoResult{0, *WriteFailure_};
        }
        if (!Fast)
        {
            const auto WriteResult = co_await WriteAll(
                NextLayer_,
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
} // namespace Prism::Reality::Detail
