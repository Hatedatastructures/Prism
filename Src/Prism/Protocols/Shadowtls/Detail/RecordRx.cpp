/** @file RecordRx.cpp @brief ShadowTLS 记录批量读取与握手状态移交。 */
#include <Prism/Protocols/Shadowtls/Detail/RecordRx.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace Prism::Shadowtls::Detail
{
    auto RecordRx::HasProtection() const noexcept
        -> bool
    {
        return Protector_.has_value();
    }

    auto RecordRx::ResetProtection() noexcept
        -> void
    {
        Protector_.reset();
        PendingPayload_.clear();
        PendingOffset_ = 0;
    }

    auto RecordRx::SetProtection(RecProtect&& Protector)
        -> void
    {
        Protector_ = std::move(Protector);
        PendingPayload_.clear();
        PendingOffset_ = 0;
    }

    auto RecordRx::Adopt(RecProtect&& Protector, std::vector<std::uint8_t>&& Payload,
                             std::optional<Failure>&& Terminal)
        -> void
    {
        Protector_ = std::move(Protector);
        PendingPayload_ = std::move(Payload);
        PendingOffset_ = 0;
        if (Terminal && !Terminal_)
            Terminal_ = std::move(Terminal);
    }

    auto RecordRx::Terminal() noexcept
        -> std::optional<Failure>&
    {
        return Terminal_;
    }

    auto RecordRx::Available() const noexcept
        -> std::size_t
    {
        return Carry_.size() - CarryOffset_;
    }

    auto RecordRx::Data() const noexcept
        -> const std::uint8_t*
    {
        return Carry_.data() + CarryOffset_;
    }

    auto RecordRx::Consume(const std::size_t Count) noexcept
        -> void
    {
        CarryOffset_ += Count;
        if (CarryOffset_ == Carry_.size())
        {
            Carry_.clear();
            CarryOffset_ = 0;
        }
    }

    auto RecordRx::TakePending(const std::span<std::byte> Buffer)
        -> Prism::IoResult
    {
        const auto Count = (std::min)(Buffer.size(), PendingPayload_.size() - PendingOffset_);
        std::memcpy(Buffer.data(), PendingPayload_.data() + PendingOffset_, Count);
        PendingOffset_ += Count;
        if (PendingOffset_ == PendingPayload_.size())
        {
            PendingPayload_.clear();
            PendingOffset_ = 0;
        }
        return {Count, {}};
    }

    auto RecordRx::DecodeBatch(const std::span<std::byte> Buffer)
        -> Prism::IoResult
    {
        const auto* First = Data();
        const auto Length = (static_cast<std::size_t>(First[3]) << 8) | First[4];
        const auto Total = TlsHdrsize + Length;
        const auto Decoded = Protector_->DecodeInto(
            std::span<const std::uint8_t>(First, Total),
            std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(Buffer.data()), Buffer.size()));
        if (Decoded.first != Error::None)
            return {0, ToFaultFailure(FailureFromError(Decoded.first, Total))};
        Consume(Total);
        std::size_t Filled = Decoded.second;
        while (Filled < Buffer.size() && Available() >= TlsHdrsize + HmacSize)
        {
            const auto* More = Data();
            if (More[0] == 0x15)
                break;
            const auto MoreLength = (static_cast<std::size_t>(More[3]) << 8) | More[4];
            if (MoreLength < HmacSize || MoreLength > HmacSize + MaxTlsPlaintext)
                break;
            const auto MoreTotal = TlsHdrsize + MoreLength;
            const auto MorePayload = MoreLength - HmacSize;
            if (Available() < MoreTotal || MorePayload > Buffer.size() - Filled)
                break;
            const auto MoreDecoded = Protector_->DecodeInto(
                std::span<const std::uint8_t>(More, MoreTotal),
                std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(Buffer.data()) + Filled,
                                        Buffer.size() - Filled));
            if (MoreDecoded.first != Error::None)
                return {Filled, ToFaultFailure(FailureFromError(MoreDecoded.first, MoreTotal))};
            Consume(MoreTotal);
            Filled += MoreDecoded.second;
        }
        return {Filled, {}};
    }

    auto RecordRx::ReadBuffered(const std::span<std::byte> Buffer)
        -> std::optional<Prism::IoResult>
    {
        if (PendingOffset_ < PendingPayload_.size())
            return TakePending(Buffer);
        while (Available() >= TlsHdrsize + HmacSize)
        {
            const auto* Wire = Data();
            if (Wire[0] == 0x15)
                return Prism::IoResult{0, {Prism::Fault::Code::Eof}};
            const auto Length = (static_cast<std::size_t>(Wire[3]) << 8) | Wire[4];
            if (Length < HmacSize || Length > HmacSize + MaxTlsPlaintext)
                return Prism::IoResult{0, ToFaultFailure(FailureFromError(Error::BadLength, TlsHdrsize))};
            const auto Total = TlsHdrsize + Length;
            if (Available() < Total)
                break;
            const auto PayloadBytes = Length - HmacSize;
            if (PayloadBytes <= Buffer.size())
            {
                const auto Result = DecodeBatch(Buffer);
                if (Result.Bytes != 0U || Result.Failure.Failed())
                    return Result;
                continue;
            }
            ScratchPayload_.resize(PayloadBytes);
            const auto Decoded = Protector_->DecodeInto(std::span<const std::uint8_t>(Wire, Total),
                                                        std::span<std::uint8_t>(ScratchPayload_));
            if (Decoded.first != Error::None)
                return Prism::IoResult{0, ToFaultFailure(FailureFromError(Decoded.first, Total))};
            Consume(Total);
            PendingPayload_ = std::move(ScratchPayload_);
            return TakePending(Buffer);
        }
        if (Terminal_)
            return Prism::IoResult{0, ToFaultFailure(*Terminal_)};
        if (Available() != 0U && Available() < TlsHdrsize + HmacSize && Data()[0] == 0x15)
            return Prism::IoResult{0, {Prism::Fault::Code::Eof}};
        return std::nullopt;
    }

    auto RecordRx::FillCarry(const Prism::SharedIoCarrier& Carrier, Prism::Transport::ByteStream* Fast)
        -> boost::asio::awaitable<std::optional<Prism::IoResult>>
    {
        constexpr std::size_t BatchCapacity = 4U * (TlsHdrsize + HmacSize + MaxTlsPlaintext);
        if (CarryOffset_ != 0U)
        {
            const auto Remaining = Available();
            std::memmove(Carry_.data(), Data(), Remaining);
            Carry_.resize(Remaining);
            CarryOffset_ = 0;
        }
        const auto Room = BatchCapacity - Carry_.size();
        if (Room == 0U)
            co_return Prism::IoResult{0, ToFaultFailure(FailureFromError(Error::BadLength, Carry_.size()))};
        const auto WriteBase = Carry_.size();
        Carry_.resize(WriteBase + Room);
        const auto SocketView =
            std::span<std::byte>(reinterpret_cast<std::byte*>(Carry_.data() + WriteBase), Room);
        Prism::IoResult Chunk;
        try
        {
            if (Fast)
                Chunk = co_await Fast->ReadSome(SocketView);
            else
                Chunk = co_await Carrier->ReadSome(SocketView);
        }
        catch (...)
        {
            Carry_.resize(WriteBase);
            throw;
        }
        if (Chunk.Bytes > Room)
        {
            Carry_.resize(WriteBase);
            Terminal_ = FailureFromFault({Prism::Fault::Code::InvalidArgument});
            co_return Prism::IoResult{0, ToFaultFailure(*Terminal_)};
        }
        if (Chunk.Bytes != Room)
            Carry_.resize(WriteBase + Chunk.Bytes);
        if (Chunk.Failure.Failed())
        {
            Terminal_ = FailureFromFault(Chunk.Failure);
            co_return std::nullopt;
        }
        if (Chunk.Bytes == 0 && Carry_.empty())
            co_return Prism::IoResult{0, {Prism::Fault::Code::WouldBlock}};
        co_return std::nullopt;
    }

    auto RecordRx::Read(RecordReadRequest Request)
        -> boost::asio::awaitable<Prism::IoResult>
    {
        if (!Protector_)
        {
            if (Terminal_)
                co_return Prism::IoResult{0, ToFaultFailure(*Terminal_)};
            co_return co_await Request.Carrier->ReadSome(Request.Buffer);
        }
        for (;;)
        {
            const auto Ready = ReadBuffered(Request.Buffer);
            if (Ready)
                co_return *Ready;
            const auto Failure = co_await FillCarry(Request.Carrier, Request.Fast);
            if (Failure)
                co_return *Failure;
        }
    }
} // namespace Prism::Shadowtls::Detail
