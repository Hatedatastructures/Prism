/**
 * @file Read.hpp
 * @brief VMess 数据块读取方法的模板定义。
 */
#pragma once

#include <Prism/Protocols/Proxy/Vmess/Chunk/Session.hpp>

namespace Prism::Vmess::detail
{
    template <Prism::Memory::Restrict Memory>
    auto ConnChunk<Memory>::FillStreamInput(const std::size_t Required)
        -> Net::awaitable<Prism::IoResult>
    {
        auto Available = StreamEnd_ - StreamBegin_;
        if (Available >= Required)
            co_return Prism::IoResult{Available, {}};
        if (const auto& Terminal = Io_.ReadTerminal())
            co_return Prism::IoResult{Available, *Terminal};
        if (!Io_.RelayStream() && !Session_.NextLayer_)
            co_return Prism::IoResult{Available, {Prism::Fault::Code::IoError}};
        if (Required > StreamWindowSize)
            co_return Prism::IoResult{Available, {Prism::Fault::Code::IoError}};

        if (StreamBegin_ == StreamEnd_)
        {
            StreamBegin_ = 0U;
            StreamEnd_ = 0U;
        }
        if (StreamWire_.size() < StreamWindowSize)
        {
            std::size_t Desired = StreamWire_.size();
            if (Desired == 0U)
                Desired = (std::min)(StreamWindowSize, std::size_t{4096U});
            else if (GrowStreamNext_)
                Desired = StreamWindowSize;
            GrowStreamNext_ = false;
            if (Desired < Required)
                Desired = (std::min)(StreamWindowSize, Required);
            if (Desired <= StreamEnd_)
                Desired = StreamWindowSize;
            if (StreamWire_.size() < Desired)
                StreamWire_.resize(Desired);
        }
        const auto NeededTail = (std::max)(Required - Available, std::size_t{16384U});
        if (StreamBegin_ != 0U && StreamWire_.size() - StreamEnd_ < NeededTail)
        {
            std::memmove(StreamWire_.data(), StreamWire_.data() + StreamBegin_, Available);
            StreamBegin_ = 0U;
            StreamEnd_ = Available;
        }
        while (Available < Required)
        {
            if (StreamEnd_ == StreamWire_.size())
            {
                if (StreamBegin_ != 0U)
                {
                    std::memmove(StreamWire_.data(), StreamWire_.data() + StreamBegin_, Available);
                    StreamBegin_ = 0U;
                    StreamEnd_ = Available;
                }
                else if (StreamWire_.size() < StreamWindowSize)
                {
                    StreamWire_.resize(StreamWindowSize);
                }
                else
                {
                    co_return Prism::IoResult{Available, {Prism::Fault::Code::IoError}};
                }
            }
            auto Writable = std::span<std::uint8_t>(StreamWire_).subspan(StreamEnd_);
            Prism::IoResult RawPart;
            if (auto* Lower = Io_.RelayStream())
            {
                if (const auto SyncPart = Lower->TryReadSomeSync(Prism::AsBytes(Writable)))
                    RawPart = *SyncPart;
                else
                    RawPart = co_await Lower->ReadSome(Prism::AsBytes(Writable));
            }
            else
            {
                RawPart = co_await Session_.NextLayer_->ReadSome(Prism::AsBytes(Writable));
            }
            const auto Part = Io_.RememberReadResult(RawPart, Writable.size());
            if ((Part.Bytes == Writable.size() || Part.Bytes >= 4096U) &&
                StreamWire_.size() < StreamWindowSize)
                GrowStreamNext_ = true;
            StreamEnd_ += Part.Bytes;
            Available += Part.Bytes;
            if (Available >= Required)
                co_return Prism::IoResult{Available, {}};
            if (Part.Failure.Failed())
                co_return Prism::IoResult{Available, Part.Failure};
            if (Part.Bytes == 0U)
                co_return Prism::IoResult{Available, {Prism::Fault::Code::WouldBlock}};
        }
        co_return Prism::IoResult{Available, {}};
    }

    template <Prism::Memory::Restrict Memory>
    auto ConnChunk<Memory>::ReadChunk(std::span<std::byte> Buffer, std::size_t& DirectBytes)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        const bool AuthenticatedLength = HasOption(ChunkOptions_, Option::AuthenticatedLength);
        const auto LengthHeaderSize = ChunkLengthBytes(AuthenticatedLength);

        auto HeaderRead = Prism::IoResult{StreamEnd_ - StreamBegin_, {}};
        if (HeaderRead.Bytes < LengthHeaderSize)
            HeaderRead = co_await FillStreamInput(LengthHeaderSize);
        if (HeaderRead.Failure.Failed() && HeaderRead.Bytes < LengthHeaderSize)
        {
            if (HeaderRead.Failure.Code == Prism::Fault::Code::Eof && HeaderRead.Bytes == 0U &&
                Session_.ServerSide_)
            {
                Eof_ = true;
                co_return Prism::Fault::Failure{};
            }
            if (HeaderRead.Failure.Code == Prism::Fault::Code::Eof)
            {
                co_return FailureFor(Error::UnexpectedEof);
            }
            co_return HeaderRead.Failure;
        }
        if (HeaderRead.Bytes < LengthHeaderSize)
        {
            co_return FailureFor(Error::UnexpectedEof);
        }

        auto Length =
            Dec_->OpenLen(std::span<const std::uint8_t>(StreamWire_.data() + StreamBegin_, LengthHeaderSize));
        if (!Length)
        {
            co_return FailureFor(Length.error());
        }
        StreamBegin_ += LengthHeaderSize;
        const bool EndMarker = IsChunkEnd(AuthenticatedLength, *Length);
        if (EndMarker)
        {
            if (const auto& Terminal = Io_.ReadTerminal())
            {
                if (Terminal->Code == Prism::Fault::Code::Eof && Session_.ServerSide_)
                {
                    Eof_ = true;
                }
                co_return *Terminal;
            }
            Eof_ = true;
            co_return Prism::Fault::Failure{};
        }

        auto EncodedLength = *Length;
        if (AuthenticatedLength)
        {
            EncodedLength += 16;
        }
        if (EncodedLength < 16)
        {
            co_return FailureFor(Error::BadLength);
        }
        const auto PlainLength = EncodedLength - 16;
        auto PayloadRead = Prism::IoResult{StreamEnd_ - StreamBegin_, {}};
        if (PayloadRead.Bytes < EncodedLength)
            PayloadRead = co_await FillStreamInput(EncodedLength);
        if (PayloadRead.Failure.Failed() && PayloadRead.Bytes < EncodedLength)
        {
            if (PayloadRead.Failure.Code == Prism::Fault::Code::Eof)
            {
                co_return FailureFor(Error::UnexpectedEof);
            }
            co_return PayloadRead.Failure;
        }
        if (PayloadRead.Bytes < EncodedLength)
        {
            co_return FailureFor(Error::UnexpectedEof);
        }
        const bool Direct = Buffer.size() >= PlainLength;
        if (!Direct)
        {
            PlainRx_.resize(PlainLength);
        }
        std::span<std::uint8_t> Plain;
        if (Direct)
        {
            Plain = Prism::AsU8(Buffer.first(PlainLength));
        }
        else
        {
            Plain = std::span<std::uint8_t>(PlainRx_);
        }
        const auto DecodeError = Dec_->OpenPayload(
            std::span<const std::uint8_t>(StreamWire_.data() + StreamBegin_, EncodedLength), Plain);
        if (DecodeError != Error::None)
        {
            co_return FailureFor(DecodeError);
        }
        StreamBegin_ += EncodedLength;
        if (Direct)
        {
            DirectBytes = PlainLength;
            co_return Prism::Fault::Failure{};
        }
        PlainOff_ = 0;
        co_return Prism::Fault::Failure{};
    }
} // namespace Prism::Vmess::detail
