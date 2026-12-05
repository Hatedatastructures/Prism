/**
 * @file ChunkRead.hpp
 * @brief VMess 数据块读取方法的模板定义。
 */
#pragma once

#include <Prism/Protocols/Vmess/Connection/ConnChunk.hpp>

namespace Prism::Vmess::detail
{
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

        auto Length = Dec_->OpenLen(
            std::span<const std::uint8_t>(StreamWire_.data() + StreamBegin_, LengthHeaderSize));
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
