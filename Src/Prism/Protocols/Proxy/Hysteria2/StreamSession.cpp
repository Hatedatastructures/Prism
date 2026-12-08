/**
 * @file StreamSession.cpp
 * @brief Hysteria2 stream 会话实现。
 */
#include <Prism/Network/Target.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Detail/StreamWire.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Session/StreamSession.hpp>
#include <Prism/Protocols/Quic/StreamLink.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/co_spawn.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <optional>
#include <span>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Hysteria2
{
    namespace StreamDetail
    {
        namespace
        {
            [[nodiscard]] auto ReadVarint(const std::span<const std::byte> Data, std::size_t& Offset,
                std::uint64_t& Value)
                -> ParseResult
            {
                if (Offset >= Data.size())
                {
                    return ParseResult::NeedMore;
                }
                const auto First = std::to_integer<std::uint8_t>(Data[Offset]);
                const auto Width = std::size_t{1U} << (First >> 6U);
                if (Width > Data.size() - Offset)
                {
                    return ParseResult::NeedMore;
                }
                Value = First & 0x3FU;
                for (std::size_t Index = 1; Index < Width; ++Index)
                {
                    Value = (Value << 8U) | std::to_integer<std::uint8_t>(Data[Offset + Index]);
                }
                Offset += Width;
                return ParseResult::Ready;
            }
        } // namespace

        auto ParseRawRequest(const std::span<const std::byte> Data, RawRequest& Output)
            -> ParseResult
        {
            constexpr std::uint64_t TcpFrame{0x401};
            constexpr std::size_t MaxAddress{2048};
            constexpr std::size_t MaxPadding{4096};
            std::size_t Offset = 0;
            std::uint64_t Value = 0;
            auto Result = ReadVarint(Data, Offset, Value);
            if (Result != ParseResult::Ready)
            {
                return Result;
            }
            if (Value != TcpFrame)
            {
                return ParseResult::Invalid;
            }
            Result = ReadVarint(Data, Offset, Value);
            if (Result != ParseResult::Ready)
            {
                return Result;
            }
            if (Value == 0 || Value > MaxAddress)
            {
                return ParseResult::Invalid;
            }
            if (Value > Data.size() - Offset)
            {
                return ParseResult::NeedMore;
            }
            const auto AddressText = std::string_view(reinterpret_cast<const char*>(Data.data() + Offset),
                static_cast<std::size_t>(Value));
            std::string_view Host;
            std::string_view PortText;
            if (AddressText.starts_with('['))
            {
                const auto Close = AddressText.find(']');
                if (Close == std::string_view::npos || Close + 2 > AddressText.size() ||
                    AddressText[Close + 1] != ':')
                {
                    return ParseResult::Invalid;
                }
                Host = AddressText.substr(1, Close - 1);
                PortText = AddressText.substr(Close + 2);
            }
            else
            {
                const auto Separator = AddressText.rfind(':');
                if (Separator == std::string_view::npos || Separator == 0 ||
                    Separator + 1 >= AddressText.size())
                {
                    return ParseResult::Invalid;
                }
                Host = AddressText.substr(0, Separator);
                PortText = AddressText.substr(Separator + 1);
            }
            const auto Port = Prism::Network::ParsePort(PortText);
            if (Host.empty() || !Port)
            {
                return ParseResult::Invalid;
            }
            auto ParsedHost = Prism::Network::ParseHost(Host);
            if (!ParsedHost)
                return ParseResult::Invalid;
            Output.Target = {std::move(*ParsedHost), *Port, Prism::Network::RouteKind::Forward};
            Offset += static_cast<std::size_t>(Value);
            Result = ReadVarint(Data, Offset, Value);
            if (Result != ParseResult::Ready)
            {
                return Result;
            }
            if (Value > MaxPadding)
            {
                return ParseResult::Invalid;
            }
            if (Value > Data.size() - Offset)
            {
                return ParseResult::NeedMore;
            }
            Output.Consumed = Offset + static_cast<std::size_t>(Value);
            return ParseResult::Ready;
        }

        auto WriteTcpResponseHeader(const Prism::Quic::SharedStreamProvider& Provider)
            -> Net::awaitable<bool>
        {
            const std::array<std::byte, 3> Header{std::byte{0}, std::byte{0}, std::byte{0}};
            std::size_t Offset = 0;
            while (Offset < Header.size())
            {
                std::error_code Error;
                const auto Written =
                    co_await Provider->Write(std::span<const std::byte>(Header).subspan(Offset), Error);
                if (Error || Written == 0 || Written > Header.size() - Offset)
                {
                    co_return false;
                }
                Offset += Written;
            }
            co_return true;
        }
    } // namespace StreamDetail

    auto StreamSess::Create(Options OptionsValue)
        -> std::shared_ptr<StreamSess>
    {
        if (!OptionsValue.Executor || !OptionsValue.Provider || !OptionsValue.Lease)
        {
            return {};
        }
        return std::shared_ptr<StreamSess>(new StreamSess(std::move(OptionsValue)));
    }

    StreamSess::StreamSess(Options OptionsValue)
        : Options_(std::move(OptionsValue)), Cancellation_(std::make_shared<Net::cancellation_signal>())
    {
    }

    StreamSess::~StreamSess() noexcept
    {
        Close();
    }

    auto StreamSess::Start()
        -> void
    {
        if (Started_)
        {
            return;
        }
        Started_ = true;
        auto Self = shared_from_this();
        Net::co_spawn(Options_.Executor, Self->Run(),
            Net::bind_cancellation_slot(Cancellation_->slot(),
                [Self](std::exception_ptr Error)
                {
                    if (Error)
                    {
                        Self->Complete(Prism::Fault::Code::GenericError);
                        return;
                    }
                    Self->Complete(Self->Result_);
                }));
    }

    auto StreamSess::Close() noexcept
        -> void
    {
        if (Cancellation_)
        {
            Cancellation_->emit(Net::cancellation_type::all);
        }
        if (Options_.Provider)
        {
            try
            {
                const auto Closed = Options_.Provider->Close();
                if (!Closed)
                    Result_ = Closed.error().Code;
            }
            catch (...)
            {
                Result_ = Prism::Fault::Code::GenericError;
            }
        }
        if (Outbound_)
        {
            try
            {
                const auto Closed = Outbound_->Close();
                if (!Closed)
                    Result_ = Closed.error().Code;
            }
            catch (...)
            {
                Result_ = Prism::Fault::Code::GenericError;
            }
        }
    }

    auto StreamSess::Run()
        -> Net::awaitable<void>
    {
        auto Status = Prism::Fault::Code::Success;
        try
        {
            std::vector<std::byte> Wire;
            std::array<std::byte, 512> FastBuf{};
            std::size_t FastLen = 0;
            StreamDetail::RawRequest Request;
            auto Parsed = StreamDetail::ParseResult::NeedMore;
            std::optional<Prism::Fault::Failure> InitialReadTerminal;
            {
                std::vector<std::byte> LargeBuf;
                while (Parsed == StreamDetail::ParseResult::NeedMore)
                {
                    std::error_code Error;
                    std::size_t Count = 0;
                    if (Wire.empty() && FastLen < FastBuf.size())
                    {
                        const auto Dest = std::span<std::byte>(FastBuf).subspan(FastLen);
                        Count = co_await Options_.Provider->Read(Dest, Error);
                        if (Count > Dest.size())
                        {
                            Result_ = Prism::Fault::Code::InvalidArgument;
                            co_return;
                        }
                        if (Count != 0)
                        {
                            FastLen += Count;
                            Parsed = StreamDetail::ParseRawRequest({FastBuf.data(), FastLen}, Request);
                        }
                    }
                    else
                    {
                        if (Wire.empty() && FastLen > 0)
                        {
                            Wire.reserve(2048);
                            Wire.insert(Wire.end(), FastBuf.begin(), FastBuf.begin() + FastLen);
                            FastLen = 0;
                        }
                        if (LargeBuf.empty())
                            LargeBuf.resize(16384);
                        Count = co_await Options_.Provider->Read(LargeBuf, Error);
                        if (Count > LargeBuf.size())
                        {
                            Result_ = Prism::Fault::Code::InvalidArgument;
                            co_return;
                        }
                        if (Count != 0)
                        {
                            Wire.insert(Wire.end(), LargeBuf.begin(), LargeBuf.begin() + Count);
                            Parsed = StreamDetail::ParseRawRequest(Wire, Request);
                        }
                    }
                    const bool AnyBytes = !Wire.empty() || FastLen != 0;
                    if (Error)
                    {
                        const auto Failure = Prism::Fault::FromNative(Error);
                        if (Failure.Code != Prism::Fault::Code::Eof)
                        {
                            Result_ = Failure.Code;
                            co_return;
                        }
                        if (Parsed != StreamDetail::ParseResult::Ready)
                        {
                            Result_ = AnyBytes ? Prism::Fault::Code::BadMessage : Prism::Fault::Code::Eof;
                            co_return;
                        }
                        InitialReadTerminal = Failure;
                    }
                    if (Count == 0)
                    {
                        Result_ = AnyBytes ? Prism::Fault::Code::BadMessage : Prism::Fault::Code::Eof;
                        co_return;
                    }
                }
            }
            if (FastLen > 0 && Wire.empty())
            {
                if (FastLen > Request.Consumed)
                {
                    Wire.assign(FastBuf.begin() + static_cast<std::ptrdiff_t>(Request.Consumed),
                        FastBuf.begin() + static_cast<std::ptrdiff_t>(FastLen));
                }
                Request.Consumed = 0;
            }
            if (Parsed != StreamDetail::ParseResult::Ready || !Options_.Services.Dial)
            {
                Result_ = (Parsed != StreamDetail::ParseResult::Ready) ? Prism::Fault::Code::BadMessage
                                                                       : Prism::Fault::Code::NotSupported;
                co_return;
            }
            auto Dialed = co_await Options_.Services.Dial(DialRequest{Request.Target});
            if (!Dialed)
            {
                Result_ = (Dialed.error().Code == Prism::Fault::Code::Success) ? Prism::Fault::Code::BadGateway
                                                                               : Dialed.error().Code;
                co_return;
            }
            Outbound_ = std::move(*Dialed);
            if (!co_await StreamDetail::WriteTcpResponseHeader(Options_.Provider))
            {
                Result_ = Prism::Fault::Code::IoError;
                co_return;
            }
            if (!Options_.Services.RelayStream)
            {
                Result_ = Prism::Fault::Code::NotSupported;
                co_return;
            }
            Wire.erase(Wire.begin(), Wire.begin() + static_cast<std::ptrdiff_t>(Request.Consumed));
            if (Wire.empty())
                std::vector<std::byte>{}.swap(Wire);
            const auto Relayed = co_await Options_.Services.RelayStream(StreamRelayRequest{Options_.Provider,
                Outbound_, Request.Target, std::move(Wire), false, Options_.AccountId, Options_.Identity,
                std::move(Options_.Lease), Options_.Metadata, std::move(InitialReadTerminal)});
            if (!Relayed)
                Status = Relayed.error().Code;
        }
        catch (...)
        {
            Status = Prism::Fault::Code::GenericError;
        }
        Result_ = Status;
        co_return;
    }

    auto StreamSess::Complete(const Prism::Fault::Code Status) noexcept
        -> void
    {
        if (Completed_)
        {
            return;
        }
        Completed_ = true;
        Close();
        auto ReportedStatus = Status;
        if (Status == Prism::Fault::Code::Success)
        {
            ReportedStatus = Result_;
        }
        Options_.Lease.Release();
        if (Options_.Services.ReportStream)
        {
            try
            {
                Options_.Services.ReportStream(
                    StreamReport{Options_.AccountId, ReportedStatus, Options_.Metadata});
            }
            catch (...)
            {
            }
        }
        if (Options_.Completed)
        {
            Options_.Completed(Options_.Id, ReportedStatus);
        }
    }
} // namespace Prism::Hysteria2
