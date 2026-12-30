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

    namespace
    {
        struct InitialRequestOutcome final
        {
            StreamDetail::RawRequest Request;
            std::vector<std::byte> Remainder;
            std::optional<Prism::Fault::Failure> Terminal;
            Prism::Fault::Code Status{Prism::Fault::Code::Success};
        };

        [[nodiscard]] auto ReadInitialStreamRequest(const std::shared_ptr<Prism::Quic::StreamProvider>& Provider)
            -> Net::awaitable<InitialRequestOutcome>
        {
            InitialRequestOutcome Out;
            std::array<std::byte, 512> FastBuf{};
            std::size_t FastLen = 0;
            std::vector<std::byte> LargeBuf;
            auto Parsed = StreamDetail::ParseResult::NeedMore;
            while (Parsed == StreamDetail::ParseResult::NeedMore)
            {
                std::error_code Error;
                std::size_t Count = 0;
                if (Out.Remainder.empty() && FastLen < FastBuf.size())
                {
                    const auto Dest = std::span<std::byte>(FastBuf).subspan(FastLen);
                    Count = co_await Provider->Read(Dest, Error);
                    if (Count > Dest.size())
                    {
                        Out.Status = Prism::Fault::Code::InvalidArgument;
                        co_return Out;
                    }
                    if (Count != 0)
                    {
                        FastLen += Count;
                        Parsed = StreamDetail::ParseRawRequest({FastBuf.data(), FastLen}, Out.Request);
                    }
                }
                else
                {
                    if (Out.Remainder.empty() && FastLen > 0)
                    {
                        Out.Remainder.reserve(2048);
                        Out.Remainder.insert(Out.Remainder.end(), FastBuf.begin(), FastBuf.begin() + FastLen);
                        FastLen = 0;
                    }
                    if (LargeBuf.empty())
                        LargeBuf.resize(16384);
                    Count = co_await Provider->Read(LargeBuf, Error);
                    if (Count > LargeBuf.size())
                    {
                        Out.Status = Prism::Fault::Code::InvalidArgument;
                        co_return Out;
                    }
                    if (Count != 0)
                    {
                        Out.Remainder.insert(Out.Remainder.end(), LargeBuf.begin(), LargeBuf.begin() + Count);
                        Parsed = StreamDetail::ParseRawRequest(Out.Remainder, Out.Request);
                    }
                }
                const bool AnyBytes = !Out.Remainder.empty() || FastLen != 0;
                if (Error)
                {
                    const auto Failure = Prism::Fault::FromNative(Error);
                    if (Failure.Code != Prism::Fault::Code::Eof)
                    {
                        Out.Status = Failure.Code;
                        co_return Out;
                    }
                    if (Parsed != StreamDetail::ParseResult::Ready)
                    {
                        if (AnyBytes)
                        {
                            Out.Status = Prism::Fault::Code::BadMessage;
                        }
                        else
                        {
                            Out.Status = Prism::Fault::Code::Eof;
                        }
                        co_return Out;
                    }
                    Out.Terminal = Failure;
                }
                if (Count == 0)
                {
                    if (AnyBytes)
                    {
                        Out.Status = Prism::Fault::Code::BadMessage;
                    }
                    else
                    {
                        Out.Status = Prism::Fault::Code::Eof;
                    }
                    co_return Out;
                }
            }
            if (FastLen > 0 && Out.Remainder.empty())
            {
                if (FastLen > Out.Request.Consumed)
                {
                    Out.Remainder.assign(FastBuf.begin() + static_cast<std::ptrdiff_t>(Out.Request.Consumed),
                        FastBuf.begin() + static_cast<std::ptrdiff_t>(FastLen));
                }
                Out.Request.Consumed = 0;
            }
            if (Parsed != StreamDetail::ParseResult::Ready)
            {
                Out.Status = Prism::Fault::Code::BadMessage;
            }
            co_return Out;
        }
    } // namespace

    auto StreamSess::Run()
        -> Net::awaitable<void>
    {
        auto Status = Prism::Fault::Code::Success;
        try
        {
            auto Initial = co_await ReadInitialStreamRequest(Options_.Provider);
            if (Initial.Status != Prism::Fault::Code::Success)
            {
                Result_ = Initial.Status;
                co_return;
            }
            if (!Options_.Services.Dial)
            {
                Result_ = Prism::Fault::Code::NotSupported;
                co_return;
            }
            auto Dialed = co_await Options_.Services.Dial(DialRequest{Initial.Request.Target});
            if (!Dialed)
            {
                auto Code = Dialed.error().Code;
                if (Code == Prism::Fault::Code::Success)
                    Code = Prism::Fault::Code::BadGateway;
                Result_ = Code;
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
            auto& Wire = Initial.Remainder;
            Wire.erase(Wire.begin(), Wire.begin() + static_cast<std::ptrdiff_t>(Initial.Request.Consumed));
            if (Wire.empty())
                std::vector<std::byte>{}.swap(Wire);
            const auto Relayed = co_await Options_.Services.RelayStream(StreamRelayRequest{Options_.Provider,
                Outbound_, Initial.Request.Target, std::move(Wire), false, Options_.AccountId,
                Options_.Identity, std::move(Options_.Lease), Options_.Metadata, std::move(Initial.Terminal)});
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
