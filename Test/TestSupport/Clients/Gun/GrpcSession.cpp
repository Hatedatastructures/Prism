/**
 * @file GrpcSession.cpp
 * @brief gRPC 客户端与服务端会话实现。
 */

#include <Prism/Infra/Fault/Failure.hpp>
#include <TestSupport/Clients/Gun/Session.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <expected>
#include <limits>
#include <span>
#include <system_error>
#include <utility>

namespace Prism::Gun::Grpc::Detail
{
    namespace
    {
        constexpr std::size_t MaxDataSubmissionBytes = H2::WideDataFrameBytes;
        constexpr std::size_t MessagePrefixBytes = 5U;

        [[nodiscard]] auto MakeMessagePrefix(const std::size_t PayloadBytes)
            -> std::array<std::byte, MessagePrefixBytes>
        {
            const auto Length = static_cast<std::uint32_t>(PayloadBytes);
            return {std::byte{0}, static_cast<std::byte>((Length >> 24U) & 0xFFU),
                static_cast<std::byte>((Length >> 16U) & 0xFFU),
                static_cast<std::byte>((Length >> 8U) & 0xFFU), static_cast<std::byte>(Length & 0xFFU)};
        }
    } // namespace

    ServerSession::ServerSession(Prism::SharedIoTransport Transport, Config ConfigValue,
        MessageHandler Handler)
        : Transport_(std::move(Transport)), Config_(std::move(ConfigValue)), Handler_(std::move(Handler)),
          Session_(std::make_shared<H2::Session>(Transport_->Executor(), true))
    {
        Session_->OnHeaders = [this](const std::int32_t StreamId, const H2::HeaderList& Headers,
                                  const bool EndStream) { OnHeaders(StreamId, Headers, EndStream); };
        Session_->OnData = [this](const std::int32_t StreamId, const std::span<const std::byte> Data)
        { OnData(StreamId, Data); };
        Session_->OnStreamClose = [this](const H2::StreamReceiveClosure& Closure) { OnStreamClose(Closure); };
    }

    ClientSession::ClientSession(Prism::SharedIoTransport Transport, Config ConfigValue)
        : Transport_(std::move(Transport)), Config_(std::move(ConfigValue)),
          Session_(std::make_shared<H2::Session>(Transport_->Executor(), false)),
          Decoder_(Config_.MaxMessageBytes)
    {
        Session_->OnHeaders = [this](const std::int32_t StreamId, const H2::HeaderList& Headers,
                                  const bool EndStream) { HandleHeaders(StreamId, Headers, EndStream); };
        Session_->OnData = [this](const std::int32_t StreamId, const std::span<const std::byte> Data)
        { HandleData(StreamId, Data); };
        Session_->OnStreamClose = [this](const H2::StreamReceiveClosure& Closure)
        { HandleStreamClose(Closure); };
    }

    auto ClientSession::PrepareRequest()
        -> std::expected<void, Prism::Fault::Failure>
    {
        Session_->SendSettings(H2::WideDataSettings);
        const auto Opened = Session_->OpenStream(MakeRequestHeaders(Config_.Path, Config_.Authority), false);
        if (!Opened)
        {
            return std::unexpected(Opened.error());
        }
        StreamId_ = *Opened;
        return {};
    }

    auto ClientSession::Run(const std::span<const std::byte> Payload)
        -> Net::awaitable<ClientOutcome>
    {
        ClientOutcome Outcome;
        const auto Prepared = PrepareRequest();
        if (!Prepared)
        {
            Outcome.Terminal = Prepared.error();
        }
        else
        {
            const auto Submitted = co_await SubmitRequest(Payload);
            if (!Submitted)
            {
                Outcome.Terminal = Submitted.error();
                Outcome.Response = BuildResponse();
                if (Outcome.Response && ReadTerminal_.Failed())
                {
                    Outcome.Terminal = ReadTerminal_;
                }
                else if (ProcessingFailure_.Failed())
                {
                    Outcome.Terminal = ProcessingFailure_;
                }
                else if (!Outcome.Response && Failed_)
                {
                    Outcome.Terminal = {Prism::Fault::Code::ProtocolError};
                }
                else if (!Outcome.Response && Done_)
                {
                    Outcome.Terminal = {Prism::Fault::Code::ProtocolError};
                }
            }
            else
            {
                Outcome = co_await ReadResponse();
            }
        }

        std::vector<std::byte>{}.swap(ReadBuffer_);
        std::vector<std::byte>{}.swap(WriteBuffer_);
        const auto Closed = Transport_->Close();
        if (!Closed)
        {
            Outcome.CloseFailure = Closed.error();
        }
        if (const auto Activity = Transport_->Activity())
        {
            const auto Drained = co_await Activity->Drain();
            if (!Drained)
            {
                Outcome.DrainFailure = Drained.error();
            }
        }
        else
        {
            Outcome.DrainFailure = {Prism::Fault::Code::InvalidArgument};
        }
        co_return Outcome;
    }

    auto ClientSession::ReadResponse()
        -> Net::awaitable<ClientOutcome>
    {
        ClientOutcome Outcome;
        while (!Done_ && !Failed_ && !ProcessingFailure_.Failed() && Transport_->IsOpen())
        {
            const auto Pumped = co_await PumpResponseFrame();
            if (!Pumped)
            {
                Outcome.Terminal = Pumped.error();
                break;
            }
        }

        if (ProcessingFailure_.Failed())
        {
            Outcome.Terminal = ProcessingFailure_;
        }
        else if (Failed_)
        {
            Outcome.Terminal = {Prism::Fault::Code::ProtocolError};
        }
        else if (Done_)
        {
            Outcome.Response = BuildResponse();
            if (!Outcome.Response)
            {
                Outcome.Terminal = {Prism::Fault::Code::ProtocolError};
            }
            else if (ReadTerminal_.Failed())
            {
                Outcome.Terminal = ReadTerminal_;
            }
        }
        else if (Outcome.Terminal.Succeeded())
        {
            if (ReadTerminal_.Failed())
            {
                Outcome.Terminal = ReadTerminal_;
            }
            else
            {
                Outcome.Terminal = {Prism::Fault::Code::IoError};
            }
        }
        co_return Outcome;
    }

    auto ClientSession::BuildResponse()
        -> std::optional<ClientResponse>
    {
        if (!Done_ || Failed_ || ProcessingFailure_.Failed() || !Decoder_.Empty())
        {
            return std::nullopt;
        }
        ClientResponse Response;
        Response.ResponseHeaders = ResponseHeaders_;
        Response.Trailers = Trailers_;
        Response.Payload = std::move(Payload_);
        for (const auto& Header : Trailers_)
        {
            if (Header.Name == "grpc-status")
            {
                std::uint32_t Status = 1;
                const auto Parsed =
                    std::from_chars(Header.Value.data(), Header.Value.data() + Header.Value.size(), Status);
                if (Parsed.ec == std::errc{})
                {
                    Response.GrpcStatus = Status;
                }
            }
        }
        return Response;
    }

    auto ClientSession::PumpResponseFrame()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        constexpr std::size_t ReadChunkBytes = 65536U;
        if (ReadBuffer_.size() < ReadChunkBytes)
        {
            ReadBuffer_.resize(ReadChunkBytes);
        }
        const auto Part = co_await Transport_->ReadSome(ReadBuffer_);
        if (Part.Bytes > ReadBuffer_.size())
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
        }
        if (Part.Failure.Failed() && ReadTerminal_.Succeeded())
        {
            ReadTerminal_ = Part.Failure;
        }
        Prism::Fault::Failure ProcessingFailure;
        if (Part.Bytes != 0U)
        {
            std::error_code Error;
            const auto Fed = Session_->Feed(std::span<const std::byte>(ReadBuffer_).first(Part.Bytes), Error);
            if (!Fed || Error)
            {
                if (Error)
                {
                    ProcessingFailure = Prism::Fault::FromNative(Error);
                }
                else
                {
                    ProcessingFailure = {Prism::Fault::Code::ProtocolError};
                }
            }
        }
        if (ProcessingFailure.Failed())
        {
            if (!ProcessingFailure_.Failed())
            {
                ProcessingFailure_ = ProcessingFailure;
            }
            co_return std::unexpected(ProcessingFailure);
        }
        if (Part.Failure.Failed())
        {
            if (Failed_)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
            }
            if (Part.Bytes != 0U)
            {
                const auto Flushed = co_await Flush();
                if (Part.Failure.Code == Prism::Fault::Code::Eof && Done_ && Decoder_.Empty())
                {
                    if (ReadTerminal_.Failed())
                    {
                        co_return std::unexpected(ReadTerminal_);
                    }
                    co_return std::unexpected(Part.Failure);
                }
                if (Part.Failure.Code == Prism::Fault::Code::Eof && !Flushed)
                {
                    co_return std::unexpected(Flushed.error());
                }
            }
            if (Part.Failure.Code == Prism::Fault::Code::Eof && Done_)
            {
                if (ReadTerminal_.Failed())
                {
                    co_return std::unexpected(ReadTerminal_);
                }
                co_return std::unexpected(Part.Failure);
            }
            co_return std::unexpected(Part.Failure);
        }
        if (Part.Bytes == 0U)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
        }
        if (!Done_ && Session_->PendingOutputBytes() != 0U)
        {
            const auto Flushed = co_await Flush();
            if (!Flushed)
            {
                co_return std::unexpected(Flushed.error());
            }
        }
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

} // namespace Prism::Gun::Grpc::Detail

namespace Prism::Gun::Grpc::Detail
{
    [[nodiscard]] auto ServerSession::Run()
        -> Net::awaitable<Prism::Fault::Failure>
    {
        Session_->SendSettings(H2::WideDataSettings);
        if (!co_await Flush())
        {
            co_return Prism::Fault::Failure{Prism::Fault::Code::IoError};
        }
        std::vector<std::byte> Buffer(65536U);
        while (Transport_ && Transport_->IsOpen())
        {
            const auto Part = co_await Transport_->ReadSome(Buffer);
            const auto Count = Part.Bytes;
            if (Count > Buffer.size())
            {
                co_return Prism::Fault::Failure{Prism::Fault::Code::IoError};
            }
            if (Count == 0U && Part.Failure.Succeeded())
            {
                co_return Prism::Fault::Failure{};
            }

            std::error_code FeedError;
            bool Fed = true;
            if (Count != 0U)
            {
                Fed = Session_->Feed(std::span<const std::byte>(Buffer).first(Count), FeedError);
            }
            const bool FeedFailed = !Fed || FeedError;

            if (FeedFailed)
            {
                co_return Prism::Fault::Failure{Prism::Fault::Code::ProtocolError, FeedError};
            }
            if (Part.Failure.Failed() && Part.Failure.Code != Prism::Fault::Code::Eof)
            {
                co_return Part.Failure;
            }

            if (Part.Failure.Code == Prism::Fault::Code::Eof && Count == 0U)
            {
                if (Completed_)
                {
                    co_return Prism::Fault::Failure{};
                }
                co_return Prism::Fault::Failure{Prism::Fault::Code::IoError};
            }
            if (ControlFailure_.Failed())
            {
                co_return ControlFailure_;
            }
            const auto PendingStatus = RetryPendingResponses();
            if (PendingStatus != Prism::Fault::Code::Success)
            {
                co_return Prism::Fault::Failure{PendingStatus};
            }
            if (Session_->PendingOutputBytes() != 0U && !co_await Flush())
            {
                co_return Prism::Fault::Failure{Prism::Fault::Code::IoError};
            }
            if (Part.Failure.Code == Prism::Fault::Code::Eof)
            {
                if (Completed_)
                {
                    co_return Prism::Fault::Failure{};
                }
                co_return Prism::Fault::Failure{Prism::Fault::Code::IoError};
            }
        }
        co_return Prism::Fault::Failure{};
    }

    [[nodiscard]] auto ServerSession::RetryPendingResponses()
        -> Prism::Fault::Code
    {
        auto Iterator = Streams_.begin();
        while (Iterator != Streams_.end())
        {
            auto& State = Iterator->second;
            bool Blocked = false;
            bool Erased = false;
            while (!State.PendingResponses.empty())
            {
                auto& Pending = State.PendingResponses.front();
                const auto TotalBytes = Pending.Prefix.size() + Pending.Payload.size();
                std::span<const std::byte> Chunk;
                if (State.PendingOffset < Pending.Prefix.size())
                {
                    const auto Count =
                        (std::min)(MaxDataSubmissionBytes, Pending.Prefix.size() - State.PendingOffset);
                    Chunk = std::span<const std::byte>(Pending.Prefix).subspan(State.PendingOffset, Count);
                }
                else
                {
                    const auto PayloadOffset = State.PendingOffset - Pending.Prefix.size();
                    const auto Count =
                        (std::min)(MaxDataSubmissionBytes, Pending.Payload.size() - PayloadOffset);
                    Chunk = std::span<const std::byte>(Pending.Payload).subspan(PayloadOffset, Count);
                }
                const auto Status = Session_->SubmitData(Iterator->first, Chunk, false);
                if (Status == H2::SubmitDataStatus::Blocked)
                {
                    Blocked = true;
                    break;
                }
                if (Status == H2::SubmitDataStatus::Closed)
                {
                    const auto Current = Iterator++;
                    Streams_.erase(Current);
                    Erased = true;
                    break;
                }
                if (Status == H2::SubmitDataStatus::Invalid)
                {
                    return Prism::Fault::Code::ProtocolError;
                }
                State.PendingOffset += Chunk.size();
                if (State.PendingOffset == TotalBytes)
                {
                    State.PendingResponses.pop_front();
                    State.PendingOffset = 0;
                }
            }
            if (Erased)
            {
                continue;
            }
            if (!Blocked && State.TrailersPending && State.PendingResponses.empty())
            {
                if (const auto Headers =
                        Session_->SubmitHeaders(Iterator->first, MakeResponseTrailers(0), true);
                    !Headers)
                {
                    return Headers.error().Code;
                }
                Completed_ = true;
                const auto Current = Iterator++;
                Streams_.erase(Current);
                continue;
            }
            ++Iterator;
        }
        return Prism::Fault::Code::Success;
    }

    [[nodiscard]] auto ServerSession::Flush()
        -> Net::awaitable<bool>
    {
        constexpr std::size_t MaxRetainedWireBytes = 256U * 1024U;
        WriteBuffer_.clear();
        if (!Session_->CollectReusable(WriteBuffer_, MaxRetainedWireBytes) || WriteBuffer_.empty())
        {
            co_return true;
        }
        std::size_t Offset = 0;
        while (Offset < WriteBuffer_.size())
        {
            const auto Part =
                co_await Transport_->WriteSome(std::span<const std::byte>(WriteBuffer_).subspan(Offset));
            const auto Error = Prism::Fault::ToNative(Part.Failure);
            const auto Written = Part.Bytes;
            if (Error || Written == 0U || Written > WriteBuffer_.size() - Offset)
            {
                WriteBuffer_.clear();
                co_return false;
            }
            Offset += Written;
        }
        WriteBuffer_.clear();
        co_return true;
    }

    auto ServerSession::OnHeaders(const std::int32_t StreamId, const H2::HeaderList& Headers,
        const bool EndStream)
        -> void
    {
        auto [Iterator, Inserted] = Streams_.try_emplace(StreamId, Config_.MaxMessageBytes);
        if (!Inserted || Iterator->second.ResponseStarted)
        {
            const auto Reset = Session_->ResetStream(StreamId, H2::ErrorProtocol);
            if (!Reset)
                RecordControlFailure(Reset.error());
            return;
        }
        const auto Request = ParseRequestHeaders(Headers);
        if (!Request || Request->Path != Config_.Path || EndStream)
        {
            Iterator->second.ResponseStarted = true;
            const auto Response = Session_->SubmitHeaders(StreamId,
                {{":status", "415"}, {"content-type", "application/grpc"}}, false);
            const auto Trailers = Session_->SubmitHeaders(StreamId, MakeResponseTrailers(12), true);
            if (!Response)
                RecordControlFailure(Response.error());
            if (!Trailers)
                RecordControlFailure(Trailers.error());
            return;
        }
        Iterator->second.Accepted = true;
        Iterator->second.ResponseStarted = true;
        const auto ResponseHeaders = Session_->SubmitHeaders(StreamId, MakeResponseHeaders(), false);
        if (!ResponseHeaders)
            RecordControlFailure(ResponseHeaders.error());
    }

    auto ServerSession::OnData(const std::int32_t StreamId, const std::span<const std::byte> Data)
        -> void
    {
        const auto Iterator = Streams_.find(StreamId);
        if (Iterator == Streams_.end() || !Iterator->second.Accepted)
        {
            return;
        }
        std::vector<std::vector<std::byte>> Messages;
        if (!Iterator->second.Decoder.Feed(Data, Messages))
        {
            const auto Reset = Session_->ResetStream(StreamId, H2::ErrorProtocol);
            if (!Reset)
                RecordControlFailure(Reset.error());
            return;
        }
        for (auto& Message : Messages)
        {
            std::vector<std::byte> Response;
            if (Handler_)
            {
                Response = Handler_(std::span<const std::byte>(Message));
            }
            else
            {
                Response = std::move(Message);
            }
            if (Response.size() > static_cast<std::size_t>((std::numeric_limits<std::uint32_t>::max)()))
            {
                RecordControlFailure(Prism::Fault::Failure{Prism::Fault::Code::OversizedMsg});
                return;
            }
            PendingResponse Pending;
            Pending.Prefix = MakeMessagePrefix(Response.size());
            Pending.Payload = std::move(Response);
            Iterator->second.PendingResponses.emplace_back(std::move(Pending));
        }
    }

    auto ServerSession::OnStreamClose(const H2::StreamReceiveClosure& Closure)
        -> void
    {
        const auto Iterator = Streams_.find(Closure.StreamId);
        if (Iterator == Streams_.end())
        {
            return;
        }
        if (Closure.Kind == H2::StreamReceiveClosureKind::Reset)
        {
            Streams_.erase(Iterator);
            return;
        }
        if (Iterator->second.Accepted && Iterator->second.Decoder.Empty())
        {
            Iterator->second.TrailersPending = true;
            return;
        }
        Streams_.erase(Iterator);
    }

    auto ServerSession::RecordControlFailure(const Prism::Fault::Failure Failure)
        -> void
    {
        if (ControlFailure_.Succeeded())
            ControlFailure_ = Failure;
    }

} // namespace Prism::Gun::Grpc::Detail
