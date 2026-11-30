/** @file Encrypted.cpp @brief TLS stream 装饰层、writer driver 与握手实现。 */
#include <Prism/Transport/ActivityGroupFactory.hpp>
#include <Prism/Transport/Encrypted.hpp>
#include <Prism/Transport/IByteStream.hpp>
#include <Prism/Transport/TlsStream.hpp>
#include <Prism/Transport/Transmission.hpp>
#include <Prism/Transport/WriteDriver.hpp>

#include <boost/asio/deferred.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/experimental/parallel_group.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/ssl/error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <openssl/ssl.h>

#include <chrono>
#include <memory>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Transport::Detail
{
    class ActiveTlsStream final : public IByteStream
    {
    public:
        ActiveTlsStream(std::shared_ptr<TlsStream> Owner, std::unique_ptr<IByteStream> Plane)
            : Owner_(std::move(Owner)), Plane_(std::move(Plane)) {}
        auto ReadSome(std::span<std::byte> Buffer) -> Net::awaitable<Prism::IoResult> override
        { co_return co_await Plane_->ReadSome(Buffer); }
        auto WriteSome(std::span<const std::byte> Buffer) -> Net::awaitable<Prism::IoResult> override
        { co_return co_await Plane_->WriteSome(Buffer); }
        auto ShutdownWrite() -> Net::awaitable<ControlResult> override
        { co_return co_await Plane_->ShutdownWrite(); }
        auto Executor() const -> Net::any_io_executor override { return Plane_->Executor(); }
    private:
        std::shared_ptr<TlsStream> Owner_;
        std::unique_ptr<IByteStream> Plane_;
    };

    class EncryptedRelayStream final : public IByteStream
    {
    public:
        explicit EncryptedRelayStream(Encrypted* Owner) noexcept : Owner_(Owner)
        {
        }

        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer) -> Net::awaitable<Prism::IoResult> override
        {
            co_return co_await Owner_->Stream().ReadRelay(Buffer);
        }

        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            co_return co_await Owner_->Stream().WriteRelay(Buffer);
        }

        [[nodiscard]] auto ShutdownWrite() -> Net::awaitable<IByteStream::ControlResult> override
        {
            co_return co_await Owner_->Stream().WriteShutdownRelay();
        }

        [[nodiscard]] auto Executor() const -> Net::any_io_executor override
        {
            return Owner_->Executor();
        }

    private:
        Encrypted* Owner_;
    };

    class TlsWriteDriver final : public WriteDriver
    {
    public:
        explicit TlsWriteDriver(std::shared_ptr<TlsStream> Stream)
            : Stream_(std::move(Stream)), Activity_(MakeActivityGroup(Stream_->Activity(),
                                              std::vector<std::shared_ptr<Contract::CarrierActivity>>{
                                                  Stream_->next_layer().NextLayer()->Activity()}))
        {
        }

        [[nodiscard]] auto Executor() const -> Net::any_io_executor override
        {
            return Stream_->get_executor();
        }

        [[nodiscard]] auto Activity() const -> std::shared_ptr<Contract::CarrierActivity> override
        {
            return Activity_;
        }

        auto WritePartial(std::span<const std::byte> Buffer, Completion Handler) -> void override
        {
            Stream_->WriteSome(Buffer, std::move(Handler));
        }

        auto WriteShutdown(Completion Handler) -> void override
        {
            Stream_->WriteShutdown(std::move(Handler));
        }

        [[nodiscard]] auto Cancel() -> ControlResult override
        {
            if (auto* Inner = Stream_->next_layer().NextLayer())
                return Inner->Cancel();
            return {};
        }

        [[nodiscard]] auto Close() -> ControlResult override
        {
            if (auto* Inner = Stream_->next_layer().NextLayer())
                return Inner->Close();
            return {};
        }

    private:
        std::shared_ptr<TlsStream> Stream_;
        std::shared_ptr<Contract::CarrierActivity> Activity_;
    };
} // namespace Prism::Transport::Detail

namespace Prism::Transport
{
    Encrypted::Encrypted(SharedStream Stream, std::shared_ptr<Memory::BytePool> Bytes)
        : Transmission(Stream->get_executor()), Stream_(std::move(Stream)),
          Writer_(
              std::make_shared<Writer>(std::move(Bytes), std::make_shared<Detail::TlsWriteDriver>(Stream_))),
          Activity_(MakeActivityGroup(Transmission::Activity(),
              std::vector<std::shared_ptr<Contract::CarrierActivity>>{Writer_->Activity(),
                  Stream_->Activity(), Stream_->RelayActivity(), Stream_->DataPlaneActivity()}))
    {
    }

    Encrypted::~Encrypted() = default;

    auto Encrypted::Activity() const noexcept -> std::shared_ptr<Contract::CarrierActivity>
    {
        if (Activity_)
            return Activity_;
        return Transmission::Activity();
    }

    auto Encrypted::NextLayer() noexcept -> Transmission*
    {
        if (!Stream_)
            return nullptr;
        return Stream_->next_layer().NextLayer();
    }

    auto Encrypted::NextLayer() const noexcept -> const Transmission*
    {
        if (!Stream_)
            return nullptr;
        return Stream_->next_layer().NextLayer();
    }

    auto Encrypted::Stream() noexcept -> StreamType&
    {
        return *Stream_;
    }

    auto Encrypted::Stream() const noexcept -> const StreamType&
    {
        return *Stream_;
    }

    auto Encrypted::StreamOwner() const noexcept -> SharedStream
    {
        return Stream_;
    }

    auto Encrypted::ReleaseStream() -> std::expected<SharedStream, Fault::Failure>
    {
        if (IsIoTransferSealed())
            return std::unexpected(Fault::Failure{Fault::Code::Canceled});
        if (!Stream_)
        {
            return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        }
        if (!IoIdle() || !Writer_->IsIdle() || !Stream_->IsIdle())
        {
            return std::unexpected(Fault::Failure{Fault::Code::WouldBlock});
        }
        auto Result = std::move(Stream_);
        Writer_.reset();
        Activity_.reset();
        return Result;
    }

    auto Encrypted::ActivateDataPlane(HandshakenTls Ticket, std::shared_ptr<Reliable> Leaf)
        -> Net::awaitable<std::expected<std::unique_ptr<IByteStream>, Fault::Failure>>
    {
        return ActivateSelected(std::move(Ticket), std::move(Leaf), DataPlaneKind::Native);
    }

    auto Encrypted::ActivateSelected(HandshakenTls Ticket, std::shared_ptr<Reliable> Leaf, DataPlaneKind Kind)
        -> Net::awaitable<std::expected<std::unique_ptr<IByteStream>, Fault::Failure>>
    {
        auto Owner = weak_from_this().lock();
        if (!Owner || !Ticket.Stream_ || Ticket.Stream_ != Stream_ ||
            (Kind == DataPlaneKind::Native && !Leaf))
            co_return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        auto Stream = std::move(Ticket.Stream_);
        if (!SealIoForTransfer())
            co_return std::unexpected(Fault::Failure{Fault::Code::Canceled});
        auto Result = co_await DrainIoForTransfer();
        if (Result)
            Result = co_await Writer_->DrainForTransfer();
        if (!Result)
        {
            (void)Close();
            co_return std::unexpected(Result.error());
        }
        if (!CommitIoTransfer())
        {
            (void)Close();
            co_return std::unexpected(Fault::Failure{Fault::Code::Canceled});
        }
        try
        {
            std::expected<std::unique_ptr<IByteStream>, Fault::Failure> Plane;
            if (Kind == DataPlaneKind::Native)
                Plane = co_await Stream->ActivateSealedDataPlane(std::move(Leaf));
            else
                Plane = co_await Stream->ActivateSealedGeneric();
            if (!Plane)
            {
                (void)Close();
                co_return std::unexpected(Plane.error());
            }
            co_return std::unique_ptr<IByteStream>(
                std::make_unique<Detail::ActiveTlsStream>(std::move(Stream), std::move(*Plane)));
        }
        catch (const std::bad_alloc&)
        {
            (void)Close();
            co_return std::unexpected(Fault::Failure{Fault::Code::ResourceUnavailable});
        }
        catch (const boost::system::system_error& Error)
        {
            (void)Close();
            co_return std::unexpected(Fault::FromNative(static_cast<std::error_code>(Error.code())));
        }
        catch (const std::system_error& Error)
        {
            (void)Close();
            co_return std::unexpected(Fault::FromNative(Error.code()));
        }
        catch (...)
        {
            (void)Close();
            co_return std::unexpected(Fault::Failure{Fault::Code::IoError});
        }
    }

    auto Encrypted::ActivateOnExecutor(std::shared_ptr<Encrypted> Owner)
        -> Net::awaitable<std::expected<std::shared_ptr<IByteStream>, Fault::Failure>>
    {
        auto* Root = Owner->NextLayer();
        if (!Root) co_return std::unexpected(Fault::Failure{Fault::Code::NotSupported});
        const auto Kind = Root->SupportsTlsBytePlane() ? DataPlaneKind::Byte : DataPlaneKind::Native;
        auto Leaf = Kind == DataPlaneKind::Native ? Root->DataPlaneLeaf() : nullptr;
        if (Kind == DataPlaneKind::Native && !Leaf)
            co_return std::unexpected(Fault::Failure{Fault::Code::NotSupported});
        auto Ticket = Owner->Stream().TakeHandshaken();
        if (!Ticket) co_return std::unexpected(Ticket.error());
        auto Plane = co_await Owner->ActivateSelected(std::move(*Ticket), std::move(Leaf), Kind);
        if (!Plane) co_return std::unexpected(Plane.error());
        co_return std::shared_ptr<IByteStream>(std::move(*Plane));
    }

    auto Encrypted::Activate(std::shared_ptr<Encrypted> Owner)
        -> Net::awaitable<std::expected<std::shared_ptr<IByteStream>, Fault::Failure>>
    {
        if (!Owner) co_return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        std::expected<std::shared_ptr<IByteStream>, Fault::Failure> Result;
        try
        {
            Result = co_await Net::co_spawn(Owner->Stream().get_executor(),
                ActivateOnExecutor(Owner), Net::use_awaitable);
        }
        catch (const boost::system::system_error& Error)
        {
            Result = std::unexpected(Fault::FromNative(static_cast<std::error_code>(Error.code())));
        }
        catch (const std::bad_alloc&)
        {
            Result = std::unexpected(Fault::Failure{Fault::Code::ResourceUnavailable});
        }
        catch (...)
        {
            Result = std::unexpected(Fault::Failure{Fault::Code::IoError});
        }
        if (!Result || !*Result)
        {
            const auto Failure = Result ? Fault::Failure{Fault::Code::Blocked} : Result.error();
            (void)Owner->Close();
            (void)co_await Owner->Activity()->Drain();
            co_return std::unexpected(Failure);
        }
        co_return Result;
    }

    auto Encrypted::AcquireRelayStream() -> std::unique_ptr<IByteStream>
    {
        if (!Stream_)
            return {};
        return std::make_unique<Detail::EncryptedRelayStream>(this);
    }

    auto Encrypted::StartRead(std::span<std::byte> Buffer, Completion Handler) -> void
    {
        if (!Stream_)
        {
            Prism::Transmission::PostResult(Executor(), std::move(Handler),
                {0, {Fault::Code::InvalidArgument}});
            return;
        }
        Stream_->ReadSome(Buffer, std::move(Handler));
    }

    auto Encrypted::StartWrite(std::span<const std::byte> Buffer, Completion Handler) -> void
    {
        if (!Stream_)
        {
            Prism::Transmission::PostResult(Executor(), std::move(Handler),
                {0, {Fault::Code::InvalidArgument}});
            return;
        }
        Writer_->WriteBorrowed(Buffer, std::move(Handler));
    }

    auto Encrypted::StartWriteShutdown(Completion Handler) -> void
    {
        if (!Stream_)
        {
            Prism::Transmission::PostResult(Executor(), std::move(Handler),
                {0, {Fault::Code::InvalidArgument}});
            return;
        }
        Writer_->WriteShutdown(std::move(Handler));
    }

    auto Encrypted::OnClose() -> ControlResult
    {
        if (!Stream_)
            return {};
        return Writer_->Close();
    }

    auto Encrypted::OnCancel() -> ControlResult
    {
        if (!Stream_)
            return {};
        return Writer_->Cancel();
    }

    auto Encrypted::HandshakeFailure(const SharedStream& Stream, boost::system::error_code Error)
        -> Fault::Failure
    {
        auto Failure = Fault::FromNative(static_cast<std::error_code>(Error));
        if (Error.category() == Net::error::get_ssl_category() ||
            Error.category() == Net::ssl::error::get_stream_category())
        {
            Failure.Code = Fault::Code::TlsHsfail;
            auto* PeerCertificate = SSL_get_peer_certificate(Stream->native_handle());
            const bool HasPeerCertificate = PeerCertificate != nullptr;
            if (PeerCertificate)
            {
                X509_free(PeerCertificate);
            }
            // 没有对端证书时不使用 verify_result 覆盖真实的协议/密码套件告警。
            if (HasPeerCertificate && SSL_get_verify_result(Stream->native_handle()) != X509_V_OK)
            {
                Failure.Code = Fault::Code::Verifyfail;
            }
        }
        return Failure;
    }

    auto Encrypted::ReadNegotiatedTlsInfo(const SharedStream& Stream) -> NegotiatedTlsInfo
    {
        NegotiatedTlsInfo Result;
        const auto* Tls = Stream->native_handle();
        if (const auto* ServerName = SSL_get_servername(Tls, TLSEXT_NAMETYPE_host_name))
        {
            Result.ServerName = ServerName;
        }
        const std::uint8_t* Alpn = nullptr;
        unsigned AlpnLength = 0;
        SSL_get0_alpn_selected(Tls, &Alpn, &AlpnLength);
        if (Alpn && AlpnLength != 0)
        {
            Result.Alpn.assign(reinterpret_cast<const char*>(Alpn), AlpnLength);
        }
        if (const auto* Version = SSL_get_version(Tls))
        {
            Result.Version = Version;
        }
        Result.EchAccepted = SSL_ech_accepted(Tls) == 1;
        return Result;
    }

    auto Encrypted::SslHandshake(HandshakeRequest Request) -> Net::awaitable<HandshakeResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        HandshakeResult Result;
        Result.Bytes = std::move(Request.Bytes);
        if (!Request.Inbound || !Result.Bytes)
        {
            Result.Failure = {Fault::Code::InvalidArgument};
            Result.Recovered = std::move(Request.Inbound);
            co_return Result;
        }
        if (Request.Deadline <= std::chrono::steady_clock::now())
        {
            Result.Failure = {Fault::Code::Timeout};
            Result.Recovered = std::move(Request.Inbound);
            co_return Result;
        }
        auto Stream =
            std::make_shared<StreamType>(Connector(std::move(Request.Inbound)), Request.Context.get());
        if (Request.Role == HandshakeRole::Client && !Request.ServerName.empty() &&
            SSL_set_tlsext_host_name(Stream->native_handle(), Request.ServerName.c_str()) != 1)
        {
            Result.Failure = {Fault::Code::InvalidArgument};
            Result.Recovered = Stream->next_layer().Release();
            co_return Result;
        }
        if (Request.Role == HandshakeRole::Server && !Request.ServerName.empty())
        {
            Result.Failure = {Fault::Code::InvalidArgument};
            Result.Recovered = Stream->next_layer().Release();
            co_return Result;
        }
        Net::steady_timer Deadline(Stream->get_executor());
        Deadline.expires_at(Request.Deadline);
        const auto HandshakeType = Request.Role == HandshakeRole::Server ? Net::ssl::stream_base::server
                                                                         : Net::ssl::stream_base::client;
        auto [Order, Error, TimerError] =
            co_await Net::experimental::make_parallel_group(
                Stream->async_handshake(HandshakeType, Net::deferred), Deadline.async_wait(Net::deferred))
                .async_wait(Net::experimental::wait_for_one(), Net::use_awaitable);
        if (Error)
            Result.Failure = HandshakeFailure(Stream, Error);
        if (Order[0] == 1 && !TimerError)
            Result.Failure.Code = Fault::Code::Timeout;
        if (Result.Failure.Succeeded())
        {
            Result.Negotiated = ReadNegotiatedTlsInfo(Stream);
            Result.Stream = std::move(Stream);
            co_return Result;
        }
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        const auto Drained = co_await Stream->Activity()->Drain();
        if (!Drained)
        {
            Result.Failure = Drained.error();
            Result.Stream = std::move(Stream);
            co_return Result;
        }
        Result.Recovered = Stream->next_layer().Release();
        co_return Result;
    }

    auto MakeEncrypted(Encrypted::SharedStream Stream, std::shared_ptr<Memory::BytePool> Bytes)
        -> SharedTransmission
    {
        return std::make_shared<Encrypted>(std::move(Stream), std::move(Bytes));
    }
} // namespace Prism::Transport
