/**
 * @file Stream.cpp
 * @brief WebSocket 工厂实现。
 */
#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Network/Transport/Activity/Owner.hpp>
#include <Prism/Network/Transport/Encrypted.hpp>
#include <Prism/Protocols/WebSocket.hpp>
#include <Prism/Protocols/WebSocket/FrameGate.hpp>
#include <Prism/Protocols/WebSocket/Owner.hpp>

#include <boost/asio/associated_allocator.hpp>
#include <boost/asio/associated_cancellation_slot.hpp>
#include <boost/asio/associated_executor.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>

#include <atomic>
#include <memory>
#include <new>
#include <span>
#include <system_error>
#include <tuple>
#include <utility>
#include <vector>

namespace Prism::Ws
{
    namespace
    {
        /** @brief 保存选中的上游载体及可选加密传输。 */
        struct SelectedCarrier final
        {
            SharedIoTransport Root;
            std::shared_ptr<Prism::Transport::Encrypted> Tls;
        };

        [[nodiscard]] auto SelectCarrier(Carrier Value)
            -> SelectedCarrier
        {
            if (auto* Plain = std::get_if<SharedIoTransport>(&Value))
                return {std::move(*Plain), {}};
            auto Tls = std::get<std::shared_ptr<Prism::Transport::Encrypted>>(std::move(Value));
            auto Root = std::static_pointer_cast<Prism::IoTransport>(Tls);
            return {std::move(Root), std::move(Tls)};
        }

        /** @brief 在 TLS 串行域预检 Upgrade 所需的载体。 */
        [[nodiscard]] auto CheckTlsOnExecutor(std::shared_ptr<Prism::Transport::Encrypted> Tls)
            -> Net::awaitable<Prism::Fault::Failure>
        {
            if (Tls->HasNativeDataPlane())
                co_return Prism::Fault::Failure{};
            co_return Prism::Fault::Failure{Prism::Fault::Code::NotSupported};
        }

        /** @brief 发出 Upgrade 前检查原生 TLS 能力。 */
        [[nodiscard]] auto CheckTlsCarrier(std::shared_ptr<Prism::Transport::Encrypted> Tls)
            -> Net::awaitable<Prism::Fault::Failure>
        {
            try
            {
                const auto Domain = Tls->Executor();
                co_return co_await Net::co_spawn(Domain, CheckTlsOnExecutor(std::move(Tls)),
                    Net::use_awaitable);
            }
            catch (const boost::system::system_error& Error)
            {
                co_return Prism::Fault::FromNative(static_cast<std::error_code>(Error.code()));
            }
            catch (const std::bad_alloc&)
            {
                co_return Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable};
            }
            catch (...)
            {
                co_return Prism::Fault::Failure{Prism::Fault::Code::IoError};
            }
        }

        [[nodiscard]] auto SelectExecutor(const SharedIoTransport& Upstream)
            -> Net::any_io_executor
        {
            if (!Upstream)
            {
                return {};
            }
            return Upstream->Executor();
        }
    } // namespace

    /** @brief 聚合 WebSocket 会话、帧、握手和活动状态。 */
    struct WsStream::Impl final
    {
        using Memory = Detail::WsOwner<>::MemoryType;
        using Session = Detail::Session<Memory>;
        using Transport = Detail::Transport<Memory>;
        using CloseOwner = Detail::ConnClose<Memory>;
        using Frame = Detail::ConnFrame<Memory>;
        using Stream = Detail::ConnStream<Memory>;
        using Handshake = Detail::Handshake<Memory>;

        /** @brief 保存 WebSocket 会话的上游载体、字节池和角色。 */
        struct SessionSetup final
        {
            SharedIoTransport Upstream;
            std::shared_ptr<Prism::Memory::BytePool> Bytes;
            bool Client{false};
        };

        /** @brief 保活 WsStream 并转发原完成回调关联属性的直连完成处理器。 */
        struct IoCompletion final
        {
            using executor_type = Net::associated_executor_t<Prism::IoTransport::Completion>;
            using allocator_type = Net::associated_allocator_t<Prism::IoTransport::Completion>;
            using cancellation_slot_type =
                Net::associated_cancellation_slot_t<Prism::IoTransport::Completion>;

            std::shared_ptr<WsStream> Owner;
            Prism::IoTransport::Completion Handler;

            [[nodiscard]] auto get_executor() const noexcept
                -> executor_type
            {
                return Net::get_associated_executor(Handler);
            }

            [[nodiscard]] auto get_allocator() const noexcept
                -> allocator_type
            {
                return Net::get_associated_allocator(Handler);
            }

            [[nodiscard]] auto get_cancellation_slot() const noexcept
                -> cancellation_slot_type
            {
                return Net::get_associated_cancellation_slot(Handler);
            }

            auto operator()(std::exception_ptr Failure, Prism::IoResult Result)
                -> void
            {
                Owner.reset();
                if (Failure)
                {
                    try
                    {
                        std::rethrow_exception(Failure);
                    }
                    catch (const boost::system::system_error& Error)
                    {
                        Result = Prism::IoResult{0,
                            Prism::Fault::FromNative(static_cast<std::error_code>(Error.code()))};
                    }
                    catch (...)
                    {
                        Result = Prism::IoResult{0, {Prism::Fault::Code::IoError}};
                    }
                }
                if (Handler)
                {
                    std::move(Handler)(Result);
                }
            }
        };

        [[nodiscard]] auto WritePartialResult(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            std::error_code Error;
            const auto Count = co_await Stream_.WritePartial(Buffer, Error);
            co_return Prism::IoResult{Count, Prism::Fault::FromNative(Error)};
        }

        Impl(SessionSetup Setup, Prism::IoTransport& Owner)
            : Session_(std::move(Setup.Upstream), std::move(Setup.Bytes), Setup.Client), Transport_(Session_),
              Close_(Session_, Owner), Frame_(Session_, Transport_, Close_),
              Stream_(Session_, Frame_, Close_), Handshake_(Session_, Transport_)
        {
        }

        auto AttachActivity(std::shared_ptr<Prism::Contract::TransportAction> Parent)
            -> void
        {
            Activity_ = CreateActivity(std::move(Parent), Session_);
        }

        [[nodiscard]] static auto CreateActivity(std::shared_ptr<Prism::Contract::TransportAction> Parent,
            const Session& SessionValue)
            -> std::shared_ptr<Prism::Contract::TransportAction>
        {
            std::vector<std::shared_ptr<Prism::Contract::TransportAction>> Children;
            if (auto Upstream = SessionValue.Underlying())
            {
                Children.push_back(Upstream->Activity());
            }
            return Prism::Transport::MakeActivityGroup(std::move(Parent), std::move(Children));
        }

        auto PrepareHandshake()
            -> void
        {
            Close_.Reset();
            Frame_.Reset();
            Stream_.Reset();
        }

        Session Session_;
        std::shared_ptr<Prism::Contract::TransportAction> Activity_;
        Transport Transport_;
        CloseOwner Close_;
        Frame Frame_;
        Stream Stream_;
        Handshake Handshake_;
    };

    WsStream::WsStream(SharedIoTransport Transport, std::shared_ptr<Prism::Memory::BytePool> Bytes,
        bool Client)
        : Prism::IoTransport(SelectExecutor(Transport))
    {
        Impl_ =
            std::make_unique<Impl>(Impl::SessionSetup{std::move(Transport), std::move(Bytes), Client}, *this);
        Impl_->AttachActivity(Prism::IoTransport::Activity());
    }

    WsStream::~WsStream() = default;

    auto WsStream::Executor() const
        -> Net::any_io_executor
    {
        return Impl_->Session_.Executor();
    }

    auto WsStream::Activity() const noexcept
        -> std::shared_ptr<Prism::Contract::TransportAction>
    {
        return Impl_->Activity_;
    }

    auto WsStream::NextLayer() noexcept
        -> Prism::IoTransport*
    {
        return Impl_->Close_.NextLayer();
    }

    auto WsStream::NextLayer() const noexcept
        -> const Prism::IoTransport*
    {
        return Impl_->Close_.NextLayer();
    }

    auto WsStream::Release()
        -> SharedIoTransport
    {
        if (!Impl_->Activity_->IsRetired())
        {
            return {};
        }
        return Impl_->Close_.Release();
    }

    auto WsStream::ActivateTls(std::shared_ptr<Prism::Transport::Encrypted> Carrier)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        auto Owner = weak_from_this().lock();
        if (!Owner || !Carrier || Impl_->Session_.NextLayer() != Carrier.get() ||
            !Impl_->Session_.IsHandshaken() || !IoIdle())
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        auto Plane = co_await Prism::Transport::Encrypted::Activate(std::move(Carrier));
        if (!Plane)
            co_return std::unexpected(Plane.error());
        if (!Impl_->Session_.IsHandshaken())
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        Impl_->Session_.AttachPlane(std::move(*Plane));
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto WsStream::ActivateOwned(std::shared_ptr<WsStream> Owner,
        std::shared_ptr<Prism::Transport::Encrypted> Carrier)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        try
        {
            co_return co_await Net::co_spawn(Owner->Executor(), Owner->ActivateTls(std::move(Carrier)),
                Net::use_awaitable);
        }
        catch (const boost::system::system_error& Error)
        {
            co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error.code())));
        }
        catch (const std::bad_alloc&)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
        }
        catch (...)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
        }
    }

    auto WsStream::WriteHandshake(std::string_view Key, std::string_view Host)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        Impl_->PrepareHandshake();
        return Impl_->Handshake_.WriteHandshake(Key, Host);
    }

    auto WsStream::ReadHandshake(std::string& Key, std::string_view ExpectedPath,
        std::string_view ExpectedHost)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        Impl_->PrepareHandshake();
        return Impl_->Handshake_.ReadHandshake(Key, ExpectedPath, ExpectedHost);
    }

    auto WsStream::Accept() const noexcept
        -> const std::string&
    {
        return Impl_->Handshake_.Accept();
    }

    auto WsStream::StartRead(std::span<std::byte> Buffer, Completion Handler)
        -> void
    {
        auto Owner = std::static_pointer_cast<WsStream>(Prism::IoTransport::shared_from_this());
        const auto Executor = Impl_->Session_.Executor();
        Net::co_spawn(Executor, Impl_->Stream_.ReadPartial(Buffer),
            Impl::IoCompletion{std::move(Owner), std::move(Handler)});
    }

    auto WsStream::StartWrite(std::span<const std::byte> Buffer, Completion Handler)
        -> void
    {
        auto Owner = std::static_pointer_cast<WsStream>(Prism::IoTransport::shared_from_this());
        const auto Executor = Impl_->Session_.Executor();
        Net::co_spawn(Executor, Impl_->WritePartialResult(Buffer),
            Impl::IoCompletion{std::move(Owner), std::move(Handler)});
    }

    auto WsStream::StartWriteShutdown(Completion Handler)
        -> void
    {
        Impl_->Stream_.StartWriteShutdown(IoTransport::shared_from_this(), std::move(Handler));
    }

    namespace
    {
        /**
         * @brief 直接驱动 WebSocket 帧读写的中继流。
         * @details 共享持有连接并借用其实现。
         * @note 写半关闭按帧序发送 WebSocket close 帧。
         */
        class WsRelayByteStream final : public Prism::Transport::ByteStream
        {
        public:
            WsRelayByteStream(std::shared_ptr<WsStream> Owner, WsStream::Impl* State) noexcept
                : Owner_(std::move(Owner)), State_(State)
            {
            }

            [[nodiscard]] auto TryReadSomeSync(std::span<std::byte> Buffer) noexcept
                -> std::optional<Prism::IoResult> override
            {
                return State_->Stream_.TryReadPartialSync(Buffer);
            }

            [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
                -> Net::awaitable<Prism::IoResult> override
            {
                co_return co_await State_->Stream_.ReadPartial(Buffer);
            }

            [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
                -> Net::awaitable<Prism::IoResult> override
            {
                std::error_code Error;
                const auto Count = co_await State_->Stream_.WritePartial(Buffer, Error);
                co_return Prism::IoResult{Count, Prism::Fault::FromNative(Error)};
            }

            [[nodiscard]] auto ShutdownWrite()
                -> Net::awaitable<ControlResult> override
            {
                co_return co_await State_->Stream_.ShutdownWrite();
            }

            [[nodiscard]] auto Executor() const
                -> Net::any_io_executor override
            {
                return Owner_->Executor();
            }

        private:
            std::shared_ptr<WsStream> Owner_;
            WsStream::Impl* State_;
        };
    } // namespace

    auto WsStream::AcquireRelayStream()
        -> std::unique_ptr<Prism::Transport::ByteStream>
    {
        try
        {
            if (!Impl_->Session_.IsHandshaken() || Impl_->Session_.IsClosed())
            {
                return {};
            }
            auto Owner = std::static_pointer_cast<WsStream>(Prism::IoTransport::shared_from_this());
            return std::make_unique<WsRelayByteStream>(std::move(Owner), Impl_.get());
        }
        catch (...)
        {
            return {};
        }
    }

    auto WsStream::OnClose()
        -> ControlResult
    {
        return Impl_->Close_.Close();
    }

    auto WsStream::OnCancel()
        -> ControlResult
    {
        return Impl_->Close_.Cancel();
    }
} // namespace Prism::Ws

namespace Prism::Ws::Detail
{
    FramePermit::State::State(Net::any_io_executor Executor)
        : Available(std::make_shared<Signal>(std::move(Executor), 1))
    {
    }

    FramePermit::FramePermit(std::shared_ptr<State> Owner) noexcept : Owner_(std::move(Owner))
    {
    }

    FramePermit::FramePermit(FramePermit&& Other) noexcept : Owner_(std::move(Other.Owner_))
    {
    }

    auto FramePermit::operator=(FramePermit&& Other) noexcept -> FramePermit&
    {
        if (this != &Other)
        {
            Release();
            Owner_ = std::move(Other.Owner_);
        }
        return *this;
    }

    FramePermit::~FramePermit() noexcept
    {
        Release();
    }

    auto FramePermit::Release() noexcept
        -> void
    {
        if (Owner_ && !Owner_->Closed.load(std::memory_order_acquire))
        {
            const auto Released = Owner_->Available->try_send(boost::system::error_code{});
            if (!Released)
            {
                Owner_->Closed.store(true, std::memory_order_release);
                Owner_->Available->close();
            }
        }
        Owner_.reset();
    }

    FrameGate::FrameGate(Net::any_io_executor Executor) : State_(std::make_shared<State>(std::move(Executor)))
    {
        const auto Ready = State_->Available->try_send(boost::system::error_code{});
        if (!Ready)
        {
            State_->Closed.store(true, std::memory_order_release);
            State_->Available->close();
        }
    }

    auto FrameGate::TryAcquire() noexcept
        -> std::optional<FramePermit>
    {
        const auto Owner = State_;
        if (!Owner || Owner->Closed.load(std::memory_order_acquire))
        {
            return std::nullopt;
        }
        bool Acquired = false;
        Owner->Available->try_receive([&Acquired](boost::system::error_code) { Acquired = true; });
        if (!Acquired || Owner->Closed.load(std::memory_order_acquire))
        {
            return std::nullopt;
        }
        return FramePermit{Owner};
    }

    auto FrameGate::Acquire()
        -> Net::awaitable<std::expected<FramePermit, Prism::Fault::Failure>>
    {
        const auto Owner = State_;
        if (!Owner || Owner->Closed.load(std::memory_order_acquire))
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        }

        boost::system::error_code Error;
        co_await Owner->Available->async_receive(Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
        {
            co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
        }
        if (Owner->Closed.load(std::memory_order_acquire))
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        }
        co_return FramePermit{Owner};
    }

    auto FrameGate::Close() noexcept
        -> void
    {
        const auto Owner = State_;
        if (Owner && !Owner->Closed.exchange(true, std::memory_order_acq_rel))
        {
            Owner->Available->close();
        }
    }

} // namespace Prism::Ws::Detail

namespace Prism::Ws
{
    auto Connect(ConnectOptions Options)
        -> Net::awaitable<std::expected<ConnectResult, Prism::Fault::Failure>>
    {
        auto Selected = SelectCarrier(std::move(Options.Transport));
        if (!Selected.Root)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
        }
        auto TicketResult = co_await Prism::Contract::InboundAdmission::Prepare(Selected.Root);
        if (!TicketResult)
        {
            co_return std::unexpected(TicketResult.error());
        }
        auto Ticket = std::move(*TicketResult);
        Prism::Fault::Failure Eligibility;
        if (!Options.Bytes)
            Eligibility = {Prism::Fault::Code::IoError};
        else if (Selected.Tls)
            Eligibility = co_await CheckTlsCarrier(Selected.Tls);
        if (Eligibility.Failed())
        {
            const auto Failure = co_await Ticket.Retire(Eligibility);
            co_return std::unexpected(Failure);
        }

        auto Connection =
            std::shared_ptr<WsStream>(new WsStream(Selected.Root, std::move(Options.Bytes), true));
        const auto Tracked = Ticket.Track(Connection);
        if (!Tracked)
        {
            const auto Failure = co_await Ticket.Retire(Tracked.error());
            co_return std::unexpected(Failure);
        }
        const auto Handshake = co_await Connection->WriteHandshake(Options.Client.Key, Options.Client.Host);
        if (!Handshake)
        {
            const auto Failure = co_await Ticket.Retire(Handshake.error());
            co_return std::unexpected(Failure);
        }

        if (Selected.Tls)
        {
            auto Activated = co_await WsStream::ActivateOwned(Connection, std::move(Selected.Tls));
            if (!Activated)
            {
                const auto Failure = co_await Ticket.Retire(Activated.error());
                co_return std::unexpected(Failure);
            }
        }

        ConnectResult Result;
        Result.Accept = Connection->Accept();
        Result.Connection = std::move(Connection);
        Ticket.Release();
        co_return Result;
    }

    auto Accept(AcceptOptions Options)
        -> Net::awaitable<std::expected<AcceptResult, Prism::Fault::Failure>>
    {
        auto Selected = SelectCarrier(std::move(Options.Transport));
        if (!Selected.Root)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
        }
        auto TicketResult = co_await Prism::Contract::InboundAdmission::Prepare(Selected.Root);
        if (!TicketResult)
        {
            co_return std::unexpected(TicketResult.error());
        }
        auto Ticket = std::move(*TicketResult);
        Prism::Fault::Failure Eligibility;
        if (!Options.Bytes)
            Eligibility = {Prism::Fault::Code::IoError};
        else if (Selected.Tls)
            Eligibility = co_await CheckTlsCarrier(Selected.Tls);
        if (Eligibility.Failed())
        {
            const auto Failure = co_await Ticket.Retire(Eligibility);
            co_return std::unexpected(Failure);
        }

        auto Connection =
            std::shared_ptr<WsStream>(new WsStream(Selected.Root, std::move(Options.Bytes), false));
        const auto Tracked = Ticket.Track(Connection);
        if (!Tracked)
        {
            const auto Failure = co_await Ticket.Retire(Tracked.error());
            co_return std::unexpected(Failure);
        }
        AcceptResult Result;
        const auto Handshake =
            co_await Connection->ReadHandshake(Result.Key, Options.Server.Path, Options.Server.Host);
        if (!Handshake)
        {
            const auto Failure = co_await Ticket.Retire(Handshake.error());
            co_return std::unexpected(Failure);
        }
        if (Selected.Tls)
        {
            auto Activated = co_await WsStream::ActivateOwned(Connection, std::move(Selected.Tls));
            if (!Activated)
            {
                const auto Failure = co_await Ticket.Retire(Activated.error());
                co_return std::unexpected(Failure);
            }
        }
        Result.Connection = std::move(Connection);
        Ticket.Release();
        co_return Result;
    }
} // namespace Prism::Ws
