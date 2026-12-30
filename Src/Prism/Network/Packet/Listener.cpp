/**
 * @file Listener.cpp
 * @brief UDP listener 与借用 socket sender 的公开入口实现。
 */
#include <Prism/Network/Packet/Listener.hpp>

#include <Prism/Network/Packet/Listener/State.hpp>

#include <boost/asio/buffer.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/socket_base.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/errc.hpp>

#include <utility>

namespace Prism::Boundary
{
    DatagramSender::DatagramSender(std::shared_ptr<Net::ip::udp::socket> Socket) : Socket_(std::move(Socket))
    {
    }

    auto DatagramSender::TryDirect(Prism::Contract::DatagramPacket& Packet)
        -> std::optional<bool>
    {
        (void)Packet;
        return std::nullopt;
    }

    auto DatagramSender::Send(Prism::Contract::DatagramPacket Packet)
        -> Net::awaitable<boost::system::error_code>
    {
        const auto Socket = Socket_.lock();
        if (!Socket)
        {
            co_return Net::error::operation_aborted;
        }
        const auto Current = co_await Net::this_coro::executor;
        if (Current == Socket->get_executor())
        {
            co_return co_await SendOnExecutor(Socket, std::move(Packet));
        }
        co_return co_await Net::co_spawn(Socket->get_executor(), SendOnExecutor(Socket, std::move(Packet)),
            Net::use_awaitable);
    }

    auto DatagramSender::SendOnExecutor(std::shared_ptr<Net::ip::udp::socket> Socket,
        Prism::Contract::DatagramPacket Packet)
        -> Net::awaitable<boost::system::error_code>
    {
        if (!Socket->is_open())
        {
            co_return Net::error::operation_aborted;
        }
        boost::system::error_code Error;
        // UDP socket 非阻塞时同步 send_to 立即完成：先尝试直发，
        // 命中就省掉每包一次 IOCP 完成投递往返；内核缓冲满（EWOULDBLOCK）才回退异步等待。
        // UDP 包要么整包入队要么整包失败，不存在部分写。
        if (Socket->non_blocking())
        {
            const auto Direct = Socket->send_to(Net::buffer(Packet.Payload), Packet.Peer, 0, Error);
            if (!Error)
            {
                if (Direct != Packet.Payload.size())
                {
                    co_return boost::system::errc::make_error_code(boost::system::errc::message_size);
                }
                co_return Error;
            }
            if (Error != Net::error::would_block && Error != Net::error::try_again)
            {
                co_return Error;
            }
        }
        Error.clear();
        co_await Socket->async_send_to(Net::buffer(Packet.Payload), Packet.Peer,
            Net::redirect_error(Net::use_awaitable, Error));
        co_return Error;
    }

    DatagramListener::DatagramListener(Net::any_io_executor Executor)
        : State_(std::make_shared<State>(std::move(Executor)))
    {
    }

    DatagramListener::~DatagramListener() noexcept
    {
        Stop(StopRequest{});
    }

    auto DatagramListener::Start(StartRequest Request)
        -> Net::awaitable<DatagramStartResult>
    {
        return Net::co_spawn(State_->Executor, StartOnExecutor(State_, std::move(Request)),
            Net::use_awaitable);
    }

    auto DatagramListener::StartOnExecutor(std::shared_ptr<State> State, StartRequest Request)
        -> Net::awaitable<DatagramStartResult>
    {
        if (!Request.Demux || !Request.Handler)
        {
            co_return DatagramStartResult{DatagramStartCode::Invalid, {}};
        }
        if (State->IsStopping())
        {
            co_return DatagramStartResult{DatagramStartCode::Closed, {}};
        }
        if (State->Started)
        {
            co_return DatagramStartResult{DatagramStartCode::AlreadyStarted, {}};
        }

        State->Demux = std::move(Request.Demux);
        State->Handler = std::move(Request.Handler);
        State->OnError = std::move(Request.OnError);
        State->OnBatch = std::move(Request.OnBatch);
        boost::system::error_code Error;
        State->Socket.open(Request.Endpoint.protocol(), Error);
        if (!Error)
        {
            State->Socket.non_blocking(true, Error);
            ConfigureDatagramSocketBuffers(State->Socket);
#ifdef _WIN32
            if (!Error)
            {
                LPFN_WSARECVMSG RecvMsg = nullptr;
                GUID Guid = WSAID_WSARECVMSG;
                DWORD Returned = 0;
                const auto Handle = static_cast<SOCKET>(State->Socket.native_handle());
                DWORD MaxCoalesced = 65535U;
                if (::WSAIoctl(Handle, SIO_GET_EXTENSION_FUNCTION_POINTER, &Guid, sizeof(Guid), &RecvMsg,
                        sizeof(RecvMsg), &Returned, nullptr, nullptr) == 0 &&
                    RecvMsg != nullptr &&
                    ::setsockopt(Handle, IPPROTO_UDP, UDP_RECV_MAX_COALESCED_SIZE,
                        reinterpret_cast<const char*>(&MaxCoalesced), sizeof(MaxCoalesced)) == 0)
                {
                    State->UroRecvMsg = RecvMsg;
                }
            }
#endif
        }
#if !defined(_WIN32)
        if (!Error)
        {
            State->Socket.set_option(Net::socket_base::reuse_address(true), Error);
        }
#endif
        if (!Error)
        {
            State->Socket.bind(Request.Endpoint, Error);
        }
        if (!Error)
        {
            State->BoundEndpoint = State->Socket.local_endpoint(Error);
        }
        if (Error)
        {
            State->LastError = Error;
            boost::system::error_code CloseError;
            State->Socket.close(CloseError);
            co_return DatagramStartResult{DatagramStartCode::BindFailed, Error};
        }
        try
        {
            State->ReceiveSlots = std::make_unique<Detail::ReceiveWindow>();
        }
        catch (...)
        {
            State->LastError = CurrentExceptionError();
            boost::system::error_code CloseError;
            State->Socket.close(CloseError);
            co_return DatagramStartResult{DatagramStartCode::BindFailed, State->LastError};
        }
        State->Started = true;
        State->Ready.store(true, std::memory_order_release);
        State->StartReceives();
        if (State->ReceiveTerminating)
        {
            State->RequestedStop.store(State::StopMode::CloseSocket, std::memory_order_release);
            State->ApplyStop();
            co_return DatagramStartResult{DatagramStartCode::BindFailed, State->LastError};
        }
        State->Bound.store(true, std::memory_order_release);
        co_return DatagramStartResult{DatagramStartCode::Success, {}};
    }

    auto DatagramListener::Stop(StopRequest Request) noexcept
        -> void
    {
        const auto State = State_;
        auto Previous = State->RequestedStop.load(std::memory_order_acquire);
        auto Requested = State::StopMode::Receive;
        if (Request.CloseSocket)
        {
            Requested = State::StopMode::CloseSocket;
        }
        do
        {
            if (Previous >= Requested)
                return;
        }
        while (!State->RequestedStop.compare_exchange_weak(Previous, Requested, std::memory_order_acq_rel));

        State->Ready.store(false, std::memory_order_release);
        try
        {
            Net::dispatch(State->Executor,
                [Weak = std::weak_ptr{State}]
                {
                    if (const auto Owner = Weak.lock())
                    {
                        Owner->ApplyStop();
                        Owner->FinishReceives();
                        Owner->NotifyDrain();
                    }
                });
        }
        catch (...)
        {
            // Drain 在同一 executor 上接手已发布但未能派发的停止请求。
        }
    }

    auto DatagramListener::Drain()
        -> Net::awaitable<DatagramDrainResult>
    {
        return Net::co_spawn(State_->Executor, DrainOnExecutor(State_), Net::use_awaitable);
    }

    auto DatagramListener::DrainOnExecutor(std::shared_ptr<State> State)
        -> Net::awaitable<DatagramDrainResult>
    {
        State->ApplyStop();
        State->FinishReceives();
        while (!State->CanDrain())
        {
            boost::system::error_code Error;
            co_await State->Completion.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                State->NotifyDrain();
                co_return DatagramDrainResult{false, State->PacketsReceived.load(std::memory_order_relaxed)};
            }
            State->ApplyStop();
        }
        State->NotifyDrain();
        co_return DatagramDrainResult{true, State->PacketsReceived.load(std::memory_order_relaxed)};
    }

    auto DatagramListener::LocalEndpoint() const
        -> boost::asio::ip::udp::endpoint
    {
        if (!State_->Bound.load(std::memory_order_acquire) ||
            State_->RequestedStop.load(std::memory_order_acquire) == State::StopMode::CloseSocket)
        {
            return {};
        }
        return State_->BoundEndpoint;
    }

    auto DatagramListener::SharedSocket() const
        -> std::shared_ptr<Net::ip::udp::socket>
    {
        return std::shared_ptr<Net::ip::udp::socket>(State_, &State_->Socket);
    }

    auto DatagramListener::Health() const noexcept
        -> DatagramListenerHealth
    {
        return {State_->Bound.load(std::memory_order_acquire), State_->Ready.load(std::memory_order_acquire),
            State_->IsStopping(), State_->PacketsReceived.load(std::memory_order_relaxed),
            State_->PacketsRejected.load(std::memory_order_relaxed), State_->LastError};
    }

    auto DatagramListener::IsReady() const noexcept
        -> bool
    {
        return State_->Ready.load(std::memory_order_acquire) && !State_->IsStopping();
    }

    auto DatagramListener::IsBound() const noexcept
        -> bool
    {
        return State_->Bound.load(std::memory_order_acquire);
    }

    auto DatagramListener::ReportPacketError(const std::shared_ptr<State>& StateValue,
        const boost::system::error_code Error) noexcept
        -> void
    {
        StateValue->PacketsRejected.fetch_add(1, std::memory_order_relaxed);
        StateValue->ReportReceiveError(Error);
    }

    auto DatagramListener::SharedSender() const
        -> std::shared_ptr<Prism::Contract::QuicDatagramSender>
    {
        return std::static_pointer_cast<Prism::Contract::QuicDatagramSender>(State_);
    }

} // namespace Prism::Boundary
