/** @file Listener.cpp @brief UDP listener 与借用 socket sender 的出线实现。 */

#include <Prism/Boundary/Datagram/Listener.hpp>
#include <Prism/Foundation/Executor/ContextOwner.hpp>

#include <boost/asio/buffer.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/socket_base.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/container/static_vector.hpp>
#include <boost/system/errc.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <span>
#include <utility>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#ifndef UDP_SEND_MSG_SIZE
#define UDP_SEND_MSG_SIZE 2
#endif
#endif

namespace Prism::Boundary
{
    struct DatagramListener::State final : Prism::Contract::QuicDatagramSender,
                                           std::enable_shared_from_this<State>
    {
        static constexpr std::size_t DatagramCapacity{65536U};

        enum class StopMode : std::uint8_t
        {
            Running,
            Receive,
            CloseSocket,
        };

        struct ReceivedPacket final
        {
            std::span<const std::byte> Payload;
            Net::ip::udp::endpoint Peer;
        };

        struct ReadBatch final
        {
            std::size_t Count{0};
            boost::system::error_code Error;
        };

        explicit State(Net::any_io_executor ExecutorValue)
            : Context(Prism::Executor::ContextOwner::Find(ExecutorValue)),
              Executor(Net::make_strand(ExecutorValue)), Socket(Executor),
              Completion(Executor, 1)
        {
        }

        /** @brief 已注册 executor 的独立 context pin 最后释放，晚于 socket 与等待 channel。 */
        std::shared_ptr<Prism::Executor::ContextOwner> Context;
        Net::any_io_executor Executor;
        Net::ip::udp::socket Socket;
        Net::experimental::channel<void(boost::system::error_code)> Completion;
        std::shared_ptr<DatagramClassifier> Demux;
        PacketHandler Handler;
        ErrorHandler OnError;
        BatchHandler OnBatch;
        Net::ip::udp::endpoint BoundEndpoint;
        std::atomic<StopMode> RequestedStop{StopMode::Running};
        std::atomic<bool> Bound{false};
        std::atomic<bool> Ready{false};
        bool Started{false};
        bool ReceiveLoopCompleted{false};
        StopMode AppliedStop{StopMode::Running};
        std::atomic<std::uint64_t> PacketsReceived{0};
        std::atomic<std::uint64_t> PacketsRejected{0};
        boost::system::error_code LastError;

        [[nodiscard]] auto IsStopping() const noexcept
            -> bool;
        [[nodiscard]] auto CanDrain() const noexcept
            -> bool;
        auto ApplyStop() noexcept -> void;
        auto NotifyDrain() noexcept -> void;
        auto ReportReceiveError(boost::system::error_code Error) noexcept -> void;
        auto DeliverPacket(const ReceivedPacket& Packet, const DatagramClassification* Cached) -> void;
        [[nodiscard]] auto CollectReady(std::span<std::byte> Free, std::span<ReceivedPacket> Output)
            -> ReadBatch;
        [[nodiscard]] auto DeliverKnownBatch(std::span<const ReceivedPacket> Packets,
            const DatagramClassification& FirstClassification) -> std::size_t;
        [[nodiscard]] auto DeliverReady(const ReceivedPacket& First, std::span<std::byte> Free)
            -> boost::system::error_code;

        [[nodiscard]] auto SendTo(const std::span<const std::byte> Payload,
            const boost::asio::ip::udp::endpoint& Peer) -> Net::awaitable<boost::system::error_code> override
        {
            return SendOwned(shared_from_this(), Payload, Peer);
        }

        /**
         * @brief 单次 executor 往返内批量直发；逐包错误按序回写并在首个失败截断。
         * @details 非阻塞 socket 的同步 send_to 立即完成，消除每包独立跨线程派发；
         *          内核缓冲满的包回退异步等待，其后继包重新尝试直发。UDP 无部分写。
         */
        [[nodiscard]] auto SendBatch(std::span<const std::span<const std::byte>> Payloads,
            const boost::asio::ip::udp::endpoint& Peer)
            -> Net::awaitable<std::vector<boost::system::error_code>> override
        {
            co_return co_await SendBatchOwned(shared_from_this(), Payloads, Peer);
        }

        [[nodiscard]] static auto SendBatchOwned(std::shared_ptr<State> Owner,
            std::span<const std::span<const std::byte>> Payloads,
            boost::asio::ip::udp::endpoint Peer)
            -> Net::awaitable<std::vector<boost::system::error_code>>
        {
            if (Owner->Context && !Owner->Context->CanDispatch())
            {
                std::vector<boost::system::error_code> Aborted(Payloads.size(),
                    boost::asio::error::operation_aborted);
                co_return Aborted;
            }
            const auto Current = co_await Net::this_coro::executor;
            if (Current == Owner->Executor)
            {
                co_return co_await SendBatchOnExecutor(Owner, Payloads, std::move(Peer));
            }
            co_return co_await Net::co_spawn(Owner->Executor,
                SendBatchOnExecutor(Owner, Payloads, std::move(Peer)), Net::use_awaitable);
        }

        [[nodiscard]] static auto SendBatchOnExecutor(std::shared_ptr<State> Owner,
            std::span<const std::span<const std::byte>> Payloads,
            boost::asio::ip::udp::endpoint Peer)
            -> Net::awaitable<std::vector<boost::system::error_code>>
        {
            std::vector<boost::system::error_code> Results;
            Results.reserve(Payloads.size());
            const auto Canceled =
                boost::system::errc::make_error_code(boost::system::errc::operation_canceled);
            for (std::size_t Index = 0; Index < Payloads.size();)
            {
                if (Owner->IsStopping() || !Owner->Socket.is_open())
                {
                    Results.push_back(Canceled);
                    break;
                }
                const auto& Payload = Payloads[Index];

                // USO 聚合直发：Windows 上 quic-go 没有 GSO，UDP_SEND_MSG_SIZE 把同尺寸
                // 连续包合并为单次 syscall 由内核分段，是结构性的反超点。仅当 ≥2 个同尺寸
                // 连续包、聚合尺寸适配暂存且 socket 支持时启用；任何不支持/失败信号
                // 都回退逐包直发，逐包错误按序保留。
                if (Owner->UsoState != UsoSupport::Unsupported && Payload.size() <= 1472U &&
                    Payload.size() >= 1200U)
                {
                    std::size_t RunLength = 1;
                    while (Index + RunLength < Payloads.size() &&
                           Payloads[Index + RunLength].size() == Payload.size())
                    {
                        ++RunLength;
                    }
                    const auto MaxSegments = (std::min)(RunLength, Owner->UsoStaging.size() / Payload.size());
                    if (MaxSegments >= 2U)
                    {
                        std::size_t Offset = 0;
                        for (std::size_t Segment = 0; Segment < MaxSegments; ++Segment)
                        {
                            std::memcpy(Owner->UsoStaging.data() + Offset,
                                Payloads[Index + Segment].data(), Payload.size());
                            Offset += Payload.size();
                        }
                        const auto Sent = SendUsoSegments(Owner, Peer, Offset, Payload.size());
                        if (Sent == UsoSendResult::Success)
                        {
                            for (std::size_t Segment = 0; Segment < MaxSegments; ++Segment)
                            {
                                Results.push_back(boost::system::error_code{});
                            }
                            Index += MaxSegments;
                            continue;
                        }
                        if (Sent == UsoSendResult::Unsupported)
                        {
                            Owner->UsoState = UsoSupport::Unsupported;
                        }
                        // Unsupported/WouldBlock/其余失败一律落到逐包路径处理首个包；
                        // 批量剩余包由下一轮循环重新评估。
                    }
                }

                boost::system::error_code Error;
                const auto Direct =
                    Owner->Socket.send_to(Net::buffer(Payload.data(), Payload.size()), Peer, 0, Error);
                if (!Error)
                {
                    if (Direct != Payload.size())
                    {
                        Results.push_back(
                            boost::system::errc::make_error_code(boost::system::errc::message_size));
                        break;
                    }
                    Results.push_back(Error);
                    ++Index;
                    continue;
                }
                if (Error != Net::error::would_block && Error != Net::error::try_again)
                {
                    Results.push_back(Error);
                    break;
                }
                Error.clear();
                const auto Length =
                    co_await Owner->Socket.async_send_to(Net::buffer(Payload.data(), Payload.size()), Peer,
                        Net::redirect_error(Net::use_awaitable, Error));
                if (!Error && Length != Payload.size())
                {
                    Error = boost::system::errc::make_error_code(boost::system::errc::message_size);
                }
                Results.push_back(Error);
                if (Error)
                {
                    break;
                }
                ++Index;
            }
            co_return Results;
        }

    private:
        enum class UsoSupport : std::uint8_t
        {
            Unknown,
            Supported,
            Unsupported,
        };
        enum class UsoSendResult : std::uint8_t
        {
            Success,
            Failed,
            Unsupported,
        };

        /** @brief 单次 WSASendMsg + UDP_SEND_MSG_SIZE 分段发送；暂存区一次拷贝换量级 syscall 缩减。 */
        [[nodiscard]] static auto SendUsoSegments(const std::shared_ptr<State>& Owner,
            const boost::asio::ip::udp::endpoint& Peer, const std::size_t TotalBytes,
            const std::size_t SegmentBytes) -> UsoSendResult
        {
#ifdef _WIN32
            if (Owner->UsoSendMsg == nullptr)
            {
                GUID Guid = WSAID_WSASENDMSG;
                DWORD Bytes = 0;
                LPFN_WSASENDMSG SendMsg = nullptr;
                if (WSAIoctl(Owner->Socket.native_handle(), SIO_GET_EXTENSION_FUNCTION_POINTER,
                        &Guid, sizeof(Guid), &SendMsg, sizeof(SendMsg), &Bytes, nullptr, nullptr) != 0 ||
                    SendMsg == nullptr)
                {
                    return UsoSendResult::Unsupported;
                }
                Owner->UsoSendMsg = SendMsg;
            }
            WSABUF Buffer{static_cast<ULONG>(TotalBytes),
                reinterpret_cast<CHAR*>(Owner->UsoStaging.data())};
            std::array<std::uint8_t, WSA_CMSG_SPACE(sizeof(DWORD))> Control{};
            WSAMSG Message{};
            Message.name = const_cast<sockaddr*>(Peer.data());
            Message.namelen = static_cast<int>(Peer.size());
            Message.lpBuffers = &Buffer;
            Message.dwBufferCount = 1;
            Message.Control.buf = reinterpret_cast<char*>(Control.data());
            Message.Control.len = static_cast<ULONG>(Control.size());
            auto* Header = WSA_CMSG_FIRSTHDR(&Message);
            Header->cmsg_level = IPPROTO_UDP;
            Header->cmsg_type = UDP_SEND_MSG_SIZE;
            Header->cmsg_len = WSA_CMSG_LEN(sizeof(DWORD));
            *reinterpret_cast<DWORD*>(WSA_CMSG_DATA(Header)) = static_cast<DWORD>(SegmentBytes);
            DWORD Sent = 0;
            const auto Result = Owner->UsoSendMsg(Owner->Socket.native_handle(), &Message, 0, &Sent,
                nullptr, nullptr);
            if (Result == 0 && Sent == TotalBytes)
            {
                Owner->UsoState = UsoSupport::Supported;
                return UsoSendResult::Success;
            }
            const auto Error = WSAGetLastError();
            if (Result != 0 && (Error == WSAEINVAL || Error == WSAEPFNOSUPPORT ||
                Error == WSAEOPNOTSUPP || Error == WSAEPROTONOSUPPORT))
            {
                return UsoSendResult::Unsupported;
            }
            return UsoSendResult::Failed;
#else
            (void)Owner;
            (void)Peer;
            (void)TotalBytes;
            (void)SegmentBytes;
            return UsoSendResult::Unsupported;
#endif
        }

    public:
        std::array<std::byte, 64U * 1024U> UsoStaging{};
        UsoSupport UsoState{UsoSupport::Unknown};
#ifdef _WIN32
        LPFN_WSASENDMSG UsoSendMsg{nullptr};
#endif

        /** @brief 首次调度前保活 socket owner、复制 peer；payload 借用至发送完成。 */
        [[nodiscard]] static auto SendOwned(std::shared_ptr<State> Owner, std::span<const std::byte> Payload,
            boost::asio::ip::udp::endpoint Peer) -> Net::awaitable<boost::system::error_code>
        {
            if (Owner->Context && !Owner->Context->CanDispatch())
            {
                co_return boost::asio::error::operation_aborted;
            }
            const auto Current = co_await Net::this_coro::executor;
            if (Current == Owner->Executor)
            {
                co_return co_await SendOnExecutor(Owner, Payload, std::move(Peer));
            }
            co_return co_await Net::co_spawn(Owner->Executor, SendOnExecutor(Owner, Payload, std::move(Peer)),
                Net::use_awaitable);
        }

        [[nodiscard]] static auto SendOnExecutor(std::shared_ptr<State> Owner,
            std::span<const std::byte> Payload, boost::asio::ip::udp::endpoint Peer)
            -> Net::awaitable<boost::system::error_code>
        {
            if (Owner->IsStopping() || !Owner->Socket.is_open())
            {
                co_return boost::system::errc::make_error_code(boost::system::errc::operation_canceled);
            }
            boost::system::error_code Error;
            // 非阻塞 socket 直发：QUIC/UDP 热路径上每包一次 IOCP 完成往返是纯开销；
            // 内核缓冲满才回退异步等待。UDP 无部分写。
            const auto Direct = Owner->Socket.send_to(Net::buffer(Payload.data(), Payload.size()), Peer, 0, Error);
            if (!Error)
            {
                if (Direct != Payload.size())
                {
                    co_return boost::system::errc::make_error_code(boost::system::errc::message_size);
                }
                co_return Error;
            }
            if (Error != Net::error::would_block && Error != Net::error::try_again)
            {
                co_return Error;
            }
            Error.clear();
            const auto Length =
                co_await Owner->Socket.async_send_to(Net::buffer(Payload.data(), Payload.size()), Peer,
                    Net::redirect_error(Net::use_awaitable, Error));
            if (!Error && Length != Payload.size())
            {
                Error = boost::system::errc::make_error_code(boost::system::errc::message_size);
            }
            co_return Error;
        }
    };

    auto DatagramListener::State::IsStopping() const noexcept
        -> bool
    {
        return RequestedStop.load(std::memory_order_acquire) != StopMode::Running;
    }

    auto DatagramListener::State::CanDrain() const noexcept
        -> bool
    {
        return (!Started || ReceiveLoopCompleted) &&
            AppliedStop >= RequestedStop.load(std::memory_order_acquire);
    }

    auto DatagramListener::State::ApplyStop() noexcept -> void
    {
        const auto Mode = RequestedStop.load(std::memory_order_acquire);
        if (Mode <= AppliedStop)
            return;

        Ready.store(false, std::memory_order_release);
        boost::system::error_code Error;
        Socket.cancel(Error);
        if (Mode == StopMode::CloseSocket)
            Socket.close(Error);
        AppliedStop = Mode;
    }

    auto DatagramListener::State::NotifyDrain() noexcept -> void
    {
        if (!CanDrain())
            return;
        try
        {
            (void)Completion.try_send(boost::system::error_code{});
        }
        catch (...)
        {
            // 后续 Drain() 仍可直接观察完成状态。
        }
    }

    auto DatagramListener::State::ReportReceiveError(const boost::system::error_code Error) noexcept -> void
    {
        LastError = Error;
        if (!OnError)
            return;
        try
        {
            OnError(Error);
        }
        catch (...)
        {
            // 诊断回调不能破坏 packet pump 生命周期。
        }
    }

    auto DatagramListener::State::DeliverPacket(const ReceivedPacket& Packet,
        const DatagramClassification* Cached) -> void
    {
        if (Packet.Payload.empty())
        {
            PacketsRejected.fetch_add(1U, std::memory_order_relaxed);
            return;
        }
        try
        {
            const auto Classification = Cached ? *Cached : Demux->Classify(Packet.Payload);
            const auto Sequence = PacketsReceived.fetch_add(1U, std::memory_order_relaxed) + 1U;
            Handler(BoundaryPacketView{Packet.Payload, Packet.Peer, Classification, Sequence});
        }
        catch (...)
        {
            ReportPacketError(shared_from_this(),
                boost::system::errc::make_error_code(boost::system::errc::io_error));
        }
    }

    auto DatagramListener::State::CollectReady(std::span<std::byte> Free,
        std::span<ReceivedPacket> Output) -> ReadBatch
    {
        ReadBatch Result;
        for (auto& Packet : Output)
        {
            if (Free.size() < DatagramCapacity || IsStopping())
                break;

            boost::system::error_code Error;
            const auto Size = Socket.receive_from(Net::buffer(Free.data(), DatagramCapacity), Packet.Peer, 0,
                Error);
            if (Error)
            {
                if (Error != Net::error::would_block && Error != Net::error::try_again &&
                    !IsRecoverableReceiveError(Error))
                {
                    Result.Error = Error;
                }
                break;
            }
            Packet.Payload = Free.first(Size);
            ++Result.Count;
            if (Size == 0U)
                break;
            Free = Free.subspan(Size);
        }
        return Result;
    }

    auto DatagramListener::State::DeliverKnownBatch(const std::span<const ReceivedPacket> Packets,
        const DatagramClassification& FirstClassification) -> std::size_t
    {
        if (Packets.size() < 2U || IsStopping())
            return 0U;

        std::array<DatagramClassification, DatagramReceiveBatchLimit> Classifications;
        boost::container::static_vector<BoundaryPacketView, DatagramReceiveBatchLimit> Views;
        const auto FirstSequence = PacketsReceived.load(std::memory_order_relaxed) + 1U;
        try
        {
            for (const auto& Packet : Packets)
            {
                if (Packet.Payload.empty())
                    break;
                auto& Classification = Classifications[Views.size()];
                Classification = Views.empty() ? FirstClassification : Demux->Classify(Packet.Payload);
                Views.emplace_back(BoundaryPacketView{
                    Packet.Payload, Packet.Peer, Classification, FirstSequence + Views.size()});
            }
            if (Views.size() < 2U || IsStopping())
                return 0U;

            const auto Accepted =
                (std::min)(Views.size(), OnBatch(std::span<const BoundaryPacketView>(Views.data(), Views.size())));
            PacketsReceived.fetch_add(Accepted, std::memory_order_relaxed);
            return Accepted;
        }
        catch (...)
        {
            // 批送回调契约要求只在未接纳时抛出，单包路径会重新取得路由。
            return 0U;
        }
    }

    auto DatagramListener::State::DeliverReady(const ReceivedPacket& First, const std::span<std::byte> Free)
        -> boost::system::error_code
    {
        if (!OnBatch || First.Payload.empty())
        {
            DeliverPacket(First, nullptr);
            return {};
        }

        // 第一包立即交付；只合并已经就绪的后续包，不等待下一次到达。
        DeliverPacket(First, nullptr);
        if (IsStopping())
            return {};
        std::array<ReceivedPacket, DatagramReceiveBatchLimit> Packets;
        const auto Extra = CollectReady(Free, Packets);
        const auto ReadyPackets = std::span<const ReceivedPacket>(Packets).first(Extra.Count);
        if (ReadyPackets.empty())
            return Extra.Error;
        DatagramClassification Classification;
        try
        {
            Classification = Demux->Classify(ReadyPackets.front().Payload);
        }
        catch (...)
        {
            ReportPacketError(shared_from_this(),
                boost::system::errc::make_error_code(boost::system::errc::io_error));
            return Extra.Error;
        }
        const auto Accepted = DeliverKnownBatch(ReadyPackets, Classification);
        for (const auto& Packet : ReadyPackets.subspan(Accepted))
        {
            if (IsStopping())
                break;
            // 已提交的前缀可能触发 owner 退役，余下数据报重新分类。
            DeliverPacket(Packet, nullptr);
        }
        return Extra.Error;
    }

    auto IsRecoverableReceiveError(const boost::system::error_code Error) noexcept -> bool
    {
        return Error == Net::error::connection_refused || Error == Net::error::connection_reset;
    }

    DatagramSender::DatagramSender(std::shared_ptr<Net::ip::udp::socket> Socket) : Socket_(std::move(Socket))
    {
    }

    auto DatagramSender::TryDirect(Prism::Contract::DatagramPacket& Packet) -> std::optional<bool>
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
        Prism::Contract::DatagramPacket Packet) -> Net::awaitable<boost::system::error_code>
    {
        if (!Socket->is_open())
        {
            co_return Net::error::operation_aborted;
        }
        boost::system::error_code Error;
        // UDP socket 非阻塞时同步 send_to 立即完成：先尝试直发，
        // 命中就省掉每包一次 IOCP 完成投递往返；内核缓冲满（EWOULDBLOCK）才回退异步等待。
        // UDP 数据报要么整包入队要么整包失败，不存在部分写。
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

    auto DatagramListener::Start(StartRequest Request) -> Net::awaitable<DatagramStartResult>
    {
        return Net::co_spawn(State_->Executor, StartOnExecutor(State_, std::move(Request)), Net::use_awaitable);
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
        State->Started = true;
        State->Bound.store(true, std::memory_order_release);
        State->Ready.store(true, std::memory_order_release);
        Net::co_spawn(State->Executor, ReceiveLoop(State), Net::detached);
        co_return DatagramStartResult{DatagramStartCode::Success, {}};
    }

    auto DatagramListener::Stop(StopRequest Request) noexcept -> void
    {
        const auto State = State_;
        auto Previous = State->RequestedStop.load(std::memory_order_acquire);
        const auto Requested = Request.CloseSocket ? State::StopMode::CloseSocket : State::StopMode::Receive;
        do
        {
            if (Previous >= Requested)
                return;
        } while (!State->RequestedStop.compare_exchange_weak(Previous, Requested, std::memory_order_acq_rel));

        State->Ready.store(false, std::memory_order_release);
        try
        {
            Net::dispatch(State->Executor, [Weak = std::weak_ptr{State}]
                {
                    if (const auto Owner = Weak.lock())
                    {
                        Owner->ApplyStop();
                        Owner->NotifyDrain();
                    }
                });
        }
        catch (...)
        {
            // Drain 在同一 executor 上接手已发布但未能派发的停止请求。
        }
    }

    auto DatagramListener::Drain() -> Net::awaitable<DatagramDrainResult>
    {
        return Net::co_spawn(State_->Executor, DrainOnExecutor(State_), Net::use_awaitable);
    }

    auto DatagramListener::DrainOnExecutor(std::shared_ptr<State> State) -> Net::awaitable<DatagramDrainResult>
    {
        State->ApplyStop();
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

    auto DatagramListener::LocalEndpoint() const -> boost::asio::ip::udp::endpoint
    {
        if (!State_->Bound.load(std::memory_order_acquire) ||
            State_->RequestedStop.load(std::memory_order_acquire) == State::StopMode::CloseSocket)
        {
            return {};
        }
        return State_->BoundEndpoint;
    }

    auto DatagramListener::SharedSocket() const -> std::shared_ptr<Net::ip::udp::socket>
    {
        return std::shared_ptr<Net::ip::udp::socket>(State_, &State_->Socket);
    }

    auto DatagramListener::Health() const noexcept -> DatagramListenerHealth
    {
        return {State_->Bound.load(std::memory_order_acquire), State_->Ready.load(std::memory_order_acquire),
            State_->IsStopping(),
            State_->PacketsReceived.load(std::memory_order_relaxed),
            State_->PacketsRejected.load(std::memory_order_relaxed), State_->LastError};
    }

    auto DatagramListener::IsReady() const noexcept -> bool
    {
        return State_->Ready.load(std::memory_order_acquire) &&
            !State_->IsStopping();
    }

    auto DatagramListener::IsBound() const noexcept -> bool
    {
        return State_->Bound.load(std::memory_order_acquire);
    }

    auto DatagramListener::ReportPacketError(const std::shared_ptr<State>& StateValue,
        const boost::system::error_code Error) noexcept -> void
    {
        StateValue->PacketsRejected.fetch_add(1, std::memory_order_relaxed);
        StateValue->ReportReceiveError(Error);
    }

    auto DatagramListener::ReceiveLoop(std::shared_ptr<State> StateValue) -> Net::awaitable<void>
    {
        std::array<std::byte, 2U * State::DatagramCapacity> Buffer;
        while (!StateValue->IsStopping())
        {
            boost::system::error_code Error;
            Net::ip::udp::endpoint Peer;
            const auto Size = co_await StateValue->Socket.async_receive_from(
                Net::buffer(Buffer.data(), State::DatagramCapacity), Peer,
                Net::redirect_error(Net::use_awaitable, Error));
            if (StateValue->IsStopping())
                break;
            if (!Error)
            {
                const auto Span = std::span(Buffer);
                Error = StateValue->DeliverReady(State::ReceivedPacket{Span.first(Size), Peer},
                    Span.subspan(Size));
            }
            if (Error && !IsRecoverableReceiveError(Error))
            {
                StateValue->ReportReceiveError(Error);
                break;
            }
        }
        StateValue->Ready.store(false, std::memory_order_release);
        StateValue->ReceiveLoopCompleted = true;
        StateValue->ApplyStop();
        StateValue->NotifyDrain();
    }

    auto DatagramListener::SharedSender() const -> std::shared_ptr<Prism::Contract::QuicDatagramSender>
    {
        return std::static_pointer_cast<Prism::Contract::QuicDatagramSender>(State_);
    }

} // namespace Prism::Boundary
