/**
 * @file State.cpp
 * @brief UDP 监听套接字缓冲配置、单包发送与 USO 批量分段发送实现。
 */
#include <Prism/Network/Packet/Listener/State.hpp>

#include <boost/asio/buffer.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/socket_base.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/errc.hpp>
#include <boost/system/system_error.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <new>
#include <system_error>
#include <utility>

#ifdef _WIN32
#ifndef UDP_SEND_MSG_SIZE
#define UDP_SEND_MSG_SIZE 2
#endif
#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif
#elif defined(__linux__)
#include <cerrno>
#include <netinet/udp.h>
#include <sys/socket.h>
#endif

namespace Prism::Boundary
{
    auto ConfigureDatagramSocketBuffers(Net::ip::udp::socket& Socket) noexcept
        -> void
    {
#ifdef _WIN32
        BOOL NewBehavior = FALSE;
        DWORD Returned = 0;
        (void)::WSAIoctl(static_cast<SOCKET>(Socket.native_handle()), SIO_UDP_CONNRESET, &NewBehavior,
            sizeof(NewBehavior), nullptr, 0, &Returned, nullptr, nullptr);
#endif
        constexpr std::array<int, 4> Candidates{8 * 1024 * 1024, 4 * 1024 * 1024, 2 * 1024 * 1024,
            1024 * 1024};
        for (const auto Bytes : Candidates)
        {
            boost::system::error_code Ignored;
            Socket.set_option(Net::socket_base::receive_buffer_size(Bytes), Ignored);
            if (!Ignored)
            {
                break;
            }
        }
        for (const auto Bytes : Candidates)
        {
            boost::system::error_code Ignored;
            Socket.set_option(Net::socket_base::send_buffer_size(Bytes), Ignored);
            if (!Ignored)
            {
                break;
            }
        }
    }

    /**
     * @brief 将当前异常转换为系统错误码。
     * @return 保留原生系统错误；分配失败返回内存错误，其他异常返回 I/O 错误。
     * @note 须在有活动异常的 catch 中调用。
     */
    [[nodiscard]] auto CurrentExceptionError() noexcept
        -> boost::system::error_code
    {
        try
        {
            throw;
        }
        catch (const boost::system::system_error& Error)
        {
            return Error.code();
        }
        catch (const std::system_error& Error)
        {
            return boost::system::error_code(Error.code());
        }
        catch (const std::bad_alloc&)
        {
            return boost::system::errc::make_error_code(boost::system::errc::not_enough_memory);
        }
        catch (...)
        {
            return boost::system::errc::make_error_code(boost::system::errc::io_error);
        }
    }

    auto DatagramListener::State::SendBatchOwned(std::shared_ptr<State> Owner,
        std::span<const std::span<const std::byte>> Payloads, boost::asio::ip::udp::endpoint Peer)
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

    auto DatagramListener::State::TrySendUsoRun(const std::span<const std::span<const std::byte>> Payloads,
        const boost::asio::ip::udp::endpoint& Peer) noexcept
        -> std::size_t
    {
        if (UsoState == UsoSupport::Unsupported || Payloads.empty())
            return 0U;
        const auto& First = Payloads.front();
        if (First.size() < 256U || First.size() > 1472U)
            return 0U;
        constexpr std::size_t MaxUsoBytes = 64000U;
        std::size_t RunLength = 1U;
        std::size_t TotalBytes = First.size();
        while (RunLength < Payloads.size())
        {
            const auto& Next = Payloads[RunLength];
            if (Next.empty() || Next.size() > First.size() ||
                TotalBytes + Next.size() > MaxUsoBytes)
            {
                break;
            }
            TotalBytes += Next.size();
            ++RunLength;
            if (Next.size() < First.size())
                break;
        }
        if (RunLength < 2U)
            return 0U;
        std::size_t Offset = 0U;
        for (std::size_t Segment = 0U; Segment < RunLength; ++Segment)
        {
            const auto& Chunk = Payloads[Segment];
            std::memcpy(UsoStaging.data() + Offset, Chunk.data(), Chunk.size());
            Offset += Chunk.size();
        }
        const auto Sent = SendUsoSegments(*this, Peer, UsoSegments{Offset, First.size()});
        if (Sent == UsoSendResult::Success)
            return RunLength;
        if (Sent == UsoSendResult::Unsupported)
            UsoState = UsoSupport::Unsupported;
        return 0U;
    }

    auto DatagramListener::State::TrySendBatchSync(
        const std::span<const std::span<const std::byte>> Payloads,
        const boost::asio::ip::udp::endpoint& Peer, boost::system::error_code& OutError) noexcept
        -> std::optional<std::size_t>
    {
        if (Payloads.empty())
            return std::size_t{0U};
        if (!Prism::Executor::RunningInThisThread(Executor))
            return std::nullopt;
        if (Context && !Context->CanDispatch())
        {
            OutError = boost::asio::error::operation_aborted;
            return std::size_t{1U};
        }
        if (IsStopping() || !Socket.is_open())
        {
            OutError = boost::system::errc::make_error_code(boost::system::errc::operation_canceled);
            return std::size_t{1U};
        }
        std::size_t SentCount = 0U;
        while (SentCount < Payloads.size())
        {
            if (IsStopping() || !Socket.is_open())
            {
                if (SentCount == 0U)
                {
                    OutError = boost::system::errc::make_error_code(boost::system::errc::operation_canceled);
                    return std::size_t{1U};
                }
                break;
            }
            const auto UsoSent = TrySendUsoRun(Payloads.subspan(SentCount), Peer);
            if (UsoSent > 0U)
            {
                SentCount += UsoSent;
                continue;
            }
            const auto& Payload = Payloads[SentCount];
            boost::system::error_code Error;
            const auto Direct = Socket.send_to(Net::buffer(Payload.data(), Payload.size()), Peer, 0, Error);
            if (!Error)
            {
                if (Direct != Payload.size())
                {
                    if (SentCount == 0U)
                    {
                        OutError = boost::system::errc::make_error_code(boost::system::errc::message_size);
                        return std::size_t{1U};
                    }
                    break;
                }
                ++SentCount;
                continue;
            }
            if (Error == Net::error::would_block || Error == Net::error::try_again)
                break;
            if (SentCount == 0U)
            {
                OutError = Error;
                return std::size_t{1U};
            }
            break;
        }
        if (SentCount == 0U)
            return std::nullopt;
        return SentCount;
    }

    auto DatagramListener::State::SendBatchOnExecutor(std::shared_ptr<State> Owner,
        std::span<const std::span<const std::byte>> Payloads, boost::asio::ip::udp::endpoint Peer)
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
            const auto UsoSent = Owner->TrySendUsoRun(Payloads.subspan(Index), Peer);
            if (UsoSent > 0U)
            {
                for (std::size_t Segment = 0U; Segment < UsoSent; ++Segment)
                    Results.push_back(boost::system::error_code{});
                Index += UsoSent;
                continue;
            }
            const auto& Payload = Payloads[Index];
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
                break;
            ++Index;
        }
        co_return Results;
    }

    auto DatagramListener::State::SendUsoSegments(State& Owner,
        const boost::asio::ip::udp::endpoint& Peer, const UsoSegments Segments) noexcept
        -> UsoSendResult
    {
#ifdef _WIN32
        if (Owner.UsoSendMsg == nullptr)
        {
            GUID Guid = WSAID_WSASENDMSG;
            DWORD Bytes = 0;
            LPFN_WSASENDMSG SendMsg = nullptr;
            if (WSAIoctl(Owner.Socket.native_handle(), SIO_GET_EXTENSION_FUNCTION_POINTER, &Guid,
                    sizeof(Guid), &SendMsg, sizeof(SendMsg), &Bytes, nullptr, nullptr) != 0 ||
                SendMsg == nullptr)
            {
                return UsoSendResult::Unsupported;
            }
            Owner.UsoSendMsg = SendMsg;
        }
        WSABUF Buffer{static_cast<ULONG>(Segments.TotalBytes),
            reinterpret_cast<CHAR*>(Owner.UsoStaging.data())};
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
        *reinterpret_cast<DWORD*>(WSA_CMSG_DATA(Header)) = static_cast<DWORD>(Segments.SegmentBytes);
        DWORD Sent = 0;
        const auto Result =
            Owner.UsoSendMsg(Owner.Socket.native_handle(), &Message, 0, &Sent, nullptr, nullptr);
        if (Result == 0 && Sent == Segments.TotalBytes)
        {
            Owner.UsoState = UsoSupport::Supported;
            return UsoSendResult::Success;
        }
        const auto Error = WSAGetLastError();
        if (Result != 0 &&
            (Error == WSAEINVAL || Error == WSAEPFNOSUPPORT || Error == WSAEOPNOTSUPP ||
                Error == WSAEPROTONOSUPPORT))
        {
            return UsoSendResult::Unsupported;
        }
        return UsoSendResult::Failed;
#elif defined(__linux__) && defined(UDP_SEGMENT)
        iovec Buffer{};
        Buffer.iov_base = Owner.UsoStaging.data();
        Buffer.iov_len = Segments.TotalBytes;
        std::array<std::uint8_t, CMSG_SPACE(sizeof(std::uint16_t))> Control{};
        msghdr Message{};
        Message.msg_name = const_cast<sockaddr*>(Peer.data());
        Message.msg_namelen = static_cast<socklen_t>(Peer.size());
        Message.msg_iov = &Buffer;
        Message.msg_iovlen = 1;
        Message.msg_control = Control.data();
        Message.msg_controllen = Control.size();
        auto* Header = CMSG_FIRSTHDR(&Message);
        Header->cmsg_level = SOL_UDP;
        Header->cmsg_type = UDP_SEGMENT;
        Header->cmsg_len = CMSG_LEN(sizeof(std::uint16_t));
        const auto SegmentSize = static_cast<std::uint16_t>(Segments.SegmentBytes);
        std::memcpy(CMSG_DATA(Header), &SegmentSize, sizeof(SegmentSize));
        const auto Sent = ::sendmsg(Owner.Socket.native_handle(), &Message, MSG_NOSIGNAL);
        if (Sent >= 0 && static_cast<std::size_t>(Sent) == Segments.TotalBytes)
        {
            Owner.UsoState = UsoSupport::Supported;
            return UsoSendResult::Success;
        }
        const auto Error = errno;
        if (Sent < 0 && (Error == EINVAL || Error == EOPNOTSUPP || Error == ENOPROTOOPT || Error == EIO))
        {
            return UsoSendResult::Unsupported;
        }
        return UsoSendResult::Failed;
#else
        (void)Owner;
        (void)Peer;
        (void)Segments;
        return UsoSendResult::Unsupported;
#endif
    }

    auto DatagramListener::State::SendOwned(std::shared_ptr<State> Owner, std::span<const std::byte> Payload,
        boost::asio::ip::udp::endpoint Peer)
        -> Net::awaitable<boost::system::error_code>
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

    auto DatagramListener::State::SendOnExecutor(std::shared_ptr<State> Owner,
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
        const auto Direct =
            Owner->Socket.send_to(Net::buffer(Payload.data(), Payload.size()), Peer, 0, Error);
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
} // namespace Prism::Boundary
