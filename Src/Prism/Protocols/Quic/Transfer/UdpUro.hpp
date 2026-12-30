/**
 * @file UdpUro.hpp
 * @brief Windows URO (WSARecvMsg) 与 Linux UDP_GRO (recvmsg) 聚合收包封装。
 */
#pragma once

#include <boost/asio/async_result.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#if defined(_WIN32)
#include <boost/asio/windows/overlapped_ptr.hpp>
#include <Mswsock.h>
#include <Windows.h>
#ifndef UDP_RECV_MAX_COALESCED_SIZE
#define UDP_RECV_MAX_COALESCED_SIZE 3
#endif
#ifndef UDP_COALESCED_INFO
#define UDP_COALESCED_INFO 3
#endif
#elif defined(__linux__)
#include <cerrno>
#include <netinet/in.h>
#include <netinet/udp.h>
#include <sys/socket.h>
#endif

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace Prism::Quic::Detail
{
    namespace Net = boost::asio;
    using Udp = Net::ip::udp;

    /** @brief 单次聚合收包返回的载荷总长与分段步长。 */
    struct CoalescedReceiveResult final
    {
        /** @brief 接收失败时的错误码。 */
        boost::system::error_code Error;
        /** @brief 接收到的总字节数。 */
        std::size_t TotalBytes{0U};
        /** @brief 单段 UDP 步长；未聚合时等于 TotalBytes。 */
        std::size_t SegmentSize{0U};
    };

    /** @brief 保存聚合收包所需的 64 KiB 缓冲、来源地址和控制消息。 */
    struct CoalescedUdpReceiver final
    {
        /** @brief 分配 64 KiB 聚合接收缓冲。 */
        CoalescedUdpReceiver() : Data(65536U)
        {
        }

        /** @brief 探测并在 socket 上启用平台 UDP 聚合接收卸载（Windows URO / Linux GRO）。 */
        [[nodiscard]] auto Enable(Udp::socket& Socket) noexcept
            -> bool
        {
#if defined(_WIN32)
            LPFN_WSARECVMSG RecvMsg = nullptr;
            GUID Guid = WSAID_WSARECVMSG;
            DWORD Returned = 0;
            const auto Handle = static_cast<SOCKET>(Socket.native_handle());
            if (::WSAIoctl(Handle, SIO_GET_EXTENSION_FUNCTION_POINTER, &Guid, sizeof(Guid), &RecvMsg,
                    sizeof(RecvMsg), &Returned, nullptr, nullptr) != 0 ||
                RecvMsg == nullptr)
            {
                return false;
            }
            DWORD MaxCoalesced = 65535U;
            if (::setsockopt(Handle, IPPROTO_UDP, UDP_RECV_MAX_COALESCED_SIZE,
                    reinterpret_cast<const char*>(&MaxCoalesced), sizeof(MaxCoalesced)) != 0)
            {
                return false;
            }
            RecvMsgFn = RecvMsg;
            Enabled = true;
            return true;
#elif defined(__linux__) && defined(UDP_GRO)
            int GroEnable = 1;
            if (::setsockopt(Socket.native_handle(), IPPROTO_UDP, UDP_GRO, &GroEnable, sizeof(GroEnable)) != 0)
                return false;
            Enabled = true;
            return true;
#else
            (void)Socket;
            return false;
#endif
        }

        /** @brief 从上次接收结果中解析远端 UDP 端点。 */
        [[nodiscard]] auto ExtractEndpoint() const noexcept
            -> Udp::endpoint
        {
            Udp::endpoint Endpoint;
            if (Address.ss_family == AF_INET)
            {
                Endpoint.resize(sizeof(sockaddr_in));
                std::memcpy(Endpoint.data(), &Address, sizeof(sockaddr_in));
            }
            else if (Address.ss_family == AF_INET6)
            {
                Endpoint.resize(sizeof(sockaddr_in6));
                std::memcpy(Endpoint.data(), &Address, sizeof(sockaddr_in6));
            }
            return Endpoint;
        }

        /** @brief 同步非阻塞尝试接收一次聚合 UDP 报文。 */
        [[nodiscard]] auto TryReceiveSync(Udp::socket& Socket) noexcept
            -> CoalescedReceiveResult
        {
#if defined(_WIN32)
            PrepareWinMsg();
            DWORD Transferred = 0;
            const int Rc =
                RecvMsgFn(static_cast<SOCKET>(Socket.native_handle()), &Message, &Transferred, nullptr, nullptr);
            if (Rc != 0)
            {
                const int Last = ::WSAGetLastError();
                return {boost::system::error_code(Last, boost::system::system_category()), 0U, 0U};
            }
            const auto Total = static_cast<std::size_t>(Transferred);
            return {{}, Total, ExtractWinSegmentSize(Total)};
#elif defined(__linux__) && defined(UDP_GRO)
            std::memset(&Address, 0, sizeof(Address));
            std::memset(Control.data(), 0, Control.size());
            iovec Io{Data.data(), Data.size()};
            msghdr Msg{};
            Msg.msg_name = &Address;
            Msg.msg_namelen = sizeof(Address);
            Msg.msg_iov = &Io;
            Msg.msg_iovlen = 1;
            Msg.msg_control = Control.data();
            Msg.msg_controllen = Control.size();
            const auto Got = ::recvmsg(Socket.native_handle(), &Msg, MSG_DONTWAIT);
            if (Got < 0)
                return {boost::system::error_code(errno, boost::system::system_category()), 0U, 0U};
            const auto Total = static_cast<std::size_t>(Got);
            return {{}, Total, ExtractLinuxSegmentSize(Msg, Total)};
#else
            (void)Socket;
            return {Net::error::operation_not_supported, 0U, 0U};
#endif
        }

#if defined(_WIN32)
        /** @brief 在 Windows IOCP 上投递异步 WSARecvMsg 的启动器。 */
        struct WinUroInitiator
        {
            /** @brief 借用的 UDP socket 引用。 */
            Udp::socket& Sock;
            /** @brief 保活聚合收包状态的共享指针。 */
            std::shared_ptr<CoalescedUdpReceiver> Self;

            /** @brief 启动一次基于 overlapped_ptr 的异步 WSARecvMsg 接收。 */
            template <typename HandlerT>
            auto operator()(HandlerT Handler) -> void
            {
                Self->PrepareWinMsg();
                auto* Raw = Self.get();
                Net::windows::overlapped_ptr Overlapped(Sock.get_executor(),
                    [Keep = std::move(Self), Done = std::move(Handler)](
                        const boost::system::error_code Error, const std::size_t Bytes) mutable
                    { std::move(Done)(Error, Bytes); });
                DWORD Transferred = 0;
                const int Rc = Raw->RecvMsgFn(static_cast<SOCKET>(Sock.native_handle()), &Raw->Message,
                    &Transferred, Overlapped.get(), nullptr);
                DWORD LastError = 0;
                if (Rc != 0)
                    LastError = static_cast<DWORD>(::WSAGetLastError());
                if (LastError == ERROR_PORT_UNREACHABLE)
                    LastError = WSAECONNREFUSED;
                if (Rc != 0 && LastError != WSA_IO_PENDING)
                {
                    Overlapped.complete(
                        boost::system::error_code(static_cast<int>(LastError),
                            boost::system::system_category()),
                        Transferred);
                }
                else
                {
                    Overlapped.release();
                }
            }
        };
#endif

        /** @brief 异步等待并接收一次聚合 UDP 报文。 */
        [[nodiscard]] static auto AsyncReceive(Udp::socket& Socket,
            std::shared_ptr<CoalescedUdpReceiver> State)
            -> Net::awaitable<CoalescedReceiveResult>
        {
#if defined(_WIN32)
            auto Keep = State;
            boost::system::error_code Error;
            auto Redirect = Net::redirect_error(Net::use_awaitable, Error);
            const auto Bytes = co_await Net::async_initiate<decltype(Redirect),
                void(boost::system::error_code, std::size_t)>(WinUroInitiator{Socket, std::move(State)},
                Redirect);
            if (Error)
                co_return CoalescedReceiveResult{Error, 0U, 0U};
            co_return CoalescedReceiveResult{{}, Bytes, Keep->ExtractWinSegmentSize(Bytes)};
#elif defined(__linux__) && defined(UDP_GRO)
            while (true)
            {
                const auto Sync = State->TryReceiveSync(Socket);
                if (!Sync.Error)
                    co_return Sync;
                if (Sync.Error != Net::error::would_block && Sync.Error != Net::error::try_again)
                    co_return Sync;
                boost::system::error_code WaitError;
                co_await Socket.async_wait(Udp::socket::wait_read,
                    Net::redirect_error(Net::use_awaitable, WaitError));
                if (WaitError)
                    co_return CoalescedReceiveResult{WaitError, 0U, 0U};
            }
#else
            (void)Socket;
            (void)State;
            co_return CoalescedReceiveResult{Net::error::operation_not_supported, 0U, 0U};
#endif
        }

        /** @brief 64 KiB 聚合收包载荷缓冲。 */
        std::vector<std::byte> Data;
        /** @brief 对端地址存储。 */
        sockaddr_storage Address{};
        /** @brief 是否已成功启用平台聚合卸载。 */
        bool Enabled{false};
#if defined(_WIN32)
        /** @brief 平台 WSARecvMsg 函数指针。 */
        LPFN_WSARECVMSG RecvMsgFn{nullptr};
        /** @brief Windows UDP_COALESCED_INFO 控制消息缓冲。 */
        std::array<std::uint8_t, WSA_CMSG_SPACE(sizeof(DWORD))> Control{};
        /** @brief WSARecvMsg 缓冲描述符。 */
        WSABUF WsaBuf{};
        /** @brief WSARecvMsg 请求体。 */
        WSAMSG Message{};

        auto PrepareWinMsg() noexcept -> void
        {
            std::memset(&Address, 0, sizeof(Address));
            std::memset(Control.data(), 0, Control.size());
            WsaBuf.buf = reinterpret_cast<CHAR*>(Data.data());
            WsaBuf.len = static_cast<ULONG>(Data.size());
            Message = WSAMSG{};
            Message.name = reinterpret_cast<LPSOCKADDR>(&Address);
            Message.namelen = sizeof(Address);
            Message.lpBuffers = &WsaBuf;
            Message.dwBufferCount = 1;
            Message.Control.buf = reinterpret_cast<CHAR*>(Control.data());
            Message.Control.len = static_cast<ULONG>(Control.size());
        }

        [[nodiscard]] auto ExtractWinSegmentSize(const std::size_t TotalBytes) const noexcept -> std::size_t
        {
            for (auto* Header = WSA_CMSG_FIRSTHDR(&Message); Header != nullptr;
                 Header = WSA_CMSG_NXTHDR(&Message, Header))
            {
                if (Header->cmsg_level == IPPROTO_UDP && Header->cmsg_type == UDP_COALESCED_INFO &&
                    Header->cmsg_len >= WSA_CMSG_LEN(sizeof(DWORD)))
                {
                    DWORD Segment = 0;
                    std::memcpy(&Segment, WSA_CMSG_DATA(Header), sizeof(Segment));
                    if (Segment > 0U && Segment < TotalBytes)
                        return static_cast<std::size_t>(Segment);
                }
            }
            return TotalBytes;
        }
#elif defined(__linux__) && defined(UDP_GRO)
        /** @brief Linux UDP_GRO 控制消息缓冲。 */
        std::array<std::uint8_t, CMSG_SPACE(sizeof(std::uint16_t))> Control{};

        [[nodiscard]] static auto ExtractLinuxSegmentSize(const msghdr& Msg,
            const std::size_t TotalBytes) noexcept -> std::size_t
        {
            for (auto* Header = CMSG_FIRSTHDR(&Msg); Header != nullptr; Header = CMSG_NXTHDR(&Msg, Header))
            {
                if (Header->cmsg_level == SOL_UDP && Header->cmsg_type == UDP_GRO &&
                    Header->cmsg_len >= CMSG_LEN(sizeof(std::uint16_t)))
                {
                    std::uint16_t Segment = 0;
                    std::memcpy(&Segment, CMSG_DATA(Header), sizeof(Segment));
                    if (Segment > 0U && Segment < TotalBytes)
                        return static_cast<std::size_t>(Segment);
                }
            }
            return TotalBytes;
        }
#endif
    };
} // namespace Prism::Quic::Detail
