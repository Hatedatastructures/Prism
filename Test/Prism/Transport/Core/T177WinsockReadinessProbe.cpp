/** @file T177WinsockReadinessProbe.cpp @brief 判别 Windows pending receive 的可见就绪语义。 */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/system/error_code.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <iostream>
#include <string>
#include <utility>

#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>

namespace
{
    constexpr auto Iterations = 20;
    constexpr auto WaitMilliseconds = 5'000U;
    constexpr char Payload = '\x5A';

    namespace Net = boost::asio;

    [[nodiscard]] auto WsaErrorText(const int Code) -> std::string
    {
        return "WSA error " + std::to_string(Code);
    }

    class WsaSession final
    {
    public:
        WsaSession()
        {
            WSADATA Data{};
            Valid_ = ::WSAStartup(MAKEWORD(2, 2), &Data) == 0;
        }

        ~WsaSession()
        {
            if (Valid_)
                (void)::WSACleanup();
        }

        WsaSession(const WsaSession&) = delete;
        auto operator=(const WsaSession&) -> WsaSession& = delete;
        WsaSession(WsaSession&&) = delete;
        auto operator=(WsaSession&&) -> WsaSession& = delete;

        [[nodiscard]] auto Valid() const noexcept -> bool
        {
            return Valid_;
        }

    private:
        bool Valid_{false};
    };

    class UniqueSocket final
    {
    public:
        UniqueSocket() = default;
        explicit UniqueSocket(const SOCKET Value) noexcept : Value_(Value)
        {
        }

        ~UniqueSocket()
        {
            Reset();
        }

        UniqueSocket(const UniqueSocket&) = delete;
        auto operator=(const UniqueSocket&) -> UniqueSocket& = delete;

        UniqueSocket(UniqueSocket&& Other) noexcept : Value_(std::exchange(Other.Value_, INVALID_SOCKET))
        {
        }

        auto operator=(UniqueSocket&& Other) noexcept -> UniqueSocket&
        {
            if (this != &Other)
            {
                Reset();
                Value_ = std::exchange(Other.Value_, INVALID_SOCKET);
            }
            return *this;
        }

        [[nodiscard]] auto Get() const noexcept -> SOCKET
        {
            return Value_;
        }

        [[nodiscard]] auto IsValid() const noexcept -> bool
        {
            return Value_ != INVALID_SOCKET;
        }

        [[nodiscard]] auto Release() noexcept -> SOCKET
        {
            return std::exchange(Value_, INVALID_SOCKET);
        }

        void Reset(const SOCKET Value = INVALID_SOCKET) noexcept
        {
            if (Value_ != INVALID_SOCKET)
                (void)::closesocket(Value_);
            Value_ = Value;
        }

    private:
        SOCKET Value_{INVALID_SOCKET};
    };

    class UniqueEvent final
    {
    public:
        UniqueEvent() : Value_(::CreateEventW(nullptr, TRUE, FALSE, nullptr))
        {
        }

        ~UniqueEvent()
        {
            if (Value_ != nullptr)
                (void)::CloseHandle(Value_);
        }

        UniqueEvent(const UniqueEvent&) = delete;
        auto operator=(const UniqueEvent&) -> UniqueEvent& = delete;
        UniqueEvent(UniqueEvent&&) = delete;
        auto operator=(UniqueEvent&&) -> UniqueEvent& = delete;

        [[nodiscard]] auto Get() const noexcept -> HANDLE
        {
            return Value_;
        }

        [[nodiscard]] auto IsValid() const noexcept -> bool
        {
            return Value_ != nullptr;
        }

    private:
        HANDLE Value_{nullptr};
    };

    struct SocketPair final
    {
        UniqueSocket Sender;
        UniqueSocket Receiver;
    };

    struct Snapshot final
    {
        std::uint32_t FionRead{0};
        int SelectReadable{0};
        int PollReadable{0};
        std::uint32_t DuplicateFionRead{0};
        int DuplicateSelectReadable{0};
        int DuplicatePollReadable{0};
        std::int64_t AsioAvailable{-1};
        int AsioError{0};
    };

    struct VisibilityCounts final
    {
        int FionRead{0};
        int SelectReadable{0};
        int PollReadable{0};
        int AsioAvailable{0};
    };

    [[nodiscard]] auto MakeConnectedPair(SocketPair& Pair, std::string& Error) -> bool
    {
        UniqueSocket Listener(
            ::WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED));
        if (!Listener.IsValid())
        {
            Error = "WSASocket(listener): " + WsaErrorText(::WSAGetLastError());
            return false;
        }

        sockaddr_in Address{};
        Address.sin_family = AF_INET;
        Address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        Address.sin_port = 0;
        if (::bind(Listener.Get(), reinterpret_cast<const sockaddr*>(&Address), sizeof(Address)) ==
            SOCKET_ERROR)
        {
            Error = "bind: " + WsaErrorText(::WSAGetLastError());
            return false;
        }
        if (::listen(Listener.Get(), 1) == SOCKET_ERROR)
        {
            Error = "listen: " + WsaErrorText(::WSAGetLastError());
            return false;
        }

        int AddressBytes = sizeof(Address);
        if (::getsockname(Listener.Get(), reinterpret_cast<sockaddr*>(&Address), &AddressBytes) ==
            SOCKET_ERROR)
        {
            Error = "getsockname: " + WsaErrorText(::WSAGetLastError());
            return false;
        }

        UniqueSocket Sender(::WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED));
        if (!Sender.IsValid())
        {
            Error = "WSASocket(sender): " + WsaErrorText(::WSAGetLastError());
            return false;
        }
        if (::connect(Sender.Get(), reinterpret_cast<const sockaddr*>(&Address), sizeof(Address)) ==
            SOCKET_ERROR)
        {
            Error = "connect: " + WsaErrorText(::WSAGetLastError());
            return false;
        }

        UniqueSocket Receiver(::accept(Listener.Get(), nullptr, nullptr));
        if (!Receiver.IsValid())
        {
            Error = "accept: " + WsaErrorText(::WSAGetLastError());
            return false;
        }

        DWORD Timeout = WaitMilliseconds;
        if (::setsockopt(Receiver.Get(), SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&Timeout),
                sizeof(Timeout)) == SOCKET_ERROR)
        {
            Error = "SO_RCVTIMEO: " + WsaErrorText(::WSAGetLastError());
            return false;
        }
        BOOL NoDelay = TRUE;
        if (::setsockopt(Sender.Get(), IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&NoDelay),
                sizeof(NoDelay)) == SOCKET_ERROR)
        {
            Error = "TCP_NODELAY(sender): " + WsaErrorText(::WSAGetLastError());
            return false;
        }
        if (::setsockopt(Receiver.Get(), IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&NoDelay),
                sizeof(NoDelay)) == SOCKET_ERROR)
        {
            Error = "TCP_NODELAY(receiver): " + WsaErrorText(::WSAGetLastError());
            return false;
        }
        Pair.Sender = std::move(Sender);
        Pair.Receiver = std::move(Receiver);
        return true;
    }

    [[nodiscard]] auto QueryFionRead(const SOCKET Socket) -> std::pair<std::uint32_t, int>
    {
        u_long Bytes = 0;
        const auto Result = ::ioctlsocket(Socket, FIONREAD, &Bytes);
        return {static_cast<std::uint32_t>(Bytes), Result == 0 ? 0 : -static_cast<int>(::WSAGetLastError())};
    }

    [[nodiscard]] auto QuerySelectReadable(const SOCKET Socket) -> int
    {
        fd_set ReadSet;
        FD_ZERO(&ReadSet);
        FD_SET(Socket, &ReadSet);
        timeval Timeout{};
        const auto Result = ::select(0, &ReadSet, nullptr, nullptr, &Timeout);
        return Result == SOCKET_ERROR ? -static_cast<int>(::WSAGetLastError()) : Result;
    }

    [[nodiscard]] auto QueryPollReadable(const SOCKET Socket) -> int
    {
        WSAPOLLFD Descriptor{};
        Descriptor.fd = Socket;
        Descriptor.events = POLLRDNORM;
        const auto Result = ::WSAPoll(&Descriptor, 1, 0);
        if (Result == SOCKET_ERROR)
            return -static_cast<int>(::WSAGetLastError());
        if ((Descriptor.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0)
            return -1;
        return (Descriptor.revents & POLLRDNORM) != 0 ? 1 : 0;
    }

    [[nodiscard]] auto MakeDuplicateSocket(const SOCKET Socket, std::string& Error) -> UniqueSocket
    {
        WSAPROTOCOL_INFOW Protocol{};
        if (::WSADuplicateSocketW(Socket, ::GetCurrentProcessId(), &Protocol) == SOCKET_ERROR)
        {
            Error = "WSADuplicateSocket: " + WsaErrorText(::WSAGetLastError());
            return {};
        }
        UniqueSocket Duplicate(
            ::WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &Protocol, 0, 0));
        if (!Duplicate.IsValid())
            Error = "WSASocket(duplicate): " + WsaErrorText(::WSAGetLastError());
        return Duplicate;
    }

    [[nodiscard]] auto CaptureSnapshot(const SOCKET Receiver, Snapshot& Result, std::string& Error) -> bool
    {
        auto [OriginalBytes, OriginalError] = QueryFionRead(Receiver);
        if (OriginalError != 0)
        {
            Error = "FIONREAD(original): " + WsaErrorText(-OriginalError);
            return false;
        }
        Result.FionRead = OriginalBytes;
        Result.SelectReadable = QuerySelectReadable(Receiver);
        Result.PollReadable = QueryPollReadable(Receiver);
        if (Result.SelectReadable < 0 || Result.PollReadable < 0)
        {
            Error = "original select/poll readiness error";
            return false;
        }

        auto Duplicate = MakeDuplicateSocket(Receiver, Error);
        if (!Duplicate.IsValid())
            return false;
        auto [DuplicateBytes, DuplicateError] = QueryFionRead(Duplicate.Get());
        if (DuplicateError != 0)
        {
            Error = "FIONREAD(duplicate): " + WsaErrorText(-DuplicateError);
            return false;
        }
        Result.DuplicateFionRead = DuplicateBytes;
        Result.DuplicateSelectReadable = QuerySelectReadable(Duplicate.Get());
        Result.DuplicatePollReadable = QueryPollReadable(Duplicate.Get());
        if (Result.DuplicateSelectReadable < 0 || Result.DuplicatePollReadable < 0)
        {
            Error = "duplicate select/poll readiness error";
            return false;
        }

        Net::io_context Context;
        Net::ip::tcp::socket AsioSocket(Context);
        boost::system::error_code AssignError;
        AsioSocket.assign(Net::ip::tcp::v4(), Duplicate.Get(), AssignError);
        if (AssignError)
        {
            Result.AsioError = AssignError.value();
            Error = "Asio assign: error " + std::to_string(AssignError.value());
            return false;
        }
        (void)Duplicate.Release();
        boost::system::error_code AvailableError;
        const auto Available = AsioSocket.available(AvailableError);
        if (AvailableError)
        {
            Result.AsioError = AvailableError.value();
            Error = "Asio available: error " + std::to_string(AvailableError.value());
            return false;
        }
        Result.AsioAvailable = static_cast<std::int64_t>(Available);
        return true;
    }

    [[nodiscard]] auto CaptureInitialQueue(const SOCKET Receiver, Snapshot& Result, std::string& Error)
        -> bool
    {
        auto [Bytes, ReadError] = QueryFionRead(Receiver);
        if (ReadError != 0)
        {
            Error = "FIONREAD(initial): " + WsaErrorText(-ReadError);
            return false;
        }
        Result.FionRead = Bytes;
        Result.SelectReadable = QuerySelectReadable(Receiver);
        Result.PollReadable = QueryPollReadable(Receiver);
        if (Result.SelectReadable < 0 || Result.PollReadable < 0)
        {
            Error = "initial select/poll readiness error";
            return false;
        }
        return true;
    }

    auto PrintSnapshot(const char* Mode, const int Iteration, const Snapshot& Value) -> void
    {
        std::cout << "T177_RAW mode=" << Mode << " iteration=" << Iteration << " fion=" << Value.FionRead
                  << " select=" << Value.SelectReadable << " poll=" << Value.PollReadable
                  << " duplicateFion=" << Value.DuplicateFionRead
                  << " duplicateSelect=" << Value.DuplicateSelectReadable
                  << " duplicatePoll=" << Value.DuplicatePollReadable
                  << " asioAvailable=" << Value.AsioAvailable << " asioError=" << Value.AsioError << '\n'
                  << std::flush;
    }

    [[nodiscard]] auto PostReceive(const SOCKET Receiver, WSABUF& Buffer, OVERLAPPED& Operation)
        -> std::string
    {
        DWORD Flags = 0;
        const auto Result = ::WSARecv(Receiver, &Buffer, 1, nullptr, &Flags, &Operation, nullptr);
        if (Result == 0)
            return "WSARecv completed immediately";
        const auto Code = ::WSAGetLastError();
        if (Code == WSA_IO_PENDING)
            return {};
        return "WSARecv: " + WsaErrorText(Code);
    }

    [[nodiscard]] auto SendPayload(const SOCKET Sender, std::string& Error) -> bool
    {
        const auto Result = ::send(Sender, &Payload, 1, 0);
        if (Result == 1)
            return true;
        Error = Result == SOCKET_ERROR ? "send: " + WsaErrorText(::WSAGetLastError())
                                       : "send returned " + std::to_string(Result);
        return false;
    }

    auto DrainOverlappedReceive(UniqueSocket& Receiver, OVERLAPPED& Operation, const HANDLE Event) -> void
    {
        (void)::CancelIoEx(reinterpret_cast<HANDLE>(Receiver.Get()), &Operation);
        if (::WaitForSingleObject(Event, WaitMilliseconds) != WAIT_OBJECT_0)
        {
            Receiver.Reset();
            return;
        }
        DWORD Bytes = 0;
        DWORD Flags = 0;
        (void)::WSAGetOverlappedResult(Receiver.Get(), &Operation, &Bytes, FALSE, &Flags);
    }

    auto PrintSummary(const char* Mode, const VisibilityCounts& Counts) -> void
    {
        std::cout << "T177_SUMMARY mode=" << Mode << " iterations=" << Iterations
                  << " visibleFion=" << Counts.FionRead << " visibleSelect=" << Counts.SelectReadable
                  << " visiblePoll=" << Counts.PollReadable << " visibleAsio=" << Counts.AsioAvailable
                  << '\n';
    }

    TEST(T177WinsockReadiness, ZeroByteWaitKeepsOneByteQueued)
    {
        const WsaSession Session;
        ASSERT_TRUE(Session.Valid());

        VisibilityCounts Visible;
        for (int Iteration = 0; Iteration < Iterations; ++Iteration)
        {
            SCOPED_TRACE(Iteration);
            const UniqueEvent Event;
            ASSERT_TRUE(Event.IsValid()) << WsaErrorText(::GetLastError());
            SocketPair Pair;
            std::string Error;
            ASSERT_TRUE(MakeConnectedPair(Pair, Error)) << Error;

            Snapshot Initial;
            ASSERT_TRUE(CaptureInitialQueue(Pair.Receiver.Get(), Initial, Error)) << Error;
            EXPECT_EQ(Initial.FionRead, 0U);
            EXPECT_EQ(Initial.SelectReadable, 0);
            EXPECT_EQ(Initial.PollReadable, 0);

            OVERLAPPED Operation{};
            Operation.hEvent = Event.Get();
            WSABUF Buffer{0, nullptr};
            Error = PostReceive(Pair.Receiver.Get(), Buffer, Operation);
            ASSERT_TRUE(Error.empty()) << Error;
            if (!SendPayload(Pair.Sender.Get(), Error))
            {
                DrainOverlappedReceive(Pair.Receiver, Operation, Event.Get());
                FAIL() << Error;
            }
            if (::WaitForSingleObject(Event.Get(), WaitMilliseconds) != WAIT_OBJECT_0)
            {
                DrainOverlappedReceive(Pair.Receiver, Operation, Event.Get());
                FAIL() << WsaErrorText(::GetLastError());
            }

            Snapshot Value;
            const bool ValidSnapshot = CaptureSnapshot(Pair.Receiver.Get(), Value, Error);
            PrintSnapshot("zero-wait", Iteration, Value);

            DWORD Bytes = 0;
            DWORD Flags = 0;
            if (::WSAGetOverlappedResult(Pair.Receiver.Get(), &Operation, &Bytes, FALSE, &Flags) == 0)
            {
                const auto CompletionError = ::WSAGetLastError();
                DrainOverlappedReceive(Pair.Receiver, Operation, Event.Get());
                FAIL() << WsaErrorText(CompletionError);
            }
            ASSERT_TRUE(ValidSnapshot) << Error;
            EXPECT_EQ(Value.FionRead, 1U);
            EXPECT_GT(Value.SelectReadable, 0);
            EXPECT_GT(Value.PollReadable, 0);
            EXPECT_EQ(Value.DuplicateFionRead, 1U);
            EXPECT_GT(Value.DuplicateSelectReadable, 0);
            EXPECT_GT(Value.DuplicatePollReadable, 0);
            EXPECT_EQ(Value.AsioAvailable, 1);
            EXPECT_EQ(Bytes, 0U);
            Visible.FionRead += Value.FionRead > 0 ? 1 : 0;
            Visible.SelectReadable += Value.SelectReadable > 0 ? 1 : 0;
            Visible.PollReadable += Value.PollReadable > 0 ? 1 : 0;
            Visible.AsioAvailable += Value.AsioAvailable > 0 ? 1 : 0;
            char Received = '\0';
            const auto ReceivedBytes = ::recv(Pair.Receiver.Get(), &Received, 1, 0);
            ASSERT_EQ(ReceivedBytes, 1) << WsaErrorText(::WSAGetLastError());
            EXPECT_EQ(Received, Payload);
        }
        PrintSummary("zero-wait", Visible);
    }

    TEST(T177WinsockReadiness, OneByteReceiveMovesPayloadOutOfQueue)
    {
        const WsaSession Session;
        ASSERT_TRUE(Session.Valid());

        VisibilityCounts Visible;
        for (int Iteration = 0; Iteration < Iterations; ++Iteration)
        {
            SCOPED_TRACE(Iteration);
            const UniqueEvent Event;
            ASSERT_TRUE(Event.IsValid()) << WsaErrorText(::GetLastError());
            SocketPair Pair;
            std::string Error;
            ASSERT_TRUE(MakeConnectedPair(Pair, Error)) << Error;

            Snapshot Initial;
            ASSERT_TRUE(CaptureInitialQueue(Pair.Receiver.Get(), Initial, Error)) << Error;
            EXPECT_EQ(Initial.FionRead, 0U);
            EXPECT_EQ(Initial.SelectReadable, 0);
            EXPECT_EQ(Initial.PollReadable, 0);

            OVERLAPPED Operation{};
            Operation.hEvent = Event.Get();
            std::array<char, 1> ReceiveBuffer{};
            WSABUF Buffer{static_cast<ULONG>(ReceiveBuffer.size()), ReceiveBuffer.data()};
            Error = PostReceive(Pair.Receiver.Get(), Buffer, Operation);
            ASSERT_TRUE(Error.empty()) << Error;
            if (!SendPayload(Pair.Sender.Get(), Error))
            {
                DrainOverlappedReceive(Pair.Receiver, Operation, Event.Get());
                FAIL() << Error;
            }
            if (::WaitForSingleObject(Event.Get(), WaitMilliseconds) != WAIT_OBJECT_0)
            {
                DrainOverlappedReceive(Pair.Receiver, Operation, Event.Get());
                FAIL() << WsaErrorText(::GetLastError());
            }

            Snapshot Value;
            const bool ValidSnapshot = CaptureSnapshot(Pair.Receiver.Get(), Value, Error);
            PrintSnapshot("real-read", Iteration, Value);

            DWORD Bytes = 0;
            DWORD Flags = 0;
            if (::WSAGetOverlappedResult(Pair.Receiver.Get(), &Operation, &Bytes, FALSE, &Flags) == 0)
            {
                const auto CompletionError = ::WSAGetLastError();
                DrainOverlappedReceive(Pair.Receiver, Operation, Event.Get());
                FAIL() << WsaErrorText(CompletionError);
            }
            ASSERT_TRUE(ValidSnapshot) << Error;
            EXPECT_EQ(Value.FionRead, 0U);
            EXPECT_EQ(Value.SelectReadable, 0);
            EXPECT_EQ(Value.PollReadable, 0);
            EXPECT_EQ(Value.DuplicateFionRead, 0U);
            EXPECT_EQ(Value.DuplicateSelectReadable, 0);
            EXPECT_EQ(Value.DuplicatePollReadable, 0);
            EXPECT_EQ(Value.AsioAvailable, 0);
            ASSERT_EQ(Bytes, 1U);
            EXPECT_EQ(ReceiveBuffer[0], Payload);
            Visible.FionRead += Value.FionRead > 0 ? 1 : 0;
            Visible.SelectReadable += Value.SelectReadable > 0 ? 1 : 0;
            Visible.PollReadable += Value.PollReadable > 0 ? 1 : 0;
            Visible.AsioAvailable += Value.AsioAvailable > 0 ? 1 : 0;
        }
        PrintSummary("real-read", Visible);
    }
} // namespace
