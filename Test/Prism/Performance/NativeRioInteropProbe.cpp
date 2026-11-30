/**
 * @file NativeRioInteropProbe.cpp
 * @brief 用真实 loopback socket 检查 AcceptEx、普通 overlapped I/O 与 RIO 的边界。
 * @details 功能探针，不是性能测试。使用现有 build 构建 NativeRioInteropProbe target。
 * 正常路径在完成项出队后释放资源；无法确认退休时保留整个 owner 至进程退出。
 */
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <new>

#include "NativeRioAbi.hpp"

namespace
{
    namespace Rio = Prism::Performance::Rio;

    constexpr DWORD WaitMilliseconds = 5000;
    constexpr DWORD RetireMilliseconds = 2000;
    constexpr DWORD RioSocketFlags = WSA_FLAG_REGISTERED_IO | WSA_FLAG_OVERLAPPED;
    constexpr DWORD AddressLength = sizeof(sockaddr_in) + 16;
    constexpr DWORD BufferCapacity = 128;

    struct OverlappedOperation final
    {
        OVERLAPPED Native_{};
        HANDLE Event_{nullptr};
        SOCKET Socket_{INVALID_SOCKET};
        WSABUF Buffer_{};
        DWORD Bytes_{0};
        DWORD Flags_{0};
        bool Pending_{false};
        const char* Name_{nullptr};
        char Storage_[BufferCapacity]{};
    };

    enum class Side
    {
        Client,
        Server
    };

    struct IoSlice final
    {
        DWORD Offset_;
        DWORD Length_;
        bool Receive_;
    };

    struct RioSlice final
    {
        ULONG Offset_;
        ULONG Length_;
        bool Receive_;
    };

    /** @brief 一次场景拥有所有 socket、完成通知、请求上下文和注册内存。 */
    class Probe final
    {
    public:
        [[nodiscard]] auto Connect() -> bool;
        [[nodiscard]] auto Handshake() -> bool;
        [[nodiscard]] auto PrepareRio() -> bool;
        [[nodiscard]] auto ExchangeRio() -> bool;
        [[nodiscard]] auto CancelRioRead() -> bool;
        [[nodiscard]] auto Retire() -> bool;

    private:
        [[nodiscard]] auto MakeEvents() -> bool;
        [[nodiscard]] auto StartAccept(LPFN_ACCEPTEX Accept) -> bool;
        [[nodiscard]] auto StartConnect(LPFN_CONNECTEX Connect) -> bool;
        [[nodiscard]] auto StartOperation(OverlappedOperation& Operation, bool Started) -> bool;
        [[nodiscard]] auto WaitOperation(OverlappedOperation& Operation, DWORD Timeout) -> bool;
        [[nodiscard]] auto ResetOperation(OverlappedOperation& Operation, SOCKET Socket) -> bool;
        [[nodiscard]] auto CancelOperation(OverlappedOperation& Operation) -> bool;
        [[nodiscard]] auto SocketFor(Side Which) const -> SOCKET;
        [[nodiscard]] auto OperationFor(Side Which) -> OverlappedOperation&;
        [[nodiscard]] auto StandardIo(Side Which, IoSlice Slice) -> bool;
        [[nodiscard]] auto StandardSend(Side Which, const char* Text) -> bool;
        [[nodiscard]] auto StandardReceive(Side Which, const char* Text) -> bool;
        [[nodiscard]] auto StandardEof(Side Which) -> bool;
        [[nodiscard]] auto RioIo(RioSlice Slice) -> bool;
        [[nodiscard]] auto WaitRio(DWORD Timeout, bool ExpectCanceled) -> bool;
        [[nodiscard]] auto IsExpectedCompletion(const Rio::Result& Result) const -> bool;
        [[nodiscard]] auto RioSend(const char* Text) -> bool;
        [[nodiscard]] auto RioReceive(const char* Text) -> bool;
        [[nodiscard]] auto RioEof() -> bool;
        [[nodiscard]] auto CloseSocket(SOCKET& Socket, const char* Name) -> bool;
        [[nodiscard]] auto CloseEvent(HANDLE& Event, const char* Name) -> bool;

        SOCKET Listener_{INVALID_SOCKET};
        SOCKET Client_{INVALID_SOCKET};
        SOCKET Server_{INVALID_SOCKET};
        sockaddr_in Address_{};
        char AcceptAddresses_[AddressLength * 2]{};
        OverlappedOperation Accept_{};
        OverlappedOperation Connect_{};
        OverlappedOperation ClientIo_{};
        OverlappedOperation ServerIo_{};
        Rio::Functions Rio_{};
        Rio::CompletionQueue CompletionQueue_{nullptr};
        Rio::RequestQueue RequestQueue_{nullptr};
        Rio::BufferId BufferId_{nullptr};
        HANDLE RioEvent_{nullptr};
        char Registered_[BufferCapacity]{};
        Rio::Buffer RioBuffer_{};
        ULONG RioBytes_{0};
        bool RegisteredValid_{false};
        bool RioPending_{false};
        bool RioArmed_{false};
        bool RioCorrupt_{false};
    };

    [[nodiscard]] auto Error(const char* Operation, long Code) -> bool
    {
        std::fprintf(stderr, "FAIL %s: code=%ld (0x%08lx)\n", Operation, Code,
            static_cast<unsigned long>(Code));
        return false;
    }

    [[nodiscard]] auto Failure(const char* Operation) -> bool
    {
        std::fprintf(stderr, "FAIL %s\n", Operation);
        return false;
    }

    [[nodiscard]] auto Unexpected(const char* Operation, unsigned long Value) -> bool
    {
        std::fprintf(stderr, "FAIL %s: value=%lu\n", Operation, Value);
        return false;
    }

    /** @brief 判断字节传输是否没有前进或超出剩余长度。 */
    [[nodiscard]] auto IsInvalidProgress(DWORD Bytes, DWORD Remaining) -> bool
    {
        return Bytes == 0 || Bytes > Remaining;
    }

    /** @brief 判断 RIO 函数表是否包含探针用到的全部入口。 */
    [[nodiscard]] auto HasRioFunctions(const Rio::Functions& Table) -> bool
    {
        return Table.Receive_ && Table.Send_ && Table.CloseCompletionQueue_ && Table.CreateCompletionQueue_ &&
            Table.CreateRequestQueue_ && Table.DequeueCompletion_ && Table.DeregisterBuffer_ &&
            Table.Notify_ && Table.RegisterBuffer_;
    }

    template <class Function>
    [[nodiscard]] auto Extension(SOCKET Socket, GUID& Id, Function& Output) -> bool
    {
        DWORD Bytes = 0;
        if (WSAIoctl(Socket, SIO_GET_EXTENSION_FUNCTION_POINTER, &Id, sizeof(Id), &Output, sizeof(Output),
                &Bytes, nullptr, nullptr) == SOCKET_ERROR)
            return Error("WSAIoctl(extension)", WSAGetLastError());
        if (Bytes != sizeof(Output))
            return Unexpected("WSAIoctl(extension) invalid result size", Bytes);
        if (Output == nullptr)
            return Failure("WSAIoctl(extension) null function");
        return true;
    }

    auto Probe::MakeEvents() -> bool
    {
        OverlappedOperation* Operations[] = {&Accept_, &Connect_, &ClientIo_, &ServerIo_};
        for (auto* Operation : Operations)
        {
            Operation->Event_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (Operation->Event_ == nullptr)
                return Error("CreateEvent(overlapped)", GetLastError());
        }
        Accept_.Name_ = "AcceptEx";
        Connect_.Name_ = "ConnectEx";
        ClientIo_.Name_ = "client overlapped I/O";
        ServerIo_.Name_ = "server overlapped I/O";
        return true;
    }

    auto Probe::ResetOperation(OverlappedOperation& Operation, SOCKET Socket) -> bool
    {
        if (Operation.Pending_)
            return Failure("reset pending OVERLAPPED");
        if (!ResetEvent(Operation.Event_))
            return Error("ResetEvent(overlapped)", GetLastError());
        Operation.Native_ = {};
        Operation.Native_.hEvent = Operation.Event_;
        Operation.Socket_ = Socket;
        Operation.Bytes_ = 0;
        Operation.Flags_ = 0;
        return true;
    }

    auto Probe::StartOperation(OverlappedOperation& Operation, bool Started) -> bool
    {
        if (!Started)
        {
            const int Code = WSAGetLastError();
            if (Code != WSA_IO_PENDING)
                return Error(Operation.Name_, Code);
        }
        Operation.Pending_ = true;
        return true;
    }

    auto Probe::WaitOperation(OverlappedOperation& Operation, DWORD Timeout) -> bool
    {
        const DWORD Wait = WaitForSingleObject(Operation.Event_, Timeout);
        if (Wait == WAIT_TIMEOUT)
            return Error(Operation.Name_, WAIT_TIMEOUT);
        if (Wait == WAIT_FAILED)
            return Error("WaitForSingleObject(overlapped)", GetLastError());
        if (Wait != WAIT_OBJECT_0)
            return Unexpected("WaitForSingleObject(overlapped)", Wait);
        DWORD Bytes = 0;
        DWORD Flags = 0;
        const BOOL Success =
            WSAGetOverlappedResult(Operation.Socket_, &Operation.Native_, &Bytes, FALSE, &Flags);
        const int Code = Success ? 0 : WSAGetLastError();
        if (Code == WSA_IO_INCOMPLETE)
            return Error(Operation.Name_, Code);
        Operation.Pending_ = false;
        Operation.Bytes_ = Bytes;
        if (!Success)
            return Error(Operation.Name_, Code);
        return true;
    }

    auto Probe::StartAccept(LPFN_ACCEPTEX Accept) -> bool
    {
        if (!ResetOperation(Accept_, Listener_))
            return false;
        const BOOL Started = Accept(Listener_, Server_, AcceptAddresses_, 0, AddressLength, AddressLength,
            &Accept_.Bytes_, &Accept_.Native_);
        return StartOperation(Accept_, Started != FALSE);
    }

    auto Probe::StartConnect(LPFN_CONNECTEX Connect) -> bool
    {
        if (!ResetOperation(Connect_, Client_))
            return false;
        const BOOL Started = Connect(Client_, reinterpret_cast<const sockaddr*>(&Address_), sizeof(Address_),
            nullptr, 0, &Connect_.Bytes_, &Connect_.Native_);
        return StartOperation(Connect_, Started != FALSE);
    }

    auto Probe::Connect() -> bool
    {
        if (!MakeEvents())
            return false;
        Listener_ = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, RioSocketFlags);
        if (Listener_ == INVALID_SOCKET)
            return Error("WSASocket(listener)", WSAGetLastError());
        Server_ = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, RioSocketFlags);
        if (Server_ == INVALID_SOCKET)
            return Error("WSASocket(precreated accept)", WSAGetLastError());
        Client_ = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED);
        if (Client_ == INVALID_SOCKET)
            return Error("WSASocket(client)", WSAGetLastError());
        Address_.sin_family = AF_INET;
        Address_.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        Address_.sin_port = 0;
        if (bind(Listener_, reinterpret_cast<const sockaddr*>(&Address_), sizeof(Address_)) == SOCKET_ERROR)
            return Error("bind(listener)", WSAGetLastError());
        if (listen(Listener_, 1) == SOCKET_ERROR)
            return Error("listen", WSAGetLastError());
        int Length = sizeof(Address_);
        if (getsockname(Listener_, reinterpret_cast<sockaddr*>(&Address_), &Length) == SOCKET_ERROR)
            return Error("getsockname(listener)", WSAGetLastError());
        sockaddr_in Local{};
        Local.sin_family = AF_INET;
        Local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (bind(Client_, reinterpret_cast<const sockaddr*>(&Local), sizeof(Local)) == SOCKET_ERROR)
            return Error("bind(client)", WSAGetLastError());
        GUID AcceptId = WSAID_ACCEPTEX;
        GUID ConnectId = WSAID_CONNECTEX;
        LPFN_ACCEPTEX Accept = nullptr;
        LPFN_CONNECTEX ConnectFunction = nullptr;
        if (!Extension(Listener_, AcceptId, Accept))
            return false;
        if (!Extension(Client_, ConnectId, ConnectFunction))
            return false;
        if (!StartAccept(Accept))
            return false;
        if (!StartConnect(ConnectFunction))
            return false;
        if (!WaitOperation(Connect_, WaitMilliseconds))
            return false;
        if (!WaitOperation(Accept_, WaitMilliseconds))
            return false;
        if (setsockopt(Client_, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, nullptr, 0) == SOCKET_ERROR)
            return Error("SO_UPDATE_CONNECT_CONTEXT", WSAGetLastError());
        if (setsockopt(Server_, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT,
                reinterpret_cast<const char*>(&Listener_), sizeof(Listener_)) == SOCKET_ERROR)
            return Error("SO_UPDATE_ACCEPT_CONTEXT", WSAGetLastError());
        std::puts("PASS AcceptEx precreated RIO socket and ConnectEx");
        return true;
    }

    auto Probe::SocketFor(Side Which) const -> SOCKET
    {
        return Which == Side::Client ? Client_ : Server_;
    }

    auto Probe::OperationFor(Side Which) -> OverlappedOperation&
    {
        return Which == Side::Client ? ClientIo_ : ServerIo_;
    }

    auto Probe::StandardIo(Side Which, IoSlice Slice) -> bool
    {
        auto& Operation = OperationFor(Which);
        if (Slice.Receive_)
            Operation.Name_ = Which == Side::Client ? "WSARecv(client)" : "WSARecv(accepted RIO socket)";
        else
            Operation.Name_ = Which == Side::Client ? "WSASend(client)" : "WSASend(accepted RIO socket)";
        if (!ResetOperation(Operation, SocketFor(Which)))
            return false;
        Operation.Buffer_.buf = Operation.Storage_ + Slice.Offset_;
        Operation.Buffer_.len = Slice.Length_;
        const int Result = Slice.Receive_
            ? WSARecv(Operation.Socket_, &Operation.Buffer_, 1, nullptr, &Operation.Flags_,
                  &Operation.Native_, nullptr)
            : WSASend(Operation.Socket_, &Operation.Buffer_, 1, nullptr, 0, &Operation.Native_, nullptr);
        if (!StartOperation(Operation, Result != SOCKET_ERROR))
            return false;
        return WaitOperation(Operation, WaitMilliseconds);
    }

    auto Probe::StandardSend(Side Which, const char* Text) -> bool
    {
        auto& Operation = OperationFor(Which);
        const DWORD Length = static_cast<DWORD>(std::strlen(Text));
        if (Length > BufferCapacity)
            return Unexpected("standard send buffer size", Length);
        std::memcpy(Operation.Storage_, Text, Length);
        DWORD Offset = 0;
        while (Offset < Length)
        {
            if (!StandardIo(Which, {Offset, Length - Offset, false}))
                return false;
            if (IsInvalidProgress(Operation.Bytes_, Length - Offset))
                return Unexpected("WSASend byte count", Operation.Bytes_);
            Offset += Operation.Bytes_;
        }
        return true;
    }

    auto Probe::StandardReceive(Side Which, const char* Text) -> bool
    {
        auto& Operation = OperationFor(Which);
        const DWORD Length = static_cast<DWORD>(std::strlen(Text));
        if (Length > BufferCapacity)
            return Unexpected("standard receive buffer size", Length);
        DWORD Offset = 0;
        while (Offset < Length)
        {
            if (!StandardIo(Which, {Offset, Length - Offset, true}))
                return false;
            if (IsInvalidProgress(Operation.Bytes_, Length - Offset))
                return Unexpected("WSARecv byte count", Operation.Bytes_);
            Offset += Operation.Bytes_;
        }
        if (std::memcmp(Operation.Storage_, Text, Length) != 0)
            return Failure("WSARecv payload mismatch");
        return true;
    }

    auto Probe::StandardEof(Side Which) -> bool
    {
        if (!StandardIo(Which, {0, 1, true}))
            return false;
        if (OperationFor(Which).Bytes_ != 0)
            return Unexpected("WSARecv expected EOF", OperationFor(Which).Bytes_);
        return true;
    }

    auto Probe::Handshake() -> bool
    {
        if (!StandardSend(Side::Client, "standard-client-hello"))
            return false;
        const bool Received = StandardReceive(Side::Server, "standard-client-hello");
        if (ServerIo_.Pending_)
            return false;
        const bool Sent = StandardSend(Side::Server, "standard-server-hello");
        if (ServerIo_.Pending_)
            return false;
        bool Replied = false;
        if (Sent)
            Replied = StandardReceive(Side::Client, "standard-server-hello");
        if (!Received)
            return false;
        if (!Sent)
            return false;
        if (!Replied)
            return false;
        std::puts("PASS standard overlapped handshake on accepted RIO socket");
        return true;
    }

    auto Probe::PrepareRio() -> bool
    {
        GUID Id = Rio::FunctionsId;
        DWORD Bytes = 0;
        if (WSAIoctl(Server_, Rio::GetFunctions, &Id, sizeof(Id), &Rio_, sizeof(Rio_), &Bytes, nullptr,
                nullptr) == SOCKET_ERROR)
            return Error("WSAIoctl(RIO functions)", WSAGetLastError());
        if (Bytes != sizeof(Rio_))
            return Unexpected("RIO function table size", Bytes);
        if (!HasRioFunctions(Rio_))
            return Failure("RIO function table incomplete");
        RioEvent_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!RioEvent_)
            return Error("CreateEvent(RIO)", GetLastError());
        Rio::Notification Notification{};
        Notification.Type_ = Rio::EventCompletion;
        Notification.Event_.Handle_ = RioEvent_;
        Notification.Event_.Reset_ = TRUE;
        CompletionQueue_ = Rio_.CreateCompletionQueue_(2, &Notification);
        if (!CompletionQueue_)
            return Error("RIOCreateCompletionQueue", WSAGetLastError());
        BufferId_ = Rio_.RegisterBuffer_(Registered_, sizeof(Registered_));
        if (BufferId_ == Rio::InvalidBufferId())
            return Error("RIORegisterBuffer", WSAGetLastError());
        RegisteredValid_ = true;
        RequestQueue_ =
            Rio_.CreateRequestQueue_(Server_, 1, 1, 1, 1, CompletionQueue_, CompletionQueue_, this);
        if (!RequestQueue_)
            return Error("RIOCreateRequestQueue", WSAGetLastError());
        return true;
    }

    /** @brief 判断出队结果是否对应此 socket 上唯一在途的请求。 */
    auto Probe::IsExpectedCompletion(const Rio::Result& Result) const -> bool
    {
        const auto SocketContext = static_cast<ULONGLONG>(reinterpret_cast<std::uintptr_t>(this));
        const auto RequestContext = static_cast<ULONGLONG>(reinterpret_cast<std::uintptr_t>(&RioBuffer_));
        return Result.SocketContext_ == SocketContext && Result.RequestContext_ == RequestContext;
    }

    auto Probe::WaitRio(DWORD Timeout, bool ExpectCanceled) -> bool
    {
        if (RioCorrupt_)
            return false;
        if (!RioArmed_)
        {
            const int Code = Rio_.Notify_(CompletionQueue_);
            if (Code != ERROR_SUCCESS)
                return Error("RIONotify", Code);
            RioArmed_ = true;
        }
        const DWORD Wait = WaitForSingleObject(RioEvent_, Timeout);
        if (Wait == WAIT_TIMEOUT)
            return Error("RIONotify wait", WAIT_TIMEOUT);
        if (Wait == WAIT_FAILED)
            return Error("WaitForSingleObject(RIO)", GetLastError());
        if (Wait != WAIT_OBJECT_0)
            return Unexpected("WaitForSingleObject(RIO)", Wait);
        RioArmed_ = false;
        Rio::Result Result{};
        const ULONG Count = Rio_.DequeueCompletion_(CompletionQueue_, &Result, 1);
        if (Count == Rio::CorruptCompletionQueue)
        {
            RioCorrupt_ = true;
            return Error("RIODequeueCompletion RIO_CORRUPT_CQ", Count);
        }
        if (Count == 0)
            return Failure("RIONotify without completion");
        if (Count != 1)
        {
            RioCorrupt_ = true;
            return Unexpected("RIO completion count", Count);
        }
        if (!IsExpectedCompletion(Result))
        {
            RioCorrupt_ = true;
            return Failure("RIO completion context mismatch");
        }
        RioPending_ = false;
        RioBytes_ = Result.Bytes_;
        if (ExpectCanceled)
        {
            if (Result.Status_ == WSA_OPERATION_ABORTED && Result.Bytes_ == 0)
                return true;
            if (Result.Status_ == 0)
                return Unexpected("RIO canceled read unexpectedly succeeded", Result.Bytes_);
            return Error("RIO canceled read completion", Result.Status_);
        }
        if (Result.Status_ != 0)
            return Error("RIO completion status", Result.Status_);
        return true;
    }

    auto Probe::RioIo(RioSlice Slice) -> bool
    {
        RioBuffer_ = {BufferId_, Slice.Offset_, Slice.Length_};
        const BOOL Started = Slice.Receive_ ? Rio_.Receive_(RequestQueue_, &RioBuffer_, 1, 0, &RioBuffer_)
                                            : Rio_.Send_(RequestQueue_, &RioBuffer_, 1, 0, &RioBuffer_);
        if (!Started)
        {
            const int Code = WSAGetLastError();
            // 对文档中存在歧义的 WSA_IO_PENDING 保守保留请求，不能假定未接管。
            if (Code == WSA_IO_PENDING)
                RioPending_ = true;
            return Error(Slice.Receive_ ? "RIOReceive" : "RIOSend", Code);
        }
        RioPending_ = true;
        return WaitRio(WaitMilliseconds, false);
    }

    auto Probe::RioSend(const char* Text) -> bool
    {
        const ULONG Length = static_cast<ULONG>(std::strlen(Text));
        if (Length > BufferCapacity)
            return Unexpected("RIO send buffer size", Length);
        std::memcpy(Registered_, Text, Length);
        ULONG Offset = 0;
        while (Offset < Length)
        {
            if (!RioIo({Offset, Length - Offset, false}))
                return false;
            if (IsInvalidProgress(RioBytes_, Length - Offset))
                return Unexpected("RIOSend byte count", RioBytes_);
            Offset += RioBytes_;
        }
        return true;
    }

    auto Probe::RioReceive(const char* Text) -> bool
    {
        const ULONG Length = static_cast<ULONG>(std::strlen(Text));
        if (Length > BufferCapacity)
            return Unexpected("RIO receive buffer size", Length);
        ULONG Offset = 0;
        while (Offset < Length)
        {
            if (!RioIo({Offset, Length - Offset, true}))
                return false;
            if (IsInvalidProgress(RioBytes_, Length - Offset))
                return Unexpected("RIOReceive byte count", RioBytes_);
            Offset += RioBytes_;
        }
        if (std::memcmp(Registered_, Text, Length) != 0)
            return Failure("RIOReceive payload mismatch");
        return true;
    }

    auto Probe::RioEof() -> bool
    {
        if (!RioIo({0, 1, true}))
            return false;
        if (RioBytes_ != 0)
            return Unexpected("RIOReceive expected EOF", RioBytes_);
        return true;
    }

    auto Probe::ExchangeRio() -> bool
    {
        if (!StandardSend(Side::Client, "rio-client-data"))
            return false;
        if (!RioReceive("rio-client-data"))
            return false;
        if (!RioSend("rio-server-data"))
            return false;
        if (!StandardReceive(Side::Client, "rio-server-data"))
            return false;
        if (shutdown(Client_, SD_SEND) == SOCKET_ERROR)
            return Error("shutdown(client send)", WSAGetLastError());
        if (!RioEof())
            return false;
        if (!RioSend("rio-after-client-eof"))
            return false;
        if (!StandardReceive(Side::Client, "rio-after-client-eof"))
            return false;
        if (shutdown(Server_, SD_SEND) == SOCKET_ERROR)
            return Error("shutdown(server send)", WSAGetLastError());
        if (!StandardEof(Side::Client))
            return false;
        std::puts("PASS RIO bidirectional payload, both half-closes and EOF");
        return true;
    }

    auto Probe::CancelRioRead() -> bool
    {
        RioBuffer_ = {BufferId_, 0, 1};
        if (!Rio_.Receive_(RequestQueue_, &RioBuffer_, 1, 0, &RioBuffer_))
        {
            const int Code = WSAGetLastError();
            if (Code == WSA_IO_PENDING)
                RioPending_ = true;
            return Error("RIOReceive(cancel test)", Code);
        }
        RioPending_ = true;
        Rio::Result Early{};
        const ULONG Count = Rio_.DequeueCompletion_(CompletionQueue_, &Early, 1);
        if (Count == Rio::CorruptCompletionQueue)
        {
            RioCorrupt_ = true;
            return Failure("RIO completion queue corrupt before cancellation");
        }
        if (Count != 0)
        {
            if (Count == 1 && IsExpectedCompletion(Early))
                RioPending_ = false;
            else
                RioCorrupt_ = true;
            return Failure("RIO read completed before cancellation");
        }
        if (!CloseSocket(Server_, "closesocket(pending RIO read)"))
            return false;
        if (!WaitRio(WaitMilliseconds, true))
            return false;
        std::puts("PASS pending RIO receive canceled and completion dequeued");
        return true;
    }

    auto Probe::CancelOperation(OverlappedOperation& Operation) -> bool
    {
        if (!Operation.Pending_)
            return true;
        const auto Handle = reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(Operation.Socket_));
        if (!CancelIoEx(Handle, &Operation.Native_))
        {
            const DWORD Code = GetLastError();
            if (Code != ERROR_NOT_FOUND)
                static_cast<void>(Error("CancelIoEx", Code));
        }
        static_cast<void>(WaitOperation(Operation, RetireMilliseconds));
        return !Operation.Pending_;
    }

    auto Probe::CloseSocket(SOCKET& Socket, const char* Name) -> bool
    {
        if (Socket == INVALID_SOCKET)
            return true;
        if (closesocket(Socket) == SOCKET_ERROR)
            return Error(Name, WSAGetLastError());
        Socket = INVALID_SOCKET;
        return true;
    }

    auto Probe::CloseEvent(HANDLE& Event, const char* Name) -> bool
    {
        if (Event == nullptr)
            return true;
        if (!CloseHandle(Event))
            return Error(Name, GetLastError());
        Event = nullptr;
        return true;
    }

    auto Probe::Retire() -> bool
    {
        const bool AcceptDone = CancelOperation(Accept_);
        const bool ConnectDone = CancelOperation(Connect_);
        const bool ClientDone = CancelOperation(ClientIo_);
        const bool ServerDone = CancelOperation(ServerIo_);
        if (!AcceptDone)
            return false;
        if (!ConnectDone)
            return false;
        if (!ClientDone)
            return false;
        if (!ServerDone)
            return false;
        if (RioPending_)
        {
            if (Client_ != INVALID_SOCKET)
            {
                if (shutdown(Client_, SD_BOTH) == SOCKET_ERROR)
                    static_cast<void>(Error("shutdown(client abort)", WSAGetLastError()));
            }
            if (Server_ != INVALID_SOCKET)
            {
                if (shutdown(Server_, SD_BOTH) == SOCKET_ERROR)
                    static_cast<void>(Error("shutdown(server abort)", WSAGetLastError()));
            }
            if (!CloseSocket(Server_, "closesocket(server abort)"))
                return false;
            static_cast<void>(WaitRio(RetireMilliseconds, false));
            if (RioPending_)
                return false;
            if (RioArmed_)
                return false;
            if (RioCorrupt_)
                return false;
        }
        if (!CloseSocket(Server_, "closesocket(server)"))
            return false;
        if (!CloseSocket(Client_, "closesocket(client)"))
            return false;
        if (!CloseSocket(Listener_, "closesocket(listener)"))
            return false;
        if (RegisteredValid_)
        {
            Rio_.DeregisterBuffer_(BufferId_);
            RegisteredValid_ = false;
        }
        if (CompletionQueue_)
        {
            Rio_.CloseCompletionQueue_(CompletionQueue_);
            CompletionQueue_ = nullptr;
        }
        if (!CloseEvent(RioEvent_, "CloseHandle(RIO event)"))
            return false;
        if (!CloseEvent(Accept_.Event_, "CloseHandle(AcceptEx event)"))
            return false;
        if (!CloseEvent(Connect_.Event_, "CloseHandle(ConnectEx event)"))
            return false;
        if (!CloseEvent(ClientIo_.Event_, "CloseHandle(client event)"))
            return false;
        if (!CloseEvent(ServerIo_.Event_, "CloseHandle(server event)"))
            return false;
        return true;
    }

    // 未确认退休时不能调用析构、WSACleanup 或注销缓冲；此指针保留到进程自然退出。
    Probe* UnretiredOwner = nullptr;

    enum class Scenario
    {
        Control,
        Mixed,
        CancelRead
    };

    [[nodiscard]] auto RunCase(Scenario Mode) -> bool
    {
        const char* Name = Mode == Scenario::Mixed ? "STANDARD_THEN_RIO"
            : Mode == Scenario::CancelRead         ? "RIO_CANCEL_READ"
                                                   : "RIO_CONTROL";
        std::printf("CASE %s\n", Name);
        auto* Owner = new (std::nothrow) Probe;
        if (!Owner)
            return Failure("allocate probe owner");
        bool Passed = Owner->Connect();
        if (Passed)
        {
            if (Mode == Scenario::Mixed)
                Passed = Owner->Handshake();
        }
        if (Passed)
            Passed = Owner->PrepareRio();
        if (Passed)
            Passed = Mode == Scenario::CancelRead ? Owner->CancelRioRead() : Owner->ExchangeRio();
        if (!Owner->Retire())
        {
            UnretiredOwner = Owner;
            std::fprintf(stderr,
                "FAIL UNRETIRED: owner, requests, registered memory and CQ retained "
                "until process exit; completion was not proven\n");
            return false;
        }
        delete Owner;
        std::printf("RESULT %s: %s (resources retired)\n", Name, Passed ? "PASS" : "FAIL");
        return Passed;
    }
} // namespace

auto main() -> int
{
    WSADATA Data{};
    const int Startup = WSAStartup(MAKEWORD(2, 2), &Data);
    if (Startup != 0)
    {
        static_cast<void>(Error("WSAStartup", Startup));
        return 1;
    }
    const bool Control = RunCase(Scenario::Control);
    bool CancelRead = false;
    if (!UnretiredOwner)
        CancelRead = RunCase(Scenario::CancelRead);
    else
        std::fprintf(stderr, "SKIP RIO_CANCEL_READ: an earlier owner is UNRETIRED\n");
    bool Mixed = false;
    if (!UnretiredOwner)
        Mixed = RunCase(Scenario::Mixed);
    else
        std::fprintf(stderr, "SKIP STANDARD_THEN_RIO: an earlier owner is UNRETIRED\n");
    if (UnretiredOwner)
        return 1;
    if (WSACleanup() == SOCKET_ERROR)
    {
        static_cast<void>(Error("WSACleanup", WSAGetLastError()));
        return 1;
    }
    if (!Control)
        return 1;
    if (!CancelRead)
        return 1;
    if (!Mixed)
        return 1;
    return 0;
}
