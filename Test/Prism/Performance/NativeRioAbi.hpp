/** @file NativeRioAbi.hpp @brief MinGW 环境下 RIO 功能探针所需的 Windows ABI 声明。 */
#pragma once

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0602
#endif

// clang-format off
#include <winsock2.h>
#include <mswsock.h>
#include <windows.h>
// clang-format on

#include <cstddef>

namespace Prism::Performance::Rio
{
    using BufferId = void*;
    using CompletionQueue = void*;
    using RequestQueue = void*;

    struct Buffer final
    {
        BufferId Id_;
        ULONG Offset_;
        ULONG Length_;
    };

    struct Result final
    {
        LONG Status_;
        ULONG Bytes_;
        ULONGLONG SocketContext_;
        ULONGLONG RequestContext_;
    };

    struct Notification final
    {
        int Type_;
        union
        {
            struct
            {
                HANDLE Handle_;
                BOOL Reset_;
            } Event_;
            struct
            {
                HANDLE Handle_;
                PVOID Key_;
                PVOID Overlapped_;
            } Iocp_;
        };
    };

    using Unused = void(WINAPI*)();
    struct Functions final
    {
        DWORD Size_;
        BOOL(WINAPI* Receive_)(RequestQueue, Buffer*, ULONG, DWORD, PVOID);
        Unused ReceiveEx_;
        BOOL(WINAPI* Send_)(RequestQueue, Buffer*, ULONG, DWORD, PVOID);
        Unused SendEx_;
        void(WINAPI* CloseCompletionQueue_)(CompletionQueue);
        CompletionQueue(WINAPI* CreateCompletionQueue_)(DWORD, Notification*);
        RequestQueue(WINAPI* CreateRequestQueue_)(SOCKET, ULONG, ULONG, ULONG, ULONG, CompletionQueue,
            CompletionQueue, PVOID);
        ULONG(WINAPI* DequeueCompletion_)(CompletionQueue, Result*, ULONG);
        void(WINAPI* DeregisterBuffer_)(BufferId);
        INT(WINAPI* Notify_)(CompletionQueue);
        BufferId(WINAPI* RegisterBuffer_)(PCHAR, DWORD);
        Unused ResizeCompletionQueue_;
        Unused ResizeRequestQueue_;
    };

    static_assert(sizeof(Result) == 24);
    static_assert(offsetof(Result, SocketContext_) == 8);
    static_assert(offsetof(Result, RequestContext_) == 16);
    static_assert(offsetof(Functions, Receive_) == sizeof(void*));
    static_assert(sizeof(Functions) == sizeof(void*) + 13 * sizeof(Unused));

    constexpr DWORD GetFunctions = _WSAIORW(IOC_WS2, 36);
    constexpr ULONG CorruptCompletionQueue = 0xffffffffUL;
    constexpr int EventCompletion = 1;
    constexpr GUID FunctionsId = {0x8509e081, 0x96dd, 0x4005,
        {0xb1, 0x65, 0x9e, 0x2e, 0xe8, 0xc7, 0x9e, 0x3f}};

    [[nodiscard]] inline auto InvalidBufferId() noexcept -> BufferId
    {
        return reinterpret_cast<BufferId>(static_cast<ULONG_PTR>(0xffffffffUL));
    }
} // namespace Prism::Performance::Rio
