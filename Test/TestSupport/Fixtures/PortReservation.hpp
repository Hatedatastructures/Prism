/**
 * @file PortReservation.hpp
 * @brief 跨测试进程保留动态测试端口，避免探测后复用竞态。
 * @details 端口探测 socket 在取得进程级命名租约后立即关闭；候选端口限制在
 *          测试专用 20000-29999，避开 Windows 动态客户端端口段。租约不占用
 *          端口，但会阻止其他 Prism 测试进程再次选择同一端口。Windows 使用
 *          本地命名互斥量，POSIX 使用临时目录中的非阻塞文件锁。
 */
#pragma once

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ip/udp.hpp>

#include <cstdint>
#include <filesystem>
#include <mutex>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <cerrno>
#include <sys/file.h>

#include <fcntl.h>
#include <unistd.h>
#endif

namespace Prism::Testing::PortReservation
{
    namespace Net = boost::asio;
    using Tcp = Net::ip::tcp;
    using Udp = Net::ip::udp;

    inline constexpr std::uint16_t FirstTestPort = 20000;
    inline constexpr std::uint16_t LastTestPort = 29999;

    class Registry final
    {
    public:
        Registry() = default;

        ~Registry()
        {
#if defined(_WIN32)
            for (const HANDLE Handle : Handles_)
            {
                (void)CloseHandle(Handle);
            }
#else
            for (const int Descriptor : Descriptors_)
            {
                (void)::close(Descriptor);
            }
#endif
        }

        Registry(const Registry&) = delete;
        auto operator=(const Registry&) -> Registry& = delete;

        /** @brief 尝试取得端口在整个测试进程生命周期内的跨进程租约。 */
        [[nodiscard]] auto TryAcquire(const std::uint16_t Port) -> bool
        {
            const std::lock_guard Lock(Mutex_);
#if defined(_WIN32)
            const auto Name = L"Local\\Prism.TestPort.v1." + std::to_wstring(Port);
            const HANDLE Handle = ::CreateMutexW(nullptr, FALSE, Name.c_str());
            if (Handle == nullptr)
            {
                throw std::system_error(static_cast<int>(::GetLastError()), std::system_category(),
                    "CreateMutexW for test port");
            }
            if (::GetLastError() == ERROR_ALREADY_EXISTS)
            {
                (void)::CloseHandle(Handle);
                return false;
            }
            Handles_.push_back(Handle);
            return true;
#else
            const auto Path = std::filesystem::temp_directory_path() /
                ("prism-test-port-v1-" + std::to_string(Port) + ".lock");
            const auto PathText = Path.string();
            const int Descriptor = ::open(PathText.c_str(), O_CREAT | O_RDWR, 0600);
            if (Descriptor < 0)
            {
                throw std::system_error(errno, std::generic_category(), "open test port lock");
            }
            if (::flock(Descriptor, LOCK_EX | LOCK_NB) != 0)
            {
                const int Error = errno;
                (void)::close(Descriptor);
                if (Error == EWOULDBLOCK || Error == EAGAIN)
                {
                    return false;
                }
                throw std::system_error(Error, std::generic_category(), "flock test port lock");
            }
            Descriptors_.push_back(Descriptor);
            return true;
#endif
        }

    private:
        std::mutex Mutex_;
#if defined(_WIN32)
        std::vector<HANDLE> Handles_;
#else
        std::vector<int> Descriptors_;
#endif
    };

    [[nodiscard]] inline auto Instance() -> Registry&
    {
        static Registry RegistryValue;
        return RegistryValue;
    }

    [[nodiscard]] inline auto FirstCandidatePort() -> std::uint16_t
    {
        Net::io_context Io;
        Tcp::acceptor Acceptor(Io, Tcp::endpoint(Tcp::v4(), 0));
        constexpr auto PortSpan = static_cast<std::uint32_t>(LastTestPort - FirstTestPort) + 1;
        return static_cast<std::uint16_t>(FirstTestPort + Acceptor.local_endpoint().port() % PortSpan);
    }

    /** @brief 返回已取得跨进程测试租约的 TCP 测试端口。 */
    [[nodiscard]] inline auto ReserveTcpPort() -> std::uint16_t
    {
        constexpr auto PortSpan = static_cast<std::uint32_t>(LastTestPort - FirstTestPort) + 1;
        const auto FirstPort = FirstCandidatePort();
        Net::io_context Io;
        for (std::uint32_t Offset = 0; Offset < PortSpan; ++Offset)
        {
            const auto Port =
                static_cast<std::uint16_t>(FirstTestPort + (FirstPort - FirstTestPort + Offset) % PortSpan);
            Tcp::acceptor Acceptor(Io);
            boost::system::error_code Error;
            (void)Acceptor.open(Tcp::v4(), Error);
            if (!Error)
            {
                (void)Acceptor.bind(Tcp::endpoint(Tcp::v4(), Port), Error);
            }
            if (!Error && Instance().TryAcquire(Port))
            {
                return Port;
            }
        }
        throw std::runtime_error("unable to reserve a TCP test port");
    }

    /** @brief 返回已取得跨进程测试租约的 UDP 测试端口。 */
    [[nodiscard]] inline auto ReserveUdpPort() -> std::uint16_t
    {
        constexpr auto PortSpan = static_cast<std::uint32_t>(LastTestPort - FirstTestPort) + 1;
        const auto FirstPort = FirstCandidatePort();
        Net::io_context Io;
        for (std::uint32_t Offset = 0; Offset < PortSpan; ++Offset)
        {
            const auto Port =
                static_cast<std::uint16_t>(FirstTestPort + (FirstPort - FirstTestPort + Offset) % PortSpan);
            Udp::socket Socket(Io);
            boost::system::error_code Error;
            (void)Socket.open(Udp::v4(), Error);
            if (!Error)
            {
                (void)Socket.bind(Udp::endpoint(Udp::v4(), Port), Error);
            }
            if (!Error && Instance().TryAcquire(Port))
            {
                return Port;
            }
        }
        throw std::runtime_error("unable to reserve a UDP test port");
    }
} // namespace Prism::Testing::PortReservation
