/**
 * @file PortLease.hpp
 * @brief 为测试端口提供跨进程租约。
 * @details 租约仅协调使用本夹具的测试进程。
 * @note 候选端口为 20000 至 29999；探测套接字关闭后调用方仍须绑定端口。
 * @note Windows 使用本地命名互斥量，POSIX 使用临时目录中的非阻塞文件锁。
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
    /** @brief 端口保留夹具使用的 TCP 协议类型。 */
    using Tcp = Net::ip::tcp;
    /** @brief 端口保留夹具使用的 UDP 协议类型。 */
    using Udp = Net::ip::udp;

    /** @brief 候选测试端口范围的下界。 */
    inline constexpr std::uint16_t FirstTestPort = 20000;
    /** @brief 候选测试端口范围的上界。 */
    inline constexpr std::uint16_t LastTestPort = 29999;

    /** @brief 持有本注册表取得的跨进程端口租约。 */
    class Registry final
    {
    public:
        /** @brief 创建空的租约注册表。 */
        Registry() = default;

        /** @brief 释放本注册表持有的系统租约。 */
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

        /**
         * @brief 禁止复制租约注册表。
         * @param 1 禁止复制的注册表。
         */
        Registry(const Registry&) = delete;

        /**
         * @brief 禁止复制赋值租约注册表。
         * @param 1 禁止赋值的注册表。
         * @return 此操作已删除，不会返回。
         */
        auto operator=(const Registry&)
            -> Registry& = delete;

        /**
         * @brief 尝试取得并持有指定端口的跨进程租约。
         * @param Port 待保留的端口号。
         * @return 取得租约时返回 true，租约已存在时返回 false。
         * @note 系统调用失败时抛出 std::system_error。
         */
        [[nodiscard]] auto TryAcquire(const std::uint16_t Port)
            -> bool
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
        /** @brief 保护租约容器的互斥量。 */
        std::mutex Mutex_;
#if defined(_WIN32)
        /** @brief 已取得的命名互斥量句柄。 */
        std::vector<HANDLE> Handles_;
#else
        /** @brief 已取得文件锁的描述符。 */
        std::vector<int> Descriptors_;
#endif
    };

    /**
     * @brief 取得本进程的端口租约注册表。
     * @return 指向静态注册表的引用。
     */
    [[nodiscard]] inline auto Instance()
        -> Registry&
    {
        static Registry RegistryValue;
        return RegistryValue;
    }

    /**
     * @brief 由系统分配的 TCP 端口计算候选范围内的起始端口。
     * @return 测试端口范围内的候选值；此时尚未取得租约。
     */
    [[nodiscard]] inline auto FirstCandidatePort()
        -> std::uint16_t
    {
        Net::io_context Io;
        Tcp::acceptor Acceptor(Io, Tcp::endpoint(Tcp::v4(), 0));
        constexpr auto PortSpan = static_cast<std::uint32_t>(LastTestPort - FirstTestPort) + 1;
        return static_cast<std::uint16_t>(FirstTestPort + Acceptor.local_endpoint().port() % PortSpan);
    }

    /**
     * @brief 探测 TCP 端口并取得测试租约。
     * @return 已取得租约的端口号；调用方仍须绑定该端口。
     * @note 找不到可用候选时抛出 std::runtime_error。
     */
    [[nodiscard]] inline auto ReserveTcpPort()
        -> std::uint16_t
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

    /**
     * @brief 探测 UDP 端口并取得测试租约。
     * @return 已取得租约的端口号；调用方仍须绑定该端口。
     * @note 找不到可用候选时抛出 std::runtime_error。
     */
    [[nodiscard]] inline auto ReserveUdpPort()
        -> std::uint16_t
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
