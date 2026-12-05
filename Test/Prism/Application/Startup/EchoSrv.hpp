/**
 * @file EchoSrv.hpp
 * @brief 应用启动测试使用的环回 TCP 回声服务。
 */
#pragma once

#include <boost/asio/awaitable.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address_v4.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/write.hpp>
#include <boost/system/error_code.hpp>

#include <array>
#include <cstdint>
#include <thread>
#include <utility>

namespace
{
    /** @brief 回声服务使用的 Asio 命名空间别名。 */
    namespace EchoNet = boost::asio;
    /** @brief 回声服务使用的 TCP 协议类型。 */
    using EchoTcp = EchoNet::ip::tcp;

    /** @brief 运行环回 TCP 回声服务，析构时停止事件循环并等待线程。 */
    class EchoSrv final
    {
    public:
        /** @brief 绑定系统分配的环回端口并启动接受线程。 */
        EchoSrv() : Acceptor_(Io_, EchoTcp::endpoint(EchoNet::ip::address_v4::loopback(), 0))
        {
            EchoNet::co_spawn(Io_, AcceptLoop(), EchoNet::detached);
            Thread_ = std::thread([this] { Io_.run(); });
        }

        /** @brief 关闭接受器、停止事件循环并等待线程退出。 */
        ~EchoSrv()
        {
            boost::system::error_code Error;
            Acceptor_.close(Error);
            Io_.stop();
            if (Thread_.joinable())
            {
                Thread_.join();
            }
        }

        /**
         * @brief 禁止复制回声服务。
         * @param 1 被禁止复制的服务。
         */
        EchoSrv(const EchoSrv&) = delete;

        /**
         * @brief 禁止复制赋值回声服务。
         * @param 1 被禁止赋值的服务。
         * @return 此操作已禁用。
         */
        auto operator=(const EchoSrv&)
            -> EchoSrv& = delete;

        /**
         * @brief 读取接受器的本地端口。
         * @return 系统绑定的环回 TCP 端口。
         */
        [[nodiscard]] auto Port() const
            -> std::uint16_t
        {
            return Acceptor_.local_endpoint().port();
        }

    private:
        /**
         * @brief 接受环回连接并启动回声协程。
         * @return 等待接受操作报错后结束循环。
         * @details 调用方须保持本对象有效至协程结束。
         */
        [[nodiscard]] auto AcceptLoop()
            -> EchoNet::awaitable<void>
        {
            while (true)
            {
                boost::system::error_code Error;
                auto Socket = co_await Acceptor_.async_accept(EchoNet::redirect_error(EchoNet::use_awaitable, Error));
                if (Error)
                {
                    co_return;
                }
                EchoNet::co_spawn(Io_, Echo(std::move(Socket)), EchoNet::detached);
            }
        }

        /**
         * @brief 将收到的字节写回连接。
         * @param Socket 按值接管的已连接套接字。
         * @return 等待读取或写入报错后结束回声协程。
         */
        [[nodiscard]] static auto Echo(EchoTcp::socket Socket)
            -> EchoNet::awaitable<void>
        {
            std::array<char, 4096> Buffer{};
            while (true)
            {
                boost::system::error_code ReadError;
                const auto Size = co_await Socket.async_read_some(
                    EchoNet::buffer(Buffer), EchoNet::redirect_error(EchoNet::use_awaitable, ReadError));
                if (ReadError)
                {
                    co_return;
                }
                boost::system::error_code WriteError;
                co_await EchoNet::async_write(Socket, EchoNet::buffer(Buffer.data(), Size),
                                              EchoNet::redirect_error(EchoNet::use_awaitable, WriteError));
                if (WriteError)
                {
                    co_return;
                }
            }
        }

        /** @brief 驱动接受和回声协程的事件循环。 */
        EchoNet::io_context Io_;
        /** @brief 监听系统分配环回端口的接受器。 */
        EchoTcp::acceptor Acceptor_;
        /** @brief 运行事件循环的线程。 */
        std::thread Thread_;
    };
} // namespace
