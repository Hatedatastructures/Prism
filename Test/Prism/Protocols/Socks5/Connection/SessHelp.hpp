#pragma once

/**
 * @file SessHelp.hpp
 * @brief SOCKS5 连接测试共用的协程和传输工具。
 */

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <span>
#include <string>
#include <system_error>
#include <utility>

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Socks5/Socks5.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>

namespace Prism::Socks5ConnTestSupport
{
    /** @brief Boost.Asio 网络命名空间别名。 */
    namespace Net = boost::asio;

    /** @brief Prism SOCKS5 命名空间别名。 */
    namespace Socks5 = Prism::Socks5;

    /** @brief 测试使用内存流的类型别名。 */
    using MemStream = Prism::MemStream;

    /** @brief 协程完成通知使用的单槽通道。 */
    using CompletionChannel = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 持有已提交协程的完成信号和异常。 */
    struct EagerTask final
    {
        /** @brief 协程结束时发送完成通知的共享通道。 */
        std::shared_ptr<CompletionChannel> Done;

        /** @brief 保存协程完成异常及其首因的共享存储。 */
        std::shared_ptr<std::exception_ptr> Failure;
    };

    /** @brief 持有测试使用的一对内存流。 */
    struct StreamPairRequest final
    {
        /** @brief 客户端一侧的内存流。 */
        MemStream Client;

        /** @brief 服务端一侧的内存流。 */
        MemStream Server;
    };

    /**
     * @brief 提交协程并记录其完成结果。
     * @param Executor 执行协程和完成通知的执行器。
     * @param Operation 按值移交的测试协程。
     * @return 持有完成通道和异常存储的监督对象。
     */
    inline auto SpawnEager(Net::any_io_executor Executor, Net::awaitable<void> Operation)
        -> EagerTask
    {
        EagerTask State{std::make_shared<CompletionChannel>(Executor, 1),
                        std::make_shared<std::exception_ptr>()};
        Net::co_spawn(Executor, std::move(Operation),
                      [State](std::exception_ptr ErrorValue)
                      {
                          *State.Failure = ErrorValue;
                          (void)State.Done->try_send(boost::system::error_code{});
                      });
        return State;
    }

    /**
     * @brief 等待已提交协程结束并重新抛出异常。
     * @param State 持有完成通道和异常存储的监督对象。
     * @return 等待完成通知并重新抛出首个异常。
     */
    inline auto WaitEager(EagerTask State)
        -> Net::awaitable<void>
    {
        (void)co_await State.Done->async_receive(Net::use_awaitable);
        if (*State.Failure)
        {
            std::rethrow_exception(*State.Failure);
        }
    }

    /**
     * @brief 半关闭客户端，等待服务端任务后关闭并排空双方。
     * @param Client 客户端内存流的共享所有者。
     * @param Server 服务端内存流的共享所有者。
     * @param ServerTask 服务端协程的完成监督对象。
     * @return 等待清理结束；半关闭、关闭和排空均成功时返回 true。
     */
    inline auto CloseAndWait(std::shared_ptr<MemStream> Client, std::shared_ptr<MemStream> Server,
                             EagerTask ServerTask)
        -> Net::awaitable<bool>
    {
        const bool HalfCloseRequired = Client->IsOpen();
        bool HalfCloseSatisfied = !HalfCloseRequired;
        if (HalfCloseRequired)
        {
            const auto Shutdown = co_await Client->WriteShutdown();
            HalfCloseSatisfied = Shutdown.has_value();
            if (!Shutdown)
            {
                const auto ClientClose = Client->Close();
                (void)ClientClose;
            }
        }
        co_await WaitEager(std::move(ServerTask));
        const auto ClientClose = Client->Close();
        const auto ServerClose = Server->Close();
        const auto ClientDrain = co_await Client->Activity()->Drain();
        const auto ServerDrain = co_await Server->Activity()->Drain();
        co_return HalfCloseSatisfied&& ClientClose.has_value() && ServerClose.has_value() &&
            ClientDrain.has_value() && ServerDrain.has_value();
    }

    /**
     * @brief 执行一次部分读取并交付原生错误码。
     * @param Stream 要读取的借用传输。
     * @param Buffer 接收数据的调用方缓冲。
     * @param[out] ErrorCode 本次读取失败的原生错误码。
     * @return 等待读取结束并交付本次实际读取的字节数。
     */
    inline auto ReadInto(Prism::IoCarrier& Stream, std::span<std::byte> Buffer, std::error_code& ErrorCode)
        -> Net::awaitable<std::size_t>
    {
        const auto Read = co_await Stream.ReadSome(Buffer);
        ErrorCode = Prism::Fault::ToNative(Read.Failure);
        co_return Read.Bytes;
    }

    /**
     * @brief 执行一次部分写入并交付原生错误码。
     * @param Stream 要写入的借用传输。
     * @param Buffer 调用方提供的只读数据。
     * @param[out] ErrorCode 本次写入失败的原生错误码。
     * @return 等待写入结束并交付本次实际写入的字节数。
     */
    inline auto WriteInto(Prism::IoCarrier& Stream, std::span<const std::byte> Buffer,
                          std::error_code& ErrorCode)
        -> Net::awaitable<std::size_t>
    {
        const auto Write = co_await Stream.WriteSome(Buffer);
        ErrorCode = Prism::Fault::ToNative(Write.Failure);
        co_return Write.Bytes;
    }

    /**
     * @brief 读取指定缓冲并交付原生错误码。
     * @param Stream 要读取的借用传输。
     * @param Buffer 接收数据的调用方缓冲。
     * @param[out] ErrorCode 本次精确读取失败的原生错误码。
     * @return 等待读取结束并交付本次实际读取的字节数。
     */
    inline auto ReadExactInto(Prism::IoCarrier& Stream, std::span<std::byte> Buffer,
                              std::error_code& ErrorCode)
        -> Net::awaitable<std::size_t>
    {
        const auto Read = co_await Stream.ReadExact(Buffer);
        ErrorCode = Prism::Fault::ToNative(Read.Failure);
        co_return Read.Bytes;
    }

    /**
     * @brief 运行顶层协程并把异常交回 GoogleTest 调用方。
     * @tparam Awaitable 由 Asio 接受的协程类型。
     * @param IoContext 驱动协程的事件循环。
     * @param Coroutine 按值移交的顶层协程。
     */
    template <typename Awaitable>
    inline auto RunCoroutine(Net::io_context& IoContext, Awaitable Coroutine)
        -> void
    {
        std::exception_ptr Exception;
        Net::co_spawn(IoContext, std::move(Coroutine),
                      [&](std::exception_ptr ErrorValue)
                      {
                          Exception = ErrorValue;
                          IoContext.stop();
                      });
        IoContext.run();
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
    }

    /**
     * @brief 构造 SOCKS5 目标地址。
     * @param Type 目标地址类型。
     * @param Host 按值移交的主机文本。
     * @param Port 目标端口。
     * @return 包含指定类型、主机和端口的目标地址。
     */
    inline auto MakeAddress(Socks5::AddressType Type, std::string Host, std::uint16_t Port)
        -> Socks5::Address
    {
        Socks5::Address Address{};
        Address.Type = Type;
        Address.Host = std::move(Host);
        Address.Port = Port;
        return Address;
    }
}
