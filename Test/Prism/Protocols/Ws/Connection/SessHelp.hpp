/**
 * @file SessHelp.hpp
 * @brief WebSocket 会话测试共用的请求状态和协程驱动器。
 * @details 供多个会话测试源文件共享。
 */
#pragma once
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <exception>
#include <memory>
#include <string>
#include <utility>
#include <TestSupport/Fixtures/MemStream.hpp>
#include <Prism/Protocols/Ws/WsStream.hpp>

namespace Prism::Tests::WsConnSessionSupport
{
    namespace Net = boost::asio;
    using Prism::Error;
    using Prism::MemStream;
    /** @brief 通知协程完成的通道。 */
    using CompletionChannel = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 已启动任务的完成通知和异常结果。 */
    struct EagerTask final
    {
        /** @brief 任务完成时发送通知的通道。 */
        std::shared_ptr<CompletionChannel> Done;
        /** @brief 接收任务完成异常的共享存储。 */
        std::shared_ptr<std::exception_ptr> Failure;
    };

    /** @brief 一对内存流传输。 */
    struct StreamPairRequest final
    {
        /** @brief 客户端侧传输。 */
        MemStream Client;
        /** @brief 服务端侧传输。 */
        MemStream Server;
    };

    /** @brief 关闭传输并等待服务端任务所需的状态。 */
    struct PairCompletion final
    {
        /** @brief 客户端传输共享句柄。 */
        std::shared_ptr<MemStream> Client;
        /** @brief 服务端传输共享句柄。 */
        std::shared_ptr<MemStream> Server;
        /** @brief 已启动的服务端任务。 */
        EagerTask ServerTask;
    };

    /** @brief 双向回显测试输入。 */
    struct EchoRequest final
    {
        /** @brief 测试传输对。 */
        StreamPairRequest Pair;
        /** @brief 待回显的载荷。 */
        std::string Payload;
    };

    /** @brief 掩码帧测试输入。 */
    struct MaskedFrameRequest final
    {
        /** @brief 测试传输对。 */
        StreamPairRequest Pair;
        /** @brief 帧载荷。 */
        std::string Payload;
        /** @brief 接收测试结果的共享标志。 */
        std::shared_ptr<bool> Result;
    };

    /** @brief 错误请求测试输入。 */
    struct ErrorWireRequest final
    {
        /** @brief 测试传输对。 */
        StreamPairRequest Pair;
        /** @brief 待发送的请求字节。 */
        std::string Request;
        /** @brief 预期的错误码。 */
        Prism::Fault::Code Expected;
    };

    /** @brief 服务端响应拒绝测试输入。 */
    struct ResponseRejectRequest final
    {
        /** @brief 测试传输对。 */
        StreamPairRequest Pair;
        /** @brief 待发送的响应字节。 */
        std::string Response;
        /** @brief 预期的错误码。 */
        Prism::Fault::Code Expected;
    };

    /** @brief 握手请求头测试输入。 */
    struct HeaderRequest final
    {
        /** @brief 测试传输对。 */
        StreamPairRequest Pair;
        /** @brief 待发送的请求字节。 */
        std::string Request;
        /** @brief 接收测试结果的共享标志。 */
        std::shared_ptr<bool> Result;
    };

    /** @brief 测试握手使用的 Sec-WebSocket-Key。 */
    inline constexpr const char* TestKey = "dGhlIHNhbXBsZSBub25jZQ==";

    /**
     * @brief 启动协程并保存完成异常。
     * @param Executor 运行协程的执行器。
     * @param Operation 待启动的协程。
     * @return 包含完成通知和异常存储的状态。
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
     * @brief 等待任务完成并重抛任务异常。
     * @param State 任务完成通知和异常存储。
     * @return 等待任务完成；任务异常由协程重新抛出。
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
     * @brief 关闭双方传输并等待服务端任务。
     * @param Request 按值持有的传输和服务端任务状态。
     * @return 等待服务端任务完成；任务异常由协程重新抛出。
     */
    inline auto CloseAndWait(PairCompletion Request)
        -> Net::awaitable<void>
    {
        Request.Client->Close();
        Request.Server->Close();
        co_await WaitEager(std::move(Request.ServerTask));
    }

    /**
     * @brief 等待服务端任务后关闭双方传输。
     * @param Request 按值持有的传输和服务端任务状态。
     * @return 等待任务完成并请求关闭；任务异常在关闭后重新抛出。
     */
    inline auto WaitThenClose(PairCompletion Request)
        -> Net::awaitable<void>
    {
        std::exception_ptr Failure;
        try
        {
            co_await WaitEager(std::move(Request.ServerTask));
        }
        catch (...)
        {
            Failure = std::current_exception();
        }
        Request.Client->Close();
        Request.Server->Close();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    /**
     * @brief 运行顶层协程并把异常交回测试线程。
     * @tparam Awaitable 待运行的协程类型。
     * @param IoContext 驱动协程的事件循环。
     * @param Coroutine 待运行的协程。
     */
    template <typename Awaitable>
    inline auto RunCoro(Net::io_context& IoContext, Awaitable Coroutine)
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
} // namespace Prism::Tests::WsConnSessionSupport
