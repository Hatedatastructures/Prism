/** @file SessKit.hpp @brief 多个 Mux session 用例共用的真实异步 owner。 */
#pragma once

#include <Prism/Protocols/Transport/Mux/Smux/Smux.hpp>
#include <Prism/Protocols/Transport/Mux/StreamTransfer.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <exception>
#include <memory>
#include <span>
#include <string>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <utility>

namespace Prism::Testing::MuxSession
{
    /** @brief Mux 会话测试使用的 Asio 命名空间别名。 */
    namespace Net = boost::asio;

    /**
     * @brief 断言 I/O 结果成功并交付预期字节数。
     * @param Result 待检查的 I/O 结果。
     * @param ExpectedBytes 预期成功完成的字节数。
     */
    inline auto ExpectIoSuccess(const Prism::IoResult& Result, const std::size_t ExpectedBytes)
        -> void
    {
        EXPECT_EQ(Result.Bytes, ExpectedBytes);
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::Success);
        EXPECT_FALSE(Result.Failure.Native);
    }

    /**
     * @brief 执行测试协程后运行收尾协程。
     * @tparam Awaitable 测试协程类型。
     * @tparam Finalizer 返回收尾协程的可调用类型。
     * @param Operation 按值移交的测试协程。
     * @param Finalize 测试结束或抛异常后执行的收尾操作。
     * @return 等待测试与收尾尝试结束；异常优先传播测试协程的异常。
     */
    template <typename Awaitable, typename Finalizer>
    auto RunAndFinalize(Awaitable Operation, Finalizer Finalize)
        -> Net::awaitable<void>
    {
        std::exception_ptr Failure;
        try
        {
            co_await std::move(Operation);
        }
        catch (...)
        {
            Failure = std::current_exception();
        }
        try
        {
            co_await Finalize();
        }
        catch (...)
        {
            if (!Failure)
                Failure = std::current_exception();
            else
                ADD_FAILURE() << "cleanup also threw after the primary coroutine failure";
        }
        if (Failure)
            std::rethrow_exception(Failure);
    }

    /**
     * @brief 驱动测试协程及其收尾，并传播保存的异常。
     * @tparam Awaitable 测试协程类型。
     * @tparam Finalizer 返回收尾协程的可调用类型。
     * @param Ioc 驱动协程的事件循环。
     * @param Operation 按值移交的测试协程。
     * @param Finalize 测试结束或抛异常后执行的收尾操作。
     */
    template <typename Awaitable, typename Finalizer>
    auto RunJoinedCoro(Net::io_context& Ioc, Awaitable Operation, Finalizer Finalize)
        -> void
    {
        std::exception_ptr Exception;
        bool Completed = false;
        Net::co_spawn(Ioc, RunAndFinalize(std::move(Operation), std::move(Finalize)),
            [&Exception, &Completed](std::exception_ptr ErrorValue)
            {
                Exception = ErrorValue;
                Completed = true;
            });
        Ioc.run();
        EXPECT_TRUE(Completed) << "joined coroutine did not finish cleanup";
        if (Exception)
            std::rethrow_exception(Exception);
    }

    /**
     * @brief 尝试关闭会话并排空任务登记器。
     * @tparam SessionType 会话类型。
     * @param Owner 按值持有的会话；为空时不操作。
     * @param[in,out] Failure 接收首个异常，须保持有效至协程结束。
     * @return 等待关闭和任务排空尝试结束。
     * @note 分别断言关闭和任务排空结果。
     */
    template <typename SessionType>
    auto CloseSessionOwner(std::shared_ptr<SessionType> Owner, std::exception_ptr& Failure)
        -> Net::awaitable<void>;

    /**
     * @brief 请求关闭流并等待其终止任务和活动排空。
     * @tparam SessionType 会话 owner 类型。
     * @param Stream 共享持有的流，须为 StreamTx。
     * @param Session 可选的会话 owner；流收口失败时尝试关闭它。
     * @return 等待收口尝试结束后返回关闭或排空结果；异常继续传播。
     */
    template <typename SessionType>
    auto CloseAndDrainStream(Prism::SharedIoTransport Stream, std::shared_ptr<SessionType> Session)
        -> Net::awaitable<Prism::IoTransport::ControlResult>
    {
        using ControlResult = Prism::IoTransport::ControlResult;
        ControlResult Closed;
        std::exception_ptr Exception;
        bool ForceSessionClose = false;
        bool SessionClosed = false;
        if (!Stream)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        try
        {
            Closed = Stream->Close();
            ForceSessionClose = !Closed;
        }
        catch (...)
        {
            Exception = std::current_exception();
            ForceSessionClose = true;
        }
        const auto Owner = std::dynamic_pointer_cast<Prism::Mux::StreamTx>(Stream);
        if (!Owner && Closed)
        {
            Closed = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            ForceSessionClose = true;
        }
        if (ForceSessionClose && Session)
        {
            co_await CloseSessionOwner(Session, Exception);
            SessionClosed = true;
        }
        if (Owner)
        {
            try
            {
                const auto Terminations = co_await Owner->DrainTerminations();
                if (!Terminations)
                {
                    if (Closed)
                        Closed = std::unexpected(Terminations.error());
                    ForceSessionClose = true;
                }
            }
            catch (...)
            {
                if (!Exception)
                    Exception = std::current_exception();
                else
                    ADD_FAILURE() << "termination drain also threw during stream cleanup";
                ForceSessionClose = true;
            }
        }
        if (ForceSessionClose && !SessionClosed && Session)
        {
            co_await CloseSessionOwner(Session, Exception);
            SessionClosed = true;
        }

        const auto Activity = Stream->Activity();
        if (!Activity)
        {
            if (Closed)
                Closed = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        else
        {
            Activity->Seal();
            try
            {
                const auto Drained = co_await Activity->Drain();
                if (!Drained)
                {
                    if (Closed)
                        Closed = std::unexpected(Drained.error());
                    ForceSessionClose = true;
                }
            }
            catch (...)
            {
                if (!Exception)
                    Exception = std::current_exception();
                else
                    ADD_FAILURE() << "stream activity drain also threw during cleanup";
                ForceSessionClose = true;
            }
            if ((!Activity->IsRetired() || ForceSessionClose) && !SessionClosed && Session)
            {
                co_await CloseSessionOwner(Session, Exception);
                SessionClosed = true;
            }
            if (!Activity->IsRetired())
            {
                try
                {
                    const auto Retry = co_await Activity->Drain();
                    if (!Retry && Closed)
                        Closed = std::unexpected(Retry.error());
                }
                catch (...)
                {
                    if (!Exception)
                        Exception = std::current_exception();
                    else
                        ADD_FAILURE() << "stream activity retry also threw during cleanup";
                }
            }
            if (!Activity->IsRetired() && Closed)
            {
                Closed = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
        }
        if (Exception)
            std::rethrow_exception(Exception);
        co_return Closed;
    }

    /**
     * @brief 关闭会话所有者并排空其登记任务。
     * @tparam SessionType 支持 Close() 和 Tasks() 的会话类型。
     * @param Owner 按值共享的会话所有者；相同时提前结束。
     * @param[in,out] Failure 保存首个清理异常；须保持有效至协程结束。
     * @return 等待会话关闭和任务排空尝试结束。
     */
    template <typename SessionType>
    auto CloseSessionOwner(std::shared_ptr<SessionType> Owner, std::exception_ptr& Failure)
        -> Net::awaitable<void>
    {
        if (!Owner)
            co_return;
        try
        {
            const auto Closed = co_await Owner->Close();
            if (!Closed)
                ADD_FAILURE() << "session close failed: code=" << static_cast<unsigned>(Closed.error().Code)
                              << ", native=" << Closed.error().Native.value();
        }
        catch (...)
        {
            if (!Failure)
                Failure = std::current_exception();
            else
                ADD_FAILURE() << "another session close threw during joined cleanup";
        }
        const auto Tasks = Owner->Tasks();
        if (!Tasks)
            co_return;
        try
        {
            const auto Drained = co_await Tasks->Drain();
            EXPECT_TRUE(Drained);
        }
        catch (...)
        {
            if (!Failure)
                Failure = std::current_exception();
            else
                ADD_FAILURE() << "task drain also threw during joined cleanup";
        }
    }

    /**
     * @brief 取消、关闭并排空底层载体的活动。
     * @param Owner 借用的载体句柄，须保持有效至协程结束。
     * @param[in,out] Failure 首个异常；须保持有效至协程结束。
     * @return 等待取消、关闭和活动排空尝试结束。
     */
    inline auto DrainRawOwner(const Prism::SharedIoTransport& Owner, std::exception_ptr& Failure)
        -> Net::awaitable<void>
    {
        if (!Owner)
            co_return;
        try
        {
            const auto Canceled = Owner->Cancel();
            EXPECT_TRUE(Canceled);
            const auto Closed = Owner->Close();
            EXPECT_TRUE(Closed);
            const auto Activity = Owner->Activity();
            EXPECT_TRUE(Activity);
            if (Activity)
            {
                Activity->Seal();
                const auto Drained = co_await Activity->Drain();
                EXPECT_TRUE(Drained);
                EXPECT_TRUE(Activity->IsRetired());
            }
        }
        catch (...)
        {
            if (!Failure)
                Failure = std::current_exception();
            else
                ADD_FAILURE() << "raw transport drain also threw during joined cleanup";
        }
    }

    /**
     * @brief 关闭会话后取消、关闭并排空对端载体。
     * @tparam SessionType 会话 owner 类型。
     * @param Session 按值持有的会话 owner。
     * @param Peer 按值持有的对端载体。
     * @return 等待会话关闭、对端载体取消与排空结束。
     */
    template <typename SessionType>
    auto CloseSessionAndPeer(std::shared_ptr<SessionType> Session, Prism::SharedIoTransport Peer)
        -> Net::awaitable<void>
    {
        std::exception_ptr Failure;
        co_await CloseSessionOwner(Session, Failure);
        co_await DrainRawOwner(Peer, Failure);
        if (Failure)
            std::rethrow_exception(Failure);
    }

    /**
     * @brief 保存会话往返测试的客户端、服务端和负载大小。
     * @tparam ClientType 测试客户端类型。
     * @tparam ServerType 测试服务端类型。
     * @details 引用字段须保持有效。
     */
    template <typename ClientType, typename ServerType>
    struct SessionRequest final
    {
        /** @brief 驱动客户端和服务端事件循环。 */
        Net::io_context& Ioc;

        /** @brief 已连接的测试客户端。 */
        ClientType& Client;

        /** @brief 已接受连接的测试服务端。 */
        ServerType& Server;

        /** @brief 客户端计划写入并等待回显的字节数。 */
        std::size_t PayloadSize;

        /** @brief 服务端已累计收到的字节数。 */
        std::size_t Received{0};

        /** @brief 客户端连接的底层内存流 owner。 */
        Prism::SharedIoTransport ClientRaw{};

        /** @brief 服务端连接的底层内存流 owner。 */
        Prism::SharedIoTransport ServerRaw{};
    };

    /**
     * @brief 顺次关闭客户端和服务端并排空两侧底层流。
     * @tparam ClientType 测试客户端类型。
     * @tparam ServerType 测试服务端类型。
     * @param Request 借用的测试请求，须保持有效至协程结束。
     * @return 等待两端会话关闭及底层流活动排空结束。
     */
    template <typename ClientType, typename ServerType>
    auto CloseSessionPair(SessionRequest<ClientType, ServerType>& Request)
        -> Net::awaitable<void>
    {
        std::exception_ptr Failure;
        co_await CloseSessionOwner(Request.Client.Session(), Failure);
        co_await CloseSessionOwner(Request.Server.Session(), Failure);
        co_await DrainRawOwner(Request.ClientRaw, Failure);
        co_await DrainRawOwner(Request.ServerRaw, Failure);
        if (Failure)
            std::rethrow_exception(Failure);
    }

    /**
     * @brief 接受一条流并把收到的数据原样回显。
     * @tparam ClientType 测试客户端类型。
     * @tparam ServerType 测试服务端类型。
     * @param[in,out] Request 借用的测试请求；须保持有效至协程结束。
     * @return 等待流接受、回显和关闭排空结束。
     */
    template <typename ClientType, typename ServerType>
    auto RunEchoServer(SessionRequest<ClientType, ServerType>& Request)
        -> Net::awaitable<void>
    {
        auto Stream = co_await Request.Server.AcceptStream();
        if (!Stream)
        {
            EXPECT_TRUE(false) << "Accept Failed";
            co_await Request.Server.Session()->Close();
            co_return;
        }
        std::array<std::byte, 64 * 1024> Buffer{};
        while (true)
        {
            const auto Read = co_await Stream->ReadSome(std::span<std::byte>(Buffer));
            if (Read.Failure.Failed())
                EXPECT_EQ(Read.Failure.Code, Prism::Fault::Code::Eof);
            if (Read.Failure.Failed() || Read.Bytes == 0)
            {
                break;
            }
            Request.Received += Read.Bytes;
            const auto Write =
                co_await Stream->WriteExact(std::span<const std::byte>(Buffer.data(), Read.Bytes));
            ExpectIoSuccess(Write, Read.Bytes);
            if (Write.Failure.Failed() || Write.Bytes != Read.Bytes)
            {
                co_await Request.Server.Session()->Close();
                break;
            }
        }
        const auto CloseResult = co_await CloseAndDrainStream(std::move(Stream), Request.Server.Session());
        EXPECT_TRUE(CloseResult);
    }

    /**
     * @brief 打开一条流、写入请求载荷并核对等服务字节的回显。
     * @tparam ClientType 测试客户端类型。
     * @tparam ServerType 测试服务端类型。
     * @param Request 借用的测试请求，须保持有效至协程结束。
     * @return 等待流打开、写入、读取和关闭排空结束。
     */
    template <typename ClientType, typename ServerType>
    auto RunEchoClient(SessionRequest<ClientType, ServerType>& Request)
        -> Net::awaitable<void>
    {
        auto Stream = co_await Request.Client.OpenStream();
        if (!Stream)
        {
            EXPECT_TRUE(false) << "Open Failed";
            co_await Request.Client.Session()->Close();
            co_return;
        }
        const std::string Payload(Request.PayloadSize, 'M');
        const auto Write = co_await Stream->WriteExact(std::as_bytes(std::span(Payload)));
        ExpectIoSuccess(Write, Payload.size());
        if (Write.Failure.Failed() || Write.Bytes != Payload.size())
        {
            co_await Request.Client.Session()->Close();
            co_return;
        }
        std::string Echoed;
        std::array<std::byte, 64 * 1024> Buffer{};
        while (Echoed.size() < Payload.size())
        {
            const auto Read = co_await Stream->ReadSome(std::span<std::byte>(Buffer));
            if (Read.Failure.Failed() || Read.Bytes == 0)
            {
                break;
            }
            Echoed.append(reinterpret_cast<const char*>(Buffer.data()), Read.Bytes);
        }
        EXPECT_EQ(Echoed, Payload);
        const auto CloseResult = co_await CloseAndDrainStream(std::move(Stream), Request.Client.Session());
        EXPECT_TRUE(CloseResult);
    }

    /**
     * @brief 并行运行客户端与服务端回显并核对接收字节数。
     * @tparam ClientType 测试客户端类型。
     * @tparam ServerType 测试服务端类型。
     * @param[in,out] Request 借用的测试请求；须保持有效至协程结束。
     * @return 等待两端回显协程共同结束。
     */
    template <typename ClientType, typename ServerType>
    auto RunSessionBody(SessionRequest<ClientType, ServerType>& Request)
        -> Net::awaitable<void>
    {
        using Net::experimental::awaitable_operators::operator&&;
        co_await (RunEchoServer(Request) && RunEchoClient(Request));
        EXPECT_EQ(Request.Received, Request.PayloadSize);
    }

    /**
     * @brief 持有测试会话及其成对内存流。
     * @tparam Codec 会话使用的帧编解码器类型。
     */
    template <typename Codec>
    struct SessionFixture final
    {
        /** @brief 由测试持有并最终关闭的多路复用会话。 */
        std::shared_ptr<Prism::Mux::Session<Codec>> Session;

        /** @brief 会话连接、由测试负责排空的本地内存流。 */
        std::shared_ptr<Prism::MemStream> Raw;

        /** @brief 与 Raw 配对、由测试负责排空的对端内存流。 */
        std::shared_ptr<Prism::MemStream> Peer;
    };

    /**
     * @brief 等待已关闭会话的本地内存流活动退休。
     * @tparam Codec 会话使用的帧编解码器类型。
     * @param Fixture 借用的测试夹具，须保持有效至协程结束。
     * @return 等待活动封止、排空和退休断言结束。
     */
    template <typename Codec>
    auto DrainClosedSessionActivity(SessionFixture<Codec>& Fixture)
        -> Net::awaitable<void>
    {
        const auto Activity = Fixture.Raw->Activity();
        Activity->Seal();
        const auto Drained = co_await Activity->Drain();
        EXPECT_TRUE(Drained);
        EXPECT_TRUE(Activity->IsRetired());
    }

    /**
     * @brief 关闭会话并排空本地与对端内存流。
     * @tparam Codec 会话使用的帧编解码器类型。
     * @param Fixture 借用的测试夹具，须保持有效至协程结束。
     * @return 等待会话关闭和两条流活动排空结束。
     */
    template <typename Codec>
    auto DrainSessionFixture(SessionFixture<Codec>& Fixture)
        -> Net::awaitable<void>
    {
        std::exception_ptr Failure;
        co_await CloseSessionOwner(Fixture.Session, Failure);
        co_await DrainRawOwner(Fixture.Raw, Failure);
        co_await DrainRawOwner(Fixture.Peer, Failure);
        if (Failure)
            std::rethrow_exception(Failure);
    }

    /**
     * @brief 接收指定数量的流并核对每条流载荷。
     * @param Server 借用的 Smux 服务端，须保持有效至协程结束。
     * @param StreamCount 要接受并读取的流数量。
     * @param PayloadSize 每条流须收到的字节数。
     * @return 等待全部流读取、关闭和排空尝试结束。
     */
    auto RunSmuxReceiver(Prism::Mux::Smux::Server<>& Server, const std::size_t StreamCount,
        const std::size_t PayloadSize)
        -> Net::awaitable<void>
    {
        std::array<std::byte, 4096> Buffer{};
        for (std::size_t Index = 0; Index < StreamCount; ++Index)
        {
            auto Stream = co_await Server.AcceptStream();
            if (!Stream)
            {
                continue;
            }
            std::size_t Received = 0;
            while (Received < PayloadSize)
            {
                const auto Read = co_await Stream->ReadSome(std::span<std::byte>(Buffer));
                if (Read.Failure.Failed() || Read.Bytes == 0)
                {
                    break;
                }
                Received += Read.Bytes;
            }
            EXPECT_EQ(Received, PayloadSize);
            const auto CloseResult = co_await CloseAndDrainStream(std::move(Stream), Server.Session());
            EXPECT_TRUE(CloseResult);
        }
    }

    /**
     * @brief 通过八条并发流各发送固定大小载荷。
     * @param Request 借用的测试请求，须保持有效至协程结束。
     * @return 等待八条流写入、关闭和排空尝试结束。
     */
    auto RunSmuxSender(SessionRequest<Prism::Mux::Smux::Client<>, Prism::Mux::Smux::Server<>>& Request)
        -> Net::awaitable<void>
    {
        constexpr std::size_t StreamCount = 8;
        constexpr std::size_t PayloadSize = 64 * 1024;
        const std::string Payload(PayloadSize, 'C');
        for (std::size_t Index = 0; Index < StreamCount; ++Index)
        {
            auto Stream = co_await Request.Client.OpenStream();
            if (!Stream)
            {
                continue;
            }
            const auto Write = co_await Stream->WriteExact(std::as_bytes(std::span(Payload)));
            ExpectIoSuccess(Write, Payload.size());
            const auto CloseResult =
                co_await CloseAndDrainStream(std::move(Stream), Request.Client.Session());
            EXPECT_TRUE(CloseResult);
        }
    }

    /**
     * @brief 并行运行八路 Smux 发送和服务端接收。
     * @param Request 借用的测试请求，须保持有效至协程结束。
     * @return 等待发送与接收协程共同结束。
     */
    auto RunSmuxMultiStream(SessionRequest<Prism::Mux::Smux::Client<>, Prism::Mux::Smux::Server<>>& Request)
        -> Net::awaitable<void>
    {
        constexpr std::size_t StreamCount = 8;
        constexpr std::size_t PayloadSize = 64 * 1024;
        using Net::experimental::awaitable_operators::operator&&;
        co_await (RunSmuxReceiver(Request.Server, StreamCount, PayloadSize) && RunSmuxSender(Request));
    }

    /**
     * @brief 接受一条 Smux 工厂流并排空其载荷。
     * @param Server 借用的 Smux 服务端，须保持有效至协程结束。
     * @return 等待流接受、读取和关闭排空尝试结束。
     */
    auto RunFactoryReceiver(Prism::Mux::Smux::Server<>& Server)
        -> Net::awaitable<void>
    {
        auto Stream = co_await Server.AcceptStream();
        if (!Stream)
        {
            co_return;
        }
        std::array<std::byte, 4096> Buffer{};
        while (true)
        {
            const auto Read = co_await Stream->ReadSome(std::span<std::byte>(Buffer));
            if (Read.Failure.Failed())
                EXPECT_EQ(Read.Failure.Code, Prism::Fault::Code::Eof);
            if (Read.Failure.Failed() || Read.Bytes == 0)
            {
                break;
            }
        }
        const auto CloseResult = co_await CloseAndDrainStream(std::move(Stream), Server.Session());
        EXPECT_TRUE(CloseResult);
    }

    /**
     * @brief 通过 Smux 客户端发送工厂测试载荷。
     * @param Request 借用的测试请求，须保持有效至协程结束。
     * @return 等待流打开、写入和关闭排空尝试结束。
     */
    auto RunFactorySender(SessionRequest<Prism::Mux::Smux::Client<>, Prism::Mux::Smux::Server<>>& Request)
        -> Net::awaitable<void>
    {
        auto Stream = co_await Request.Client.OpenStream();
        if (!Stream)
        {
            co_await Request.Client.Session()->Close();
            co_return;
        }
        const std::string Payload = "factory smux";
        const auto Write = co_await Stream->WriteExact(std::as_bytes(std::span(Payload)));
        ExpectIoSuccess(Write, Payload.size());
        const auto CloseResult = co_await CloseAndDrainStream(std::move(Stream), Request.Client.Session());
        EXPECT_TRUE(CloseResult);
    }

    /**
     * @brief 并行运行单流 Smux 工厂发送和接收。
     * @param Request 借用的测试请求，须保持有效至协程结束。
     * @return 等待发送与接收协程共同结束。
     */
    auto RunFactorySmux(SessionRequest<Prism::Mux::Smux::Client<>, Prism::Mux::Smux::Server<>>& Request)
        -> Net::awaitable<void>
    {
        using Net::experimental::awaitable_operators::operator&&;
        co_await (RunFactoryReceiver(Request.Server) && RunFactorySender(Request));
    }
} // namespace Prism::Testing::MuxSession
