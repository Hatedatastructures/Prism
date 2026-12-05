/**
 * @file ReplyTest.cpp
 * @brief SOCKS5 延迟 CONNECT 应答的协议边界测试
 * @details 使用内存传输和真实 TCP 验证回复及关闭。
 */

#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Protocols/Socks5/Conn.hpp>
#include <Prism/Protocols/Socks5/Reply.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/co_composed.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <span>
#include <stdexcept>
#include <system_error>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Socks5 = Prism::Socks5;
    using Failure = Prism::Fault::Failure;
    using RunResult = std::expected<void, Failure>;
    using Prism::Error;
    using Prism::MakeMemoryPair;
    using Prism::MemStream;

    /** @brief 模拟可由取消或关闭唤醒的单笔挂起写入。 */
    class CancelableWriteTransport final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 创建可模拟部分写入的测试传输。
         * @param Executor 执行读写操作的执行器。
         * @param InitialProgress 首次写入可立即完成的字节上限。
         */
        explicit CancelableWriteTransport(Net::any_io_executor Executor,
                                          const std::size_t InitialProgress = 0)
            : Prism::IoCarrier(Executor), Executor_(std::move(Executor)), WriteStarted_(Executor_, 1),
              WriteTimer_(Executor_), InitialProgress_(InitialProgress)
        {
        }

        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Executor_;
        }

        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Initiate<ReadWork>(ReadInput{std::static_pointer_cast<CancelableWriteTransport>(
                                             Prism::IoCarrier::shared_from_this()),
                                         Buffer},
                               std::move(Handler));
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Initiate<WriteWork>(WriteInput{std::static_pointer_cast<CancelableWriteTransport>(
                                               Prism::IoCarrier::shared_from_this()),
                                           Buffer},
                                std::move(Handler));
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(Executor_, std::move(Handler), Prism::IoResult{0, {}});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            Closed_ = true;
            WriteTimer_.cancel();
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            CancelRequested_ = true;
            WriteTimer_.cancel();
            return {};
        }

        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return !Closed_;
        }

        [[nodiscard]] auto WaitForWriteStart()
            -> Net::awaitable<void>
        {
            (void)co_await WriteStarted_.async_receive(Net::use_awaitable);
        }

        [[nodiscard]] auto WritePending() const
            -> bool
        {
            return WritePending_;
        }

        [[nodiscard]] auto WriteCanceled() const
            -> bool
        {
            return WriteCanceled_;
        }

        [[nodiscard]] auto CancelRequested() const
            -> bool
        {
            return CancelRequested_;
        }

        [[nodiscard]] auto Written() const noexcept
            -> const std::vector<std::byte>&
        {
            return Written_;
        }

    private:
        /** @brief 持有读取载体并借用缓冲；缓冲须保持至操作完成。 */
        struct ReadInput final
        {
            std::shared_ptr<CancelableWriteTransport> Owner;
            std::span<std::byte> Buffer;
        };

        /** @brief 持有写入载体并借用缓冲；缓冲须保持不变至操作完成。 */
        struct WriteInput final
        {
            std::shared_ptr<CancelableWriteTransport> Owner;
            std::span<const std::byte> Buffer;
        };

        /** @brief 在载体执行器上驱动部分读取并交付结果。 */
        struct ReadWork final
        {
            template <class State>
            auto operator()(State Operation, ReadInput Input) const
                -> void
            {
                Prism::IoCarrier::ConfigureIo(Operation);
                const auto Result = co_await Net::co_spawn(
                    Input.Owner->Executor(), Input.Owner->ReadPartial(Input.Buffer), Net::deferred);
                co_return std::tuple{Result};
            }
        };

        /** @brief 在载体执行器上驱动部分写入并交付结果。 */
        struct WriteWork final
        {
            template <class State>
            auto operator()(State Operation, WriteInput Input) const
                -> void
            {
                Prism::IoCarrier::ConfigureIo(Operation);
                const auto Result = co_await Net::co_spawn(
                    Input.Owner->Executor(), Input.Owner->WritePartial(Input.Buffer), Net::deferred);
                co_return std::tuple{Result};
            }
        };

        template <class Work, class Input>
        auto Initiate(Input Value, Completion Handler)
            -> void
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(Work{}, Executor()), Handler, std::move(Value));
        }

        [[nodiscard]] auto ReadPartial(std::span<std::byte>)
            -> Net::awaitable<Prism::IoResult>
        {
            co_return Prism::IoResult{
                0, Prism::Fault::FromNative(std::make_error_code(std::errc::operation_canceled))};
        }

        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            if (InitialProgress_ != 0 && !InitialProgressSent_)
            {
                InitialProgressSent_ = true;
                const auto Progress = Buffer.first(std::min(InitialProgress_, Buffer.size()));
                Written_.insert(Written_.end(), Progress.begin(), Progress.end());
                co_return Prism::IoResult{Progress.size(), {}};
            }
            WritePending_ = true;
            (void)WriteStarted_.try_send(boost::system::error_code{});
            if (CancelRequested_ || Closed_)
            {
                WritePending_ = false;
                WriteCanceled_ = CancelRequested_;
                co_return Prism::IoResult{
                    0, Prism::Fault::FromNative(std::make_error_code(std::errc::operation_canceled))};
            }

            WriteTimer_.expires_after(std::chrono::seconds{5});
            boost::system::error_code WaitError;
            co_await WriteTimer_.async_wait(Net::redirect_error(Net::use_awaitable, WaitError));
            WritePending_ = false;
            if (CancelRequested_ || WaitError || Closed_)
            {
                WriteCanceled_ = CancelRequested_;
                co_return Prism::IoResult{
                    0, Prism::Fault::FromNative(std::make_error_code(std::errc::operation_canceled))};
            }
            co_return Prism::IoResult{Buffer.size(), {}};
        }

        Net::any_io_executor Executor_;
        Net::experimental::channel<void(boost::system::error_code)> WriteStarted_;
        Net::steady_timer WriteTimer_;
        std::vector<std::byte> Written_;
        std::size_t InitialProgress_{0};
        bool InitialProgressSent_{false};
        bool WritePending_{false};
        bool WriteCanceled_{false};
        bool CancelRequested_{false};
        bool Closed_{false};
    };

    constexpr auto ReplySize = std::size_t{10};
    constexpr auto ReadTimeout = std::chrono::milliseconds{100};

    /**
     * @brief 驱动测试协程，并重新抛出完成回调中的异常。
     * @tparam Awaitable 测试协程的 awaitable 类型。
     * @param[in,out] IoContext 驱动协程的事件循环，完成回调会停止它。
     * @param Coroutine 待运行的测试协程。
     */
    template <typename Awaitable>
    auto RunCoroutine(Net::io_context& IoContext, Awaitable Coroutine)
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
     * @brief 读取回复字节，直到缓冲填满、读取失败或没有进度。
     * @param Stream 读取回复的内存传输。
     * @param[out] Buffer 接收字节的缓冲，须保持有效至协程完成。
     * @return 等待读取结束并交付累计成功读取的字节数。
     */
    auto ReadReply(std::shared_ptr<MemStream> Stream, std::span<std::byte> Buffer)
        -> Net::awaitable<std::size_t>
    {
        std::size_t Received = 0;
        while (Received < Buffer.size())
        {
            const auto Result = co_await Stream->ReadSome(Buffer.subspan(Received));
            if (Result.Failure.Failed() || Result.Bytes == 0)
            {
                break;
            }
            Received += Result.Bytes;
        }
        co_return Received;
    }

    auto ExpectReply(std::span<const std::byte> Wire, Socks5::ReplyCode Code)
        -> void
    {
        ASSERT_EQ(Wire.size(), ReplySize);
        if (Wire.size() != ReplySize)
        {
            return;
        }
        EXPECT_EQ(std::to_integer<std::uint8_t>(Wire[0]), Socks5::Version);
        EXPECT_EQ(std::to_integer<std::uint8_t>(Wire[1]), static_cast<std::uint8_t>(Code));
        EXPECT_EQ(std::to_integer<std::uint8_t>(Wire[2]), 0x00);
        EXPECT_EQ(std::to_integer<std::uint8_t>(Wire[3]),
                  static_cast<std::uint8_t>(Socks5::AddressType::Ipv4));
        EXPECT_EQ(std::to_integer<std::uint8_t>(Wire[4]), 0x00);
        EXPECT_EQ(std::to_integer<std::uint8_t>(Wire[5]), 0x00);
        EXPECT_EQ(std::to_integer<std::uint8_t>(Wire[6]), 0x00);
        EXPECT_EQ(std::to_integer<std::uint8_t>(Wire[7]), 0x00);
        EXPECT_EQ(std::to_integer<std::uint8_t>(Wire[8]), 0x00);
        EXPECT_EQ(std::to_integer<std::uint8_t>(Wire[9]), 0x00);
    }

    auto MakeConnection(Net::io_context& IoContext, std::shared_ptr<MemStream>& Client)
        -> std::shared_ptr<Socks5::Conn<>>
    {
        auto [ClientEndpoint, ServerEndpoint] = MakeMemoryPair(IoContext.get_executor());
        Client = std::make_shared<MemStream>(std::move(ClientEndpoint));
        Client->SetTimeout(ReadTimeout);
        auto Server = std::make_shared<MemStream>(std::move(ServerEndpoint));
        return std::make_shared<Socks5::Conn<>>(std::move(Server));
    }

    /** @brief 持有延迟应答场景的连接和客户端载体。 */
    struct ReplyConnectionRequest final
    {
        std::shared_ptr<Socks5::Conn<>> Connection;
        std::shared_ptr<MemStream> Client;
    };

    /** @brief 验证成功 deferred reply 的 wire 与连接保留。 */
    auto RunSuccessReply(ReplyConnectionRequest Request)
        -> Net::awaitable<void>
    {
        const auto ReplyError = co_await Socks5::SendConnectDeferredReply(
            Request.Connection, Prism::Diagnose::LogContext::Empty(), Failure{});
        EXPECT_TRUE(ReplyError.Succeeded());
        std::array<std::byte, ReplySize> Wire{};
        const auto Received = co_await ReadReply(Request.Client, std::span<std::byte>(Wire));
        EXPECT_EQ(Received, ReplySize);
        if (Received == ReplySize)
        {
            ExpectReply(std::span<const std::byte>(Wire), Socks5::ReplyCode::Success);
        }
        const auto Underlying = Request.Connection->Underlying();
        EXPECT_TRUE(Underlying);
        if (Underlying)
        {
            EXPECT_TRUE(Underlying->IsOpen());
        }
        const auto CloseResult = Request.Connection->Close();
        EXPECT_TRUE(CloseResult);
        const auto ConnectionDrain = co_await Request.Connection->Activity()->Drain();
        EXPECT_TRUE(ConnectionDrain);
        if (Underlying)
        {
            const auto UnderlyingDrain = co_await Underlying->Activity()->Drain();
            EXPECT_TRUE(UnderlyingDrain);
        }
        if (Underlying)
        {
            EXPECT_FALSE(Underlying->IsOpen());
        }
    }

    /** @brief 验证失败 deferred reply 的 wire 与自动关闭。 */
    auto RunFailureReply(ReplyConnectionRequest Request)
        -> Net::awaitable<void>
    {
        const auto ReplyError = co_await Socks5::SendConnectDeferredReply(
            Request.Connection, Prism::Diagnose::LogContext::Empty(),
            Failure{Prism::Fault::Code::ConnectionRefused});
        EXPECT_TRUE(ReplyError.Succeeded());
        std::array<std::byte, ReplySize> Wire{};
        const auto Received = co_await ReadReply(Request.Client, std::span<std::byte>(Wire));
        EXPECT_EQ(Received, ReplySize);
        if (Received == ReplySize)
        {
            ExpectReply(std::span<const std::byte>(Wire), Socks5::ReplyCode::ConnectionRefused);
        }
        const auto Underlying = Request.Connection->Underlying();
        const auto ConnectionDrain = co_await Request.Connection->Activity()->Drain();
        EXPECT_TRUE(ConnectionDrain);
        EXPECT_TRUE(Underlying);
        if (Underlying)
        {
            const auto UnderlyingDrain = co_await Underlying->Activity()->Drain();
            EXPECT_TRUE(UnderlyingDrain);
            EXPECT_FALSE(Underlying->IsOpen());
        }
    }

    /** @brief 验证响应写失败时连接关闭并返回错误。 */
    auto RunWriteFailure(ReplyConnectionRequest Request)
        -> Net::awaitable<void>
    {
        const auto ClientClose = Request.Client->Close();
        EXPECT_TRUE(ClientClose);
        const auto ClientDrain = co_await Request.Client->Activity()->Drain();
        EXPECT_TRUE(ClientDrain);
        const auto ReplyError = co_await Socks5::SendConnectDeferredReply(
            Request.Connection, Prism::Diagnose::LogContext::Empty(), Failure{});
        EXPECT_TRUE(ReplyError.Failed());
        const auto Underlying = Request.Connection->Underlying();
        const auto ConnectionDrain = co_await Request.Connection->Activity()->Drain();
        EXPECT_TRUE(ConnectionDrain);
        EXPECT_TRUE(Underlying);
        if (Underlying)
        {
            const auto UnderlyingDrain = co_await Underlying->Activity()->Drain();
            EXPECT_TRUE(UnderlyingDrain);
            EXPECT_FALSE(Underlying->IsOpen());
        }
    }

    /** @brief 验证 canceled fault 写失败响应并关闭连接。 */
    auto RunCanceledStatus(ReplyConnectionRequest Request)
        -> Net::awaitable<void>
    {
        const auto CancelResult = Request.Connection->Cancel();
        EXPECT_TRUE(CancelResult);
        const auto ReplyError = co_await Socks5::SendConnectDeferredReply(
            Request.Connection, Prism::Diagnose::LogContext::Empty(),
            Failure{Prism::Fault::Code::Canceled});
        EXPECT_TRUE(ReplyError.Succeeded());
        std::array<std::byte, ReplySize> Wire{};
        const auto Received = co_await ReadReply(Request.Client, std::span<std::byte>(Wire));
        EXPECT_EQ(Received, ReplySize);
        if (Received == ReplySize)
        {
            ExpectReply(std::span<const std::byte>(Wire), Socks5::ReplyCode::GeneralFailure);
        }
        const auto Underlying = Request.Connection->Underlying();
        const auto ConnectionDrain = co_await Request.Connection->Activity()->Drain();
        EXPECT_TRUE(ConnectionDrain);
        EXPECT_TRUE(Underlying);
        if (Underlying)
        {
            const auto UnderlyingDrain = co_await Underlying->Activity()->Drain();
            EXPECT_TRUE(UnderlyingDrain);
            EXPECT_FALSE(Underlying->IsOpen());
        }
    }

    /** @brief 组织挂起写入场景；借用的事件循环须保持至协程结束。 */
    struct PendingWriteRequest final
    {
        Net::io_context& IoContext;
        std::shared_ptr<CancelableWriteTransport> Stream;
        std::shared_ptr<Socks5::Conn<>> Connection;
    };

    /** @brief 验证挂起写入被 Cancel 唤醒并完整回收。 */
    auto RunCanceledPendingWrite(PendingWriteRequest Request)
        -> Net::awaitable<void>
    {
        Prism::Fault::Failure ReplyError;
        std::exception_ptr ChildException;
        Net::experimental::channel<void(boost::system::error_code)> Completed(
            Request.IoContext.get_executor(), 1);
        Net::co_spawn(
            Request.IoContext,
            [Connection = Request.Connection, &ReplyError]() -> Net::awaitable<void>
            {
                ReplyError = co_await Socks5::SendConnectDeferredReply(
                    Connection, Prism::Diagnose::LogContext::Empty(), Failure{});
            },
            [&ChildException, &Completed](std::exception_ptr ErrorValue)
            {
                ChildException = ErrorValue;
                (void)Completed.try_send(boost::system::error_code{});
            });

        using boost::asio::experimental::awaitable_operators::operator||;
        Net::steady_timer StartDeadline(Request.IoContext.get_executor());
        StartDeadline.expires_after(std::chrono::milliseconds{100});
        const auto StartResult =
            co_await (Request.Stream->WaitForWriteStart() || StartDeadline.async_wait(Net::use_awaitable));
        const auto WriteStarted = StartResult.index() == 0U;
        EXPECT_TRUE(WriteStarted);
        if (WriteStarted)
        {
            EXPECT_TRUE(Request.Stream->WritePending());
        }
        const auto CancelResult = Request.Connection->Cancel();
        EXPECT_TRUE(CancelResult);

        Net::steady_timer CompletionDeadline(Request.IoContext.get_executor());
        CompletionDeadline.expires_after(std::chrono::milliseconds{100});
        const auto CompletionResult = co_await (Completed.async_receive(Net::use_awaitable) ||
                                                CompletionDeadline.async_wait(Net::use_awaitable));
        const auto CompletedInTime = CompletionResult.index() == 0U;
        EXPECT_TRUE(CompletedInTime);
        if (!CompletedInTime)
        {
            const auto CloseResult = Request.Connection->Close();
            EXPECT_TRUE(CloseResult);
            (void)co_await Completed.async_receive(Net::use_awaitable);
        }

        const auto ConnectionDrain = co_await Request.Connection->Activity()->Drain();
        EXPECT_TRUE(ConnectionDrain);
        EXPECT_FALSE(ChildException);
        EXPECT_TRUE(Request.Stream->CancelRequested());
        EXPECT_TRUE(Request.Stream->WriteCanceled());
        EXPECT_FALSE(Request.Stream->WritePending());
        EXPECT_TRUE(ReplyError.Failed());
        EXPECT_EQ(ReplyError.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(ReplyError.Native, std::make_error_code(std::errc::operation_canceled));
        const std::vector<std::byte> ExpectedPrefix{std::byte{0x05}, std::byte{0x00}, std::byte{0x00}};
        EXPECT_EQ(Request.Stream->Written(), ExpectedPrefix);
        const auto Underlying = Request.Connection->Underlying();
        EXPECT_TRUE(Underlying);
        if (Underlying)
        {
            const auto UnderlyingDrain = co_await Underlying->Activity()->Drain();
            EXPECT_TRUE(UnderlyingDrain);
            EXPECT_FALSE(Underlying->IsOpen());
        }
        EXPECT_FALSE(Request.Stream->IsOpen());
    }

    /** @brief 组织 UDP_ASSOCIATE 挂起写入场景；事件循环须保持至协程结束。 */
    struct PendingAssociateWriteRequest final
    {
        Net::io_context& IoContext;
        std::shared_ptr<CancelableWriteTransport> Stream;
        std::shared_ptr<Socks5::Conn<>> Connection;
        std::size_t ExpectedBytes{0};
    };

    /** @brief 检查 BND 取消结果保留 Native 与已提交字节数。 */
    auto ExpectCanceledFailure(const Socks5::ReplyResult<std::size_t>& Result,
                               const std::size_t ExpectedBytes)
        -> void
    {
        ASSERT_FALSE(Result);
        if (Result)
            return;
        EXPECT_EQ(Result.error().Protocol, Error::IoError);
        EXPECT_EQ(Result.error().Bytes, ExpectedBytes);
        EXPECT_EQ(Result.error().Transport.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(Result.error().Transport.Native, std::make_error_code(std::errc::operation_canceled));
    }

    /** @brief 驱动真实 SOCKS5 BND writer 到 partial write 后取消。 */
    auto RunCanceledPendingAssociateWrite(PendingAssociateWriteRequest Request)
        -> Net::awaitable<void>
    {
        Socks5::ReplyResult<std::size_t> ReplyResult{std::size_t{0}};
        std::exception_ptr ChildException;
        Net::experimental::channel<void(boost::system::error_code)> Completed(
            Request.IoContext.get_executor(), 1);
        Net::co_spawn(
            Request.IoContext,
            [Connection = Request.Connection, &ReplyResult]() -> Net::awaitable<void>
            {
                ReplyResult = co_await Connection->SendAssocReply(
                    Socks5::ReplyCode::Success,
                    Socks5::Address{Socks5::AddressType::Ipv4, "127.0.0.1", 1080});
            },
            [&ChildException, &Completed](std::exception_ptr ErrorValue)
            {
                ChildException = ErrorValue;
                (void)Completed.try_send(boost::system::error_code{});
            });

        using boost::asio::experimental::awaitable_operators::operator||;
        Net::steady_timer StartDeadline(Request.IoContext.get_executor());
        StartDeadline.expires_after(std::chrono::milliseconds{100});
        const auto StartResult =
            co_await (Request.Stream->WaitForWriteStart() || StartDeadline.async_wait(Net::use_awaitable));
        const auto WriteStarted = StartResult.index() == 0U;
        EXPECT_TRUE(WriteStarted);
        if (WriteStarted)
            EXPECT_TRUE(Request.Stream->WritePending());

        const auto CancelResult = Request.Connection->Cancel();
        EXPECT_TRUE(CancelResult);
        Net::steady_timer CompletionDeadline(Request.IoContext.get_executor());
        CompletionDeadline.expires_after(std::chrono::milliseconds{100});
        const auto CompletionResult = co_await (Completed.async_receive(Net::use_awaitable) ||
                                                CompletionDeadline.async_wait(Net::use_awaitable));
        const auto CompletedInTime = CompletionResult.index() == 0U;
        EXPECT_TRUE(CompletedInTime);
        if (!CompletedInTime)
        {
            EXPECT_TRUE(Request.Connection->Close());
            (void)co_await Completed.async_receive(Net::use_awaitable);
        }

        EXPECT_FALSE(ChildException);
        EXPECT_TRUE(Request.Stream->CancelRequested());
        EXPECT_TRUE(Request.Stream->WriteCanceled());
        EXPECT_FALSE(Request.Stream->WritePending());
        ExpectCanceledFailure(ReplyResult, Request.ExpectedBytes);
        EXPECT_TRUE(Request.Connection->Close());
        const auto ConnectionDrain = co_await Request.Connection->Activity()->Drain();
        EXPECT_TRUE(ConnectionDrain);
        const auto Underlying = Request.Connection->Underlying();
        EXPECT_TRUE(Underlying);
        if (Underlying)
        {
            const auto UnderlyingDrain = co_await Underlying->Activity()->Drain();
            EXPECT_TRUE(UnderlyingDrain);
            EXPECT_FALSE(Underlying->IsOpen());
        }
        EXPECT_FALSE(Request.Stream->IsOpen());
    }

    /** @brief 验证未包装为 SOCKS5 Conn 的入站载体可以完整发送回复。 */
    auto RunDirectCarrierReply(Prism::SharedIoCarrier Carrier, std::shared_ptr<MemStream> Peer)
        -> Net::awaitable<void>
    {
        const auto Result = co_await Socks5::SendConnectDeferredReply(
            Carrier, Prism::Diagnose::LogContext::Empty(), Failure{});
        EXPECT_TRUE(Result.Succeeded());
        std::array<std::byte, ReplySize> Wire{};
        const auto Received = co_await ReadReply(Peer, Wire);
        EXPECT_EQ(Received, ReplySize);
        if (Received == ReplySize)
            ExpectReply(Wire, Socks5::ReplyCode::Success);
        EXPECT_TRUE(Carrier->IsOpen());
        EXPECT_TRUE(Carrier->Close());
        EXPECT_TRUE(co_await Carrier->Activity()->Drain());
        EXPECT_FALSE(Carrier->IsOpen());
        EXPECT_TRUE(Peer->Close());
        EXPECT_TRUE(co_await Peer->Activity()->Drain());
    }

    /** @brief 真实 TCP 写半关闭后，回复失败仍关闭并排空实际 socket。 */
    auto RunSocketReplyFailure(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        using Tcp = Net::ip::tcp;
        Tcp::acceptor Acceptor(IoContext, Tcp::endpoint(Net::ip::address_v4::loopback(), 0));
        Tcp::socket Peer(IoContext);
        co_await Peer.async_connect(Acceptor.local_endpoint(), Net::use_awaitable);
        auto Socket = co_await Acceptor.async_accept(Net::use_awaitable);
        boost::system::error_code ShutdownError;
        Socket.shutdown(Tcp::socket::shutdown_send, ShutdownError);
        EXPECT_FALSE(ShutdownError);
        if (ShutdownError)
            co_return;

        auto Carrier = std::make_shared<Prism::Transport::Reliable>(std::move(Socket));
        const auto Result = co_await Socks5::SendConnectDeferredReply(
            Carrier, Prism::Diagnose::LogContext::Empty(), Failure{});
        EXPECT_TRUE(Result.Failed());
        EXPECT_TRUE(static_cast<bool>(Result.Native));
        if (Result.Succeeded())
            EXPECT_TRUE(Carrier->Close());
        EXPECT_TRUE(co_await Carrier->Activity()->Drain());
        EXPECT_FALSE(Carrier->IsOpen());

        std::array<std::byte, 1> Buffer{};
        boost::system::error_code ReadError;
        const auto Received = co_await Peer.async_read_some(
            Net::buffer(Buffer), Net::redirect_error(Net::use_awaitable, ReadError));
        EXPECT_EQ(Received, 0U);
        EXPECT_EQ(ReadError, Net::error::eof);
    }

    TEST(Socks5DeferredReply, MapsFaultCodes)
    {
        EXPECT_EQ(Socks5::ToReplyCode(Prism::Fault::Code::Success), Socks5::ReplyCode::Success);
        EXPECT_EQ(Socks5::ToReplyCode(Prism::Fault::Code::ConnectionRefused),
                  Socks5::ReplyCode::ConnectionRefused);
        EXPECT_EQ(Socks5::ToReplyCode(Prism::Fault::Code::Unreachable),
                  Socks5::ReplyCode::NetworkUnreachable);
        EXPECT_EQ(Socks5::ToReplyCode(Prism::Fault::Code::NetNoreply), Socks5::ReplyCode::NetworkUnreachable);
        EXPECT_EQ(Socks5::ToReplyCode(Prism::Fault::Code::HostNoreply), Socks5::ReplyCode::HostUnreachable);
        EXPECT_EQ(Socks5::ToReplyCode(Prism::Fault::Code::Canceled), Socks5::ReplyCode::GeneralFailure);
    }

    TEST(Socks5DeferredReply, SuccessWritesWireAndKeepsConnection)
    {
        Net::io_context IoContext;
        std::shared_ptr<MemStream> Client;
        auto Connection = MakeConnection(IoContext, Client);

        RunCoroutine(IoContext, RunSuccessReply(ReplyConnectionRequest{Connection, Client}));
    }

    TEST(Socks5DeferredReply, SuccessWritesDirectCarrierWithoutConn)
    {
        Net::io_context IoContext;
        auto [ClientEndpoint, ServerEndpoint] = MakeMemoryPair(IoContext.get_executor());
        auto Client = std::make_shared<MemStream>(std::move(ClientEndpoint));
        Client->SetTimeout(ReadTimeout);
        auto Server = std::make_shared<MemStream>(std::move(ServerEndpoint));
        RunCoroutine(IoContext, RunDirectCarrierReply(Server, Client));
    }

    TEST(Socks5DeferredReply, SocketWriteFailureClosesAndDrains)
    {
        Net::io_context IoContext;
        RunCoroutine(IoContext, RunSocketReplyFailure(IoContext));
    }

    TEST(Socks5DeferredReply, FailureWritesWireAndClosesConnection)
    {
        Net::io_context IoContext;
        std::shared_ptr<MemStream> Client;
        auto Connection = MakeConnection(IoContext, Client);

        RunCoroutine(IoContext, RunFailureReply(ReplyConnectionRequest{Connection, Client}));
    }

    TEST(Socks5DeferredReply, WriteFailureClosesConnection)
    {
        Net::io_context IoContext;
        std::shared_ptr<MemStream> Client;
        auto Connection = MakeConnection(IoContext, Client);

        RunCoroutine(IoContext, RunWriteFailure(ReplyConnectionRequest{Connection, Client}));
    }

    TEST(Socks5DeferredReply, CanceledStatusWritesFailureAndCloses)
    {
        Net::io_context IoContext;
        std::shared_ptr<MemStream> Client;
        auto Connection = MakeConnection(IoContext, Client);

        RunCoroutine(IoContext, RunCanceledStatus(ReplyConnectionRequest{Connection, Client}));
    }

    TEST(Socks5DeferredReply, CanceledPendingWriteClosesConnection)
    {
        Net::io_context IoContext;
        auto Stream = std::make_shared<CancelableWriteTransport>(IoContext.get_executor(), 3);
        auto Connection = std::make_shared<Socks5::Conn<>>(Stream);

        RunCoroutine(IoContext, RunCanceledPendingWrite(PendingWriteRequest{IoContext, Stream, Connection}));
    }

    TEST(Socks5DeferredReply, CanceledPendingPartialAssociateWritePreservesFailure)
    {
        Net::io_context IoContext;
        auto Stream = std::make_shared<CancelableWriteTransport>(IoContext.get_executor(), 3);
        auto Connection = std::make_shared<Socks5::Conn<>>(Stream);

        RunCoroutine(
            IoContext,
            RunCanceledPendingAssociateWrite(PendingAssociateWriteRequest{IoContext, Stream, Connection, 3}));
    }

} // namespace
