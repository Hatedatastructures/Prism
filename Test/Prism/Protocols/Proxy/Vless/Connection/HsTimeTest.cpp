/**
 * @file HsTimeTest.cpp
 * @brief VLESS 服务端握手超时行为。
 */

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/strand.hpp>

#include <chrono>
#include <optional>

#include "SessHelp.hpp"

namespace
{
    /** @brief 保存一次待读取，供测试控制取消信号和实际完成时机。 */
    class PendingHandshakeTransport final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 创建使用指定执行器的测试载体。
         * @param Executor 驱动载体操作和观察通道的执行器。
         */
        explicit PendingHandshakeTransport(Net::any_io_executor Executor)
            : Prism::IoTransport(Executor), Started(Executor, 1), Closed(Executor, 1), Canceled(Executor, 1)
        {
        }

        /** @brief 以取消结果手动完成已保存的读取回调。 */
        auto CompleteRead()
            -> void
        {
            ASSERT_TRUE(Pending_.has_value());
            auto Handler = std::move(*Pending_);
            Pending_.reset();
            PostResult(Executor(), std::move(Handler), {0, {Prism::Fault::Code::Canceled}});
        }

        /** @brief 读取开始时发送通知。 */
        CompletionChannel Started;
        /** @brief 收到关闭请求时发送通知。 */
        CompletionChannel Closed;
        /** @brief 读取的取消槽收到取消信号时发送通知。 */
        CompletionChannel Canceled;

    private:
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            const auto Domain = Executor();
            const auto* Strand = Domain.target<Net::strand<Net::any_io_executor>>();
            if (Strand)
                EXPECT_TRUE(Strand->running_in_this_thread());
            auto Slot = Net::get_associated_cancellation_slot(Handler);
            if (Slot.is_connected())
                Slot.assign(
                    [this](Net::cancellation_type_t Type)
                    {
                        if (Type != Net::cancellation_type::none)
                            (void)Canceled.try_send(boost::system::error_code{}, true);
                    });
            Pending_.emplace(std::move(Handler));
            (void)Started.try_send(boost::system::error_code{}, true);
        }

        auto StartWrite(std::span<const std::byte>, Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {0, {Prism::Fault::Code::IoError}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {});
        }

        auto OnClose()
            -> ControlResult override
        {
            (void)Closed.try_send(boost::system::error_code{}, true);
            return {};
        }

        auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

        /** @brief 等待测试手动完成的读取回调。 */
        std::optional<Completion> Pending_;
    };

    /**
     * @brief 在协程中完成测试载体的待读取。
     * @param Raw 共享持有的测试载体。
     * @return 等待读取完成请求发出。
     */
    auto CompletePendingRead(std::shared_ptr<PendingHandshakeTransport> Raw)
        -> Net::awaitable<void>
    {
        Raw->CompleteRead();
        co_return;
    }

    /**
     * @brief 验证关闭请求后仍须等待握手读取完成和资源排空。
     * @param Executor 测试载体使用的执行器。
     * @return 等待握手完成和活动排空。
     */
    auto RunCloseDuringHandshake(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        auto Raw = std::make_shared<PendingHandshakeTransport>(Executor);
        auto Connection = std::make_shared<Vless::Conn<>>(Raw, TestUuid());
        auto Activity = Connection->Activity();
        CompletionChannel Done(Executor, 1);
        std::optional<std::expected<Vless::RequestHeader, Prism::Fault::Failure>> Result;
        std::exception_ptr Exception;
        Net::co_spawn(Executor, Connection->ReadHandshake(),
            [&](std::exception_ptr Error, std::expected<Vless::RequestHeader, Prism::Fault::Failure> Value)
            {
                Exception = std::move(Error);
                Result.emplace(std::move(Value));
                (void)Done.try_send(boost::system::error_code{}, true);
            });
        EXPECT_TRUE(co_await Raw->Started.async_receive(Net::use_awaitable));
        EXPECT_TRUE(Connection->Close());
        EXPECT_TRUE(co_await Raw->Closed.async_receive(Net::use_awaitable));
        EXPECT_FALSE(Activity->IsRetired());
        EXPECT_FALSE(Result.has_value());
        co_await Net::co_spawn(Executor, CompletePendingRead(Raw), Net::use_awaitable);
        EXPECT_TRUE(co_await Done.async_receive(Net::use_awaitable));
        EXPECT_FALSE(Exception);
        EXPECT_TRUE(Result.has_value());
        if (Result)
        {
            EXPECT_FALSE(*Result);
            if (!*Result)
                EXPECT_EQ(Result->error().Code, Prism::Fault::Code::Canceled);
        }
        EXPECT_TRUE(co_await Activity->Drain());
        EXPECT_TRUE(Activity->IsRetired());
        EXPECT_TRUE(co_await Raw->Activity()->Drain());
        EXPECT_TRUE(Raw->Activity()->IsRetired());
    }

    TEST(HandshakeTimeout, CloseWaitsForPendingReadCompletion)
    {
        Net::io_context IoContext;
        std::exception_ptr Exception;
        Net::co_spawn(IoContext, RunCloseDuringHandshake(IoContext.get_executor()),
            [&](std::exception_ptr Error) { Exception = std::move(Error); });
        IoContext.run();
        if (Exception)
            std::rethrow_exception(Exception);
    }

    TEST(HandshakeTimeout, CrossExecutorCloseWaitsForPendingReadCompletion)
    {
        Net::io_context IoContext;
        const auto Carrier = Net::make_strand(Net::any_io_executor(IoContext.get_executor()));
        const auto Caller = Net::make_strand(Net::any_io_executor(IoContext.get_executor()));
        std::exception_ptr Exception;
        Net::co_spawn(Caller, RunCloseDuringHandshake(Carrier),
            [&](std::exception_ptr Error) { Exception = std::move(Error); });
        IoContext.run();
        if (Exception)
            std::rethrow_exception(Exception);
    }

    /**
     * @brief 验证握手取消后仍须等待底层读取完成。
     * @param Executor 测试载体使用的执行器。
     * @return 等待握手完成、关闭和活动排空。
     */
    auto RunCancelDuringHandshake(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        auto Raw = std::make_shared<PendingHandshakeTransport>(Executor);
        auto Connection = std::make_shared<Vless::Conn<>>(Raw, TestUuid());
        CompletionChannel Done(Executor, 1);
        Net::cancellation_signal Cancellation;
        std::optional<std::expected<Vless::RequestHeader, Prism::Fault::Failure>> Result;
        std::exception_ptr Exception;
        Net::co_spawn(Executor, Connection->ReadHandshake(),
            Net::bind_cancellation_slot(Cancellation.slot(),
                [&](std::exception_ptr Error,
                    std::expected<Vless::RequestHeader, Prism::Fault::Failure> Value)
                {
                    Exception = std::move(Error);
                    Result.emplace(std::move(Value));
                    (void)Done.try_send(boost::system::error_code{}, true);
                }));
        EXPECT_TRUE(co_await Raw->Started.async_receive(Net::use_awaitable));
        Cancellation.emit(Net::cancellation_type::terminal);
        EXPECT_TRUE(co_await Raw->Canceled.async_receive(Net::use_awaitable));
        EXPECT_FALSE(Result.has_value());
        Raw->CompleteRead();
        EXPECT_TRUE(co_await Done.async_receive(Net::use_awaitable));
        EXPECT_FALSE(Exception);
        EXPECT_TRUE(Result.has_value());
        if (Result)
        {
            EXPECT_FALSE(*Result);
            if (!*Result)
                EXPECT_EQ(Result->error().Code, Prism::Fault::Code::Canceled);
        }
        EXPECT_TRUE(Connection->Close());
        EXPECT_TRUE(co_await Raw->Closed.async_receive(Net::use_awaitable));
        EXPECT_TRUE(co_await Connection->Activity()->Drain());
        EXPECT_TRUE(co_await Raw->Activity()->Drain());
    }

    TEST(HandshakeTimeout, CancelWaitsForPendingReadCompletion)
    {
        Net::io_context IoContext;
        std::exception_ptr Exception;
        Net::co_spawn(IoContext, RunCancelDuringHandshake(IoContext.get_executor()),
            [&](std::exception_ptr Error) { Exception = std::move(Error); });
        IoContext.run();
        if (Exception)
            std::rethrow_exception(Exception);
    }

    /**
     * @brief 验证内存载体上的服务端握手超时。
     * @param Client 共享持有的客户端载体。
     * @param Server 共享持有的服务端载体。
     * @return 等待握手结果及两端载体排空。
     */
    auto RunVlessHandshakeTimeout(std::shared_ptr<MemStream> Client, std::shared_ptr<MemStream> Server)
        -> Net::awaitable<void>
    {
        Vless::ServerConfig Config;
        Config.uuid = TestUuid();
        auto Result = co_await Vless::Accept(Server, Config);

        EXPECT_FALSE(Result);
        if (Result)
        {
            EXPECT_TRUE(Result->Connection);
            if (Result->Connection)
            {
                (void)Result->Connection->Close();
                const auto ConnectionDrain = co_await Result->Connection->Activity()->Drain();
                EXPECT_TRUE(ConnectionDrain);
            }
        }
        else
        {
            EXPECT_EQ(Result.error().Code, Prism::Fault::Code::Timeout);
        }

        const auto ClientClose = Client->Close();
        const auto ServerClose = Server->Close();
        EXPECT_TRUE(ClientClose);
        EXPECT_TRUE(ServerClose);
        const auto ClientDrain = co_await Client->Activity()->Drain();
        const auto ServerDrain = co_await Server->Activity()->Drain();
        EXPECT_TRUE(ClientDrain);
        EXPECT_TRUE(ServerDrain);
    }

    TEST(HandshakeTimeout, VlessHandshakeTimeout)
    {
        Net::io_context IoContext;
        auto [Client, Server] = MakeSharedMemoryPair(IoContext.get_executor());
        Server->SetTimeout(std::chrono::milliseconds(100));

        RunCoro(IoContext, RunVlessHandshakeTimeout(Client, Server));
    }

} // namespace
