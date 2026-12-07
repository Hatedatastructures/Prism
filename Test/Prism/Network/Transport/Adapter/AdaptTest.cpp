/**
 * @file AdaptTest.cpp
 * @brief 验证载体回调桥接、TCP 回环与传输类型委托。
 * @details 覆盖零进度和错误路径。
 */

#include <Prism/Infra/ByteSpan.hpp>
#include <Prism/Infra/Fault/Category.hpp>
#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Reliable.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <array>
#include <future>
#include <memory>
#include <span>
#include <string_view>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <TestSupport/Fixtures/Wire/Transport.hpp>

namespace
{
    namespace Net = boost::asio;

    /**
     * @brief 重启事件循环并驱动协程。
     * @tparam A 可交给 co_spawn 的协程或协程工厂类型。
     * @param Ioc 驱动操作的事件循环。
     * @param Coro 按值移交的协程或协程工厂。
     * @details 协程异常在事件循环返回后重新抛出。
     */
    template <typename A>
    auto RunCoro(Net::io_context& Ioc, A Coro)
        -> void
    {
        std::exception_ptr Exception;
        Ioc.restart();
        Net::co_spawn(Ioc, std::move(Coro), [&](std::exception_ptr Error) { Exception = Error; });
        Ioc.run();
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
    }

    using AcceptCompletion = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 保存 TCP 接受任务的完成通知与异常。 */
    struct SocketAcceptState final
    {
        /** @brief 接受任务报告的异常。 */
        std::exception_ptr Failure;
        /** @brief 接收接受任务完成通知的通道。 */
        std::shared_ptr<AcceptCompletion> Done;
    };

    /**
     * @brief 启动一次 TCP 接受并报告完成。
     * @param Acceptor 借用的监听器，须保持至接受完成。
     * @param ServerSocket 接收连接的载体，须保持至接受完成。
     * @return 保存异常及完成通知的共享状态。
     */
    auto StartSocketAccept(Net::ip::tcp::acceptor& Acceptor, Prism::Transport::Reliable& ServerSocket)
        -> std::shared_ptr<SocketAcceptState>
    {
        const auto State = std::make_shared<SocketAcceptState>();
        State->Done = std::make_shared<AcceptCompletion>(Acceptor.get_executor(), 1);
        Net::co_spawn(
            Acceptor.get_executor(), [&Acceptor, &ServerSocket]() -> Net::awaitable<void>
            { co_await Acceptor.async_accept(ServerSocket.NativeSocket(), Net::use_awaitable); },
            [State](std::exception_ptr Error)
            {
                State->Failure = Error;
                (void)State->Done->try_send(boost::system::error_code{});
            });
        return State;
    }

    /**
     * @brief 等待 TCP 接受任务的完成通知。
     * @param State 借用的状态句柄，引用及对象须保持至协程结束。
     * @return 等待通知；任务没有报告异常时为 true，否则为 false。
     */
    auto WaitSocketAccept(const std::shared_ptr<SocketAcceptState>& State)
        -> Net::awaitable<bool>
    {
        co_await State->Done->async_receive(Net::use_awaitable);
        EXPECT_FALSE(State->Failure);
        co_return !State->Failure;
    }

    /**
     * @brief 驱动 TCP 回环连接、数据交换与关闭。
     * @param Ioc 事件循环，须保持至协程结束。
     * @return 等待测试操作及相应清理；连接或接受失败时提前结束。
     */
    auto RunSocketLoopbackScenario(Net::io_context& Ioc)
        -> Net::awaitable<void>
    {
        auto ServerSocketOwner = std::make_shared<Prism::Transport::Reliable>(Ioc.get_executor());
        auto& ServerSocket = *ServerSocketOwner;
        auto ClientSocketOwner = std::make_shared<Prism::Transport::Reliable>(Ioc.get_executor());
        auto& ClientSocket = *ClientSocketOwner;
        const auto AcceptorEndpoint = Net::ip::tcp::endpoint(Net::ip::address_v4::loopback(), 0);
        Net::ip::tcp::acceptor Acceptor(Ioc.get_executor(), AcceptorEndpoint);
        const auto Endpoint = Acceptor.local_endpoint();
        const auto Accept = StartSocketAccept(Acceptor, ServerSocket);
        const auto ConnectError = co_await ClientSocket.Connect(Endpoint);
        EXPECT_TRUE(ConnectError.has_value());
        if (!ConnectError)
        {
            boost::system::error_code CloseError;
            Acceptor.close(CloseError);
            co_await WaitSocketAccept(Accept);
            const auto ClientReceipt = co_await Prism::Testing::CloseFixture(ClientSocketOwner);
            Prism::Testing::ExpectFixtureCloseReceipt(ClientReceipt);
            co_return;
        }
        if (!co_await WaitSocketAccept(Accept))
        {
            const auto ClientReceipt = co_await Prism::Testing::CloseFixture(ClientSocketOwner);
            Prism::Testing::ExpectFixtureCloseReceipt(ClientReceipt);
            co_return;
        }
        EXPECT_TRUE(ClientSocket.IsOpen());
        const std::string_view Message = "ping";
        Prism::Fault::Failure WriteError;
        (
            [&](Prism::IoResult Result)
            {
                WriteError = Result.Failure;
                return Result.Bytes;
            })(co_await ClientSocket.WriteSome(Prism::AsBytes(Message)));
        EXPECT_TRUE(WriteError.Succeeded());
        std::array<std::byte, 8> Buffer{};
        Prism::Fault::Failure ReadError;
        const auto Count = ([&](Prism::IoResult Result) { ReadError = Result.Failure; return Result.Bytes; })(co_await ServerSocket.ReadSome(std::span<std::byte>(Buffer)));
        EXPECT_EQ(std::string_view(reinterpret_cast<const char*>(Buffer.data()), Count), "ping");
        const auto ShutdownReceipt = co_await ClientSocket.WriteShutdown();
        EXPECT_TRUE(ShutdownReceipt.has_value());
        const auto CancelResult = ClientSocket.Cancel();
        EXPECT_TRUE(CancelResult.has_value());
        const auto ClientReceipt = co_await Prism::Testing::CloseFixture(ClientSocketOwner);
        const auto ServerReceipt = co_await Prism::Testing::CloseFixture(ServerSocketOwner);
        Prism::Testing::ExpectFixtureCloseReceipt(ClientReceipt);
        Prism::Testing::ExpectFixtureCloseReceipt(ServerReceipt);
    }

    /**
     * @brief Prism::Transport::IoTransport 测试替身（叶子节点）
     */
    class MockTransport final : public Prism::IoTransport
    {
    public:
        explicit MockTransport(Net::any_io_executor Executor, std::error_code ReadError = {},
            std::size_t ReadCount = 0)
            : Prism::IoTransport(Executor), Ex_(std::move(Executor)), ReadEc_(ReadError), ReadN_(ReadCount)
        {
        }

        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Ex_;
        }

        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            std::error_code OperationFailure;
            OperationFailure = ReadEc_;
            {
                std::move(Handler)(Prism::IoResult{ReadN_, Prism::Fault::FromNative(OperationFailure)});
                return;
            }
        }

        auto StartWrite(std::span<const std::byte>, Completion Handler)
            -> void override
        {
            std::error_code OperationFailure;
            if (WriteCalls_++ == 0 && WriteFirstOk_)
            {
                OperationFailure.clear();
                {
                    std::move(Handler)(Prism::IoResult{WriteN_, Prism::Fault::FromNative(OperationFailure)});
                    return;
                }
            }
            OperationFailure = WriteEc_;
            {
                std::move(Handler)(Prism::IoResult{0, Prism::Fault::FromNative(OperationFailure)});
                return;
            }
        }

        auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

        std::error_code WriteEc_{};
        std::size_t WriteN_{0};
        bool WriteFirstOk_{false};
        std::size_t WriteCalls_{0};

    private:
        Net::any_io_executor Ex_;
        std::error_code ReadEc_;
        std::size_t ReadN_;

        /** @brief 测试替身显式兑现半关闭；装饰器沿实际inner转交。 */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (auto* Inner = NextLayer())
            {
                Inner->WriteShutdown(std::move(Handler));
                return;
            }
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {});
        }
    };

    TEST(PsmTransmission, BasicAccessors)
    {
        Net::io_context Loop;
        auto TransportObjectOwner = std::make_shared<MockTransport>(Loop.get_executor());
        auto& TransportObject = *TransportObjectOwner;

        // 叶子节点 TransportType → Tcp
        EXPECT_EQ(TransportObject.TransportType(), Prism::IoTransport::Type::Tcp);
        EXPECT_EQ(TransportObject.NextLayer(), nullptr);
        const auto* ConstTransport = &TransportObject;
        EXPECT_EQ(ConstTransport->NextLayer(), nullptr);
        EXPECT_EQ(TransportObject.get_executor(), TransportObject.Executor());
        EXPECT_EQ(TransportObject.lowest_layer<MockTransport>(), &TransportObject);
        EXPECT_EQ(ConstTransport->lowest_layer<const MockTransport>(), ConstTransport);
        EXPECT_EQ(TransportObject.lowest_layer<Net::io_context>(), nullptr);
        Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportObjectOwner));
    }

    TEST(PsmTransmission, DelegatedTransportType)
    {
        Net::io_context Loop;

        // 子节点覆写 TransportType 返回 udp，验证委托路径
        /** @brief 模拟 UDP 类型的载体以验证类型委托。 */
        struct UdpLike final : public Prism::IoTransport
        {
            explicit UdpLike(Net::any_io_executor Executor)
                : Prism::IoTransport(Executor), Ex_(std::move(Executor))
            {
            }

            [[nodiscard]] auto TransportType() const noexcept
                -> Type override
            {
                return Type::Udp;
            }

            [[nodiscard]] auto Executor() const
                -> ExecutorType override
            {
                return Ex_;
            }

            auto StartRead(std::span<std::byte>, Completion Handler)
                -> void override
            {
                std::error_code OperationFailure;
                {
                    std::move(Handler)(Prism::IoResult{0, Prism::Fault::FromNative(OperationFailure)});
                    return;
                }
            }

            auto StartWrite(std::span<const std::byte>, Completion Handler)
                -> void override
            {
                std::error_code OperationFailure;
                {
                    std::move(Handler)(Prism::IoResult{0, Prism::Fault::FromNative(OperationFailure)});
                    return;
                }
            }

            auto OnClose()
                -> ControlResult override
            {
                return {};
            }

            auto OnCancel()
                -> ControlResult override
            {
                return {};
            }

            Net::any_io_executor Ex_;

            /** @brief 测试替身显式兑现半关闭；装饰器沿实际inner转交。 */
            auto StartWriteShutdown(Completion Handler)
                -> void override
            {
                if (auto* Inner = NextLayer())
                {
                    Inner->WriteShutdown(std::move(Handler));
                    return;
                }
                Prism::IoTransport::PostResult(Executor(), std::move(Handler), {});
            }
        };

        auto LeafOwner = std::make_shared<UdpLike>(Loop.get_executor());
        auto& Leaf = *LeafOwner;
        EXPECT_EQ(Leaf.TransportType(), Prism::IoTransport::Type::Udp);

        // 装饰器：NextLayer 非空 → 委托
        /** @brief 借用下层载体并委托操作的测试装饰器。 */
        struct Wrapper final : public Prism::IoTransport
        {
            explicit Wrapper(Prism::IoTransport* Inner) : Prism::IoTransport(Inner->Executor()), Next_(Inner)
            {
            }

            [[nodiscard]] auto NextLayer() noexcept
                -> IoTransport* override
            {
                return Next_;
            }

            [[nodiscard]] auto NextLayer() const noexcept
                -> const IoTransport* override
            {
                return Next_;
            }

            [[nodiscard]] auto Executor() const
                -> ExecutorType override
            {
                return Next_->Executor();
            }

            auto StartRead(std::span<std::byte>, Completion Handler)
                -> void override
            {
                std::error_code OperationFailure;
                {
                    std::move(Handler)(Prism::IoResult{0, Prism::Fault::FromNative(OperationFailure)});
                    return;
                }
            }

            auto StartWrite(std::span<const std::byte>, Completion Handler)
                -> void override
            {
                std::error_code OperationFailure;
                {
                    std::move(Handler)(Prism::IoResult{0, Prism::Fault::FromNative(OperationFailure)});
                    return;
                }
            }

            auto OnClose()
                -> ControlResult override
            {
                return {};
            }

            auto OnCancel()
                -> ControlResult override
            {
                return {};
            }

            Prism::IoTransport* Next_;

            /** @brief 测试替身显式兑现半关闭；装饰器沿实际inner转交。 */
            auto StartWriteShutdown(Completion Handler)
                -> void override
            {
                if (auto* Inner = NextLayer())
                {
                    Inner->WriteShutdown(std::move(Handler));
                    return;
                }
                Prism::IoTransport::PostResult(Executor(), std::move(Handler), {});
            }
        };

        auto WrappedOwner = std::make_shared<Wrapper>(&Leaf);
        auto& Wrapped = *WrappedOwner;
        EXPECT_EQ(Wrapped.TransportType(), Prism::IoTransport::Type::Udp);
        EXPECT_EQ(Wrapped.lowest_layer<UdpLike>(), &Leaf);
        EXPECT_EQ(Wrapped.NextLayer(), &Leaf);
        Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, WrappedOwner));
        Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, LeafOwner));
    }

    TEST(PsmTransmission, CompletionHandlerBridges)
    {
        Net::io_context Loop;
        auto TransportObject = std::make_shared<MockTransport>(Loop.get_executor(),
            std::make_error_code(std::errc::io_error), 0);

        // completion-handler 风格读（默认 co_spawn 桥接）
        std::promise<Prism::IoResult> DoneR;
        auto ReadFuture = DoneR.get_future();
        TransportObject->ReadSome(std::span<std::byte>{},
            [&](Prism::IoResult Result) { DoneR.set_value(Result); });
        Loop.run();
        const auto ReadResult = ReadFuture.get();
        EXPECT_EQ(ReadResult.Bytes, 0u);

        // completion-handler 风格写（独立 io_context）
        Net::io_context Ioc2;
        auto SecondTransport = std::make_shared<MockTransport>(Ioc2.get_executor());
        std::promise<Prism::IoResult> DoneW;
        auto WriteFuture = DoneW.get_future();
        std::array<std::byte, 4> IoBuffer{};
        SecondTransport->WriteSome(std::span<const std::byte>(IoBuffer),
            [&](Prism::IoResult Result) { DoneW.set_value(Result); });
        Ioc2.run();
        (void)WriteFuture.get();
        Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportObject));
        Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Ioc2, SecondTransport));
    }

    TEST(PsmTransmission, FreeAsyncWriteRead)
    {
        Net::io_context Loop;
        std::array<std::byte, 8> IoBuffer{};
        Prism::Fault::Failure OperationFailure;

        // AsyncWrite：单次写满
        auto OkOwner = std::make_shared<MockTransport>(Loop.get_executor());
        auto& Ok = *OkOwner;
        Ok.WriteFirstOk_ = true;
        Ok.WriteN_ = 8;
        RunCoro(Loop,
            [&]() -> Net::awaitable<void>
            {
                const auto ByteCount = ([&](Prism::IoResult Result) { OperationFailure = Result.Failure; return Result.Bytes; })(co_await Ok.WriteExact(std::span<const std::byte>(IoBuffer)));
                EXPECT_EQ(ByteCount, 8u);
                EXPECT_TRUE(OperationFailure.Succeeded());
            });

        // AsyncWrite：部分写入后错误中断
        auto ErrorCarrierOwner = std::make_shared<MockTransport>(Loop.get_executor());
        auto& ErrorCarrier = *ErrorCarrierOwner;
        ErrorCarrier.WriteFirstOk_ = true;
        ErrorCarrier.WriteN_ = 4;
        ErrorCarrier.WriteEc_ = std::make_error_code(std::errc::io_error);
        RunCoro(Loop,
            [&]() -> Net::awaitable<void>
            {
                const auto ByteCount = ([&](Prism::IoResult Result) { OperationFailure = Result.Failure; return Result.Bytes; })(co_await ErrorCarrier.WriteExact(std::span<const std::byte>(IoBuffer)));
                EXPECT_EQ(ByteCount, 4u);
                EXPECT_TRUE(OperationFailure.Failed());
            });

        // AsyncWrite：n==0 表示对端关闭 → broken_pipe
        OperationFailure = {};
        auto ZeroCarrierOwner = std::make_shared<MockTransport>(Loop.get_executor());
        auto& ZeroCarrier = *ZeroCarrierOwner;
        ZeroCarrier.WriteN_ = 0;
        RunCoro(Loop,
            [&]() -> Net::awaitable<void>
            {
                const auto ByteCount = ([&](Prism::IoResult Result) { OperationFailure = Result.Failure; return Result.Bytes; })(co_await ZeroCarrier.WriteExact(std::span<const std::byte>(IoBuffer)));
                EXPECT_EQ(ByteCount, 0u);
                EXPECT_TRUE(OperationFailure.Failed());
            });

        // AsyncRead：错误中断
        auto ReadErrorCarrierOwner = std::make_shared<MockTransport>(Loop.get_executor(),
            std::make_error_code(std::errc::io_error), 0);
        auto& ReadErrorCarrier = *ReadErrorCarrierOwner;
        RunCoro(Loop,
            [&]() -> Net::awaitable<void>
            {
                const auto ByteCount = ([&](Prism::IoResult Result) { OperationFailure = Result.Failure; return Result.Bytes; })(co_await ReadErrorCarrier.ReadExact(std::span<std::byte>(IoBuffer)));
                EXPECT_EQ(ByteCount, 0u);
                EXPECT_TRUE(OperationFailure.Failed());
            });
        Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, ReadErrorCarrierOwner));
        Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, ZeroCarrierOwner));
        Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, ErrorCarrierOwner));
        Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, OkOwner));
    }

    TEST(PsmTransmission, ToEcBranches)
    {
        // 空错误码 → 空 boost ec（经 completion-handler 桥接触发 ToEc）
        {
            Net::io_context Loop;
            auto Ok = std::make_shared<MockTransport>(Loop.get_executor());
            std::promise<Prism::Fault::Failure> Done1;
            auto F1 = Done1.get_future();
            Ok->ReadSome(std::span<std::byte>{},
                [&](Prism::IoResult Result) { Done1.set_value(Result.Failure); });
            Loop.run();
            EXPECT_TRUE(F1.get().Succeeded());
            Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, Ok));
        }

        // fault 分类错误 → boost 协议分类（Fault::Category() 匹配）
        {
            Net::io_context Loop;
            const auto FaultEc = Prism::Fault::MakeErrorCode(Prism::Fault::Code::Eof);
            auto FaultCarrier = std::make_shared<MockTransport>(Loop.get_executor(), FaultEc, 0);
            std::promise<Prism::Fault::Failure> Done2;
            auto F2 = Done2.get_future();
            FaultCarrier->ReadSome(std::span<std::byte>{},
                [&](Prism::IoResult Result) { Done2.set_value(Result.Failure); });
            Loop.run();
            EXPECT_TRUE(F2.get().Failed());
            Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, FaultCarrier));
        }

        // generic 分类错误 → generic boost ec
        {
            Net::io_context Loop;
            const auto GenEc = std::make_error_code(std::errc::connection_reset);
            auto GenericCarrier = std::make_shared<MockTransport>(Loop.get_executor(), GenEc, 0);
            std::promise<Prism::Fault::Failure> Done3;
            auto F3 = Done3.get_future();
            GenericCarrier->ReadSome(std::span<std::byte>{},
                [&](Prism::IoResult Result) { Done3.set_value(Result.Failure); });
            Loop.run();
            EXPECT_EQ(F3.get().Native, GenEc);
            Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, GenericCarrier));
        }
    }

    TEST(SocketStream, LoopbackTransfer)
    {
        Net::io_context Ioc;
        RunCoro(Ioc, RunSocketLoopbackScenario(Ioc));
    }

} // namespace
