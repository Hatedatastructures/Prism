/**
 * @file LinkTest.cpp
 * @brief 验证叶子载体、装饰器链及组合读写。
 * @details 包含进度越界和关闭取消场景。
 */

#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <memory>
#include <span>
#include <system_error>
#include <TestSupport/Prism/MockTrans.hpp>

namespace
{

    namespace Net = boost::asio;

    /** @brief 可配置短写和超报读进度的叶子传输。 */
    class LeafTransmission final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 创建可配置读写结果的叶子载体。
         * @param Ex 用于载体操作和排队回调的执行器。
         */
        explicit LeafTransmission(Net::any_io_executor Ex) : Prism::IoCarrier(Ex), Ex_(std::move(Ex))
        {
        }

        /**
         * @brief 获取载体使用的执行器。
         * @return 构造时提供的执行器。
         */
        auto Executor() const
            -> ExecutorType override
        {
            return Ex_;
        }

        /**
         * @brief 填零缓冲并同步报告正常或故意超出的读取进度。
         * @param Buffer 接收零填充数据的缓冲，须保持有效至回调返回。
         * @param Handler 接收配置的字节数和成功结果的回调。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            std::error_code OperationFailure;
            std::memset(Buffer.data(), 0, Buffer.size());
            OperationFailure.clear();
            if (ReadOverreport_)
            {
                {
                    std::move(Handler)(
                        Prism::IoResult{Buffer.size() + 1, Prism::Fault::FromNative(OperationFailure)});
                    return;
                }
            }
            {
                std::move(Handler)(
                    Prism::IoResult{Buffer.size(), Prism::Fault::FromNative(OperationFailure)});
                return;
            }
        }

        /**
         * @brief 按配置的单次上限同步报告写入进度。
         * @param Buffer 用于确定写入长度的借用缓冲，须保持有效至回调返回。
         * @param Handler 接收写入字节数和成功结果的回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            std::error_code OperationFailure;
            OperationFailure.clear();
            auto Bytes = Buffer.size();
            if (WriteChunk_ != 0U)
            {
                Bytes = std::min(Buffer.size(), WriteChunk_);
            }
            {
                std::move(Handler)(Prism::IoResult{Bytes, Prism::Fault::FromNative(OperationFailure)});
                return;
            }
        }

        /**
         * @brief 标记已向替身交付关闭请求。
         * @return 始终返回成功。
         */
        auto OnClose()
            -> ControlResult override
        {
            Closed_ = true;

            return {};
        }

        /**
         * @brief 标记已向替身交付取消请求。
         * @return 始终返回成功。
         */
        auto OnCancel()
            -> ControlResult override
        {
            Canceled_ = true;

            return {};
        }

        /**
         * @brief 查询是否尚未向替身交付关闭请求。
         * @return 尚未关闭时为 true，否则为 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return !Closed_;
        }

        /**
         * @brief 查询替身是否收到关闭请求。
         * @return 已收到时为 true，否则为 false。
         */
        [[nodiscard]] auto Closed() const
            -> bool
        {
            return Closed_;
        }

        /**
         * @brief 查询替身是否收到取消请求。
         * @return 已收到时为 true，否则为 false。
         */
        [[nodiscard]] auto Canceled() const
            -> bool
        {
            return Canceled_;
        }

        /**
         * @brief 设置读取是否故意超报进度。
         * @param Value 为 true 时报告的字节数比缓冲长度多一。
         */
        auto SetReadOverreport(const bool Value)
            -> void
        {
            ReadOverreport_ = Value;
        }

        /**
         * @brief 设置单次写入的字节上限。
         * @param Value 上限字节数；零表示使用完整请求长度。
         */
        auto SetWriteChunk(const std::size_t Value)
            -> void
        {
            WriteChunk_ = Value;
        }

    private:
        /** @brief 保存构造时提供的执行器。 */
        Net::any_io_executor Ex_;
        /** @brief 是否已向替身交付关闭请求。 */
        bool Closed_{false};
        /** @brief 是否已向替身交付取消请求。 */
        bool Canceled_{false};
        /** @brief 是否在读取时故意超报进度。 */
        bool ReadOverreport_{false};
        /** @brief 单次写入字节上限；零表示不限制。 */
        std::size_t WriteChunk_{0};

        /**
         * @brief 将半关闭请求交给下层；无下层时排队交付成功。
         * @param Handler 接收下层结果，或零字节和成功结果。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (auto* Inner = NextLayer())
            {
                Inner->WriteShutdown(std::move(Handler));
                return;
            }
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {});
        }
    };

    /** @brief 持有下层载体并委托操作的测试装饰器。 */
    class Decorator final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 接管要装饰的下层载体。
         * @param Inner 共享持有的非空下层载体。
         */
        explicit Decorator(Prism::SharedIoCarrier Inner)
            : Prism::IoCarrier(Inner->Executor()), Inner_(std::move(Inner))
        {
        }

        /**
         * @brief 获取下层载体的执行器。
         * @return 下层载体的执行器。
         */
        auto Executor() const
            -> ExecutorType override
        {
            return Inner_->Executor();
        }

        /**
         * @brief 将读取请求转交下层载体。
         * @param Buffer 借用的接收缓冲，须保持有效至 Handler 返回。
         * @param Handler 接收下层读取结果的回调。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Inner_->ReadSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 将写入请求转交下层载体。
         * @param Buffer 借用的输入缓冲，须保持有效且不变至 Handler 返回。
         * @param Handler 接收下层写入结果的回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Inner_->WriteSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 将关闭请求转交下层载体。
         * @return 返回下层关闭请求的受理结果或失败原因。
         */
        auto OnClose()
            -> ControlResult override
        {
            return Inner_->Close();

            return {};
        }

        /**
         * @brief 将取消请求转交下层载体。
         * @return 返回下层取消请求的受理结果或失败原因。
         */
        auto OnCancel()
            -> ControlResult override
        {
            return Inner_->Cancel();

            return {};
        }

        /**
         * @brief 借用装饰器持有的内层载体。
         * @return 不增加引用计数的内层指针；使用期间须保活其 owner。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> IoCarrier* override
        {
            return Inner_.get();
        }

        /**
         * @brief 借用只读的内层载体。
         * @return 不增加引用计数的内层指针；使用期间须保活其 owner。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const IoCarrier* override
        {
            return Inner_.get();
        }

    private:
        /** @brief 持有并执行操作的下层载体。 */
        Prism::SharedIoCarrier Inner_;

        /**
         * @brief 将半关闭请求交给下层；无下层时排队交付成功。
         * @param Handler 接收下层结果，或零字节和成功结果。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (auto* Inner = NextLayer())
            {
                Inner->WriteShutdown(std::move(Handler));
                return;
            }
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {});
        }
    };

    /**
     * @brief 驱动工厂创建的协程并在事件循环退出后传播异常。
     * @tparam Operation 创建协程的可调用类型。
     * @param Ioc 驱动协程的事件循环。
     * @param OperationFactory 立即调用以创建协程的工厂。
     */
    template <typename Operation>
    static auto RunCoro(Net::io_context& Ioc, Operation&& OperationFactory)
        -> void
    {
        std::exception_ptr Exception;
        Net::co_spawn(Ioc, std::forward<Operation>(OperationFactory)(),
                      [&](std::exception_ptr Error) { Exception = Error; });
        Ioc.run();
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
    }

    /**
     * @brief 验证叶子 IoCarrier 的异步读写基础操作。
     * @param Leaf 叶子传输的共享指针，借用至协程结束。
     * @return 等待读写并完成字节数和错误码断言。
     */
    auto RunLeafReadWrite(const std::shared_ptr<LeafTransmission>& Leaf)
        -> Net::awaitable<void>
    {
        std::array<std::byte, 16> Buffer{};
        Prism::Fault::Failure ErrorCode;
        const auto Count = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Leaf->ReadSome(Buffer));
        EXPECT_TRUE(ErrorCode.Succeeded());
        EXPECT_EQ(Count, 16U);

        const auto Written = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Leaf->WriteSome(Buffer));
        EXPECT_TRUE(ErrorCode.Succeeded());
        EXPECT_EQ(Written, 16U);
    }

    TEST(PrismTransmission, LeafReadWrite)
    {
        Net::io_context Ioc;
        auto Leaf = std::make_shared<LeafTransmission>(Ioc.get_executor());

        RunCoro(Ioc, [Leaf]() -> Net::awaitable<void> { return RunLeafReadWrite(Leaf); });
    }

    TEST(PrismTransmission, AsyncReadCombined)
    {
        Net::io_context Ioc;
        auto Leaf = std::make_shared<LeafTransmission>(Ioc.get_executor());

        RunCoro(Ioc,
                [&]() -> Net::awaitable<void>
                {
                    std::array<std::byte, 32> Buffer{};
                    Prism::Fault::Failure ErrorCode;
                    const auto Count = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Leaf->ReadExact(Buffer));
                    EXPECT_TRUE(ErrorCode.Succeeded());
                    EXPECT_EQ(Count, 32U);
                });
    }

    TEST(PrismTransmission, AsyncReadRejectsOverreportedProgress)
    {
        Net::io_context Ioc;
        auto Leaf = std::make_shared<LeafTransmission>(Ioc.get_executor());
        Leaf->SetReadOverreport(true);
        std::size_t Done = 0;
        Prism::Fault::Failure ErrorCode;

        RunCoro(Ioc,
                [&]() -> Net::awaitable<void>
                {
                    std::array<std::byte, 8> Buffer{};
                    Done = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Leaf->ReadExact(Buffer));
                });

        EXPECT_EQ(Done, 0U);
        EXPECT_EQ(ErrorCode.Code, Prism::Fault::Code::InvalidArgument);
    }

    TEST(PrismTransmission, AsyncWriteCombined)
    {
        Net::io_context Ioc;
        auto Leaf = std::make_shared<LeafTransmission>(Ioc.get_executor());

        RunCoro(Ioc,
                [&]() -> Net::awaitable<void>
                {
                    std::array<std::byte, 32> Buffer{};
                    Prism::Fault::Failure ErrorCode;
                    const auto Count = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Leaf->WriteExact(Buffer));
                    EXPECT_TRUE(ErrorCode.Succeeded());
                    EXPECT_EQ(Count, 32U);
                });
    }

    TEST(PrismTransmission, NestedSynchronousLeafRemainsAsynchronousToCaller)
    {
        Net::io_context Ioc;
        auto Leaf = std::make_shared<LeafTransmission>(Ioc.get_executor());
        auto Decorated = std::make_shared<Decorator>(Leaf);
        std::array<std::byte, 8> Buffer{};
        bool InitiationReturned = false;
        bool Completed = false;
        Prism::IoResult Result;

        Decorated->WriteSome(Buffer,
                             [&](Prism::IoResult Value)
                             {
                                 EXPECT_TRUE(InitiationReturned);
                                 Result = Value;
                                 Completed = true;
                             });
        InitiationReturned = true;
        Ioc.run();

        EXPECT_TRUE(Completed);
        EXPECT_TRUE(Result.Failure.Succeeded());
        EXPECT_EQ(Result.Bytes, Buffer.size());
    }

    TEST(PrismTransmission, ExactWriteBoundsSynchronousNestedProgress)
    {
        Net::io_context Ioc;
        auto Leaf = std::make_shared<LeafTransmission>(Ioc.get_executor());
        Leaf->SetWriteChunk(1);

        RunCoro(Ioc,
                [&]() -> Net::awaitable<void>
                {
                    std::array<std::byte, 4096> Buffer{};
                    const auto Result = co_await Leaf->WriteExact(Buffer);
                    EXPECT_TRUE(Result.Failure.Succeeded());
                    EXPECT_EQ(Result.Bytes, Buffer.size());
                });
    }

    TEST(PrismTransmission, AsyncWriteRejectsOverreportedProgress)
    {
        Net::io_context Ioc;
        auto Transport = std::make_shared<Prism::MockTrans>(Ioc.get_executor());
        Transport->OverreportWrite = true;
        std::size_t Done = 0;
        Prism::Fault::Failure ErrorCode;

        RunCoro(Ioc,
                [&]() -> Net::awaitable<void>
                {
                    const std::array<std::byte, 8> Buffer{};
                    Done = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Transport->WriteExact(Buffer));
                });

        EXPECT_EQ(Done, 0U);
        EXPECT_EQ(ErrorCode.Code, Prism::Fault::Code::InvalidArgument);
        EXPECT_TRUE(Transport->Written.empty());
    }

    TEST(PrismTransmission, TransportTypeDelegate)
    {
        Net::io_context Ioc;
        auto Leaf = std::make_shared<LeafTransmission>(Ioc.get_executor());
        // 叶子默认 Tcp
        EXPECT_EQ(Leaf->TransportType(), Prism::IoCarrier::Type::Tcp);

        // 装饰器委托到底层
        auto Decorated = std::make_shared<Decorator>(Leaf);
        EXPECT_EQ(Decorated->TransportType(), Prism::IoCarrier::Type::Tcp);
    }

    TEST(PrismTransmission, DecoratorChain)
    {
        Net::io_context Ioc;
        auto Leaf = std::make_shared<LeafTransmission>(Ioc.get_executor());
        auto Decorated = std::make_shared<Decorator>(Leaf);

        // NextLayer 导航
        EXPECT_EQ(Decorated->NextLayer(), Leaf.get());

        // lowest_layer 直达链底
        EXPECT_EQ(Decorated->lowest_layer<LeafTransmission>(), Leaf.get());
        EXPECT_EQ(Decorated->lowest_layer<Decorator>(), nullptr);

        // 读写经装饰器委托
        RunCoro(Ioc,
                [&]() -> Net::awaitable<void>
                {
                    std::array<std::byte, 8> Buffer{};
                    Prism::Fault::Failure ErrorCode;
                    const auto Count = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Decorated->ReadSome(Buffer));
                    EXPECT_TRUE(ErrorCode.Succeeded());
                    EXPECT_EQ(Count, 8U);
                });
    }

    TEST(PrismTransmission, CloseCancel)
    {
        Net::io_context Ioc;
        auto Leaf = std::make_shared<LeafTransmission>(Ioc.get_executor());
        EXPECT_TRUE(Leaf->IsOpen());

        (void)Leaf->Cancel();
        Ioc.run();
        EXPECT_TRUE(Leaf->Canceled());

        Ioc.restart();
        (void)Leaf->Close();
        Ioc.run();
        EXPECT_FALSE(Leaf->IsOpen());
        EXPECT_TRUE(Leaf->Closed());
    }

    TEST(PrismTransmission, SharedPtrLifecycle)
    {
        Net::io_context Ioc;
        Prism::SharedIoCarrier Transmission = std::make_shared<LeafTransmission>(Ioc.get_executor());
        ASSERT_NE(Transmission, nullptr);
        EXPECT_EQ(Transmission.use_count(), 1L);
    }

    TEST(PrismTransmission, ReleaseDefault)
    {
        Net::io_context Ioc;
        auto Leaf = std::make_shared<LeafTransmission>(Ioc.get_executor());
        // 基类默认 Release 返回空
        const auto Released = Leaf->Release();
        EXPECT_EQ(Released, nullptr);
    }

    static_assert(Prism::IoCarrierLike<Prism::IoCarrier>);
    static_assert(Prism::IoCarrierLike<LeafTransmission>);
    static_assert(Prism::IoCarrierLike<Decorator>);

} // namespace
