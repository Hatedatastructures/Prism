/** @file PrefixTest.cpp @brief 已建立连接的预读和半关闭契约。 */
#include <Prism/Transport/PrefixIo.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/strand.hpp>
#include <gtest/gtest.h>

#include <array>
#include <exception>
#include <memory>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Transport = Prism::Transport;

    /** @brief 记录读写及半关闭调用的字节流替身。 */
    class TestStream final : public Transport::ByteStream
    {
    public:
        explicit TestStream(Net::any_io_executor Executor) : Executor_(std::move(Executor))
        {
        }

        auto ReadSome(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            ++Reads;
            Buffer[0] = std::byte{3};
            co_return Prism::IoResult{1, {}};
        }

        auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            Written += Buffer.size();
            co_return Prism::IoResult{Buffer.size(), {}};
        }

        auto ShutdownWrite()
            -> Net::awaitable<ControlResult> override
        {
            Shutdown = true;
            co_return ControlResult{};
        }

        auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

        Net::any_io_executor Executor_;
        std::size_t Reads{0};
        std::size_t Written{0};
        bool Shutdown{false};
    };

    /**
     * @brief 检查预读分段先于底层数据交付。
     * @param Executor 测试流使用的执行器。
     * @return 等待读取和断言结束。
     */
    auto CheckSegments(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        auto Driver = std::make_shared<TestStream>(Executor);
        auto* View = Driver.get();
        std::vector<Transport::TcpReadSegment> Segments;
        Segments.push_back({{std::byte{1}, std::byte{2}}, {}, {}});
        Transport::PrefixIo Stream(std::move(Driver), std::move(Segments));
        std::array<std::byte, 1> Buffer{};
        auto First = co_await Stream.ReadSome(Buffer);
        EXPECT_EQ(First.Bytes, 1U);
        EXPECT_EQ(Buffer[0], std::byte{1});
        EXPECT_EQ(View->Reads, 0U);
        auto Second = co_await Stream.ReadSome(Buffer);
        EXPECT_EQ(Second.Bytes, 1U);
        EXPECT_EQ(Buffer[0], std::byte{2});
        EXPECT_EQ(View->Reads, 0U);
        auto Third = co_await Stream.ReadSome(Buffer);
        EXPECT_EQ(Third.Bytes, 1U);
        EXPECT_EQ(Buffer[0], std::byte{3});
        EXPECT_EQ(View->Reads, 1U);
    }

    /**
     * @brief 检查预读终态的交付、重复读取和写方向。
     * @param Executor 测试流使用的执行器。
     * @param Delivery 终态随末段或随后交付的模式。
     * @return 等待读写、半关闭和断言结束。
     */
    auto CheckTerminal(Net::any_io_executor Executor, Transport::TcpReadTerminalDelivery Delivery)
        -> Net::awaitable<void>
    {
        auto Driver = std::make_shared<TestStream>(Executor);
        auto* View = Driver.get();
        const Prism::Fault::Failure Terminal{Prism::Fault::Code::Eof};
        std::vector<Transport::TcpReadSegment> Segments;
        Segments.push_back({{std::byte{1}}, Terminal, Delivery});
        Transport::PrefixIo Stream(std::move(Driver), std::move(Segments));
        std::array<std::byte, 1> Buffer{};
        const auto First = co_await Stream.ReadSome(Buffer);
        EXPECT_EQ(First.Bytes, 1U);
        EXPECT_EQ(First.Failure.Failed(), Delivery == Transport::TcpReadTerminalDelivery::WithLastPrefix);
        const auto Second = co_await Stream.ReadSome(Buffer);
        EXPECT_EQ(Second.Bytes, 0U);
        EXPECT_EQ(Second.Failure.Code, Terminal.Code);
        const auto Third = co_await Stream.ReadSome(Buffer);
        EXPECT_EQ(Third.Failure.Code, Terminal.Code);
        const auto Written = co_await Stream.WriteSome(Buffer);
        EXPECT_EQ(Written.Bytes, 1U);
        EXPECT_EQ(View->Written, 1U);
        EXPECT_EQ(View->Reads, 0U);
        EXPECT_TRUE((co_await Stream.ShutdownWrite()).has_value());
        EXPECT_TRUE(View->Shutdown);
    }

    /**
     * @brief 驱动测试协程并传播其异常。
     * @param Work 按值移交的测试协程。
     * @param Context 驱动执行器的事件循环。
     * @param Executor 启动协程使用的执行器。
     */
    auto RunCase(Net::awaitable<void> Work, Net::io_context& Context, Net::any_io_executor Executor)
        -> void
    {
        std::exception_ptr Error;
        bool Done = false;
        Net::co_spawn(Executor, std::move(Work),
                      [&Error, &Done](std::exception_ptr Value)
                      {
                          Error = Value;
                          Done = true;
                      });
        Context.run();
        EXPECT_TRUE(Done);
        if (Error)
            std::rethrow_exception(Error);
    }
}

TEST(PrefixIo, PrefixPrecedesLiveData)
{
    Net::io_context Context;
    Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
    RunCase(CheckSegments(Executor), Context, Executor);
}

TEST(PrefixIo, TerminalIsStickyAndDoesNotStopWrites)
{
    for (auto Delivery : {Transport::TcpReadTerminalDelivery::WithLastPrefix,
                          Transport::TcpReadTerminalDelivery::AfterPrefix})
    {
        Net::io_context Context;
        Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
        RunCase(CheckTerminal(Executor, Delivery), Context, Executor);
    }
}
