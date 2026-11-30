/** @file EstablishedStreamTest.cpp @brief 已建立连接的预读和半关闭契约。 */
#include <Prism/Transport/EstablishedStream.hpp>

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

    class TestStream final : public Transport::IByteStream
    {
    public:
        explicit TestStream(Net::any_io_executor Executor) : Executor_(std::move(Executor)) {}
        auto ReadSome(std::span<std::byte> Buffer) -> Net::awaitable<Prism::IoResult> override
        {
            ++Reads;
            Buffer[0] = std::byte{3};
            co_return Prism::IoResult{1, {}};
        }
        auto WriteSome(std::span<const std::byte> Buffer) -> Net::awaitable<Prism::IoResult> override
        {
            Written += Buffer.size();
            co_return Prism::IoResult{Buffer.size(), {}};
        }
        auto ShutdownWrite() -> Net::awaitable<ControlResult> override
        {
            Shutdown = true;
            co_return ControlResult{};
        }
        auto Executor() const -> Net::any_io_executor override { return Executor_; }
        Net::any_io_executor Executor_;
        std::size_t Reads{0};
        std::size_t Written{0};
        bool Shutdown{false};
    };

    auto CheckSegments(Net::any_io_executor Executor) -> Net::awaitable<void>
    {
        auto Driver = std::make_unique<TestStream>(Executor);
        auto* View = Driver.get();
        std::vector<Transport::TcpReadSegment> Segments;
        Segments.push_back({{std::byte{1}, std::byte{2}}, {}, {}});
        Transport::EstablishedStream Stream(std::move(Driver), std::move(Segments));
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

    auto CheckTerminal(Net::any_io_executor Executor, Transport::TcpReadTerminalDelivery Delivery)
        -> Net::awaitable<void>
    {
        auto Driver = std::make_unique<TestStream>(Executor);
        auto* View = Driver.get();
        const Prism::Fault::Failure Terminal{Prism::Fault::Code::Eof};
        std::vector<Transport::TcpReadSegment> Segments;
        Segments.push_back({{std::byte{1}}, Terminal, Delivery});
        Transport::EstablishedStream Stream(std::move(Driver), std::move(Segments));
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

    auto RunCase(Net::awaitable<void> Work, Net::io_context& Context, Net::any_io_executor Executor) -> void
    {
        std::exception_ptr Error;
        bool Done = false;
        Net::co_spawn(Executor, std::move(Work), [&Error, &Done](std::exception_ptr Value) {
            Error = Value;
            Done = true;
        });
        Context.run();
        EXPECT_TRUE(Done);
        if (Error)
            std::rethrow_exception(Error);
    }
}

TEST(EstablishedStream, PrefixPrecedesLiveData)
{
    Net::io_context Context;
    Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
    RunCase(CheckSegments(Executor), Context, Executor);
}

TEST(EstablishedStream, TerminalIsStickyAndDoesNotStopWrites)
{
    for (auto Delivery : {Transport::TcpReadTerminalDelivery::WithLastPrefix,
             Transport::TcpReadTerminalDelivery::AfterPrefix})
    {
        Net::io_context Context;
        Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
        RunCase(CheckTerminal(Executor, Delivery), Context, Executor);
    }
}
