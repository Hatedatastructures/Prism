/**
 * @file DialTest.cpp
 * @brief 验证 Connector 的预读、读写委托和取消行为。
 */

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/bind_executor.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/write.hpp>

#include <chrono>
#include <future>
#include <thread>

#include "Decorate.hpp"
#include "SlotCase.hpp"
#include <TestSupport/Fixtures/ByteText.hpp>
#include <TestSupport/Fixtures/Transport.hpp>

namespace
{
    /**
     * @brief 验证 Connector 先交付预读数据再委托底层读取。
     * @param Ioc 借用的执行上下文，须保持有效直至任务完成。
     * @return 完成预读和底层数据断言的异步操作。
     */
    auto RunPrereadInjectionScenario(Net::io_context& Ioc)
        -> Net::awaitable<void>
    {
        auto MemoryPair10 = Prism::Testing::MakeOwnedTransportPair(Ioc.get_executor());
        auto& Local = *MemoryPair10.FirstOwner;
        auto& Remote = *MemoryPair10.SecondOwner;
        auto Source = std::make_shared<Prism::MemStream>(std::move(Local));
        auto Destination = std::make_shared<Prism::MemStream>(std::move(Remote));

        // 底层先有数据（预读注入应优先返回）。
        Prism::Fault::Failure ErrorCode;
        (
            [&](Prism::IoResult Result)
            {
                ErrorCode = Result.Failure;
                return Result.Bytes;
            })(co_await Source->WriteSome(SvBytes("Inner-Data")));

        Prism::Transport::Connector Connector(
            Prism::Transport::PreviewIo::Create(Destination,
                                                {SvBytes("PRE"), Prism::Testing::MakeTransportBytes(), {}})
                .value());
        std::array<std::byte, 8> Buffer{};
        boost::system::error_code ConnectorError;
        auto Bytes = co_await Connector.async_read_some(
            Net::buffer(Buffer), Net::redirect_error(Net::use_awaitable, ConnectorError));
        EXPECT_FALSE(ConnectorError);
        EXPECT_EQ(Bytes, 3u);
        EXPECT_EQ(Prism::Testing::AsStrView(Prism::AsU8(std::span<std::byte>(Buffer).first(3))), "PRE");
        // 预读耗尽后委托底层。
        ConnectorError.clear();
        Bytes = co_await Connector.async_read_some(Net::buffer(Buffer),
                                                   Net::redirect_error(Net::use_awaitable, ConnectorError));
        EXPECT_FALSE(ConnectorError);
        EXPECT_EQ(Bytes, 8u);
        EXPECT_EQ(Prism::Testing::AsStrView(Prism::AsU8(std::span<std::byte>(Buffer))), "Inner-Da");
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Source));
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Destination));
    }

    /**
     * @brief 验证 Connector 写入完整委托到内层传输。
     * @param Ioc 借用的执行上下文，须保持有效直至任务完成。
     * @return 完成写入和 peer 读取断言的异步操作。
     */
    auto RunWriteDelegationScenario(Net::io_context& Ioc)
        -> Net::awaitable<void>
    {
        auto MemoryPair9 = Prism::Testing::MakeOwnedTransportPair(Ioc.get_executor());
        auto& Local = *MemoryPair9.FirstOwner;
        auto& Remote = *MemoryPair9.SecondOwner;
        auto Source = std::make_shared<Prism::MemStream>(std::move(Local));
        auto Destination = std::make_shared<Prism::MemStream>(std::move(Remote));

        Prism::Transport::Connector Connector(Destination);
        const std::string_view Message = "Write-me";
        boost::system::error_code WriteError;
        const auto Written = co_await Connector.async_write_some(
            Net::buffer(Message.data(), Message.size()), Net::redirect_error(Net::use_awaitable, WriteError));
        EXPECT_FALSE(WriteError);
        EXPECT_EQ(Written, Message.size());

        std::array<std::byte, 16> Buffer{};
        Prism::Fault::Failure ReadError;
        const auto ReadCount = ([&](Prism::IoResult Result) { ReadError = Result.Failure; return Result.Bytes; })(co_await Source->ReadSome(std::span<std::byte>(Buffer)));
        EXPECT_EQ(ReadCount, Message.size());
        EXPECT_EQ(Prism::Testing::AsStrView(Prism::AsU8(std::span<std::byte>(Buffer).first(ReadCount))), Message);
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Source));
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Destination));
    }

    /**
     * @brief 验证 Connector 成员接口在内存流两端读写数据。
     * @param Ioc 借用的执行上下文，须保持有效直至任务完成。
     * @return 完成成员读写和 payload 对拍的异步操作。
     */
    auto RunMemberAsyncReadWriteScenario(Net::io_context& Ioc)
        -> Net::awaitable<void>
    {
        auto MemoryPair8 = Prism::Testing::MakeOwnedTransportPair(Ioc.get_executor());
        auto& Local = *MemoryPair8.FirstOwner;
        auto& Remote = *MemoryPair8.SecondOwner;
        auto Source = std::make_shared<Prism::MemStream>(std::move(Local));
        auto Destination = std::make_shared<Prism::MemStream>(std::move(Remote));

        Prism::Transport::Connector Writer(Destination);
        const std::string_view Message = "member-loop";
        Prism::Fault::Failure ErrorCode;
        const auto Written = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Writer.WriteExact(std::span<const std::byte>(SvBytes(Message))));
        EXPECT_EQ(Written, Message.size());
        EXPECT_TRUE(ErrorCode.Succeeded());

        Prism::Transport::Connector Reader(Source);
        std::vector<std::byte> Buffer(Message.size());
        const auto ReadCount = ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Reader.ReadExact(std::span<std::byte>(Buffer)));
        EXPECT_EQ(ReadCount, Message.size());
        EXPECT_TRUE(ErrorCode.Succeeded());
        EXPECT_EQ(Prism::Testing::AsStrView(Prism::AsU8(std::span<std::byte>(Buffer))), Message);
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Source));
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Destination));
    }
    /** @brief 持有一次分散读取的载体、适配器和缓冲。 */
    struct PendingScatter final
    {
        /**
         * @brief 创建一次分散读取的载体、适配器和缓冲。
         * @param Executor 驱动读取及完成回调的执行器。
         */
        explicit PendingScatter(Net::any_io_executor Executor)
            : Transport(std::make_shared<Prism::MockTrans>(std::move(Executor))), Adapter(Transport),
              Buffers{Net::buffer(First), Net::buffer(Second)}
        {
        }

        /** @brief 本次读取使用的模拟载体。 */
        std::shared_ptr<Prism::MockTrans> Transport;
        /** @brief 将读取委托给模拟载体的适配器。 */
        Prism::Transport::Connector Adapter;
        /** @brief 保存前两个读取字节的缓冲。 */
        std::array<std::byte, 2> First{};
        /** @brief 保存后续三个读取字节的缓冲。 */
        std::array<std::byte, 3> Second{};
        /** @brief 借用上述两个缓冲的读取序列。 */
        std::array<Net::mutable_buffer, 2> Buffers;
    };
    /** @brief 保存并发分散读取请求及其完成计数。 */
    struct ScatterBatch final
    {
        /** @brief 需要并发启动的读取请求数。 */
        static constexpr std::size_t Count = 1024U;

        /**
         * @brief 创建批量场景及其完成通知通道。
         * @param Value 借用的事件循环，须活到全部回调结束。
         */
        explicit ScatterBatch(Net::io_context& Value) : Io(Value), Done(Value.get_executor(), 1)
        {
        }

        /** @brief 驱动全部读取的借用事件循环。 */
        Net::io_context& Io;
        /** @brief 最后一个读取回调使用的完成通知通道。 */
        Net::experimental::channel<void(boost::system::error_code)> Done;
        /** @brief 持有全部请求及其读取缓冲。 */
        std::vector<std::unique_ptr<PendingScatter>> Requests;
        /** @brief 已启动的读取请求数。 */
        std::size_t Started{0};
        /** @brief 已交付完成回调的请求数。 */
        std::size_t Completed{0};
        /** @brief 读取结果或内容不符合预期的请求数。 */
        std::size_t Failed{0};
    };

    /**
     * @brief 记录启动；全部读取启动后向各载体注入数据。
     * @param State 批量读取的共享场景状态。
     */
    auto OnScatterStarted(ScatterBatch& State)
        -> void
    {
        if (++State.Started != ScatterBatch::Count)
            return;
        for (const auto& Entry : State.Requests)
            Entry->Transport->InjectRead({0x61, 0x62, 0x63, 0x64, 0x65});
    }

    /**
     * @brief 检查一次分散读取的结果和两个缓冲内容。
     * @param Entry 保存读取缓冲的请求。
     * @param Result 读取回调交付的错误码和字节数。
     * @return 无错误且五个字节均符合预期时为 true，否则为 false。
     */
    [[nodiscard]] auto IsValidScatter(const PendingScatter& Entry,
                                      const std::pair<boost::system::error_code, std::size_t>& Result)
        -> bool
    {
        return !Result.first && Result.second == 5U &&
            Entry.First == std::array{std::byte{'a'}, std::byte{'b'}} &&
            Entry.Second == std::array{std::byte{'c'}, std::byte{'d'}, std::byte{'e'}};
    }

    /**
     * @brief 记录一次读取结果，并在全部完成后通知等待者。
     * @param State 批量读取的共享场景状态。
     * @param Entry 保存读取缓冲的请求。
     * @param Result 读取回调交付的错误码和字节数。
     */
    auto OnScatterCompleted(ScatterBatch& State, const PendingScatter& Entry,
                            const std::pair<boost::system::error_code, std::size_t>& Result)
        -> void
    {
        if (!IsValidScatter(Entry, Result))
            ++State.Failed;
        if (++State.Completed == ScatterBatch::Count)
            (void)State.Done.try_send(boost::system::error_code{});
    }

    /**
     * @brief 创建并启动全部分散读取请求。
     * @param State 借用的场景状态，须活到全部回调结束。
     */
    auto StartScatterBatch(ScatterBatch& State)
        -> void
    {
        State.Requests.reserve(ScatterBatch::Count);
        for (std::size_t Index = 0; Index < ScatterBatch::Count; ++Index)
        {
            auto Request = std::make_unique<PendingScatter>(State.Io.get_executor());
            auto* Entry = Request.get();
            State.Requests.push_back(std::move(Request));
            Entry->Transport->OnReadStarted = [&State] { OnScatterStarted(State); };
            Entry->Adapter.async_read_some(Entry->Buffers,
                                           [&State, Entry](boost::system::error_code Error, std::size_t Bytes)
                                           { OnScatterCompleted(State, *Entry, {Error, Bytes}); });
        }
    }

    /**
     * @brief 发起多组分散读取，等待完成后关闭各传输。
     * @param State 借用的批量场景状态。
     * @return 执行读取和关闭检查的异步任务。
     * @note 状态及其借用的执行上下文须在任务和相关回调结束前保持有效。
     */
    auto RunScatterBatch(ScatterBatch& State)
        -> Net::awaitable<void>
    {
        StartScatterBatch(State);
        co_await State.Done.async_receive(Net::use_awaitable);
        for (const auto& Entry : State.Requests)
            Prism::Testing::ExpectFixtureCloseReceipt(
                co_await Prism::Testing::CloseFixture(Entry->Transport));
    }
} // namespace

TEST(Connector, PrereadInjectionThenDelegate)
{
    Net::io_context Ioc;
    RunCoro(Ioc, RunPrereadInjectionScenario(Ioc));
}

TEST(Connector, WriteDelegation)
{
    Net::io_context Ioc;
    RunCoro(Ioc, RunWriteDelegationScenario(Ioc));
}

TEST(Connector, WritesEveryByteAcrossShortBufferSequence)
{
    Net::io_context Ioc;
    auto Transport = std::make_shared<Prism::MockTrans>(Ioc.get_executor());
    Transport->MaxWrite = 2;
    Prism::Transport::Connector Conn(Transport);
    const std::array<std::byte, 3> First{std::byte{0x01}, std::byte{0x02}, std::byte{0x03}};
    const std::array<std::byte, 2> Second{std::byte{0x04}, std::byte{0x05}};
    const std::array<Net::const_buffer, 2> Buffers{Net::buffer(First), Net::buffer(Second)};
    boost::system::error_code Error;
    std::size_t Written = 0;

    RunCoro(Ioc,
            [&]() -> Net::awaitable<void>
            {
                Written =
                    co_await Conn.async_write_some(Buffers, Net::redirect_error(Net::use_awaitable, Error));
            });

    EXPECT_FALSE(Error);
    EXPECT_EQ(Written, 5U);
    const std::vector<std::uint8_t> Expected{1, 2, 3, 4, 5};
    EXPECT_EQ(Transport->Written, Expected);
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Ioc, Transport));
}

TEST(Connector, MemberAsyncReadWrite)
{
    Net::io_context Ioc;
    RunCoro(Ioc, RunMemberAsyncReadWriteScenario(Ioc));
}

TEST(Connector, PrereadCompletionIsDeferred)
{
    Net::io_context Ioc;
    auto Transport = std::make_shared<Prism::MockTrans>(Ioc.get_executor());
    const std::array<std::byte, 2> Preread{std::byte{'o'}, std::byte{'k'}};
    Prism::Transport::Connector Connector(
        Prism::Transport::PreviewIo::Create(Transport, {Preread, Prism::Testing::MakeTransportBytes(), {}})
            .value());
    std::array<std::byte, 4> Buffer{};
    bool Called = false;
    std::size_t Bytes = 0;
    boost::system::error_code Error;

    Connector.async_read_some(Net::buffer(Buffer),
                              [&](boost::system::error_code Ec, const std::size_t N)
                              {
                                  Called = true;
                                  Error = Ec;
                                  Bytes = N;
                              });
    EXPECT_FALSE(Called);
    Ioc.run();
    EXPECT_TRUE(Called);
    EXPECT_FALSE(Error);
    EXPECT_EQ(Bytes, 2U);
    EXPECT_EQ(Buffer[0], std::byte{'o'});
    EXPECT_EQ(Buffer[1], std::byte{'k'});
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Ioc, Transport));
}

TEST(Connector, DelegatesReadAcrossBufferSequence)
{
    Net::io_context Ioc;
    auto Transport = std::make_shared<Prism::MockTrans>(Ioc.get_executor());
    Transport->InjectRead({0x61, 0x62, 0x63, 0x64, 0x65});
    Prism::Transport::Connector Connector(Transport);
    std::array<std::byte, 2> First{};
    std::array<std::byte, 3> Second{};
    const std::array<Net::mutable_buffer, 2> Buffers{Net::buffer(First), Net::buffer(Second)};
    std::size_t Bytes = 0;

    RunCoro(Ioc, [&]() -> Net::awaitable<void>
            { Bytes = co_await Connector.async_read_some(Buffers, Net::use_awaitable); });

    EXPECT_EQ(Bytes, 5U);
    EXPECT_EQ(First[0], std::byte{'a'});
    EXPECT_EQ(First[1], std::byte{'b'});
    EXPECT_EQ(Second[0], std::byte{'c'});
    EXPECT_EQ(Second[1], std::byte{'d'});
    EXPECT_EQ(Second[2], std::byte{'e'});
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Ioc, Transport));
}

TEST(Connector, LargeScatterReadPreservesDataAndLeavesRemainder)
{
    constexpr std::size_t Limit = 64U * 1024U;
    constexpr std::size_t Extra = 137U;
    Net::io_context Ioc;
    auto Transport = std::make_shared<Prism::MockTrans>(Ioc.get_executor());
    std::vector<std::uint8_t> Data(Limit + Extra);
    for (std::size_t Index = 0; Index < Data.size(); ++Index)
        Data[Index] = static_cast<std::uint8_t>(Index % 251U);
    Transport->InjectRead(std::move(Data));
    Prism::Transport::Connector Connector(Transport);
    std::array<std::byte, Limit / 2U> First{};
    std::array<std::byte, Limit / 2U + Extra> Second{};
    std::array<std::byte, Extra> Tail{};
    const std::array<Net::mutable_buffer, 2> Buffers{Net::buffer(First), Net::buffer(Second)};
    std::size_t Bytes = 0;
    std::size_t TailBytes = 0;
    RunCoro(Ioc,
            [&]() -> Net::awaitable<void>
            {
                Bytes = co_await Connector.async_read_some(Buffers, Net::use_awaitable);
                TailBytes = co_await Connector.async_read_some(Net::buffer(Tail), Net::use_awaitable);
            });
    ASSERT_EQ(Bytes, Limit);
    ASSERT_EQ(TailBytes, Extra);
    bool Valid = true;
    for (std::size_t Index = 0; Index < Limit; ++Index)
    {
        auto Value = std::byte{};
        if (Index < First.size())
        {
            Value = First[Index];
        }
        else
        {
            Value = Second[Index - First.size()];
        }
        Valid = Valid && Value == static_cast<std::byte>(Index % 251U);
    }
    for (std::size_t Index = 0; Index < Extra; ++Index)
        Valid = Valid && Tail[Index] == static_cast<std::byte>((Limit + Index) % 251U) &&
            Second[Limit / 2U + Index] == std::byte{};
    EXPECT_TRUE(Valid);
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Ioc, Transport));
}

TEST(Connector, CancelPendingLargeScatterRead)
{
    Net::io_context Ioc;
    auto Transport = std::make_shared<Prism::MockTrans>(Ioc.get_executor());
    const std::weak_ptr<Prism::MockTrans> Weak = Transport;
    bool ReadStarted = false;
    bool Cancelled = false;
    Transport->OnReadStarted = [&Ioc, &ReadStarted, &Cancelled, Weak]
    {
        ReadStarted = true;
        Net::post(Ioc,
                  [&Cancelled, Weak]
                  {
                      if (const auto Value = Weak.lock())
                          Cancelled = Value->Cancel().has_value();
                  });
    };
    Prism::Transport::Connector Connector(Transport);
    std::array<std::byte, 2048> First{};
    std::array<std::byte, 2048> Second{};
    const std::array<Net::mutable_buffer, 2> Buffers{Net::buffer(First), Net::buffer(Second)};
    boost::system::error_code Error;
    std::size_t Bytes = 1;
    RunCoro(Ioc,
            [&]() -> Net::awaitable<void>
            {
                Bytes = co_await Connector.async_read_some(Buffers,
                                                           Net::redirect_error(Net::use_awaitable, Error));
            });
    EXPECT_TRUE(ReadStarted);
    EXPECT_TRUE(Cancelled);
    EXPECT_EQ(Bytes, 0U);
    EXPECT_EQ(Error, Net::error::operation_aborted);
    EXPECT_TRUE(
        std::all_of(First.begin(), First.end(), [](std::byte Value) { return Value == std::byte{}; }));
    EXPECT_TRUE(
        std::all_of(Second.begin(), Second.end(), [](std::byte Value) { return Value == std::byte{}; }));
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Ioc, Transport));
}

TEST(Connector, Completes1024PendingScatterReads)
{
    Net::io_context Ioc;
    ScatterBatch State(Ioc);
    RunCoro(Ioc, [&State]() -> Net::awaitable<void> { co_await RunScatterBatch(State); });
    EXPECT_EQ(State.Started, ScatterBatch::Count);
    EXPECT_EQ(State.Completed, ScatterBatch::Count);
    EXPECT_EQ(State.Failed, 0U);
}

TEST(Connector, ShortWritesDoNotRecurseOrCompleteInline)
{
    Net::io_context Ioc;
    auto Transport = std::make_shared<InlineWriteTransport>(Ioc.get_executor());
    Prism::Transport::Connector Connector(Transport);
    const std::array<std::byte, 64> Buffer{};
    bool Called = false;
    std::size_t Bytes = 0;
    boost::system::error_code Error;

    Connector.async_write_some(Net::buffer(Buffer),
                               [&](boost::system::error_code Ec, const std::size_t N)
                               {
                                   Called = true;
                                   Error = Ec;
                                   Bytes = N;
                               });
    EXPECT_FALSE(Called);
    Ioc.run();
    EXPECT_TRUE(Called);
    EXPECT_FALSE(Error);
    EXPECT_EQ(Bytes, Buffer.size());
    EXPECT_EQ(Transport->MaxDepth, 1U);
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Ioc, Transport));
}

TEST(Connector, MoveReleaseAccessors)
{
    Net::io_context Ioc;
    auto MemoryPair7 = Prism::Testing::MakeOwnedTransportPair(Ioc.get_executor());
    auto& Local = *MemoryPair7.FirstOwner;
    auto& Remote = *MemoryPair7.SecondOwner;
    auto Source = std::make_shared<Prism::MemStream>(std::move(Local));
    auto Destination = std::make_shared<Prism::MemStream>(std::move(Remote));

    Prism::Transport::Connector Conn(Destination);
    EXPECT_EQ(&Conn.Carrier(), Destination.get());
    EXPECT_EQ(Conn.Executor(), Conn.get_executor());

    // 移动构造
    Prism::Transport::Connector Moved(std::move(Conn));
    // 移动赋值
    Prism::Transport::Connector Assigned(std::make_shared<Prism::MemStream>(Ioc.get_executor()));
    Assigned = std::move(Moved);

    // Release 返回底层传输
    auto Released = Assigned.Release();
    EXPECT_EQ(Released.get(), Destination.get());
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Ioc, Source));
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Ioc, Released));
}

namespace
{
    /**
     * @brief 验证单缓冲延迟操作的懒发起和双向字节语义。
     * @param Carrier 按值持有的载体，检查结束后关闭并排空。
     * @return 等待读取、写入及载体清理完成。
     */
    auto RunDeferredSingleBuffers(Prism::SharedIoCarrier Carrier)
        -> Net::awaitable<void>
    {
        Prism::Transport::Connector Adapter(Carrier);
        std::array<std::byte, 1> Data{};
        auto Pending = Adapter.async_read_some(Net::buffer(Data), Net::deferred);
        EXPECT_EQ(Data.front(), std::byte{});
        const auto Read = co_await std::move(Pending);
        EXPECT_EQ(Read, Data.size());
        EXPECT_EQ(Data.front(), std::byte{0x5A});
        EXPECT_EQ(co_await Adapter.async_read_some(Net::mutable_buffer{}, Net::deferred), 0U);
        EXPECT_EQ(co_await Adapter.async_write_some(Net::const_buffer{}, Net::deferred), 0U);
        EXPECT_EQ(co_await Adapter.async_write_some(Net::buffer(Data), Net::deferred), Data.size());
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Carrier));
    }

    /**
     * @brief 验证取消排队读取后 socket 前缀仍可完整读取。
     * @param Carrier 按值持有的载体，检查结束后关闭并排空。
     * @return 等待读取断言和载体清理完成。
     */
    auto ReadAfterQueuedCancellation(Prism::SharedIoCarrier Carrier)
        -> Net::awaitable<void>
    {
        std::array<std::byte, 1> Data{};
        const auto Read = co_await Carrier->ReadExact(Data);
        EXPECT_TRUE(Read.Failure.Succeeded());
        EXPECT_EQ(Read.Bytes, Data.size());
        EXPECT_EQ(Data.front(), std::byte{0x5A});
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Carrier));
    }
} // namespace

TEST(Connector, DeferredSingleBuffersKeepLazyEmptyAndDuplexSemantics)
{
    Net::io_context Ioc;
    Net::ip::tcp::acceptor Acceptor(Ioc, {Net::ip::address_v4::loopback(), 0});
    Net::ip::tcp::socket Peer(Ioc);
    Peer.connect(Acceptor.local_endpoint());
    auto Carrier = std::make_shared<Prism::Transport::Reliable>(Acceptor.accept());
    const std::array Sentinel{std::byte{0x5A}};
    Net::write(Peer, Net::buffer(Sentinel));
    RunCoro(Ioc, RunDeferredSingleBuffers(Carrier));
    std::array<std::byte, 1> Echo{};
    boost::system::error_code Error;
    EXPECT_EQ(Peer.read_some(Net::buffer(Echo), Error), Echo.size());
    EXPECT_FALSE(Error);
    EXPECT_EQ(Echo, Sentinel);
}

TEST(Connector, QueuedSingleBufferCancellationKeepsCarrierAndSocketPrefix)
{
    Net::io_context Ioc;
    Net::ip::tcp::acceptor Acceptor(Ioc, {Net::ip::address_v4::loopback(), 0});
    Net::ip::tcp::socket Peer(Ioc);
    Peer.connect(Acceptor.local_endpoint());
    auto Carrier = std::make_shared<Prism::Transport::Reliable>(Acceptor.accept());
    const std::weak_ptr<Prism::IoCarrier> Weak = Carrier;
    auto Adapter = std::make_unique<Prism::Transport::Connector>(Carrier);
    const std::array Sentinel{std::byte{0x5A}};
    Net::write(Peer, Net::buffer(Sentinel));
    Net::cancellation_signal Signal;
    std::array<std::byte, 4> Buffer{};
    Prism::SharedIoCarrier Retained;
    boost::system::error_code Error;
    std::size_t Bytes = 1;
    bool Called = false;
    Adapter->async_read_some(
        Net::buffer(Buffer),
        Net::bind_cancellation_slot(Signal.slot(),
                                    [&](boost::system::error_code Value, std::size_t Size)
                                    {
                                        Called = true;
                                        Error = Value;
                                        Bytes = Size;
                                        Retained = Weak.lock();
                                    }));
    Carrier.reset();
    Adapter.reset();
    EXPECT_FALSE(Weak.expired());
    Signal.emit(Net::cancellation_type::total);
    EXPECT_FALSE(Called);
    Ioc.run();
    ASSERT_TRUE(Called);
    ASSERT_TRUE(Retained);
    EXPECT_EQ(Error, Net::error::operation_aborted);
    EXPECT_EQ(Bytes, 0U);
    /** @brief 只有取消未消费字节时才继续验证前缀，其他失败路径同样真实关闭。 */
    const bool IsCanceledWithoutProgress = Error == Net::error::operation_aborted && Bytes == 0;
    if (IsCanceledWithoutProgress)
        RunCoro(Ioc, ReadAfterQueuedCancellation(Retained));
    else
        Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Ioc, Retained));
}

TEST(Connector, SingleBufferKeepsIndependentHandlerExecutorAlive)
{
    Net::io_context Ioc;
    Net::io_context Handlers;
    Net::ip::tcp::acceptor Acceptor(Ioc, {Net::ip::address_v4::loopback(), 0});
    Net::ip::tcp::socket Peer(Ioc);
    Peer.connect(Acceptor.local_endpoint());
    auto Carrier = std::make_shared<Prism::Transport::Reliable>(Acceptor.accept());
    Prism::Transport::Connector Adapter(Carrier);
    const std::array Sentinel{std::byte{0x5A}};
    Net::write(Peer, Net::buffer(Sentinel));
    std::array<std::byte, 1> Buffer{};
    boost::system::error_code Error;
    std::size_t Bytes = 0;
    bool Called = false;
    bool InHandlerDomain = false;
    Adapter.async_read_some(Net::buffer(Buffer),
                            Net::bind_executor(Handlers.get_executor(),
                                               [&](boost::system::error_code Value, std::size_t Size)
                                               {
                                                   Error = Value;
                                                   Bytes = Size;
                                                   Called = true;
                                                   InHandlerDomain =
                                                       Handlers.get_executor().running_in_this_thread();
                                               }));
    EXPECT_FALSE(Called);
    std::jthread HandlerThread([&] { Handlers.run(); });
    Ioc.run();
    HandlerThread.join();
    EXPECT_TRUE(Called);
    EXPECT_TRUE(InHandlerDomain);
    EXPECT_FALSE(Error);
    EXPECT_EQ(Bytes, Buffer.size());
    EXPECT_EQ(Buffer, Sentinel);
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Ioc, Carrier));
}

TEST(Connector, QueuedScatterPartialCancellationPreservesSocketPrefixAcrossExecutors)
{
    Net::io_context Ioc;
    Net::io_context Handlers;
    Net::ip::tcp::acceptor Acceptor(Ioc, {Net::ip::address_v4::loopback(), 0});
    Net::ip::tcp::socket Peer(Ioc);
    Peer.connect(Acceptor.local_endpoint());
    auto Carrier = std::make_shared<Prism::Transport::Reliable>(Acceptor.accept());
    Prism::Transport::Connector Adapter(Carrier);
    const std::array Sentinel{std::byte{0x5A}};
    Net::write(Peer, Net::buffer(Sentinel));
    Net::cancellation_signal Signal;
    std::array<std::byte, 2> First{};
    std::array<std::byte, 2> Second{};
    const std::array<Net::mutable_buffer, 2> Buffers{Net::buffer(First), Net::buffer(Second)};
    boost::system::error_code Error;
    std::size_t Bytes = 1;
    bool Called = false;
    bool InHandlerDomain = false;
    Adapter.async_read_some(Buffers,
                            Net::bind_executor(Handlers.get_executor(),
                                               Net::bind_cancellation_slot(
                                                   Signal.slot(),
                                                   [&](boost::system::error_code Value, std::size_t Size)
                                                   {
                                                       Error = Value;
                                                       Bytes = Size;
                                                       Called = true;
                                                       InHandlerDomain =
                                                           Handlers.get_executor().running_in_this_thread();
                                                   })));
    Net::post(Ioc, [&Ioc] { Ioc.stop(); });
    Ioc.run();
    EXPECT_FALSE(Called);
    std::promise<void> CancelSent;
    auto Canceled = CancelSent.get_future();
    Net::post(Handlers,
              [&Signal, &CancelSent]
              {
                  Signal.emit(Net::cancellation_type::partial);
                  CancelSent.set_value();
              });
    std::jthread HandlerThread([&Handlers] { Handlers.run(); });
    Canceled.wait();
    Ioc.restart();
    Ioc.run();
    HandlerThread.join();
    EXPECT_TRUE(Called);
    EXPECT_TRUE(InHandlerDomain);
    EXPECT_EQ(Error, Net::error::operation_aborted);
    EXPECT_EQ(Bytes, 0U);
    if (Error == Net::error::operation_aborted && Bytes == 0U)
        RunCoro(Ioc, ReadAfterQueuedCancellation(Carrier));
    else
        Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Ioc, Carrier));
}

TEST(Connector, ScatterReadCompletesOnIndependentHandlerExecutor)
{
    Net::io_context Ioc;
    Net::io_context Handlers;
    Net::ip::tcp::acceptor Acceptor(Ioc, {Net::ip::address_v4::loopback(), 0});
    Net::ip::tcp::socket Peer(Ioc);
    Peer.connect(Acceptor.local_endpoint());
    auto Carrier = std::make_shared<Prism::Transport::Reliable>(Acceptor.accept());
    Prism::Transport::Connector Adapter(Carrier);
    const std::array Sentinel{std::byte{0x5A}};
    Net::write(Peer, Net::buffer(Sentinel));
    std::array<std::byte, 1> First{};
    std::array<std::byte, 1> Second{};
    const std::array<Net::mutable_buffer, 2> Buffers{Net::buffer(First), Net::buffer(Second)};
    boost::system::error_code Error;
    std::size_t Bytes = 0;
    bool Called = false;
    bool InHandlerDomain = false;
    Adapter.async_read_some(Buffers,
                            Net::bind_executor(Handlers.get_executor(),
                                               [&](boost::system::error_code Value, std::size_t Size)
                                               {
                                                   Error = Value;
                                                   Bytes = Size;
                                                   Called = true;
                                                   InHandlerDomain =
                                                       Handlers.get_executor().running_in_this_thread();
                                               }));
    EXPECT_FALSE(Called);
    std::jthread HandlerThread([&Handlers] { Handlers.run(); });
    Ioc.run();
    HandlerThread.join();
    EXPECT_TRUE(Called);
    EXPECT_TRUE(InHandlerDomain);
    EXPECT_FALSE(Error);
    EXPECT_EQ(Bytes, Sentinel.size());
    EXPECT_EQ(First, Sentinel);
    EXPECT_EQ(Second.front(), std::byte{});
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Ioc, Carrier));
}

TEST(Connector, ScatterReadCallbackCanReuseCancellationSlot)
{
    Net::io_context Ioc;
    RunCoro(Ioc, RunReusedCancellationSlot());
}
