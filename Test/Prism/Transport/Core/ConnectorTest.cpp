/**
 * @file ConnectorTest.cpp
 * @brief 按功能拆分的 GoogleTest 行为契约。
 */

#include "DecoratorSupport.hpp"
#include "Resources.hpp"

namespace
{
    /**
     * @brief 验证 Connector 先交付预读数据再委托底层读取。
     * @param Ioc 驱动内存传输和 Connector 的执行器。
     * @return 完成预读和底层数据断言的异步操作。
     */
    auto RunPrereadInjectionScenario(Net::io_context &Ioc) -> Net::awaitable<void>
    {
        auto MemoryPair10 = Prism::Testing::MakeOwnedTransportPair(Ioc.get_executor());
        auto& Local = *MemoryPair10.FirstOwner;
        auto& Remote = *MemoryPair10.SecondOwner;
        auto Source = std::make_shared<Prism::MemoryStream>(std::move(Local));
        auto Destination = std::make_shared<Prism::MemoryStream>(std::move(Remote));

        // 底层先有数据（预读注入应优先返回）。
        Prism::Fault::Failure ErrorCode;
        ([&](Prism::IoResult Result) { ErrorCode = Result.Failure; return Result.Bytes; })(co_await Source->WriteSome(SvBytes("Inner-Data")));

        Prism::Transport::Connector Connector(Prism::Transport::PreviewTransport::Create(
            Destination, {SvBytes("PRE"), Prism::Testing::MakeTransportBytes(), {}}).value());
        std::array<std::byte, 8> Buffer{};
        boost::system::error_code ConnectorError;
        auto Bytes = co_await Connector.async_read_some(
            Net::buffer(Buffer), Net::redirect_error(Net::use_awaitable, ConnectorError));
        EXPECT_FALSE(ConnectorError);
        EXPECT_EQ(Bytes, 3u);
        EXPECT_EQ(Prism::AsStrView(
                      Prism::AsU8(std::span<std::byte>(Buffer).first(3))),
                   "PRE");

        // 预读耗尽后委托底层。
        ConnectorError.clear();
        Bytes = co_await Connector.async_read_some(
            Net::buffer(Buffer), Net::redirect_error(Net::use_awaitable, ConnectorError));
        EXPECT_FALSE(ConnectorError);
        EXPECT_EQ(Bytes, 8u);
        EXPECT_EQ(Prism::AsStrView(Prism::AsU8(std::span<std::byte>(Buffer))), "Inner-Da");
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Source));
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Destination));
    }

    /**
     * @brief 验证 Connector 写入完整委托到内层传输。
     * @param Ioc 驱动内存传输和 Connector 的执行器。
     * @return 完成写入和 peer 读取断言的异步操作。
     */
    auto RunWriteDelegationScenario(Net::io_context &Ioc) -> Net::awaitable<void>
    {
        auto MemoryPair9 = Prism::Testing::MakeOwnedTransportPair(Ioc.get_executor());
        auto& Local = *MemoryPair9.FirstOwner;
        auto& Remote = *MemoryPair9.SecondOwner;
        auto Source = std::make_shared<Prism::MemoryStream>(std::move(Local));
        auto Destination = std::make_shared<Prism::MemoryStream>(std::move(Remote));

        Prism::Transport::Connector Connector(Destination);
        const std::string_view Message = "Write-me";
        boost::system::error_code WriteError;
        const auto Written = co_await Connector.async_write_some(
            Net::buffer(Message.data(), Message.size()),
            Net::redirect_error(Net::use_awaitable, WriteError));
        EXPECT_FALSE(WriteError);
        EXPECT_EQ(Written, Message.size());

        std::array<std::byte, 16> Buffer{};
        Prism::Fault::Failure ReadError;
        const auto ReadCount = ([&](Prism::IoResult Result) { ReadError = Result.Failure; return Result.Bytes; })(co_await Source->ReadSome(std::span<std::byte>(Buffer)));
        EXPECT_EQ(ReadCount, Message.size());
        EXPECT_EQ(Prism::AsStrView(
                      Prism::AsU8(std::span<std::byte>(Buffer).first(ReadCount))),
                   Message);
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Source));
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Destination));
    }

    /**
     * @brief 验证 Connector 的成员 AsyncRead/AsyncWrite 共享同一传输 owner。
     * @param Ioc 驱动内存传输和 Connector 的执行器。
     * @return 完成成员读写和 payload 对拍的异步操作。
     */
    auto RunMemberAsyncReadWriteScenario(Net::io_context &Ioc) -> Net::awaitable<void>
    {
        auto MemoryPair8 = Prism::Testing::MakeOwnedTransportPair(Ioc.get_executor());
        auto& Local = *MemoryPair8.FirstOwner;
        auto& Remote = *MemoryPair8.SecondOwner;
        auto Source = std::make_shared<Prism::MemoryStream>(std::move(Local));
        auto Destination = std::make_shared<Prism::MemoryStream>(std::move(Remote));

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
        EXPECT_EQ(Prism::AsStrView(Prism::AsU8(std::span<std::byte>(Buffer))), Message);
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Source));
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Destination));
    }
    struct PendingScatter final
    {
        explicit PendingScatter(Net::any_io_executor Executor)
            : Transport(std::make_shared<Prism::PrismMockTransport>(std::move(Executor))), Adapter(Transport),
              Buffers{Net::buffer(First), Net::buffer(Second)}
        {
        }

        std::shared_ptr<Prism::PrismMockTransport> Transport;
        Prism::Transport::Connector Adapter;
        std::array<std::byte, 2> First{};
        std::array<std::byte, 3> Second{};
        std::array<Net::mutable_buffer, 2> Buffers;
    };

    struct ScatterBatch final
    {
        static constexpr std::size_t Count = 1024U;
        explicit ScatterBatch(Net::io_context& Value) : Io(Value), Done(Value.get_executor(), 1)
        {
        }

        Net::io_context& Io;
        Net::experimental::channel<void(boost::system::error_code)> Done;
        std::vector<std::unique_ptr<PendingScatter>> Requests;
        std::size_t Started{0};
        std::size_t Completed{0};
        std::size_t Failed{0};
    };

    auto OnScatterStarted(ScatterBatch& State) -> void
    {
        if (++State.Started != ScatterBatch::Count)
            return;
        for (const auto& Entry : State.Requests)
            Entry->Transport->InjectRead({0x61, 0x62, 0x63, 0x64, 0x65});
    }

    [[nodiscard]] auto IsValidScatter(const PendingScatter& Entry,
        const std::pair<boost::system::error_code, std::size_t>& Result) -> bool
    {
        return !Result.first && Result.second == 5U &&
            Entry.First == std::array{std::byte{'a'}, std::byte{'b'}} &&
            Entry.Second == std::array{std::byte{'c'}, std::byte{'d'}, std::byte{'e'}};
    }

    auto OnScatterCompleted(ScatterBatch& State, const PendingScatter& Entry,
        const std::pair<boost::system::error_code, std::size_t>& Result) -> void
    {
        if (!IsValidScatter(Entry, Result))
            ++State.Failed;
        if (++State.Completed == ScatterBatch::Count)
            (void)State.Done.try_send(boost::system::error_code{});
    }

    auto StartScatterBatch(ScatterBatch& State) -> void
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

    auto RunScatterBatch(ScatterBatch& State) -> Net::awaitable<void>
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
        auto Transport = std::make_shared<Prism::PrismMockTransport>(Ioc.get_executor());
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
                     Written = co_await Conn.async_write_some(
                         Buffers, Net::redirect_error(Net::use_awaitable, Error));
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
        auto Transport = std::make_shared<Prism::PrismMockTransport>(Ioc.get_executor());
        const std::array<std::byte, 2> Preread{std::byte{'o'}, std::byte{'k'}};
        Prism::Transport::Connector Connector(Prism::Transport::PreviewTransport::Create(
            Transport, {Preread, Prism::Testing::MakeTransportBytes(), {}}).value());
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
        auto Transport = std::make_shared<Prism::PrismMockTransport>(Ioc.get_executor());
        Transport->InjectRead({0x61, 0x62, 0x63, 0x64, 0x65});
        Prism::Transport::Connector Connector(Transport);
        std::array<std::byte, 2> First{};
        std::array<std::byte, 3> Second{};
        const std::array<Net::mutable_buffer, 2> Buffers{Net::buffer(First), Net::buffer(Second)};
        std::size_t Bytes = 0;

        RunCoro(Ioc,
                 [&]() -> Net::awaitable<void>
                 {
                     Bytes = co_await Connector.async_read_some(Buffers, Net::use_awaitable);
                 });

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
        auto Transport = std::make_shared<Prism::PrismMockTransport>(Ioc.get_executor());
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
            const auto Value = Index < First.size() ? First[Index] : Second[Index - First.size()];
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
        auto Transport = std::make_shared<Prism::PrismMockTransport>(Ioc.get_executor());
        const std::weak_ptr<Prism::PrismMockTransport> Weak = Transport;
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
        auto Source = std::make_shared<Prism::MemoryStream>(std::move(Local));
        auto Destination = std::make_shared<Prism::MemoryStream>(std::move(Remote));

        Prism::Transport::Connector Conn(Destination);
        EXPECT_EQ(&Conn.Transmission(), Destination.get());
        EXPECT_EQ(Conn.Executor(), Conn.get_executor());

        // 移动构造
        Prism::Transport::Connector Moved(std::move(Conn));
        // 移动赋值
        Prism::Transport::Connector Assigned(
            std::make_shared<Prism::MemoryStream>(Ioc.get_executor()));
        Assigned = std::move(Moved);

        // Release 返回底层传输
        auto Released = Assigned.Release();
        EXPECT_EQ(Released.get(), Destination.get());
        Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Ioc, Source));
        Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Ioc, Released));
    }
