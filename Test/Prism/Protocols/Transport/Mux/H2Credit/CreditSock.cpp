/** @file CreditSock.cpp @brief 真实 TCP 上的 H2Mux 窗口耗尽与信用归还。 */
#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Protocols/Http/V2/Session.hpp>
#include <Prism/Protocols/Transport/Mux/H2Mux/Server.hpp>
#include <Prism/Protocols/Transport/Mux/H2Mux/Stream.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/channel.hpp>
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
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace H2 = Prism::Http2;

    /** @brief 持有接收窗口额度测试的套接字和会话。 */
    struct CreditScenario final
    {
        explicit CreditScenario(Net::io_context& Io)
            : Acceptor(Io, {Net::ip::address_v4::loopback(), 0}), Peer(Io), RunDone(Io.get_executor(), 1)
        {
        }

        Net::ip::tcp::acceptor Acceptor;
        Net::ip::tcp::socket Peer;
        Net::experimental::channel<void(boost::system::error_code)> RunDone;
        Prism::SharedIoTransport Carrier;
        std::shared_ptr<Prism::Mux::H2Mux::Http2Server> Server;
        std::vector<std::shared_ptr<Prism::Mux::H2Mux::Http2Stream>> Streams;
        std::exception_ptr Exception;
        Prism::Fault::Failure RunFailure{};
        bool RunFinished{false};
        bool RunSucceeded{false};
        bool TimedOut{false};

        auto Stop()
            -> void
        {
            if (Server)
                Server->Close();
            for (const auto& Stream : Streams)
                if (Stream)
                    (void)Stream->Close();
            boost::system::error_code Error;
            Peer.close(Error);
            Acceptor.close(Error);
        }
    };

    [[nodiscard]] auto SendQueued(CreditScenario& State, H2::Session& Client)
        -> Net::awaitable<bool>
    {
        std::vector<std::byte> Wire;
        const auto HasOutput = Client.Collect(Wire);
        EXPECT_TRUE(HasOutput);
        if (!HasOutput)
            co_return false;
        boost::system::error_code Error;
        const auto Sent = co_await Net::async_write(State.Peer, Net::buffer(Wire),
            Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_FALSE(Error);
        EXPECT_EQ(Sent, Wire.size());
        co_return !Error && Sent == Wire.size();
    }

    /** @brief 保存测试收到的帧头和报文字节。 */
    struct ReceivedFrame final
    {
        std::array<std::byte, 9> Header{};
        std::vector<std::byte> Wire;
    };

    [[nodiscard]] auto ReadFrame(CreditScenario& State, H2::Session& Client, ReceivedFrame& Frame)
        -> Net::awaitable<bool>
    {
        boost::system::error_code Error;
        co_await Net::async_read(State.Peer, Net::buffer(Frame.Header),
            Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
        {
            EXPECT_FALSE(Error);
            co_return false;
        }
        const auto Length = (std::to_integer<std::size_t>(Frame.Header[0]) << 16U) |
            (std::to_integer<std::size_t>(Frame.Header[1]) << 8U) |
            std::to_integer<std::size_t>(Frame.Header[2]);
        EXPECT_LE(Length, 16384U);
        if (Length > 16384U)
            co_return false;
        Frame.Wire.assign(Frame.Header.begin(), Frame.Header.end());
        Frame.Wire.resize(Frame.Header.size() + Length);
        if (Length != 0)
            co_await Net::async_read(State.Peer, Net::buffer(Frame.Wire.data() + Frame.Header.size(), Length),
                Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
        {
            EXPECT_FALSE(Error);
            co_return false;
        }
        std::error_code FeedError;
        const auto Fed = Client.Feed(Frame.Wire, FeedError);
        EXPECT_TRUE(Fed);
        EXPECT_FALSE(FeedError);
        co_return Fed && !FeedError;
    }

    [[nodiscard]] auto WaitPing(CreditScenario& State, H2::Session& Client,
        const std::array<std::byte, 8> Token)
        -> Net::awaitable<bool>
    {
        while (true)
        {
            ReceivedFrame Frame;
            if (!co_await ReadFrame(State, Client, Frame))
                co_return false;
            if (Frame.Header[3] != std::byte{0x06} || Frame.Header[4] != std::byte{0x01})
                continue;
            const auto Matches = Frame.Wire.size() == Frame.Header.size() + Token.size() &&
                std::equal(Token.begin(), Token.end(), Frame.Wire.begin() + Frame.Header.size());
            EXPECT_TRUE(Matches);
            co_return Matches;
        }
    }

    /**
     * @brief 解码大端序的 31 位字段。
     * @param Bytes 待解码的字节，调用期间至少包含 4 字节。
     * @return 前 4 字节的值，最高位被屏蔽。
     */
    [[nodiscard]] auto DecodeU31(const std::span<const std::byte> Bytes) noexcept
        -> std::uint32_t
    {
        return ((std::to_integer<std::uint32_t>(Bytes[0]) << 24U) |
                   (std::to_integer<std::uint32_t>(Bytes[1]) << 16U) |
                   (std::to_integer<std::uint32_t>(Bytes[2]) << 8U) |
                   std::to_integer<std::uint32_t>(Bytes[3])) &
            0x7FFFFFFFU;
    }

    /** @brief 保存预期的流编号和窗口增量。 */
    struct ExpectedCredit final
    {
        std::uint32_t StreamId;
        std::uint32_t Increment;
    };

    [[nodiscard]] auto WaitCredit(CreditScenario& State, H2::Session& Client, const ExpectedCredit Expected)
        -> Net::awaitable<bool>
    {
        while (true)
        {
            ReceivedFrame Frame;
            if (!co_await ReadFrame(State, Client, Frame))
                co_return false;
            if (Frame.Header[3] != std::byte{0x08})
                continue;
            EXPECT_EQ(Frame.Wire.size(), 13U);
            if (Frame.Wire.size() != 13U)
                co_return false;
            const auto Id = DecodeU31(std::span(Frame.Header).subspan(5, 4));
            const auto Increment = DecodeU31(std::span(Frame.Wire).subspan(9, 4));
            EXPECT_EQ(Id, Expected.StreamId);
            EXPECT_EQ(Increment, Expected.Increment);
            co_return (Id == Expected.StreamId && Increment == Expected.Increment);
        }
    }

    [[nodiscard]] auto Barrier(CreditScenario& State, H2::Session& Client, const std::byte Id)
        -> Net::awaitable<bool>
    {
        const std::array Token{Id, std::byte{2}, std::byte{3}, std::byte{4}, std::byte{5}, std::byte{6},
            std::byte{7}, std::byte{8}};
        Client.SendPing(Token);
        if (!co_await SendQueued(State, Client))
            co_return false;
        co_return co_await WaitPing(State, Client, Token);
    }

    /** @brief 保存提交数据测试的流编号和借用缓冲。 */
    struct SubmitInput final
    {
        std::int32_t Id;
        std::span<const std::byte> Data;
    };

    [[nodiscard]] auto Submit(CreditScenario& State, H2::Session& Client, const SubmitInput Input)
        -> Net::awaitable<bool>
    {
        const auto Submitted = Client.SubmitData(Input.Id, Input.Data, false);
        EXPECT_EQ(Submitted, H2::SubmitDataStatus::Accepted);
        if (Submitted != H2::SubmitDataStatus::Accepted)
            co_return false;
        co_return co_await SendQueued(State, Client);
    }

    [[nodiscard]] auto OpenStreams(CreditScenario& State, H2::Session& Client, const std::size_t Count)
        -> Net::awaitable<bool>
    {
        Client.SendSettings();
        for (std::size_t Index = 0; Index < Count; ++Index)
        {
            const auto Id =
                Client.OpenStream({{":method", "CONNECT"}, {":authority", "example.test:443"}}, false);
            EXPECT_TRUE(Id);
            if (!Id)
                co_return false;
            EXPECT_EQ(*Id, static_cast<std::int32_t>(2U * Index + 1U));
        }
        if (!co_await Barrier(State, Client, std::byte{1}))
            co_return false;
        for (std::size_t Index = 0; Index < Count; ++Index)
        {
            auto Stream = co_await State.Server->AcceptStream();
            EXPECT_TRUE(Stream);
            if (!Stream)
                co_return false;
            EXPECT_EQ(Stream->StreamId(), static_cast<std::int32_t>(2U * Index + 1U));
            State.Streams.push_back(std::move(Stream));
        }
        co_return true;
    }

    [[nodiscard]] auto ReadFirst(CreditScenario& State, const std::size_t Index)
        -> Net::awaitable<bool>
    {
        std::array<std::byte, 1> Data{};
        const auto Result = co_await State.Streams[Index]->ReadSome(Data);
        EXPECT_FALSE(Result.Failure.Failed());
        EXPECT_EQ(Result.Bytes, 1U);
        EXPECT_EQ(Data[0], std::byte{0x41});
        co_return Result.Failure.Succeeded() && Result.Bytes == 1U && Data[0] == std::byte{0x41};
    }

    [[nodiscard]] auto ExerciseCredit(CreditScenario& State, const bool ConnectionWindow,
        const bool ConsumeBeforeExhaustion)
        -> Net::awaitable<bool>
    {
        H2::Session Client(State.Peer.get_executor(), false);
        unsigned int Count;
        if (ConnectionWindow)
        {
            Count = 17U;
        }
        else
        {
            Count = 1U;
        }
        if (!co_await OpenStreams(State, Client, Count))
            co_return false;
        const std::vector<std::byte> Full(65535U, std::byte{0x41});
        if (ConnectionWindow)
            for (std::size_t Index = 0; Index < 16U; ++Index)
                if (!co_await Submit(State, Client, {static_cast<std::int32_t>(2U * Index + 1U), Full}))
                    co_return false;
        const auto Id = static_cast<std::int32_t>(2U * Count - 1U);
        unsigned int Initial;
        if (ConnectionWindow)
        {
            Initial = 16U;
        }
        else
        {
            Initial = 65535U;
        }
        unsigned int Consumed = 0U;
        if (ConsumeBeforeExhaustion)
        {
            Consumed = 1U;
        }
        const auto SentInitially = Initial - Consumed;
        if (!co_await Submit(State, Client, {Id, std::span(Full).first(SentInitially)}))
            co_return false;
        if (!co_await Barrier(State, Client, std::byte{2}))
            co_return false;
        unsigned int ExpectedWritable = 0U;
        if (ConsumeBeforeExhaustion)
        {
            ExpectedWritable = 1U;
        }
        EXPECT_EQ(Client.WritableBytes(Id), ExpectedWritable);
        if (!co_await ReadFirst(State, State.Streams.size() - 1U))
            co_return false;
        if (ConsumeBeforeExhaustion)
        {
            const std::array Last{std::byte{0x42}};
            if (!co_await Submit(State, Client, {Id, Last}))
                co_return false;
        }
        // 消费或最后的 DATA 之后不再发送 PING，直接等待真实信用更新。
        std::uint32_t ExpectedStreamId;
        if (ConnectionWindow)
        {
            ExpectedStreamId = 0U;
        }
        else
        {
            ExpectedStreamId = static_cast<std::uint32_t>(Id);
        }
        if (!co_await WaitCredit(State, Client, {ExpectedStreamId, 1U}))
            co_return false;
        const auto Writable = Client.WritableBytes(Id);
        EXPECT_EQ(Writable, 1U);
        if (Writable != 1U)
            co_return false;
        const std::array Next{std::byte{0x43}};
        if (!co_await Submit(State, Client, {Id, Next}))
            co_return false;
        if (!co_await Barrier(State, Client, std::byte{4}))
            co_return false;
        std::vector<std::byte> Received(Initial, std::byte{});
        const auto Result = co_await State.Streams.back()->ReadExact(Received);
        EXPECT_FALSE(Result.Failure.Failed());
        EXPECT_EQ(Result.Bytes, Received.size());
        unsigned int PrefixBytes;
        if (ConsumeBeforeExhaustion)
        {
            PrefixBytes = 2U;
        }
        else
        {
            PrefixBytes = 1U;
        }
        const auto Prefix = Initial - PrefixBytes;
        EXPECT_TRUE(std::all_of(Received.begin(), Received.begin() + Prefix,
            [](const std::byte Value) { return Value == std::byte{0x41}; }));
        if (ConsumeBeforeExhaustion)
            EXPECT_EQ(Received[Prefix], std::byte{0x42});
        EXPECT_EQ(Received.back(), std::byte{0x43});
        if (ConnectionWindow)
        {
            if (!co_await WaitCredit(State, Client, {0U, static_cast<std::uint32_t>(Initial)}))
                co_return false;
        }
        else
        {
            if (!co_await WaitCredit(State, Client, {static_cast<std::uint32_t>(Id), 65535U}))
                co_return false;
            if (!co_await WaitCredit(State, Client, {0U, 65536U}))
                co_return false;
        }
        co_return Result.Failure.Succeeded() && Result.Bytes == Received.size();
    }

    [[nodiscard]] auto ExerciseCrossStreamCredit(CreditScenario& State, const bool ConsumeBeforeExhaustion)
        -> Net::awaitable<bool>
    {
        H2::Session Client(State.Peer.get_executor(), false);
        if (!co_await OpenStreams(State, Client, 17U))
            co_return false;
        const std::vector<std::byte> Full(65535U, std::byte{0x41});
        for (std::size_t Index = 0; Index < 16U; ++Index)
            if (!co_await Submit(State, Client, {static_cast<std::int32_t>(2U * Index + 1U), Full}))
                co_return false;
        constexpr std::int32_t LastId = 33;
        if (!co_await Submit(State, Client, {LastId, std::span(Full).first(15U)}))
            co_return false;
        if (!co_await Barrier(State, Client, std::byte{2}))
            co_return false;
        EXPECT_EQ(Client.WritableBytes(LastId), 1U);
        const std::array Last{std::byte{0x42}};
        if (ConsumeBeforeExhaustion)
        {
            if (!co_await ReadFirst(State, 0U))
                co_return false;
            if (!co_await WaitCredit(State, Client, {1U, 1U}))
                co_return false;
        }
        if (!co_await Submit(State, Client, {LastId, Last}))
            co_return false;
        if (!ConsumeBeforeExhaustion)
        {
            if (!co_await Barrier(State, Client, std::byte{3}))
                co_return false;
            EXPECT_EQ(Client.WritableBytes(LastId), 0U);
            if (!co_await ReadFirst(State, 0U))
                co_return false;
        }
        if (!co_await WaitCredit(State, Client, {0U, 1U}))
            co_return false;
        if (!ConsumeBeforeExhaustion)
            if (!co_await WaitCredit(State, Client, {1U, 1U}))
                co_return false;
        EXPECT_EQ(Client.WritableBytes(LastId), 1U);
        const std::array Next{std::byte{0x43}};
        if (!co_await Submit(State, Client, {LastId, Next}))
            co_return false;
        if (!co_await Barrier(State, Client, std::byte{4}))
            co_return false;
        std::array<std::byte, 17> Received{};
        const auto Result = co_await State.Streams.back()->ReadExact(Received);
        EXPECT_FALSE(Result.Failure.Failed());
        EXPECT_EQ(Result.Bytes, Received.size());
        EXPECT_TRUE(std::all_of(Received.begin(), Received.begin() + 15,
            [](const std::byte Value) { return Value == std::byte{0x41}; }));
        EXPECT_EQ(Received[15], std::byte{0x42});
        EXPECT_EQ(Received[16], std::byte{0x43});
        if (!co_await WaitCredit(State, Client, {0U, 17U}))
            co_return false;
        co_return Result.Failure.Succeeded() && Result.Bytes == Received.size();
    }

    /** @brief 配置接收额度测试的窗口与跨流行为。 */
    struct ScenarioOptions final
    {
        bool ConnectionWindow{false};
        bool ConsumeBeforeExhaustion{false};
        bool CrossStream{false};
    };

    auto RunCredit(std::shared_ptr<CreditScenario> State, const ScenarioOptions Options)
        -> Net::awaitable<void>
    {
        try
        {
            co_await State->Peer.async_connect(State->Acceptor.local_endpoint(), Net::use_awaitable);
            auto Socket = co_await State->Acceptor.async_accept(Net::use_awaitable);
            State->Carrier = Prism::Transport::MakeReliable(std::move(Socket));
            State->Server = std::make_shared<Prism::Mux::H2Mux::Http2Server>(State->Carrier, 32U);
            Net::co_spawn(State->Server->Executor(), State->Server->Run(),
                [State](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
                {
                    if (Error)
                        State->Exception = std::move(Error);
                    State->RunSucceeded = static_cast<bool>(Result);
                    if (!Result)
                        State->RunFailure = Result.error();
                    State->RunFinished = true;
                    (void)State->RunDone.try_send(boost::system::error_code{});
                });
            if (Options.CrossStream)
                (void)co_await ExerciseCrossStreamCredit(*State, Options.ConsumeBeforeExhaustion);
            else
                (void)co_await ExerciseCredit(*State, Options.ConnectionWindow,
                    Options.ConsumeBeforeExhaustion);
        }
        catch (...)
        {
            State->Exception = std::current_exception();
        }
        State->Stop();
        if (!State->Server)
            co_return;
        if (!State->RunFinished)
            co_await State->RunDone.async_receive(Net::use_awaitable);
        EXPECT_TRUE(State->RunSucceeded) << "run failure code=" << static_cast<int>(State->RunFailure.Code)
                                         << " native=" << State->RunFailure.Native.message();
        const auto Drained = co_await State->Server->Drain();
        int DrainCode;
        if (Drained)
        {
            DrainCode = 0;
        }
        else
        {
            DrainCode = static_cast<int>(Drained.error().Code);
        }
        EXPECT_TRUE(Drained) << "drain failure code=" << DrainCode;
        EXPECT_TRUE(co_await State->Carrier->Activity()->Drain());
        EXPECT_TRUE(State->Server->IsRetired());
        EXPECT_TRUE(State->Carrier->Activity()->IsRetired());
    }

    auto RunScenario(const ScenarioOptions Options)
        -> void
    {
        SCOPED_TRACE(::testing::Message()
            << "connection=" << Options.ConnectionWindow << " before=" << Options.ConsumeBeforeExhaustion
            << " cross=" << Options.CrossStream);
        Net::io_context Io;
        const auto State = std::make_shared<CreditScenario>(Io);
        Net::steady_timer Watchdog(Io, std::chrono::seconds(10));
        Watchdog.async_wait(
            [State](const boost::system::error_code& Error)
            {
                if (!Error)
                {
                    State->TimedOut = true;
                    State->Stop();
                }
            });
        Net::co_spawn(Io, RunCredit(State, Options),
            [State, &Watchdog](std::exception_ptr Error)
            {
                if (Error)
                    State->Exception = std::move(Error);
                (void)Watchdog.cancel();
            });
        Io.run();
        EXPECT_FALSE(State->TimedOut);
        EXPECT_FALSE(State->Exception);
        EXPECT_TRUE(State->RunFinished);
    }

    TEST(H2MuxReceiveCreditSocket, ExhaustedStreamReleasesSmallConsumedCredit)
    {
        RunScenario({});
        RunScenario({.ConsumeBeforeExhaustion = true});
    }

    TEST(H2MuxReceiveCreditSocket, ExhaustedConnectionReleasesSmallConsumedCredit)
    {
        RunScenario({.ConnectionWindow = true});
        RunScenario({.ConnectionWindow = true, .ConsumeBeforeExhaustion = true});
    }

    TEST(H2MuxReceiveCreditSocket, ConsumedCreditOnAnotherStreamReopensConnection)
    {
        RunScenario({.CrossStream = true});
        RunScenario({.ConsumeBeforeExhaustion = true, .CrossStream = true});
    }
} // namespace
