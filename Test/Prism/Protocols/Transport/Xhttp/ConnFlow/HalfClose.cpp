/** @file HalfClose.cpp @brief 尾数据和 EOF 后的写半边回归。 */
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Protocols/Http/V2/Detail/WirePump.hpp>
#include <Prism/Protocols/Transport/Xhttp/Stream/Client.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <exception>
#include <memory>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace H2 = Prism::Http2;
    namespace Xhttp = Prism::Xhttp::Detail;

    /** @brief 读取时交付预设输入的前缀与 EOF，并记录写入字节。 */
    class MemoryEndpoint final : public Prism::Transport::ByteStream
    {
    public:
        MemoryEndpoint(Net::any_io_executor Executor, std::vector<std::byte> Input)
            : Executor_(std::move(Executor)), Input_(std::move(Input))
        {
        }

        auto ReadSome(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            const auto Count = (std::min)(Buffer.size(), Input_.size());
            std::copy_n(Input_.begin(), Count, Buffer.begin());
            Input_.clear();
            co_return Prism::IoResult{Count, {Prism::Fault::Code::Eof}};
        }

        auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            Output.insert(Output.end(), Buffer.begin(), Buffer.end());
            co_return Prism::IoResult{Buffer.size(), {}};
        }

        auto ShutdownWrite()
            -> Net::awaitable<ControlResult> override
        {
            co_return ControlResult{};
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

        std::vector<std::byte> Output;

    private:
        Net::any_io_executor Executor_;
        std::vector<std::byte> Input_;
    };

    /**
     * @brief 验证接收尾数据和 EOF 后仍可写入及半关闭。
     * @param State 客户端状态句柄，须保持有效至协程结束。
     * @return 等待读写断言和活动排空结束。
     */
    auto ExerciseHalfClose(const std::shared_ptr<Xhttp::CliState>& State)
        -> Net::awaitable<void>
    {
        std::array<std::byte, 16384> Buffer{};
        Xhttp::ClientDriverOutcome Outcome;
        co_await Xhttp::DriveClientSession(State, Buffer, Outcome);
        EXPECT_FALSE(Outcome.Failed);
        EXPECT_EQ(Outcome.Failure.Code, Prism::Fault::Code::Eof);
        std::array<std::byte, 2> Received{};
        const auto First = co_await State->Transport->ReadSome(Received);
        EXPECT_EQ(First.Bytes, 2U);
        EXPECT_FALSE(First.Failure.Failed());
        EXPECT_EQ(Received, (std::array<std::byte, 2>{std::byte{'o'}, std::byte{'k'}}));
        const auto End = co_await State->Transport->ReadSome(Received);
        EXPECT_EQ(End.Failure.Code, Prism::Fault::Code::Eof);
        const auto Written = co_await State->Transport->WriteSome(Received);
        EXPECT_EQ(Written.Bytes, Received.size());
        EXPECT_FALSE(Written.Failure.Failed());
        EXPECT_TRUE(co_await State->Transport->WriteShutdown());
        EXPECT_TRUE(State->Transport->Close());
        State->Wire->Close();
        EXPECT_TRUE(co_await State->Wire->Drain());
        EXPECT_TRUE(co_await State->Transport->DrainWriter());
        EXPECT_TRUE(co_await State->Transport->Activity()->Drain());
    }

    TEST(XhttpStreamHalfClose, TailAndEofPreserveOrderedLocalWriteAndFinish)
    {
        Net::io_context Io;
        auto Client = std::make_shared<H2::Session>(Io.get_executor(), false);
        Client->SendSettings();
        const auto StreamId = Client->OpenStream({{":method", "POST"}, {":path", "/"}}, false);
        ASSERT_TRUE(StreamId);
        std::vector<std::byte> Request;
        ASSERT_TRUE(Client->Collect(Request));
        H2::Session Peer(Io.get_executor(), true);
        Peer.SendSettings();
        std::error_code Error;
        ASSERT_TRUE(Peer.Feed(Request, Error));
        ASSERT_FALSE(Error);
        ASSERT_TRUE(Peer.SubmitHeaders(*StreamId, {{":status", "200"}}, false));
        const std::array<std::byte, 2> Payload{std::byte{'o'}, std::byte{'k'}};
        ASSERT_EQ(Peer.SubmitData(*StreamId, Payload, false), H2::SubmitDataStatus::Accepted);
        std::vector<std::byte> Response;
        ASSERT_TRUE(Peer.Collect(Response));
        auto Endpoint = std::make_shared<MemoryEndpoint>(Io.get_executor(), std::move(Response));
        auto Wire =
            std::make_shared<H2::Detail::WirePump>(Endpoint, Client, H2::Detail::WirePump::FailureCallback{});
        auto State = std::make_shared<Xhttp::CliState>();
        State->Session = Client;
        State->Wire = Wire;
        State->Transport =
            std::make_shared<Xhttp::StreamIo>(Xhttp::StreamIo::Options{.Executor = Io.get_executor(),
                .Write = [Wire](std::int32_t Id,
                             std::span<const std::byte> Data) -> Net::awaitable<Prism::IoResult>
                { co_return co_await Wire->WriteData(Id, Data); },
                .Finish = [Wire](std::int32_t Id) -> Net::awaitable<Xhttp::StreamIo::WriteResult>
                { co_return co_await Wire->Finish(Id); }});
        State->Transport->BindStream(*StreamId);
        Client->OnData = [Transport = std::weak_ptr<Xhttp::StreamIo>(State->Transport)](std::int32_t,
                             std::span<const std::byte> Data)
        {
            if (const auto Owner = Transport.lock())
                Owner->Push(Data);
        };
        std::exception_ptr Exception;
        Net::co_spawn(Io, ExerciseHalfClose(State),
            [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Exception);
    }
} // namespace
