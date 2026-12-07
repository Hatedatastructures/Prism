/** @file Vless.cpp @brief 检查 VLESS 重复握手、并发连接和分块传输。 */

#include <Prism/Protocols/Proxy/Vless/Vless.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <span>
#include <string_view>
#include <TestSupport/Fixtures/Wire/Transport.hpp>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Vless = Prism::Vless;
    namespace Testing = Prism::Testing;

    using Pair = Testing::OwnedTransportPair;
    using Results = Net::experimental::channel<void(boost::system::error_code, bool)>;

    struct PayloadPlan final
    {
        std::span<const std::uint8_t> Pattern;
        std::size_t TotalBytes;
        std::size_t BlockSize;
        bool Echo;
    };

    [[nodiscard]] auto TestUuid()
        -> std::array<std::uint8_t, Vless::UuidLen>
    {
        std::array<std::uint8_t, Vless::UuidLen> Uuid{};
        for (std::size_t Index = 0; Index < Uuid.size(); ++Index)
            Uuid[Index] = static_cast<std::uint8_t>(0x10 + Index);
        return Uuid;
    }

    [[nodiscard]] auto SendHandshake(Prism::MemStream& Client)
        -> Net::awaitable<bool>
    {
        Vless::RequestHeader Request;
        Request.Version = Vless::ProtocolVersion;
        Request.Uuid = TestUuid();
        Request.Cmd = Vless::Command::Tcp;
        Request.Target.Type = Vless::AddressType::Domain;
        Request.Target.Host = "example.com";
        Request.Target.Port = 443;
        const auto Header = Vless::BuildRequest(Request);
        const auto Write = co_await Client.WriteExact(Prism::AsBytes(Header));
        if (Write.Failure.Failed() || Write.Bytes != Header.size())
            co_return false;
        std::array<std::uint8_t, 2> Response{};
        const auto Read = co_await Client.ReadExact(Prism::AsBytes(Response));
        co_return Read.Failure.Succeeded() && Read.Bytes == Response.size() &&
            Response[0] == Vless::ProtocolVersion&& Response[1] == 0;
    }

    [[nodiscard]] auto WritePayload(Prism::MemStream& Client, PayloadPlan Plan)
        -> Net::awaitable<bool>
    {
        std::size_t Sent = 0;
        while (Sent < Plan.TotalBytes)
        {
            const auto Part = Plan.Pattern.subspan(Sent % Plan.Pattern.size());
            const auto Bytes = Part.first(std::min(Part.size(), Plan.TotalBytes - Sent));
            const auto Write = co_await Client.WriteSome(Prism::AsBytes(Bytes));
            if (Write.Failure.Failed() || Write.Bytes == 0 || Write.Bytes > Bytes.size())
                co_return false;
            Sent += Write.Bytes;
            if (((Sent / Plan.BlockSize) & 0x0F) == 0)
                co_await Net::post(Client.Executor(), Net::use_awaitable);
        }
        co_return true;
    }

    [[nodiscard]] auto ReceivePayload(Prism::IoTransport& Stream, PayloadPlan Plan, bool Reply)
        -> Net::awaitable<bool>
    {
        std::vector<std::uint8_t> Buffer(Plan.BlockSize);
        std::size_t Received = 0;
        while (Received < Plan.TotalBytes)
        {
            const auto Size = std::min(Buffer.size(), Plan.TotalBytes - Received);
            const auto Window = std::span(Buffer).first(Size);
            const auto Read = co_await Stream.ReadSome(Prism::AsBytes(Window));
            if (Read.Failure.Failed() || Read.Bytes == 0 || Read.Bytes > Size)
                co_return false;
            const auto Bytes = Window.first(Read.Bytes);
            for (std::size_t Index = 0; Index < Bytes.size(); ++Index)
                if (Bytes[Index] != Plan.Pattern[(Received + Index) % Plan.Pattern.size()])
                    co_return false;
            if (Reply)
            {
                const auto Write = co_await Stream.WriteExact(Prism::AsBytes(Bytes));
                if (Write.Failure.Failed() || Write.Bytes != Bytes.size())
                    co_return false;
            }
            Received += Bytes.size();
        }
        co_return true;
    }

    [[nodiscard]] auto RunClient(std::shared_ptr<Prism::MemStream> Client, PayloadPlan Plan)
        -> Net::awaitable<bool>
    {
        bool Complete = co_await SendHandshake(*Client);
        if (Complete)
            Complete = co_await WritePayload(*Client, Plan);
        if (Complete && Plan.Echo)
            Complete = co_await ReceivePayload(*Client, Plan, false);
        const auto Receipt = co_await Testing::CloseFixture(Client);
        Testing::ExpectFixtureCloseReceipt(Receipt);
        co_return Complete&& Receipt.Succeeded() && Client->Activity()->IsRetired();
    }

    [[nodiscard]] auto RunServer(Prism::SharedIoTransport Owner, PayloadPlan Plan)
        -> Net::awaitable<bool>
    {
        Vless::ServerConfig Config;
        Config.uuid = TestUuid();
        const auto Accepted = co_await Vless::Accept(Owner, Config);
        if (!Accepted || !Accepted->Connection)
        {
            Testing::ExpectFixtureCloseReceipt(co_await Testing::CloseFixture(Owner));
            co_return false;
        }
        const auto& Request = Accepted->Request;
        EXPECT_EQ(Request.Cmd, Vless::Command::Tcp);
        EXPECT_EQ(Request.Target.Host, "example.com");
        EXPECT_EQ(Request.Target.Port, 443);
        const auto& Connection = Accepted->Connection;
        const bool Complete = co_await ReceivePayload(*Connection, Plan, Plan.Echo);
        const auto Receipt = co_await Testing::CloseFixture(Connection);
        Testing::ExpectFixtureCloseReceipt(Receipt);
        const auto LeafClose = co_await Owner->AwaitCloseDispatch();
        const auto LeafDrain = co_await Owner->Activity()->Drain();
        co_return Complete&& Receipt.Succeeded() && Connection->Activity()->IsRetired() && LeafClose &&
            LeafDrain && Owner->Activity()->IsRetired();
    }

    [[nodiscard]] auto RunSession(Pair Endpoints, PayloadPlan Plan)
        -> Net::awaitable<bool>
    {
        using Net::experimental::awaitable_operators::operator&&;
        const auto [Server, Client] =
            co_await (RunServer(Endpoints.SecondOwner, Plan) && RunClient(Endpoints.FirstOwner, Plan));
        co_return Server&& Client;
    }

    [[nodiscard]] auto RunConcurrent(Net::any_io_executor Executor, PayloadPlan Plan)
        -> Net::awaitable<bool>
    {
        constexpr std::size_t Count = 16;
        Results Completion(Executor, Count);
        for (std::size_t Index = 0; Index < Count; ++Index)
        {
            auto Endpoints = Testing::MakeOwnedTransportPair(Executor);
            Net::co_spawn(Executor, RunSession(std::move(Endpoints), Plan),
                [&Completion](std::exception_ptr Error, bool Complete)
                { EXPECT_TRUE(Completion.try_send(boost::system::error_code{}, !Error && Complete)); });
        }
        std::size_t Successful = 0;
        for (std::size_t Index = 0; Index < Count; ++Index)
            Successful += co_await Completion.async_receive(Net::use_awaitable);
        co_return Successful == Count;
    }

    [[nodiscard]] auto CheckClientOwner(Pair Endpoints, std::span<const std::uint8_t> Payload)
        -> Net::awaitable<bool>
    {
        const auto& [Client, Peer] = Endpoints;
        const auto Write = co_await Client->WriteSome(Prism::AsBytes(Payload));
        EXPECT_EQ(Write.Failure.Code, Prism::Fault::Code::Success);
        EXPECT_EQ(Write.Bytes, Payload.size());
        const auto Receipt = co_await Testing::CloseFixture(Client);
        Testing::ExpectFixtureCloseReceipt(Receipt);
        if (!Receipt.Succeeded())
            co_return false;
        EXPECT_TRUE(co_await Client->AwaitCloseDispatch());
        EXPECT_TRUE(Client->Activity()->IsRetired());
        std::vector<std::uint8_t> Output(Payload.size());
        const auto Read = co_await Peer->ReadExact(Prism::AsBytes(Output));
        EXPECT_TRUE(Read.Failure.Succeeded());
        EXPECT_EQ(Read.Bytes, Payload.size());
        EXPECT_TRUE(std::ranges::equal(Output, Payload));
        const auto End = co_await Peer->ReadSome(Prism::AsBytes(Output));
        EXPECT_EQ(End.Bytes, 0U);
        EXPECT_EQ(End.Failure.Code, Prism::Fault::Code::Eof);
        Testing::ExpectFixtureCloseReceipt(co_await Testing::CloseFixture(Peer));
        co_return Peer->Activity()->IsRetired();
    }

    [[nodiscard]] auto DriveSession(Net::io_context& Context, Net::awaitable<bool> Task)
        -> bool
    {
        bool Completed = false;
        std::exception_ptr Failure;
        Net::co_spawn(Context, std::move(Task),
            [&Completed, &Failure](std::exception_ptr Error, bool Result)
            {
                Failure = std::move(Error);
                Completed = Result;
            });
        Context.run();
        if (Failure)
            std::rethrow_exception(Failure);
        return Completed;
    }

    TEST(VlessStress, ClientClosePreservesWrittenBytesBeforeEof)
    {
        for (const std::size_t Size : {1U, 17U, 1024U, 4096U})
        {
            SCOPED_TRACE(Size);
            Net::io_context Context;
            std::vector<std::uint8_t> Payload(Size);
            for (std::size_t Index = 0; Index < Size; ++Index)
                Payload[Index] = static_cast<std::uint8_t>(Size + Index);
            auto Endpoints = Testing::MakeOwnedTransportPair(Context.get_executor());
            EXPECT_TRUE(DriveSession(Context, CheckClientOwner(std::move(Endpoints), Payload)));
        }
    }

    TEST(VlessStress, ConnectLoopNoLeak)
    {
        const auto Pattern = Prism::AsU8(std::string_view("stress-payload"));
        for (std::size_t Round = 0; Round < 200; ++Round)
        {
            SCOPED_TRACE(Round);
            Net::io_context Context;
            auto Endpoints = Testing::MakeOwnedTransportPair(Context.get_executor());
            EXPECT_TRUE(DriveSession(Context,
                RunSession(std::move(Endpoints), {Pattern, Pattern.size(), 4096, true})));
        }
    }

    TEST(VlessStress, Concurrent16)
    {
        const auto Pattern = Prism::AsU8(std::string_view("concurrent-payload"));
        Net::io_context Context;
        EXPECT_TRUE(DriveSession(Context,
            RunConcurrent(Context.get_executor(), {Pattern, Pattern.size(), 4096, true})));
    }

    TEST(VlessStress, Transfer2MB)
    {
        constexpr std::size_t BlockSize = 64 * 1024;
        const std::vector<std::uint8_t> Pattern(BlockSize, 0xAB);
        Net::io_context Context;
        auto Endpoints = Testing::MakeOwnedTransportPair(Context.get_executor());
        EXPECT_TRUE(DriveSession(Context,
            RunSession(std::move(Endpoints), {Pattern, 2 * 1024 * 1024, BlockSize, false})));
    }
} // namespace
