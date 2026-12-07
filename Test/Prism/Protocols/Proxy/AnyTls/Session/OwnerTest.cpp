/** @file OwnerTest.cpp @brief 实际认证和会话首包行为的独立 wire 回归。 */
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Admission.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Write/Framing.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <string>
#include <system_error>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <vector>

#include "../Write/WriteIo.hpp"

namespace
{
    using Tcp = Net::ip::tcp;
    constexpr std::string_view Payload{"A4-FIRST-PAYLOAD"};
    static_assert(Payload.size() == 16);

    /**
     * @brief 用真实有界字节池构造 AnyTLS 接入输入。
     * @param Inbound fixture 移交的入站传输 owner。
     * @param Metadata fixture 持有的请求元数据快照。
     * @return 完整且唯一的接入输入。
     */
    [[nodiscard]] auto MakeStreamAcceptInput(Prism::SharedIoTransport Inbound,
        Prism::Contract::RequestMetadata Metadata)
        -> Prism::Contract::StreamAcceptInput
    {
        return {std::move(Inbound), std::move(Metadata),
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 8})};
    }

    /** @brief 记录根会话测试的握手、收发和退休结果。 */
    struct Result final
    {
        bool Authenticated{false}, Settings{false};
        bool SynAck{false}, Echo{false};
        bool ServerFin{false}, ClientFin{false}, TargetEof{false}, CarrierShutdown{false};
        bool RootCompleted{false}, RootRetired{false}, TimedOut{false};
        std::size_t TargetReceived{0};
        std::size_t GenerationOutstanding{0};
        std::size_t Completed{0};
        std::uint8_t AlertCommand{0xff};
        std::expected<void, Prism::Fault::Failure> RootStatus;
        std::vector<std::byte> AlertPayload;
        std::exception_ptr Failure;
    };

    /** @brief 持有根会话测试的套接字与同步资源。 */
    struct Fixture final : std::enable_shared_from_this<Fixture>
    {
        explicit Fixture(Net::any_io_executor Executor)
            : Acceptor(Executor, Tcp::endpoint(Tcp::v4(), 0)), EchoSocket(Executor), Deadline(Executor),
              TargetDone(Executor, 1)
        {
            auto [ClientRaw, ServerRaw] = Prism::MakeMemoryPair(Executor);
            Client = std::make_shared<Prism::MemStream>(std::move(ClientRaw));
            Server = std::make_shared<Prism::MemStream>(std::move(ServerRaw));
        }

        auto Close()
            -> void
        {
            boost::system::error_code Ignored;
            Acceptor.close(Ignored);
            EchoSocket.close(Ignored);
            Deadline.cancel();
            TargetDone.cancel();
            TargetDone.close();
            if (Client)
                (void)Client->Close();
            if (Server)
                (void)Server->Close();
            if (Outbound)
                (void)Outbound->Close();
            if (Owner)
            {
                Owner->Cancel();
                Owner->Close();
            }
        }

        Tcp::acceptor Acceptor;
        Tcp::socket EchoSocket;
        Net::steady_timer Deadline;
        Net::experimental::channel<void(boost::system::error_code)> TargetDone;
        Prism::SharedIoTransport Client, Server, Outbound;
        std::shared_ptr<Prism::Contract::MuxSession> Owner;
        bool Fragmented{false};
        Result Actual;
    };

    auto WriteAll(Prism::SharedIoTransport Stream, std::span<const std::byte> Bytes)
        -> Net::awaitable<bool>
    {
        std::size_t Offset = 0;
        while (Offset != Bytes.size())
        {
            std::error_code Error;
            const auto Write = co_await Stream->WriteSome(Bytes.subspan(Offset));
            Error = Prism::Fault::ToNative(Write.Failure);
            const auto Count = Write.Bytes;
            if (Error || Count == 0 || Count > Bytes.size() - Offset)
                co_return false;
            Offset += Count;
        }
        co_return true;
    }

    auto ReadExact(Prism::SharedIoTransport Stream, std::span<std::byte> Bytes)
        -> Net::awaitable<bool>
    {
        std::size_t Offset = 0;
        while (Offset != Bytes.size())
        {
            std::error_code Error;
            const auto Read = co_await Stream->ReadSome(Bytes.subspan(Offset));
            Error = Prism::Fault::ToNative(Read.Failure);
            const auto Count = Read.Bytes;
            if (Error || Count == 0 || Count > Bytes.size() - Offset)
                co_return false;
            Offset += Count;
        }
        co_return true;
    }

    auto FrameWithId(std::uint8_t Command, std::uint32_t Id, std::span<const std::byte> Bytes = {})
        -> std::vector<std::byte>
    {
        std::vector<std::byte> Wire{std::byte{Command}, std::byte{static_cast<std::uint8_t>(Id >> 24)},
            std::byte{static_cast<std::uint8_t>(Id >> 16)}, std::byte{static_cast<std::uint8_t>(Id >> 8)},
            std::byte{static_cast<std::uint8_t>(Id)}, std::byte{static_cast<std::uint8_t>(Bytes.size() >> 8)},
            std::byte{static_cast<std::uint8_t>(Bytes.size())}};
        Wire.insert(Wire.end(), Bytes.begin(), Bytes.end());
        return Wire;
    }

    auto Frame(std::uint8_t Command, std::span<const std::byte> Bytes = {})
        -> std::vector<std::byte>
    {
        auto StreamId = 1U;
        if (Command == 4U)
        {
            StreamId = 0U;
        }
        return FrameWithId(Command, StreamId, Bytes);
    }

    /** @brief 保存测试读取的命令、流编号和帧负载。 */
    struct WireFrame final
    {
        std::uint8_t Command{0xff};
        std::uint32_t StreamId{0};
        std::vector<std::byte> Body;
    };

    auto ReadFrame(Prism::SharedIoTransport Stream)
        -> Net::awaitable<WireFrame>
    {
        std::array<std::byte, 7> Header{};
        if (!co_await ReadExact(Stream, Header))
            co_return WireFrame{};
        const auto Length =
            (std::to_integer<std::size_t>(Header[5]) << 8) | std::to_integer<std::size_t>(Header[6]);
        std::vector<std::byte> Body(Length);
        if (!co_await ReadExact(Stream, Body))
            co_return WireFrame{};
        const auto Id = (std::to_integer<std::uint32_t>(Header[1]) << 24) |
            (std::to_integer<std::uint32_t>(Header[2]) << 16) |
            (std::to_integer<std::uint32_t>(Header[3]) << 8) | std::to_integer<std::uint32_t>(Header[4]);
        co_return WireFrame{std::to_integer<std::uint8_t>(Header[0]), Id, std::move(Body)};
    }

    auto ReadWire(Prism::SharedIoTransport Stream)
        -> Net::awaitable<std::pair<std::uint8_t, std::vector<std::byte>>>
    {
        auto Value = co_await ReadFrame(std::move(Stream));
        co_return std::pair{Value.Command, std::move(Value.Body)};
    }

    auto Dial(std::shared_ptr<Fixture> State, const Prism::Network::Target& Target)
        -> Net::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>>
    {
        Tcp::socket Socket(co_await Net::this_coro::executor);
        boost::system::error_code Error;
        co_await Socket.async_connect(Tcp::endpoint(*Prism::Network::IpAddress(Target.Host), Target.Port),
            Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
        {
            co_return std::unexpected(
                Prism::Fault::Failure{Prism::Fault::Code::BadGateway, static_cast<std::error_code>(Error)});
        }
        State->Outbound = std::make_shared<Prism::Transport::Reliable>(std::move(Socket));
        co_return State->Outbound;
    }

    /** @brief 为根会话测试提供流出站连接。 */
    class Egress final : public Prism::Contract::StreamEgress
    {
    public:
        explicit Egress(std::weak_ptr<Fixture> State) : State_(std::move(State))
        {
        }

        auto Connect(Prism::Network::Target Target)
            -> Net::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>> override
        {
            co_return co_await Dial(State_.lock(), Target);
        }

    private:
        std::weak_ptr<Fixture> State_;
    };

    auto RunRoot(std::shared_ptr<Fixture> State)
        -> Net::awaitable<void>
    {
        auto Bytes =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 4U});
        Prism::Anytls::Ingress Factory({.Configuration = {"task-four-secret"},
            .Streams = {.Egress = std::make_shared<Egress>(State), .Bytes = Bytes}});
        auto Input = MakeStreamAcceptInput(std::move(State->Server), {});
        const auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        Input.GenerationUseState = UseState;
        auto Accepted = co_await Factory.Accept(std::move(Input));
        State->Actual.Authenticated = Accepted && Accepted->ProtocolAuthenticated;
        if (!Accepted)
            co_return;
        State->Server = Accepted->Transport();
        State->Owner = Accepted->Mux()->Session;
        Prism::Contract::MuxRootRequest Request;
        Request.Lease = std::move(Accepted->AccountLease);
        Request.GenerationUseState = UseState;
        State->Actual.RootStatus = co_await State->Owner->Run(std::move(Request));
        State->Actual.GenerationOutstanding = UseState->Outstanding();
        State->Actual.RootRetired = State->Owner->IsRetired();
        EXPECT_EQ(State->Actual.GenerationOutstanding, 0U);
        EXPECT_TRUE(State->Actual.RootRetired);
        State->Actual.RootCompleted = true;
    }

    auto RunEcho(std::shared_ptr<Fixture> State)
        -> Net::awaitable<void>
    {
        boost::system::error_code Error;
        co_await State->Acceptor.async_accept(State->EchoSocket,
            Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
            co_return;
        std::array<char, Payload.size()> Received{};
        State->Actual.TargetReceived = co_await Net::async_read(State->EchoSocket, Net::buffer(Received),
            Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
            co_return;
        EXPECT_EQ(std::string_view(Received.data(), Received.size()), Payload);
        const auto Written = co_await Net::async_write(State->EchoSocket, Net::buffer(Received),
            Net::redirect_error(Net::use_awaitable, Error));
        if (Error || Written != Received.size())
            co_return;
        State->EchoSocket.shutdown(Tcp::socket::shutdown_send, Error);
        if (Error)
            co_return;
        std::array<char, 1> Tail{};
        const auto Count = co_await State->EchoSocket.async_read_some(Net::buffer(Tail),
            Net::redirect_error(Net::use_awaitable, Error));
        State->Actual.TargetEof = Count == 0U && Error == Net::error::eof;
        (void)State->TargetDone.try_send(boost::system::error_code{});
    }

    auto RunClient(std::shared_ptr<Fixture> State)
        -> Net::awaitable<void>
    {
        std::string Auth;
        EXPECT_EQ(Prism::Anytls::BuildAuthFrame("task-four-secret", 0, Auth), Prism::Error::None);
        const auto AuthBytes = std::as_bytes(std::span(Auth));
        if (!co_await WriteAll(State->Client, AuthBytes))
            co_return;
        constexpr std::string_view SettingsText{"v=2\nclient=task4\n"};
        const auto Settings = Frame(4, std::as_bytes(std::span(SettingsText)));
        if (!co_await WriteAll(State->Client, Settings))
            co_return;
        auto [Command, SettingsPayload] = co_await ReadWire(State->Client);
        State->Actual.Settings = Command == 10;
        const auto Syn = Frame(1);
        if (!co_await WriteAll(State->Client, Syn))
            co_return;
        const auto Port = State->Acceptor.local_endpoint().port();
        std::vector<std::byte> Target{std::byte{1}, std::byte{127}, std::byte{0}, std::byte{0}, std::byte{1},
            std::byte{static_cast<std::uint8_t>(Port >> 8)}, std::byte{static_cast<std::uint8_t>(Port)}};
        const auto PayloadBytes = std::as_bytes(std::span(Payload));
        Target.insert(Target.end(), PayloadBytes.begin(), PayloadBytes.end());
        if (State->Fragmented)
        {
            const auto First = Frame(2, std::span(Target).first(3));
            const auto Second = Frame(2, std::span(Target).subspan(3));
            if (!co_await WriteAll(State->Client, First))
                co_return;
            if (!co_await WriteAll(State->Client, Second))
                co_return;
        }
        else
        {
            const auto First = Frame(2, Target);
            if (!co_await WriteAll(State->Client, First))
                co_return;
        }
        std::vector<std::byte> Received;
        for (std::size_t Index = 0; Index < PayloadBytes.size() + 2U; ++Index)
        {
            const auto Value = co_await ReadFrame(State->Client);
            if (Value.StreamId != 1U)
                break;
            if (Value.Command == 7 && !State->Actual.SynAck && Received.empty() && Value.Body.empty())
            {
                State->Actual.SynAck = true;
                continue;
            }
            if (Value.Command == 2 && State->Actual.SynAck && !Value.Body.empty())
            {
                if (Value.Body.size() > PayloadBytes.size() - Received.size())
                    break;
                Received.insert(Received.end(), Value.Body.begin(), Value.Body.end());
                State->Actual.Echo = Received.size() == PayloadBytes.size() &&
                    std::equal(Received.begin(), Received.end(), PayloadBytes.begin(), PayloadBytes.end());
                continue;
            }
            if (Value.Command == 3 && Value.Body.empty() && State->Actual.Echo)
            {
                State->Actual.ServerFin = true;
                break;
            }
            break;
        }
        if (!State->Actual.ServerFin)
            co_return;
        const auto ClientFin = Frame(3);
        State->Actual.ClientFin = co_await WriteAll(State->Client, ClientFin);
        if (!State->Actual.ClientFin)
            co_return;
        boost::system::error_code Error;
        co_await State->TargetDone.async_receive(Net::redirect_error(Net::use_awaitable, Error));
        if (Error || !State->Actual.TargetEof)
            co_return;
        State->Actual.CarrierShutdown = bool(co_await State->Client->WriteShutdown());
    }

    enum class InvalidInput : std::uint8_t
    {
        DuplicateSettings,
        SettingsWithNonzeroStream,
        SynWithZeroStream,
        SynWithoutSettings,
        SynWithDuplicateOrBackwardStream,
        SynWithPayload,
    };

    auto RunInvalidClient(std::shared_ptr<Fixture> State, InvalidInput Input)
        -> Net::awaitable<void>
    {
        std::string Auth;
        if (Prism::Anytls::BuildAuthFrame("task-four-secret", 0, Auth) != Prism::Error::None ||
            !co_await WriteAll(State->Client, std::as_bytes(std::span(Auth))))
        {
            co_return;
        }
        constexpr std::string_view SettingsText{"v=2\nclient=invalid-input\n"};
        const auto SettingsBytes = std::as_bytes(std::span(SettingsText));
        if (Input != InvalidInput::SynWithoutSettings)
        {
            if (!co_await WriteAll(State->Client, Frame(4, SettingsBytes)))
                co_return;
            const auto [Command, Body] = co_await ReadWire(State->Client);
            if (Command != 10 || Body.empty())
                co_return;
        }
        if (Input == InvalidInput::DuplicateSettings)
        {
            if (!co_await WriteAll(State->Client, FrameWithId(4, 0, SettingsBytes)))
                co_return;
        }
        else if (Input == InvalidInput::SettingsWithNonzeroStream)
        {
            if (!co_await WriteAll(State->Client, FrameWithId(4, 7, SettingsBytes)))
                co_return;
        }
        else if (Input == InvalidInput::SynWithoutSettings)
        {
            if (!co_await WriteAll(State->Client, FrameWithId(1, 1)))
                co_return;
        }
        else if (Input == InvalidInput::SynWithDuplicateOrBackwardStream)
        {
            if (!co_await WriteAll(State->Client, FrameWithId(1, 3)) ||
                !co_await WriteAll(State->Client, FrameWithId(1, 2)))
                co_return;
        }
        else if (Input == InvalidInput::SynWithPayload)
        {
            const std::array<std::byte, 1> PayloadBytes{std::byte{0x42}};
            if (!co_await WriteAll(State->Client, FrameWithId(1, 1, PayloadBytes)))
                co_return;
        }
        else
        {
            if (!co_await WriteAll(State->Client, FrameWithId(1, 0)))
                co_return;
        }
        const auto [Command, Body] = co_await ReadWire(State->Client);
        State->Actual.AlertCommand = Command;
        State->Actual.AlertPayload = Body;
        (void)State->Client->Close();
    }

    auto Watchdog(std::shared_ptr<Fixture> State)
        -> Net::awaitable<void>
    {
        if (State->Actual.Completed >= 3U)
            co_return;
        State->Deadline.expires_after(std::chrono::milliseconds(400));
        boost::system::error_code Error;
        co_await State->Deadline.async_wait(Net::redirect_error(Net::use_awaitable, Error));
        if (!Error)
        {
            State->Actual.TimedOut = true;
            State->Close();
        }
    }

    auto Scenario(bool Fragmented)
        -> Result
    {
        Net::io_context Io;
        auto State = std::make_shared<Fixture>(Io.get_executor());
        State->Fragmented = Fragmented;
        const auto Complete = [State](std::exception_ptr Failure)
        {
            ++State->Actual.Completed;
            if (Failure)
            {
                if (!State->Actual.Failure)
                    State->Actual.Failure = Failure;
                State->Close();
            }
            if (State->Actual.Completed == 3U)
                (void)State->Deadline.cancel();
        };
        Net::co_spawn(Io, RunRoot(State), Complete);
        Net::co_spawn(Io, RunEcho(State), Complete);
        Net::co_spawn(Io, RunClient(State), Complete);
        Net::co_spawn(Io, Watchdog(State), Complete);
        Io.run();
        State->Close();
        return State->Actual;
    }

    auto InvalidScenario(InvalidInput Input)
        -> Result
    {
        Net::io_context Io;
        auto State = std::make_shared<Fixture>(Io.get_executor());
        const auto Complete = [State](std::exception_ptr Failure)
        {
            ++State->Actual.Completed;
            if (Failure)
            {
                State->Actual.Failure = Failure;
                State->Close();
            }
        };
        Net::co_spawn(Io, RunRoot(State), Complete);
        Net::co_spawn(Io, RunInvalidClient(State, Input), Complete);
        Io.run();
        const auto Actual = State->Actual;
        State->Close();
        return Actual;
    }

    /** @brief 保存帧写入场景的载体、任务和结果。 */
    struct WriterFixture final
    {
        Prism::SharedIoTransport Client, Server;
        std::shared_ptr<Prism::Contract::MuxSession> Owner;
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Tasks;
        std::array<std::byte, 46> Wire{};
        bool Accepted{false}, Read{false};
        std::size_t Writes{0};
        std::exception_ptr Failure;
    };

    auto WriteOne(std::shared_ptr<Prism::Anytls::Detail::FrameWrite> State, std::uint32_t Id)
        -> Net::awaitable<bool>
    {
        const auto Data = std::as_bytes(std::span(Payload));
        co_return (co_await State->Send(
                       {Prism::Anytls::Command::Push, Id, std::vector<std::byte>(Data.begin(), Data.end())}))
            .Failure.Succeeded();
    }

    auto WriterServer(std::shared_ptr<WriterFixture> WriterState)
        -> Net::awaitable<void>
    {
        Prism::Anytls::Ingress Factory({.Configuration = {"task-four-secret"},
            .Streams = {.Egress = std::make_shared<Egress>(std::weak_ptr<Fixture>{})}});
        auto Input = MakeStreamAcceptInput(std::move(WriterState->Server), {});
        Input.GenerationUseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto Plane = co_await Factory.Accept(std::move(Input));
        WriterState->Accepted = bool(Plane);
        if (!Plane)
            co_return;
        WriterState->Server = Plane->Transport();
        WriterState->Owner = Plane->Mux()->Session;
        auto Connection = Plane->Transport();
        WriterState->Tasks = std::make_shared<Prism::Lifecycle::TaskRegistry>(Connection->Executor());
        auto State = std::make_shared<Prism::Anytls::Detail::FrameWrite>(Connection, WriterState->Tasks);
        const auto Complete = [WriterState](std::exception_ptr Failure, bool Written)
        {
            if (Written)
                ++WriterState->Writes;
            if (Failure)
                WriterState->Failure = Failure;
        };
        Net::co_spawn(Connection->Executor(), WriteOne(State, 1), Complete);
        Net::co_spawn(Connection->Executor(), WriteOne(State, 3), Complete);
    }

    auto WriterClient(std::shared_ptr<WriterFixture> Fixture)
        -> Net::awaitable<void>
    {
        std::string Auth;
        (void)Prism::Anytls::BuildAuthFrame("task-four-secret", 0, Auth);
        EXPECT_TRUE(co_await WriteAll(Fixture->Client, std::as_bytes(std::span(Auth))));
        Fixture->Read = co_await ReadExact(Fixture->Client, Fixture->Wire);
        (void)Fixture->Client->Close();
        (void)Fixture->Server->Close();
    }

    auto VerifyTargetScenario(const Result& Actual)
        -> void
    {
        ASSERT_TRUE(Actual.Authenticated);
        ASSERT_TRUE(Actual.Settings);
        EXPECT_TRUE(Actual.SynAck);
        EXPECT_EQ(Actual.TargetReceived, Payload.size());
        EXPECT_TRUE(Actual.Echo);
        EXPECT_TRUE(Actual.ServerFin);
        EXPECT_TRUE(Actual.ClientFin);
        EXPECT_TRUE(Actual.TargetEof);
        EXPECT_TRUE(Actual.CarrierShutdown);
        EXPECT_FALSE(Actual.TimedOut);
        EXPECT_FALSE(Actual.Failure);
        ASSERT_TRUE(Actual.RootCompleted);
        ASSERT_TRUE(Actual.RootStatus) << "code=" << static_cast<unsigned>(Actual.RootStatus.error().Code);
        EXPECT_TRUE(Actual.RootRetired);
        EXPECT_EQ(Actual.GenerationOutstanding, 0U);
        EXPECT_EQ(Actual.Completed, 4U);
    }
} // namespace

TEST(AnytlsSessionOwner, FirstTargetFramePreservesLiteralTrailingPayload)
{
    VerifyTargetScenario(Scenario(false));
}

TEST(AnytlsSessionOwner, FragmentedTargetPreservesLiteralTrailingPayload)
{
    VerifyTargetScenario(Scenario(true));
}

TEST(AnytlsSessionOwner, ConcurrentPartialWritesPreserveWholeLiteralFrames)
{
    Net::io_context Io;
    auto Fixture = std::make_shared<WriterFixture>();
    auto [Client, Server] = Prism::MakeMemoryPair(Io.get_executor());
    Fixture->Client = std::make_shared<Prism::MemStream>(std::move(Client));
    Fixture->Server = std::make_shared<PartialWriter>(std::make_shared<Prism::MemStream>(std::move(Server)));
    const auto Complete = [Fixture](std::exception_ptr Failure)
    {
        if (Failure)
            Fixture->Failure = Failure;
    };
    Net::co_spawn(Io, WriterServer(Fixture), Complete);
    Net::co_spawn(Io, WriterClient(Fixture), Complete);
    Io.run();
    ASSERT_TRUE(Fixture->Accepted);
    ASSERT_TRUE(Fixture->Read);
    EXPECT_EQ(Fixture->Writes, 2);
    EXPECT_FALSE(Fixture->Failure);
    const auto A = Frame(2, std::as_bytes(std::span(Payload)));
    auto B = A;
    B[4] = std::byte{3};
    auto AB = A;
    AB.insert(AB.end(), B.begin(), B.end());
    auto BA = B;
    BA.insert(BA.end(), A.begin(), A.end());
    EXPECT_TRUE(std::equal(Fixture->Wire.begin(), Fixture->Wire.end(), AB.begin()) ||
        std::equal(Fixture->Wire.begin(), Fixture->Wire.end(), BA.begin()));
    Fixture.reset();
}

TEST(AnytlsSessionOwner, PendingFrameWriterSendCompletesAfterCloseCancellation)
{
    Net::io_context Io;
    auto [ClientRaw, ServerRaw] = Prism::MakeMemoryPair(Io.get_executor());
    auto Client = std::make_shared<Prism::MemStream>(std::move(ClientRaw));
    auto Underlying = std::make_shared<Prism::MemStream>(std::move(ServerRaw));
    auto Pending = std::make_shared<PendingWriter>(Underlying);
    auto Tasks = std::make_shared<Prism::Lifecycle::TaskRegistry>(Io.get_executor());
    auto Writer = std::make_shared<Prism::Anytls::Detail::FrameWrite>(Pending, Tasks);
    bool Started = false;
    bool Completed = false;
    Prism::Fault::Failure SendFailure;
    std::exception_ptr Failure;
    auto Send = [&]() -> Net::awaitable<void>
    {
        const auto Data = std::as_bytes(std::span(Payload));
        const auto Result = co_await Writer->Send(
            {Prism::Anytls::Command::Push, 1, std::vector<std::byte>(Data.begin(), Data.end())});
        Completed = true;
        SendFailure = Result.Failure;
    };
    auto Close = [&]() -> Net::awaitable<void>
    {
        co_await Pending->WaitStarted();
        Started = true;
        (void)Writer->Close();
        (void)Tasks->Cancel();
    };
    const auto Complete = [&](std::exception_ptr Error)
    {
        if (Error)
            Failure = std::move(Error);
    };
    Net::co_spawn(Io, Send(), Complete);
    Net::co_spawn(Io, Close(), Complete);
    Io.run();
    EXPECT_TRUE(Started);
    EXPECT_TRUE(Pending->Canceled());
    EXPECT_TRUE(Completed);
    EXPECT_EQ(SendFailure.Code, Prism::Fault::Code::Canceled);
    EXPECT_FALSE(Failure);
    (void)Writer->Close();
    (void)Client->Close();
}

TEST(AnytlsSessionOwner, RejectsInvalidSettingsAndSynWithTypedAlert)
{
    /** @brief 保存无效输入与预期告警原因。 */
    struct Case final
    {
        InvalidInput Input;
        std::string_view Reason;
    };

    constexpr std::array Cases{Case{InvalidInput::DuplicateSettings, "InvalidSettings"},
        Case{InvalidInput::SettingsWithNonzeroStream, "InvalidSettings"},
        Case{InvalidInput::SynWithZeroStream, "InvalidStreamIdOrSettings"},
        Case{InvalidInput::SynWithoutSettings, "InvalidStreamIdOrSettings"},
        Case{InvalidInput::SynWithDuplicateOrBackwardStream, "InvalidStreamIdOrSettings"},
        Case{InvalidInput::SynWithPayload, "InvalidStreamIdOrSettings"}};
    for (const auto& Value : Cases)
    {
        const auto Actual = InvalidScenario(Value.Input);
        ASSERT_FALSE(Actual.Failure);
        ASSERT_TRUE(Actual.Authenticated);
        ASSERT_TRUE(Actual.RootCompleted);
        ASSERT_FALSE(Actual.RootStatus);
        EXPECT_EQ(Actual.RootStatus.error().Code, Prism::Fault::Code::ProtocolError);
        EXPECT_EQ(Actual.AlertCommand, 5U);
        const auto Expected = std::as_bytes(std::span(Value.Reason));
        ASSERT_EQ(Actual.AlertPayload.size(), Expected.size());
        EXPECT_TRUE(std::equal(Actual.AlertPayload.begin(), Actual.AlertPayload.end(), Expected.begin()));
    }
}
