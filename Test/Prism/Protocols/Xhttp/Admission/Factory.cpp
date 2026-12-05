/**
 * @file Factory.cpp
 * @brief XHTTP 工厂和 Split 模式端到端测试。
 */
#include "../Core/Factory.hpp"

#include <variant>

TEST(XhttpNgxE2E, ClientFactoryProvidesStreamOneTransport)
{
    auto IoContext = std::make_shared<Net::io_context>();
    auto ServerContext = std::make_shared<SSL::context>(SSL::context::tlsv13);
    LoadSelfSigned(*ServerContext);
    auto ClientContext = std::make_shared<SSL::context>(SSL::context::tlsv13_client);
    ClientContext->set_verify_mode(SSL::verify_none);

    auto [ClientRaw, ServerRaw] = MakeLoopbackCarriers(IoContext->get_executor());
    const std::weak_ptr<Prism::IoCarrier> ClientWeak = ClientRaw;
    const std::weak_ptr<Prism::IoCarrier> ServerWeak = ServerRaw;
    Xhttp::Config Config;
    const std::string Payload = "xhttp-client-factory-echo";
    auto ClientSucceeded = std::make_shared<bool>(false);
    auto ServerSucceeded = std::make_shared<bool>(false);
    auto TimedOut = std::make_shared<bool>(false);
    auto Trace = std::make_shared<FactoryScenarioRequest::SplitTrace>();
    FactoryScenarioRequest Request{IoContext->get_executor(),
                                   std::move(ClientRaw),
                                   std::move(ServerRaw),
                                   ClientContext,
                                   ServerContext,
                                   Config,
                                   Payload,
                                   ClientSucceeded,
                                   ServerSucceeded,
                                   TimedOut,
                                   Trace};

    RunCoroutine(IoContext, RunFactoryScenario(std::move(Request)));
    EXPECT_FALSE(*TimedOut);
    EXPECT_TRUE(*ServerSucceeded) << " clientSucceeded=" << *ClientSucceeded
                                  << " clientStage=" << Trace->ClientStage
                                  << " clientBytes=" << Trace->ClientBytes
                                  << " clientError=" << Trace->ClientError << " timedOut=" << *TimedOut
                                  << " serverStage=" << Trace->ServerStage
                                  << " serverBytes=" << Trace->ServerBytes
                                  << " serverError=" << Trace->ServerError
                                  << " serverRetirementError=" << Trace->ServerRetirementError
                                  << " exception=" << Trace->Exception;
    EXPECT_TRUE(*ClientSucceeded) << " clientStage=" << Trace->ClientStage
                                  << " clientBytes=" << Trace->ClientBytes
                                  << " clientError=" << Trace->ClientError;
    EXPECT_TRUE(ClientWeak.expired());
    EXPECT_TRUE(ServerWeak.expired());
}

TEST(XhttpNgxE2E, SplitModesEcho)
{
    for (const auto Mode : {"StreamUp", "PacketUp"})
    {
        auto IoContext = std::make_shared<Net::io_context>();
        auto ServerContext = std::make_shared<SSL::context>(SSL::context::tlsv13);
        LoadSelfSigned(*ServerContext);
        auto ClientContext = std::make_shared<SSL::context>(SSL::context::tlsv13_client);
        ClientContext->set_verify_mode(SSL::verify_none);

        auto [ClientRaw, ServerRaw] = MakeLoopbackCarriers(IoContext->get_executor());
        const std::weak_ptr<Prism::IoCarrier> ClientWeak = ClientRaw;
        const std::weak_ptr<Prism::IoCarrier> ServerWeak = ServerRaw;
        Xhttp::Config Config;
        Config.Path = "/xhttp";
        Config.Mode = Mode;
        const std::string Payload = std::string("xhttp-") + Mode + "-echo";
        auto ClientSucceeded = std::make_shared<bool>(false);
        auto ServerSucceeded = std::make_shared<bool>(false);
        auto TimedOut = std::make_shared<bool>(false);
        auto Trace = std::make_shared<FactoryScenarioRequest::SplitTrace>();
        FactoryScenarioRequest Request{IoContext->get_executor(),
                                       ClientRaw,
                                       ServerRaw,
                                       ClientContext,
                                       ServerContext,
                                       Config,
                                       Payload,
                                       ClientSucceeded,
                                       ServerSucceeded,
                                       TimedOut,
                                       Trace};

        RunCoroutine(IoContext, RunSplitScenario(std::move(Request)));
        EXPECT_FALSE(*TimedOut) << Mode;
        EXPECT_TRUE(*ServerSucceeded) << Mode;
        EXPECT_TRUE(*ClientSucceeded) << Mode;
        if (!*ServerSucceeded || !*ClientSucceeded)
        {
            ADD_FAILURE() << Mode << " clientStage=" << Trace->ClientStage
                          << " serverStage=" << Trace->ServerStage << " clientBytes=" << Trace->ClientBytes
                          << " serverBytes=" << Trace->ServerBytes << " clientError=" << Trace->ClientError
                          << " serverError=" << Trace->ServerError
                          << " serverRetirementError=" << Trace->ServerRetirementError
                          << " clientHash=" << Trace->ClientHash << " serverHash=" << Trace->ServerHash
                          << " exception=" << Trace->Exception;
        }
        ClientRaw.reset();
        ServerRaw.reset();
        EXPECT_TRUE(ClientWeak.expired()) << Mode;
        EXPECT_TRUE(ServerWeak.expired()) << Mode;
    }
}

namespace
{
    /** @brief 记录客户端窗口的流标识、帧和载荷。 */
    struct ClientWindowTrace final
    {
        std::int32_t StreamId{-1};
        std::vector<std::size_t> DataFrames;
        std::vector<std::byte> Payload;
        std::size_t EndCount{0};
        bool ResponseStarted{false};
        bool ResponseFinished{false};
        bool TimedOut{false};
    };

    enum class WindowPeerAction : std::uint8_t
    {
        Echo,
        Reset,
        Close
    };

    /** @brief 保存客户端窗口对端使用的载体、上下文和记录。 */
    struct ClientWindowPeerRequest final
    {
        SharedIoCarrier Raw;
        SharedSslContext Context;
        std::shared_ptr<ClientWindowTrace> Trace;
        WindowPeerAction Action;
    };

    using PeerTlsStream = SSL::stream<Prism::Transport::Connector>;

    [[nodiscard]] auto FlushClientWindowPeer(PeerTlsStream& Peer, Http2::Session& Session)
        -> Net::awaitable<bool>
    {
        std::vector<std::byte> Wire;
        (void)Session.Collect(Wire);
        boost::system::error_code Error;
        co_return co_await WriteHttp2Wire(Peer, Wire, Error);
    }

    auto ObserveClientWindowPeer(Http2::Session& Session, const std::shared_ptr<ClientWindowTrace>& Trace)
        -> void
    {
        Session.OnHeaders = [Trace](std::int32_t StreamId, const Http2::HeaderList&, bool)
        { Trace->StreamId = StreamId; };
        Session.OnData = [Trace](std::int32_t, std::span<const std::byte> Data)
        {
            if (Data.empty())
                return;
            Trace->DataFrames.push_back(Data.size());
            Trace->Payload.insert(Trace->Payload.end(), Data.begin(), Data.end());
        };
        Session.OnStreamClose = [Trace](const Http2::StreamReceiveClosure& Event)
        {
            if (Event.Kind == Http2::StreamReceiveClosureKind::EndStream)
                ++Trace->EndCount;
        };
    }

    [[nodiscard]] auto AdvanceClientWindowPeer(Http2::Session& Session, ClientWindowTrace& Trace)
        -> bool
    {
        if (Trace.StreamId < 0)
            return true;
        if (!Trace.ResponseStarted)
        {
            Trace.ResponseStarted =
                Session.SubmitHeaders(Trace.StreamId, {{":status", "200"}}, false).has_value();
            if (!Trace.ResponseStarted)
                return false;
        }
        if (Trace.EndCount == 0U)
            return true;
        Trace.ResponseFinished =
            Session.SubmitData(Trace.StreamId, Trace.Payload, true) == Http2::SubmitDataStatus::Accepted;
        return Trace.ResponseFinished;
    }

    auto RunClientWindowPeer(ClientWindowPeerRequest Request)
        -> Net::awaitable<void>
    {
        PeerTlsStream Peer(Prism::Transport::Connector(std::move(Request.Raw)), *Request.Context);
        boost::system::error_code Error;
        co_await Peer.async_handshake(SSL::stream_base::server,
                                      Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
            co_return;

        auto Credit = Http2::ReceiveCreditPolicy::Deferred;
        if (Request.Action == WindowPeerAction::Echo)
        {
            Credit = Http2::ReceiveCreditPolicy::Automatic;
        }
        Http2::Session Session(Peer.get_executor(), true, Credit);
        ObserveClientWindowPeer(Session, Request.Trace);
        constexpr Http2::SettingsEntry Window{Http2::SettingsInitialWindowSize, 1024U};
        Session.SendSettings(std::span{&Window, 1U});
        if (!(co_await FlushClientWindowPeer(Peer, Session)))
            co_return;

        std::array<std::byte, 8192> Input{};
        Net::steady_timer Deadline(Peer.get_executor());
        Deadline.expires_after(std::chrono::seconds(5));
        while (!Request.Trace->ResponseFinished)
        {
            auto Receive =
                Peer.async_read_some(Net::buffer(Input), Net::redirect_error(Net::use_awaitable, Error));
            const auto Event = co_await (std::move(Receive) || Deadline.async_wait(Net::use_awaitable));
            if (Event.index() == 1U)
            {
                Request.Trace->TimedOut = true;
                ADD_FAILURE() << "peer progressed through 200=" << Request.Trace->ResponseStarted
                              << " accepted DATA bytes=" << Request.Trace->Payload.size();
                if (Request.Trace->StreamId > 0)
                {
                    const auto Reset = Session.ResetStream(Request.Trace->StreamId, Http2::ErrorCancel);
                    EXPECT_TRUE(Reset.has_value());
                    EXPECT_TRUE(co_await FlushClientWindowPeer(Peer, Session));
                }
                co_return;
            }
            const auto Read = std::get<0>(Event);
            if (Error || Read == 0U)
                co_return;
            std::error_code FeedError;
            if (!Session.Feed(std::span{Input}.first(Read), FeedError))
                co_return;
            if (!Request.Trace->Payload.empty())
            {
                if (Request.Action == WindowPeerAction::Reset)
                {
                    EXPECT_TRUE(Session.ResetStream(Request.Trace->StreamId, Http2::ErrorCancel).has_value());
                    EXPECT_TRUE(co_await FlushClientWindowPeer(Peer, Session));
                    co_return;
                }
                if (Request.Action == WindowPeerAction::Close)
                {
                    EXPECT_TRUE(Peer.next_layer().Carrier().Close().has_value());
                    co_return;
                }
            }
            if (!AdvanceClientWindowPeer(Session, *Request.Trace))
                co_return;
            if (!(co_await FlushClientWindowPeer(Peer, Session)))
                co_return;
        }
    }

    auto RunClientWindowScenario(FactoryClientRequest ClientRequest, ClientWindowPeerRequest PeerRequest)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        const auto ClientRaw = ClientRequest.Raw;
        const auto ServerRaw = PeerRequest.Raw;
        auto Client = Net::co_spawn(Executor, RunFactoryClient(std::move(ClientRequest)), Net::use_awaitable);
        auto Server =
            Net::co_spawn(Executor, RunClientWindowPeer(std::move(PeerRequest)), Net::use_awaitable);
        co_await (std::move(Client) && std::move(Server));
        const auto ClosedClient = co_await CloseAndDrainXhttp(ClientRaw);
        const auto ClosedServer = co_await CloseAndDrainXhttp(ServerRaw);
        EXPECT_TRUE(ClosedClient.has_value());
        EXPECT_TRUE(ClosedServer.has_value());
    }

    /** @brief 保存客户端窗口场景的载荷和双端观察状态。 */
    struct ClientWindowCase final
    {
        std::string Payload;
        std::shared_ptr<ClientWindowTrace> Peer;
        std::shared_ptr<FactoryScenarioRequest::SplitTrace> Client;
        bool ClientSucceeded;
    };

    [[nodiscard]] auto RunClientWindowCase(WindowPeerAction Action)
        -> ClientWindowCase
    {
        auto IoContext = std::make_shared<Net::io_context>();
        auto ServerContext = std::make_shared<SSL::context>(SSL::context::tlsv13);
        LoadSelfSigned(*ServerContext);
        auto ClientContext = std::make_shared<SSL::context>(SSL::context::tlsv13_client);
        ClientContext->set_verify_mode(SSL::verify_none);

        auto [ClientRaw, ServerRaw] = MakeLoopbackCarriers(IoContext->get_executor());
        auto ClientSucceeded = std::make_shared<bool>(false);
        auto FactoryTrace = std::make_shared<FactoryScenarioRequest::SplitTrace>();
        auto PeerTrace = std::make_shared<ClientWindowTrace>();
        std::string Payload;
        for (const auto Chunk : {'a', 'b', 'c', 'd'})
            Payload.append(1024U, Chunk);

        RunCoroutine(IoContext,
                     RunClientWindowScenario(
                         FactoryClientRequest{std::move(ClientRaw), ClientContext, Xhttp::Config{},
                                              "example.com", Payload, ClientSucceeded, FactoryTrace},
                         ClientWindowPeerRequest{std::move(ServerRaw), ServerContext, PeerTrace, Action}));
        return {std::move(Payload), std::move(PeerTrace), std::move(FactoryTrace), *ClientSucceeded};
    }
} // namespace

TEST(XhttpNgxE2E, StreamOneClientProgressesUnderSmallPeerWindow)
{
    const auto Result = RunClientWindowCase(WindowPeerAction::Echo);
    const auto& PeerTrace = Result.Peer;
    const auto& Payload = Result.Payload;
    const auto& FactoryTrace = Result.Client;
    EXPECT_TRUE(PeerTrace->ResponseStarted);
    EXPECT_FALSE(PeerTrace->TimedOut)
        << "clientStage=" << FactoryTrace->ClientStage << " acceptedBytes=" << PeerTrace->Payload.size();
    EXPECT_EQ(PeerTrace->DataFrames, std::vector<std::size_t>(4U, 1024U));
    EXPECT_EQ(PeerTrace->Payload.size(), Payload.size());
    EXPECT_TRUE(HasPayload(PeerTrace->Payload, Payload));
    EXPECT_EQ(PeerTrace->EndCount, 1U);
    EXPECT_TRUE(PeerTrace->ResponseFinished);
    EXPECT_TRUE(Result.ClientSucceeded)
        << "clientStage=" << FactoryTrace->ClientStage << " clientError=" << FactoryTrace->ClientError;
}

TEST(XhttpNgxE2E, StreamOneClientResetPreservesFlushedPrefix)
{
    const auto Result = RunClientWindowCase(WindowPeerAction::Reset);
    EXPECT_TRUE(Result.Peer->ResponseStarted);
    EXPECT_FALSE(Result.Peer->TimedOut);
    EXPECT_EQ(Result.Peer->DataFrames, std::vector<std::size_t>{1024U});
    EXPECT_EQ(Result.Peer->EndCount, 0U);
    EXPECT_FALSE(Result.ClientSucceeded);
    EXPECT_EQ(Result.Client->ClientStage, "write:failed");
    EXPECT_EQ(Result.Client->ClientBytes, 1024U);
    EXPECT_EQ(
        Result.Client->ClientError,
        ErrorText(Prism::Fault::ToNative(Prism::Fault::Failure{Prism::Fault::Code::ConnectionAborted})));
}

TEST(XhttpNgxE2E, StreamOneClientTransportCloseReleasesCreditWait)
{
    const auto Result = RunClientWindowCase(WindowPeerAction::Close);
    EXPECT_TRUE(Result.Peer->ResponseStarted);
    EXPECT_FALSE(Result.Peer->TimedOut);
    EXPECT_EQ(Result.Peer->DataFrames, std::vector<std::size_t>{1024U});
    EXPECT_FALSE(Result.ClientSucceeded);
    EXPECT_EQ(Result.Client->ClientStage, "write:failed");
    EXPECT_EQ(Result.Client->ClientBytes, 1024U);
}
