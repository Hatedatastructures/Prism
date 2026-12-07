/**
 * @file OwnerAudit.cpp
 * @brief Mux 会话所有权及关闭回执测试。
 */
#include <Prism/Protocols/Transport/Mux/Root/Session.hpp>
#include <Prism/Protocols/Transport/Mux/Smux/Smux.hpp>

#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <memory>
#include <optional>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>

#include "../Read/RootAccess.hpp"
#include "../Session/SessKit.hpp"

namespace
{
    namespace Net = boost::asio;
    using MuxSession = Prism::Mux::Smux::Session<>;

    /** @brief 保存所有权测试的事件循环、会话引用和结果位置。 */
    struct OwnershipAuditRequest final
    {
        Net::io_context& IoContext;
        std::weak_ptr<MuxSession>& WeakSession;
        bool& Connected;
        bool& Opened;
    };

    template <typename Wrapper>
    auto BindMux(Wrapper& Value, Prism::SharedIoTransport Raw, const Prism::Mux::SessionOptions& Options = {})
        -> std::expected<void, Prism::Fault::Failure>
    {
        if constexpr (requires { Value.Connect(Raw, Options); })
            return Value.Connect(std::move(Raw), Options);
        else
            return Value.Accept(std::move(Raw), Options);
    }

    auto ClosePeer(Prism::SharedIoTransport Peer)
        -> Net::awaitable<void>
    {
        const auto Closed = Peer->Close();
        EXPECT_TRUE(Closed);
        const auto Activity = Peer->Activity();
        const auto Drained = co_await Activity->Drain();
        EXPECT_TRUE(Drained);
        EXPECT_TRUE(Activity->IsRetired());
    }

    template <typename Wrapper>
    auto ExerciseReplacementSession(Wrapper& Value, Prism::SharedIoTransport Peer, bool& Opened)
        -> Net::awaitable<void>
    {
        const auto Session = Value.Session();
        const auto Stream = co_await Session->OpenStream();
        Opened = static_cast<bool>(Stream);
        const auto Requested = Value.Close();
        EXPECT_TRUE(Requested);
        const auto Drained = co_await Session->Close();
        EXPECT_TRUE(Drained);
        EXPECT_TRUE(Session->IsRetired());
        co_await ClosePeer(std::move(Peer));
    }

    template <typename Wrapper>
    auto CheckClosedBinding(Wrapper& Value)
        -> void
    {
        auto Storage = std::make_shared<Prism::Executor::CloseStore>();
        auto Context = Prism::Executor::IoContextOwner::Create(Storage);
        auto [RawWire, PeerWire] = Prism::MakeMemoryPair(Context->Io.get_executor());
        auto Raw = std::make_shared<Prism::MemStream>(std::move(RawWire));
        auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerWire));
        const auto Original = Value.Session();
        ASSERT_TRUE(Raw->Close());
        Context->Io.run();
        ASSERT_FALSE(Raw->IsOpen());
        Context->Io.restart();
        const auto Bound = BindMux(Value, Raw);
        ASSERT_FALSE(Bound);
        EXPECT_EQ(Bound.error().Code, Prism::Fault::Code::Blocked);
        EXPECT_EQ(Value.Session(), Original);
        EXPECT_GT(Storage->Pending(), 0U);
        std::exception_ptr Error;
        Net::co_spawn(Context->Io, ClosePeer(Peer),
            [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
        Context->Io.run();
        EXPECT_FALSE(Error);
        EXPECT_EQ(Storage->Pending(), 0U);
    }

    template <typename Wrapper>
    auto CheckReplacementReceipt()
        -> void
    {
        auto OldStorage = std::make_shared<Prism::Executor::CloseStore>();
        auto OldContext = Prism::Executor::IoContextOwner::Create(OldStorage);
        auto NewStorage = std::make_shared<Prism::Executor::CloseStore>();
        auto NewContext = Prism::Executor::IoContextOwner::Create(NewStorage);
        auto [OldWire, OldOther] = Prism::MakeMemoryPair(OldContext->Io.get_executor());
        auto [NewWire, NewOther] = Prism::MakeMemoryPair(NewContext->Io.get_executor());
        auto OldRaw = std::make_shared<Prism::MemStream>(std::move(OldWire));
        auto OldPeer = std::make_shared<Prism::MemStream>(std::move(OldOther));
        auto NewRaw = std::make_shared<Prism::MemStream>(std::move(NewWire));
        auto NewPeer = std::make_shared<Prism::MemStream>(std::move(NewOther));
        Wrapper Value;
        const auto Initial = BindMux(Value, OldRaw);
        ASSERT_TRUE(Initial);
        auto Previous = Value.Session();
        ASSERT_TRUE(Previous);
        const auto OldWeak = std::weak_ptr{Previous};
        Wrapper Unbound;
        CheckClosedBinding(Unbound);
        const auto SharedWire = BindMux(Value, OldRaw);
        EXPECT_FALSE(SharedWire);
        if (!SharedWire)
            EXPECT_EQ(SharedWire.error().Code, Prism::Fault::Code::InvalidArgument);
        EXPECT_EQ(Value.Session(), Previous);
        Prism::Mux::SessionOptions Reused;
        Reused.Registry = Previous->Tasks();
        const auto SharedScope = BindMux(Value, NewRaw, Reused);
        EXPECT_FALSE(SharedScope);
        if (!SharedScope)
            EXPECT_EQ(SharedScope.error().Code, Prism::Fault::Code::InvalidArgument);
        EXPECT_EQ(Value.Session(), Previous);

        Prism::Mux::SessionOptions NewOptions;
        NewOptions.Registry = std::make_shared<Prism::Lifecycle::TaskRegistry>(NewRaw->Executor());
        OldContext->Io.stop();
        const auto Close = Value.Close();
        EXPECT_FALSE(Close);
        if (!Close)
            EXPECT_EQ(Close.error().Code, Prism::Fault::Code::Blocked);
        const auto Replaced = BindMux(Value, NewRaw, NewOptions);
        EXPECT_FALSE(Replaced);
        if (!Replaced)
            EXPECT_EQ(Replaced.error().Code, Prism::Fault::Code::Blocked);
        EXPECT_EQ(Value.Session(), Previous);
        EXPECT_TRUE(NewRaw->IsOpen());
        EXPECT_EQ(NewOptions.Registry->Stats().Active, 0U);
        EXPECT_EQ(NewOptions.Registry->Stats().Started, 0U);
        EXPECT_GT(OldStorage->Pending(), 0U);

        std::exception_ptr OldError, NewError;
        OldContext->Io.restart();
        OldStorage->Retry();
        Net::co_spawn(OldContext->Io, ClosePeer(OldPeer),
            [&OldError](std::exception_ptr Error) { OldError = std::move(Error); });
        OldContext->Io.run();
        EXPECT_FALSE(OldError);
        EXPECT_TRUE(Previous->IsRetired());
        EXPECT_EQ(OldStorage->Pending(), 0U);

        const auto Rebound = BindMux(Value, NewRaw, NewOptions);
        ASSERT_TRUE(Rebound);
        EXPECT_NE(Value.Session(), Previous);
        EXPECT_GT(NewOptions.Registry->Stats().Active, 0U);
        Previous.reset();
        EXPECT_TRUE(OldWeak.expired());
        bool Opened = false;
        Net::co_spawn(NewContext->Io, ExerciseReplacementSession(Value, NewPeer, Opened),
            [&NewError](std::exception_ptr Error) { NewError = std::move(Error); });
        NewContext->Io.run();
        EXPECT_FALSE(NewError);
        EXPECT_TRUE(Opened);
        EXPECT_EQ(NewStorage->Pending(), 0U);
    }

    auto RunMuxSessionCycle(OwnershipAuditRequest Request)
        -> Net::awaitable<void>
    {
        auto [ClientMemoryValue, ServerMemoryValue] = Prism::MakeMemoryPair(Request.IoContext.get_executor());
        auto ClientMemory = std::make_shared<Prism::MemStream>(std::move(ClientMemoryValue));
        auto ServerMemory = std::make_shared<Prism::MemStream>(std::move(ServerMemoryValue));

        Prism::Mux::Smux::Client<> Client;
        Request.Connected = Client.Connect(ClientMemory).has_value();
        auto Stream = co_await Client.OpenStream();
        Request.Opened = Stream != nullptr;
        auto Session = Client.Session();
        Request.WeakSession = Session;
        Stream.reset();

        EXPECT_TRUE(ServerMemory->Close());
        const auto Closed = co_await Session->Close();
        EXPECT_TRUE(Closed);
        const auto ClientActivity = ClientMemory->Activity();
        const auto ClientDrained = co_await ClientActivity->Drain();
        EXPECT_TRUE(ClientDrained);
        EXPECT_TRUE(ClientActivity->IsRetired());
        const auto ServerActivity = ServerMemory->Activity();
        const auto ServerDrained = co_await ServerActivity->Drain();
        EXPECT_TRUE(ServerDrained);
        EXPECT_TRUE(ServerActivity->IsRetired());
        Session.reset();
    }
} // namespace

TEST(OwnershipAudit, ConcurrentCloseKeepsRetirementReceipt)
{
    for (const auto Waiters : {1U, 2U, 4U, 8U})
    {
        for (const bool RequestFirst : {false, true})
        {
            SCOPED_TRACE(::testing::Message() << "waiters=" << Waiters << " request-first=" << RequestFirst);
            Net::io_context Io;
            auto [Wire, PeerWire] = Prism::MakeMemoryPair(Io.get_executor());
            const auto Raw = std::make_shared<Prism::MemStream>(std::move(Wire));
            const auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerWire));
            const auto Owner = MuxSession::Create(Raw, {});
            ASSERT_TRUE(Owner);
            if (RequestFirst)
            {
                ASSERT_TRUE(Owner->RequestClose());
            }
            unsigned Completed = 0;
            const auto OnClose =
                [&](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
            {
                ++Completed;
                EXPECT_FALSE(Error);
                EXPECT_TRUE(Result) << static_cast<int>(Result.error().Code);
                EXPECT_TRUE(Owner->IsRetired());
            };
            for (unsigned Index = 0; Index < Waiters; ++Index)
            {
                Net::co_spawn(Io, Owner->Close(), OnClose);
            }
            Io.run();
            EXPECT_EQ(Completed, Waiters);
            EXPECT_TRUE(Raw->Activity()->IsRetired());
            Io.restart();
            Net::co_spawn(Io, Owner->Close(), OnClose);
            Net::co_spawn(Io, ClosePeer(Peer), [](std::exception_ptr Error) { EXPECT_FALSE(Error); });
            Io.run();
            EXPECT_EQ(Completed, Waiters + 1U);
        }
    }
}

TEST(OwnershipAudit, MuxSessionCycleLeak)
{
    Net::io_context IoContext;
    std::weak_ptr<Prism::Mux::Smux::Session<>> WeakSession;
    bool Connected = false;
    bool Opened = false;

    Prism::Testing::MuxSession::RunJoinedCoro(IoContext,
        RunMuxSessionCycle(OwnershipAuditRequest{IoContext, WeakSession, Connected, Opened}),
        []() -> Net::awaitable<void>
        {
            // RunMuxSessionCycle 已关闭 session 与 peer，并排空两端 activity。
            co_return;
        });

    EXPECT_TRUE(Connected);
    EXPECT_TRUE(Opened);
    // 修复前：Session ↔ StreamHandle 循环引用 → WeakSession 未过期（泄漏）
    // 关闭排空后切断流句柄的会话引用并清空流表，Session 随后可析构。
    EXPECT_TRUE(WeakSession.expired());
}

TEST(OwnershipAudit, ClientReplacementKeepsOldSessionWhenCloseSubmitFails)
{
    CheckReplacementReceipt<Prism::Mux::Smux::Client<>>();
}

TEST(OwnershipAudit, ServerReplacementKeepsOldSessionWhenCloseSubmitFails)
{
    CheckReplacementReceipt<Prism::Mux::Smux::Server<>>();
}

TEST(OwnershipAudit, EmptyMuxContainerCloseAndNullBindingHaveExplicitReceipts)
{
    Prism::Mux::Smux::Client<> Client;
    Prism::Mux::Smux::Server<> Server;
    EXPECT_TRUE(Client.Close());
    EXPECT_TRUE(Server.Close());
    const auto Connected = Client.Connect({});
    const auto Accepted = Server.Accept({});
    ASSERT_FALSE(Connected);
    ASSERT_FALSE(Accepted);
    EXPECT_EQ(Connected.error().Code, Prism::Fault::Code::InvalidArgument);
    EXPECT_EQ(Accepted.error().Code, Prism::Fault::Code::InvalidArgument);
    const auto ClientFactory = Prism::Mux::Smux::Connect({});
    const auto ServerFactory = Prism::Mux::Smux::Accept({});
    ASSERT_FALSE(ClientFactory);
    ASSERT_FALSE(ServerFactory);
    EXPECT_EQ(ClientFactory.error().Code, Prism::Fault::Code::InvalidArgument);
    EXPECT_EQ(ServerFactory.error().Code, Prism::Fault::Code::InvalidArgument);
}

TEST(OwnershipAudit, RootEngineCloseFailureSurvivesDrainAndRetires)
{
    auto Storage = std::make_shared<Prism::Executor::CloseStore>();
    auto Context = Prism::Executor::IoContextOwner::Create(Storage);
    auto [RawWire, PeerWire] = Prism::MakeMemoryPair(Context->Io.get_executor());
    auto Raw = std::make_shared<Prism::MemStream>(std::move(RawWire));
    auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerWire));
    auto Server = std::make_shared<Prism::Mux::Smux::Server<>>();
    ASSERT_TRUE(Server->Accept(Raw));
    auto Root = std::make_shared<Prism::Mux::Detail::RootState>(Raw, Prism::Mux::RootOpts{});
    auto Engine = Prism::Mux::Testing::RootAccess::CreateEngine(Server, Root);

    Context->Io.stop();
    const auto Requested = Engine->RequestClose();
    ASSERT_FALSE(Requested);
    EXPECT_EQ(Requested.error().Code, Prism::Fault::Code::Blocked);
    EXPECT_GT(Storage->Pending(), 0U);
    Context->Io.restart();
    std::optional<std::expected<void, Prism::Fault::Failure>> Drained;
    std::exception_ptr DrainError, PeerError;
    Net::co_spawn(Context->Io, Engine->Drain(),
        [&Drained, &DrainError](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
        {
            DrainError = std::move(Error);
            Drained = std::move(Result);
        });
    Net::co_spawn(Context->Io, ClosePeer(Peer),
        [&PeerError](std::exception_ptr Error) { PeerError = std::move(Error); });
    Context->Io.run();

    EXPECT_FALSE(DrainError);
    EXPECT_FALSE(PeerError);
    ASSERT_TRUE(Drained);
    ASSERT_FALSE(*Drained);
    EXPECT_EQ(Drained->error().Code, Prism::Fault::Code::Blocked);
    EXPECT_TRUE(Engine->IsRetired());
    EXPECT_EQ(Storage->Pending(), 0U);
}
