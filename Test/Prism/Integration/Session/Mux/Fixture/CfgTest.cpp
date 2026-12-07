/** @file CfgTest.cpp @brief 真实冷配置、认证租约、原始数据与 mux owner 发布/退休。 */
#include <Prism/Application/Composition/Provider/Catalog.hpp>
#include <Prism/Application/Startup/Plan/Generation.hpp>
#include <Prism/Application/Startup/Prep/Acceptors.hpp>
#include <Prism/Contracts/Packet/Service.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Network/Host.hpp>
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Runtime/Recognition/ProbeBuffer.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <gtest/gtest.h>

#include <array>
#include <exception>
#include <expected>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <TestSupport/Fixtures/Runtime/PortLease.hpp>
#include <TestSupport/Fixtures/Runtime/RecogWire.hpp>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <TestSupport/Fixtures/Wire/StreamFact.hpp>
#include <TestSupport/Prism/Ingress/GenPublish.hpp>
#include <TestSupport/Prism/Provider/ProvBind.hpp>

#include "../Scenario/MuxPhase.hpp"
#include "../Scenario/PeerDial.hpp"
#include "../Scenario/ProvCfg.hpp"

namespace
{
    namespace Net = boost::asio;
    namespace P = Prism::Composition::Provider;
    namespace A = Prism::Application;
    using Prism::Testing::ConfiguredMuxProvider::CloseAndDrain;
    using Prism::Testing::ConfiguredMuxProvider::DialPeer;
    using Prism::Testing::ConfiguredMuxProvider::MakeStreamAcceptInput;
    using Prism::Testing::ConfiguredMuxProvider::MakeUnavailableMuxServices;
    using Prism::Testing::ConfiguredMuxProvider::PeerTarget;
    using Prism::Testing::ConfiguredMuxProvider::ProtocolFamily;
    constexpr std::string_view Payload{"P4-PROVIDER-LITERAL"};

    /** @brief 记录配置化 Mux 接入、认证、租约和排空结果。 */
    struct Result
    {
        bool ColdMode{false}, Authenticated{false}, Lease{false}, Mux{false}, Literal{false}, Complete{false};
        bool MuxOwnerDrained{false};
        bool Stream{false};
        std::exception_ptr Failure;
    };

    /** @brief 持有配置化 Mux 接入测试的载体、工厂和会话状态。 */
    struct State final : Result
    {
        explicit State(Net::any_io_executor Ex) : Deadline(Ex)
        {
            auto [C, S] = Prism::MakeMemoryPair(Ex);
            Client = std::make_shared<Prism::MemStream>(std::move(C));
            Server = std::make_shared<Prism::MemStream>(std::move(S));
        }

        Net::steady_timer Deadline;
        Prism::SharedIoTransport Client, Server;
        std::shared_ptr<Prism::Contract::StreamFactory> Factory;
        std::shared_ptr<Prism::Contract::MuxSession> MuxOwner;
        std::shared_ptr<Prism::Contract::DatagramSession> DatagramOwner;
        bool DatagramOwnerDrained{false};
        std::vector<std::byte> Wire;
        ProtocolFamily Family{ProtocolFamily::Socks5};
        PeerTarget Target;
    };

    /**
     * @brief 构造包含固定载荷的测试 Mux 线协议字节。
     * @return 拥有的请求字节数组。
     */
    auto LiteralWire()
        -> std::vector<std::byte>
    {
        std::vector<std::byte> Wire{std::byte{0}, std::byte{0}, std::byte{1}, std::byte{0}, std::byte{0},
            std::byte{0}, std::byte{1}, std::byte{0}, std::byte{0}, std::byte{0}};
        const auto Size = 9 + Payload.size();
        Wire.insert(Wire.end(),
            {std::byte{1}, std::byte{2}, std::byte{static_cast<std::uint8_t>(Size)}, std::byte{0},
                std::byte{1}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0},
                std::byte{1}, std::byte{127}, std::byte{0}, std::byte{0}, std::byte{1}, std::byte{0},
                std::byte{80}});
        const auto Data = std::as_bytes(std::span(Payload));
        Wire.insert(Wire.end(), Data.begin(), Data.end());
        return Wire;
    }

    /**
     * @brief 接受测试连接，读取请求并尝试排空接入 owner。
     * @param S 协程持有的共享场景状态。
     * @return 服务端步骤正常结束后完成，异常向调用方传播。
     */
    auto Server(std::shared_ptr<State> S)
        -> Net::awaitable<void>
    {
        auto Plane = co_await S->Factory->Accept(MakeStreamAcceptInput(S->Server));
        if (!Plane)
        {
            const auto Error = Prism::Fault::ToNative(Plane.error());
            ADD_FAILURE() << "category=" << Error.category().name() << " message=" << Error.message()
                          << " code=" << static_cast<int>(Plane.error().Code);
        }
        if (Plane)
        {
            if (const auto* Mux = Plane->Mux(); Mux && Mux->Session)
                S->MuxOwner = Mux->Session;
            if (const auto* Datagram = Plane->Datagram(); Datagram && Datagram->Session)
                S->DatagramOwner = Datagram->Session;
            S->Authenticated = Plane->ProtocolAuthenticated;
            S->Lease = bool(Plane->AccountLease);
            S->Mux = Plane->IsMux();
            S->Stream = Plane->IsStream();
            const auto ExpectedHost = Prism::Network::ParseHost(S->Target.Host);
            EXPECT_TRUE(ExpectedHost && Plane->Target.Host == *ExpectedHost);
            EXPECT_EQ(Plane->Target.Port, S->Target.Port);
            EXPECT_EQ(static_cast<bool>(Plane->PostDial), S->Stream && S->Family == ProtocolFamily::Socks5);
            if (Plane->PostDial)
            {
                const auto PostDialFailure =
                    co_await Plane->PostDial(Plane->Transport(), Prism::Fault::Failure{});
                EXPECT_TRUE(PostDialFailure.Succeeded());
            }
            std::vector<std::byte> Incoming(S->Wire.size());
            std::error_code Error;
            const auto Read = co_await Plane->Transport()->ReadExact(Incoming);
            Error = Prism::Fault::ToNative(Read.Failure);
            S->Literal = !Error && Incoming == S->Wire;
            if (const auto* Mux = Plane->Mux(); Mux && Mux->Session)
            {
                const auto Drained = co_await CloseAndDrain(S->MuxOwner);
                S->MuxOwnerDrained = static_cast<bool>(Drained);
                EXPECT_TRUE(Drained);
                EXPECT_TRUE(S->MuxOwner->IsRetired());
            }
            else if (const auto* Datagram = Plane->Datagram(); Datagram && Datagram->Session)
            {
                const auto Drained = co_await CloseAndDrain(S->DatagramOwner);
                S->DatagramOwnerDrained = static_cast<bool>(Drained);
                EXPECT_TRUE(Drained);
            }
        }
        S->Complete = true;
        (void)S->Client->Close();
        if (!S->MuxOwner && !S->DatagramOwner)
            (void)S->Server->Close();
        S->Deadline.cancel();
    }

    /**
     * @brief 建立所选协议连接并写入测试请求。
     * @param S 协程持有的共享场景状态。
     * @return 连接或写入尝试结束后完成。
     */
    auto Client(std::shared_ptr<State> S)
        -> Net::awaitable<void>
    {
        auto Connection = co_await DialPeer(S->Family, S->Client, S->Target);
        if (!Connection)
        {
            ADD_FAILURE() << "outer handshake failed: "
                          << Prism::Fault::ToNative(Connection.error()).message();
            co_return;
        }
        const auto Write = co_await (*Connection)->WriteExact(S->Wire);
        EXPECT_TRUE(Write.Failure.Succeeded());
        EXPECT_EQ(Write.Bytes, S->Wire.size());
    }

    /**
     * @brief 等待测试期限；未取消时报告失败并请求关闭端点。
     * @param S 协程持有的共享场景状态。
     * @return 等待结束或超时关闭请求结束后完成。
     */
    auto Watchdog(std::shared_ptr<State> S)
        -> Net::awaitable<void>
    {
        S->Deadline.expires_after(std::chrono::seconds(2));
        boost::system::error_code Error;
        co_await S->Deadline.async_wait(Net::redirect_error(Net::use_awaitable, Error));
        if (!Error)
        {
            ADD_FAILURE() << "cold provider真实握手未完成";
            if (S->MuxOwner)
                S->MuxOwner->Close();
            else if (S->DatagramOwner)
                S->DatagramOwner->Close();
            else
                (void)S->Server->Close();
            (void)S->Client->Close();
        }
    }

    /**
     * @brief 保存协程异常并尝试关闭场景端点与计时器。
     * @param StateValue 共享场景状态。
     * @param Error 协程交付的异常；为空时不操作。
     */
    auto RecordScenarioFailure(const std::shared_ptr<State>& StateValue, std::exception_ptr Error)
        -> void
    {
        if (!Error)
            return;
        StateValue->Failure = std::move(Error);
        try
        {
            if (StateValue->MuxOwner)
                StateValue->MuxOwner->Close();
            else if (StateValue->DatagramOwner)
                StateValue->DatagramOwner->Close();
            else
                (void)StateValue->Server->Close();
        }
        catch (...)
        {
        }
        try
        {
            (void)StateValue->Client->Close();
        }
        catch (...)
        {
        }
        try
        {
            StateValue->Deadline.cancel();
        }
        catch (...)
        {
        }
    }

    /**
     * @brief 尝试排空场景 owner 和绑定 catalog。
     * @param StateValue 场景状态共享指针的引用，须保持有效直至协程完成。
     * @param Bound 借用的绑定 catalog，须保持有效直至协程完成。
     * @return 绑定 catalog 排空成功返回 true，排空失败或抛异常返回 false。
     */
    auto DrainScenarioOwners(const std::shared_ptr<State>& StateValue, P::BoundCatalog& Bound)
        -> Net::awaitable<bool>
    {
        if (StateValue->MuxOwner && !StateValue->MuxOwnerDrained)
        {
            try
            {
                const auto OwnerDrain = co_await CloseAndDrain(StateValue->MuxOwner);
                StateValue->MuxOwnerDrained = static_cast<bool>(OwnerDrain);
                EXPECT_TRUE(OwnerDrain);
                EXPECT_TRUE(StateValue->MuxOwner->IsRetired());
            }
            catch (...)
            {
                if (!StateValue->Failure)
                    StateValue->Failure = std::current_exception();
            }
        }
        if (StateValue->DatagramOwner && !StateValue->DatagramOwnerDrained)
        {
            try
            {
                const auto OwnerDrain = co_await CloseAndDrain(StateValue->DatagramOwner);
                StateValue->DatagramOwnerDrained = static_cast<bool>(OwnerDrain);
                EXPECT_TRUE(OwnerDrain);
            }
            catch (...)
            {
                if (!StateValue->Failure)
                    StateValue->Failure = std::current_exception();
            }
        }
        try
        {
            Bound.Close();
        }
        catch (...)
        {
            if (!StateValue->Failure)
                StateValue->Failure = std::current_exception();
        }
        try
        {
            co_return static_cast<bool>(co_await Bound.Drain());
        }
        catch (...)
        {
            if (!StateValue->Failure)
                StateValue->Failure = std::current_exception();
            co_return false;
        }
    }

    /**
     * @brief 从指定协议配置运行认证、Mux 和资源收尾场景。
     * @param Family 用于选择测试配置的协议名称。
     * @param Target 客户端编码的目标。
     * @return 场景观察结果；配置阶段失败时返回默认结果并记录测试失败。
     */
    auto Scenario(std::string Family, PeerTarget Target)
        -> Result
    {
        auto Phase = Prism::Testing::BuildMuxPhase(Family);
        if (!Phase)
        {
            ADD_FAILURE() << Phase.error().Path << ": " << Phase.error().Message;
            return {};
        }
        auto PublishedAccounts =
            Prism::Testing::PublishConfiguredAccountCatalog(Phase->Accounts, Phase->Generation);
        if (!PublishedAccounts)
        {
            ADD_FAILURE() << "configured account publication failed: "
                          << Prism::Fault::ToNative(PublishedAccounts.error()).message();
            return {};
        }
        auto AccountPublication = std::move(*PublishedAccounts);
        (void)AccountPublication;
        Net::io_context Io;
        auto S = std::make_shared<State>(Io.get_executor());
        S->Wire = LiteralWire();
        S->Target = Target;
        if (Family == "ss2022")
            S->Family = ProtocolFamily::Ss2022;
        auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        P::ConfigurationInput Input{Phase->Generation, UseState, Phase->Generation->Configuration().Protocols,
            Phase->Generation->Configuration().ProtocolBindings, {}};
        const auto* Authentication = Phase->Accounts.Find("mux-" + Family);
        if (!Authentication)
        {
            ADD_FAILURE() << "configured account services were missing";
            return {};
        }
        Input.Authentication.emplace("mux-" + Family, *Authentication);
        P::BindingServices Services{.Executor = Io.get_executor(), .Streams = MakeUnavailableMuxServices()};
        auto Prepared = P::Compile(std::move(Input), std::move(Services));
        EXPECT_TRUE(Prepared);
        if (!Prepared)
            return {};
        auto Frozen = Prepared->Freeze();
        EXPECT_TRUE(Frozen);
        if (!Frozen)
            return {};
        auto Bound = Frozen->Bind({});
        EXPECT_TRUE(Bound);
        if (!Bound)
            return {};
        A::ProtocolProfile::ProtocolFactoryContext Context{Phase->Generation->Configuration(),
            *Phase->Generation, Phase->Accounts, {}, {}, &*Bound, {},
            {.Egress = Prism::Testing::UnavailableEgress()}};
        auto Profiles = A::ProtocolProfile::MakeTcpProfiles(Context);
        if (!Profiles)
        {
            ADD_FAILURE() << Profiles.error().Path << ": " << Profiles.error().Message;
            return {};
        }
        if ((*Profiles)->Entries.size() != 1U)
        {
            ADD_FAILURE() << "expected one listener profile";
            return {};
        }
        const auto& Profile = (*Profiles)->Entries.begin()->second;
        if (!Profile.Profile || Profile.Profile->CandidateCount() != 1U)
        {
            ADD_FAILURE() << "expected one candidate";
            return {};
        }
        const auto CandidateId = Profile.Profile->CandidateIdAt(0);
        S->ColdMode = Phase->Generation->Configuration().ProtocolBindings.front().MuxModes.front() == "Smux";
        S->Factory = Profile.ResolveCandidate(CandidateId);
        EXPECT_TRUE(S->Factory);
        const auto Done = [S](std::exception_ptr Error) { RecordScenarioFailure(S, std::move(Error)); };
        Net::co_spawn(Io, Server(S), Done);
        Net::co_spawn(Io, Client(S), Done);
        Net::co_spawn(Io, Watchdog(S), Done);
        Io.run();
        bool Drained = false;
        const auto Drain = [&]() -> Net::awaitable<void>
        { Drained = co_await DrainScenarioOwners(S, *Bound); };
        Io.restart();
        Net::co_spawn(Io, Drain(), Done);
        Io.run();
        EXPECT_TRUE(Drained);
        return static_cast<const Result&>(*S);
    }

    auto CheckDestinations(const std::string& Family)
        -> void
    {
        struct Case
        {
            PeerTarget Target;
            bool ExpectMux;
        };

        const std::array Cases{
            Case{{}, true},
            Case{{"sp.mux.sing-box.arpa", 443}, false},
            Case{{"sp.mux.sing-box.arpa", 445}, false},
            Case{{"ordinary.test", 444}, false},
            Case{{"127.0.0.1", 444, true}, false},
            Case{{"127.0.0.1", 80, true}, false},
        };
        for (const auto& [Target, ExpectMux] : Cases)
        {
            SCOPED_TRACE(::testing::Message() << Family << ' ' << Target.Host << ':' << Target.Port);
            const auto R = Scenario(Family, Target);
            EXPECT_FALSE(R.Failure);
            EXPECT_TRUE(R.ColdMode);
            EXPECT_TRUE(R.Authenticated);
            EXPECT_TRUE(R.Lease);
            EXPECT_TRUE(R.Literal);
            EXPECT_TRUE(R.Complete);
            EXPECT_EQ(R.Stream, !ExpectMux);
            EXPECT_EQ(R.Mux, ExpectMux);
            EXPECT_EQ(R.MuxOwnerDrained, ExpectMux);
        }
    }
} // namespace

TEST(ConfiguredMuxProvider, Socks5ColdModeAuthLeaseAndLiteralPublishesMuxOwner)
{
    CheckDestinations("socks5");
}

TEST(ConfiguredMuxProvider, Ss2022ColdModeAuthLeaseAndLiteralPublishesMuxOwner)
{
    CheckDestinations("ss2022");
}

TEST(ConfiguredMuxProvider, PortLeaseProbesOnlyWhileExclusivelyHeld)
{
    using Prism::Testing::PortReservation::Registry;
    Net::io_context Io;
    Net::ip::tcp::acceptor PortOwner(Io, Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
    const auto Port = PortOwner.local_endpoint().port();
    Registry Owner;
    Registry Rival;
    unsigned OuterProbes = 0;
    unsigned RivalProbes = 0;
    const auto RivalProbe = [&RivalProbes]
    {
        ++RivalProbes;
        return true;
    };
    for (const bool FailWithException : {false, true})
    {
        const auto Unavailable = [&]
        {
            ++OuterProbes;
            EXPECT_FALSE(Rival.TryAcquire(Port, RivalProbe));
            if (FailWithException)
            {
                throw std::runtime_error("probe failed");
            }
            return false;
        };
        if (FailWithException)
        {
            EXPECT_THROW((void)Owner.TryAcquire(Port, Unavailable), std::runtime_error);
        }
        else
        {
            EXPECT_FALSE(Owner.TryAcquire(Port, Unavailable));
        }
    }
    EXPECT_EQ(OuterProbes, 2U);
    EXPECT_EQ(RivalProbes, 0U);
    EXPECT_TRUE(Rival.TryAcquire(Port, RivalProbe));
    EXPECT_FALSE(Owner.TryAcquire(Port, RivalProbe));
    EXPECT_EQ(RivalProbes, 1U);
}
