/** @file UdpBind.cpp @brief 配置绑定顺序与 SOCKS5 UDP 接入。 */
#include <Prism/Application/Composition/Provider/Catalog.hpp>
#include <Prism/Application/Startup/Plan/Generation.hpp>
#include <Prism/Application/Startup/Prep/Acceptors.hpp>
#include <Prism/Contracts/Packet/Service.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Shadowsocks2022.hpp>
#include <Prism/Protocols/Proxy/Socks5/Socks5.hpp>
#include <Prism/Runtime/Recognition/ProbeBuffer.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <TestSupport/Fixtures/Runtime/RecogWire.hpp>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <TestSupport/Fixtures/Wire/StreamFact.hpp>
#include <TestSupport/Prism/Ingress/GenPublish.hpp>
#include <TestSupport/Prism/Provider/ProvBind.hpp>
#include <utility>
#include <vector>

#include "../Scenario/MuxPhase.hpp"
#include "../Scenario/ProvCfg.hpp"

namespace
{
    namespace Net = boost::asio;
    namespace P = Prism::Composition::Provider;
    namespace A = Prism::Application;
    using Prism::Testing::ConfiguredMuxProvider::CloseAndDrain;
    using Prism::Testing::ConfiguredMuxProvider::MakeStreamAcceptInput;
    using Prism::Testing::ConfiguredMuxProvider::MakeUnavailableMuxServices;

    /** @brief 记录一次 UDP 绑定接入及其关闭、退休结果。 */
    struct UdpBindingAttempt final
    {
        bool Accepted{false};
        bool Datagram{false};
        bool PeerClosed{false};
        bool ClientCompleted{false};
        bool TimedOut{false};
        bool HasAcceptError{false};
        bool Lease{false};
        bool OwnerDrained{false};
        bool OwnerRetired{false};
        Prism::Fault::Failure AcceptError{};
        Prism::Fault::Failure OwnerDrainFailure{};
        Prism::Socks5::ReplyCode Reply{Prism::Socks5::ReplyCode::GeneralFailure};
        std::exception_ptr Failure;
    };

    /** @brief 保存启用与禁用绑定的接入结果和资源排空状态。 */
    struct UdpBindingOrderResult final
    {
        UdpBindingAttempt Disabled;
        UdpBindingAttempt Enabled;
        bool Drained{false};
        bool AccountReleased{false};
        std::exception_ptr Failure;
    };

    /** @brief 持有一次 UDP 接入的双方载体、会话和结果。 */
    struct UdpAttemptState final
    {
        Prism::SharedIoTransport Client;
        Prism::SharedIoTransport Server;
        std::shared_ptr<Prism::Contract::MuxSession> MuxOwner;
        std::shared_ptr<Prism::Contract::DatagramSession> DatagramOwner;
        UdpBindingAttempt Result;
    };
    /** @brief 测试线协议定长读取的结果。 */
    enum class WireReadStatus : std::uint8_t
    {
        /** @brief 已读取请求长度。 */
        Complete,
        /** @brief 传输为空、读取失败或读取没有进度。 */
        Closed,
        /** @brief 读取报告超时。 */
        TimedOut,
    };

    /**
     * @brief 循环写入测试线协议字节。
     * @param Transport 传输共享指针的引用，须保持有效直至协程完成。
     * @param Bytes 借用的字节，须保持有效且不变直至协程完成。
     * @return 写入计数达到长度返回 true；空传输、写入错误或零进度返回 false。
     * @details 返回失败时可能已有部分写入。
     */
    auto WriteWire(const Prism::SharedIoTransport& Transport, std::span<const std::uint8_t> Bytes)
        -> Net::awaitable<bool>
    {
        if (!Transport)
        {
            co_return false;
        }
        std::size_t Offset = 0;
        while (Offset < Bytes.size())
        {
            std::error_code Error;
            const auto Write = co_await Transport->WriteSome(std::as_bytes(Bytes.subspan(Offset)));
            Error = Prism::Fault::ToNative(Write.Failure);
            const auto Count = Write.Bytes;
            if (Error || Count == 0U)
            {
                co_return false;
            }
            Offset += Count;
        }
        co_return true;
    }

    /**
     * @brief 循环读取指定长度的测试线协议字节。
     * @param Transport 传输共享指针的引用，须保持有效直至协程完成。
     * @param Bytes 接收缓冲，须保持有效且不被外部修改直至协程完成。
     * @return 读满返回 Complete，超时返回 TimedOut，其他失败或零进度返回 Closed。
     * @details 非完整结果可能已写入部分缓冲。
     */
    auto ReadWire(const Prism::SharedIoTransport& Transport, std::span<std::byte> Bytes)
        -> Net::awaitable<WireReadStatus>
    {
        if (!Transport)
        {
            co_return WireReadStatus::Closed;
        }
        std::size_t Offset = 0;
        while (Offset < Bytes.size())
        {
            std::error_code Error;
            const auto Read = co_await Transport->ReadSome(Bytes.subspan(Offset));
            Error = Prism::Fault::ToNative(Read.Failure);
            const auto Count = Read.Bytes;
            if (Error == std::make_error_code(std::errc::timed_out))
            {
                co_return WireReadStatus::TimedOut;
            }
            if (Error || Count == 0U)
            {
                co_return WireReadStatus::Closed;
            }
            Offset += Count;
        }
        co_return WireReadStatus::Complete;
    }

    /**
     * @brief 关闭并排空测试关联 owner，首次失败时再尝试一次。
     * @tparam TOwner 提供关闭与活动状态的 owner 类型。
     * @param Owner 共享指针的引用，须保持有效直至协程完成。
     * @param Result 接收结果的状态，须保持有效直至协程完成。
     * @return 两次以内的关闭和排空尝试结束后完成。
     */
    template <typename TOwner>
    auto DrainUdpOwner(const std::shared_ptr<TOwner>& Owner, UdpBindingAttempt& Result)
        -> Net::awaitable<void>
    {
        auto Drained = co_await CloseAndDrain(Owner);
        if (!Drained)
            Drained = co_await CloseAndDrain(Owner);
        Result.OwnerDrainFailure = {};
        Result.OwnerDrained = Result.OwnerRetired = static_cast<bool>(Drained);
        if (!Drained)
            Result.OwnerDrainFailure = Drained.error();
        else if (!Result.OwnerRetired)
            Result.OwnerDrainFailure = Prism::Fault::Failure{Prism::Fault::Code::Blocked};
    }

    /**
     * @brief 驱动服务端接入并保存数据面或失败结果。
     * @param State 场景状态共享指针的引用，须保持有效直至协程完成。
     * @param Factory 接入工厂共享指针的引用，须保持有效直至协程完成。
     * @return 接入尝试结束后完成；捕获的异常保存在场景状态中。
     */
    auto RunUdpBindingServer(const std::shared_ptr<UdpAttemptState>& State,
        const std::shared_ptr<Prism::Contract::StreamFactory>& Factory)
        -> Net::awaitable<void>
    {
        try
        {
            auto Plane = co_await Factory->Accept(MakeStreamAcceptInput(State->Server));
            if (Plane)
            {
                if (const auto* Mux = Plane->Mux(); Mux && Mux->Session)
                    State->MuxOwner = Mux->Session;
                if (const auto* Datagram = Plane->Datagram(); Datagram && Datagram->Session)
                    State->DatagramOwner = Datagram->Session;
                State->Result.Accepted = true;
                State->Result.Datagram = Plane->IsDatagram();
                State->Result.Lease = static_cast<bool>(Plane->AccountLease);
            }
            else
            {
                State->Result.HasAcceptError = true;
                State->Result.AcceptError = Plane.error();
            }
        }
        catch (...)
        {
            State->Result.Failure = std::current_exception();
        }
    }

    /**
     * @brief 驱动 SOCKS5 UDP 接入请求并记录回复和对端关闭状态。
     * @param State 场景状态共享指针的引用，须保持有效直至协程完成。
     * @return 客户端步骤结束后完成；捕获的异常保存在场景状态中。
     */
    auto RunUdpBindingClient(const std::shared_ptr<UdpAttemptState>& State)
        -> Net::awaitable<void>
    {
        try
        {
            constexpr std::array<std::uint8_t, 3> GreetingWire{0x05, 0x01, 0x02};
            if (!co_await WriteWire(State->Client, GreetingWire))
            {
                co_return;
            }
            std::array<std::byte, 2> MethodReplyWire{};
            const auto MethodStatus = co_await ReadWire(State->Client, MethodReplyWire);
            if (MethodStatus != WireReadStatus::Complete)
            {
                State->Result.TimedOut = MethodStatus == WireReadStatus::TimedOut;
                co_return;
            }
            Prism::Socks5::MethodReply MethodReply;
            if (Prism::Socks5::ParseMethodReply(
                    std::span<const std::uint8_t>(
                        reinterpret_cast<const std::uint8_t*>(MethodReplyWire.data()),
                        MethodReplyWire.size()),
                    MethodReply) != Prism::Error::None ||
                MethodReply.Method != Prism::Socks5::AuthMethod::UserPass)
            {
                co_return;
            }
            std::vector<std::uint8_t> AuthWire;
            Prism::Socks5::BuildUserpass("configured-account", "task4-provider-password", AuthWire);
            if (!co_await WriteWire(State->Client, AuthWire))
            {
                co_return;
            }
            std::array<std::byte, 2> AuthReplyWire{};
            const auto AuthStatus = co_await ReadWire(State->Client, AuthReplyWire);
            if (AuthStatus != WireReadStatus::Complete)
            {
                State->Result.TimedOut = AuthStatus == WireReadStatus::TimedOut;
                co_return;
            }
            if (Prism::Socks5::ParseUserpassReply(
                    std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(AuthReplyWire.data()),
                        AuthReplyWire.size())) != Prism::Error::None)
            {
                co_return;
            }
            constexpr std::array<std::uint8_t, 10> RequestWire{0x05, 0x03, 0x00, 0x01, 0x7f, 0x00, 0x00, 0x01,
                0x00, 0x00};
            if (!co_await WriteWire(State->Client, RequestWire))
            {
                co_return;
            }
            std::array<std::byte, 10> ReplyWire{};
            const auto ReplyStatus = co_await ReadWire(State->Client, ReplyWire);
            if (ReplyStatus != WireReadStatus::Complete)
            {
                State->Result.TimedOut = ReplyStatus == WireReadStatus::TimedOut;
                co_return;
            }
            Prism::Socks5::Reply Reply;
            std::size_t Consumed = 0;
            const auto ReplyError = Prism::Socks5::ParseReply(
                std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(ReplyWire.data()),
                    ReplyWire.size()),
                Reply, Consumed);
            if (ReplyError != Prism::Error::None || Consumed != ReplyWire.size())
            {
                co_return;
            }
            State->Result.Reply = Reply.Code;
            std::array<std::byte, 1> EofProbe{};
            const auto EofStatus = co_await ReadWire(State->Client, EofProbe);
            State->Result.PeerClosed = EofStatus == WireReadStatus::Closed;
            State->Result.TimedOut = EofStatus == WireReadStatus::TimedOut;
            State->Result.ClientCompleted = true;
        }
        catch (...)
        {
            State->Result.Failure = std::current_exception();
        }
        if (State->Client)
        {
            (void)State->Client->Close();
        }
    }

    /** @brief UDP 关联需要真实 TCP 的本地与对端地址；按值返回双方完整传输 owner。 */
    auto MakeUdpControlPair()
        -> Net::awaitable<std::pair<Prism::SharedIoTransport, Prism::SharedIoTransport>>
    {
        const auto Executor = co_await Net::this_coro::executor;
        Net::ip::tcp::acceptor Acceptor(Executor, {Net::ip::address_v4::loopback(), 0});
        Net::ip::tcp::socket Client(Executor);
        co_await Client.async_connect(Acceptor.local_endpoint(), Net::use_awaitable);
        auto Server = co_await Acceptor.async_accept(Net::use_awaitable);
        Acceptor.close();
        co_return std::pair{std::make_shared<Prism::Transport::Reliable>(std::move(Client)),
            std::make_shared<Prism::Transport::Reliable>(std::move(Server))};
    }

    /**
     * @brief 在真实回环 TCP 连接上运行一次 UDP 绑定接入场景。
     * @param Factory 接入工厂共享指针的引用，须保持有效直至协程完成。
     * @return 场景及关联收尾尝试结束后返回观察结果。
     */
    auto RunUdpBindingAttempt(const std::shared_ptr<Prism::Contract::StreamFactory>& Factory)
        -> Net::awaitable<UdpBindingAttempt>
    {
        auto [Client, Server] = co_await MakeUdpControlPair();
        auto State = std::make_shared<UdpAttemptState>();
        State->Client = std::move(Client);
        State->Server = std::move(Server);
        State->Client->SetTimeout(std::chrono::milliseconds(1500));
        State->Server->SetTimeout(std::chrono::milliseconds(1500));
        using Net::experimental::awaitable_operators::operator&&;
        try
        {
            co_await (RunUdpBindingServer(State, Factory) && RunUdpBindingClient(State));
        }
        catch (...)
        {
            State->Result.Failure = std::current_exception();
        }
        if (State->MuxOwner)
            co_await DrainUdpOwner(State->MuxOwner, State->Result);
        else if (State->DatagramOwner)
            co_await DrainUdpOwner(State->DatagramOwner, State->Result);
        else if (State->Server)
            (void)State->Server->Close();
        if (State->Client)
            (void)State->Client->Close();
        co_return std::move(State->Result);
    }

    /** @brief 依次驱动禁用与启用的 UDP 绑定并记录排空结果。 */
    struct UdpBindingDriver final
    {
        std::shared_ptr<P::BoundCatalog> BoundOwner;
        std::shared_ptr<Prism::Contract::StreamFactory> DisabledFactory;
        std::shared_ptr<Prism::Contract::StreamFactory> EnabledFactory;
        std::shared_ptr<UdpBindingOrderResult> Summary;

        auto Run()
            -> Net::awaitable<void>
        {
            try
            {
                Summary->Disabled = co_await RunUdpBindingAttempt(DisabledFactory);
                Summary->Enabled = co_await RunUdpBindingAttempt(EnabledFactory);
            }
            catch (...)
            {
                Summary->Failure = std::current_exception();
            }
            BoundOwner->Close();
            try
            {
                const auto Drained = co_await BoundOwner->Drain();
                Summary->Drained = static_cast<bool>(Drained);
            }
            catch (...)
            {
                if (!Summary->Failure)
                    Summary->Failure = std::current_exception();
            }
        }
    };

    auto BuildUdpBindingPhase(const bool EnabledFirst)
        -> std::expected<A::Startup::GenerationPhase::Result, std::string>
    {
        const auto Base = Prism::Testing::BuildMuxPhase("socks5");
        if (!Base)
        {
            return std::unexpected(Base.error().Path + ": " + Base.error().Message);
        }
        auto Configuration = Base->Generation->Configuration();
        auto& Protocol = Configuration.Protocols.front();
        Protocol.Id = "provider-socks5";
        Protocol.Name = "socks5";
        Protocol.Builtin = "socks5";
        Protocol.Requires.clear();
        Protocol.Quic.reset();
        Configuration.ProtocolBindings.clear();
        const auto AddBinding = [&Configuration, &Protocol](const std::string_view Id, const bool UdpEnabled)
        {
            Prism::Contract::ProtocolBindingConfiguration Binding;
            Binding.Id = std::string(Id);
            Binding.ProtocolId = Protocol.Id;
            Binding.TcpEnabled = true;
            Binding.UdpEnabled = UdpEnabled;
            Configuration.ProtocolBindings.push_back(std::move(Binding));
        };
        if (EnabledFirst)
        {
            AddBinding("binding-enabled", true);
            AddBinding("binding-disabled", false);
        }
        else
        {
            AddBinding("binding-disabled", false);
            AddBinding("binding-enabled", true);
        }
        auto Generation =
            Prism::Application::Configuration::GenBuilder::Build({.Configuration = std::move(Configuration),
                .Builtins = Base->Generation->Builtins(),
                .AvailableCapabilities = Base->Generation->Capabilities(),
                .Generation = Prism::GenerationId{Base->Generation->Id().Value() + 1U}});
        if (!Generation)
        {
            return std::unexpected(Generation.error().Path + ": " + Generation.error().Message);
        }
        auto Result = std::move(*Base);
        Result.Generation = std::move(*Generation);
        if (const auto Accounts = A::Startup::GenerationPhase::BuildAccounts(Result); !Accounts)
        {
            return std::unexpected(Accounts.error().Path + ": " + Accounts.error().Message);
        }
        return Result;
    }

    /** @brief 将字面 UDP 目标解析为本用例使用的端点。 */
    auto ResolveUdpBindingTarget(Prism::Network::Target Target)
        -> Net::awaitable<std::expected<Net::ip::udp::endpoint, Prism::Fault::Failure>>
    {
        const auto Address = Prism::Network::IpAddress(Target.Host);
        if (!Address || Target.Port == 0)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::BadMessage});
        }
        co_return Net::ip::udp::endpoint{*Address, Target.Port};
    }

    template <typename TProfile>
    auto FindCandidateIdByName(const TProfile& Profile, const std::string_view CandidateName)
        -> std::optional<decltype(Profile.Profile->CandidateIdAt(0))>
    {
        for (std::size_t Index = 0; Index < Profile.Profile->CandidateCount(); ++Index)
        {
            const auto Id = Profile.Profile->CandidateIdAt(Index);
            if (Profile.Profile->CandidateName(Id) == CandidateName)
                return Id;
        }
        return std::nullopt;
    }

    auto RunUdpBindingOrder(const bool EnabledFirst)
        -> UdpBindingOrderResult
    {
        auto Summary = std::make_shared<UdpBindingOrderResult>();
        auto Phase = BuildUdpBindingPhase(EnabledFirst);
        if (!Phase)
        {
            ADD_FAILURE() << Phase.error();
            Summary->Failure = std::make_exception_ptr(std::runtime_error(Phase.error()));
            return *Summary;
        }
        auto PublishedAccounts =
            Prism::Testing::PublishConfiguredAccountCatalog(Phase->Accounts, Phase->Generation);
        if (!PublishedAccounts)
        {
            ADD_FAILURE() << "configured UDP account publication failed: "
                          << Prism::Fault::ToNative(PublishedAccounts.error()).message();
            Summary->Failure = std::make_exception_ptr(std::runtime_error("account publication failed"));
            return *Summary;
        }
        auto AccountPublication = std::move(*PublishedAccounts);
        (void)AccountPublication;
        Net::io_context Io;
        auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        P::ConfigurationInput Input{Phase->Generation, UseState, Phase->Generation->Configuration().Protocols,
            Phase->Generation->Configuration().ProtocolBindings, {}};
        const auto* Authentication = Phase->Accounts.Find("provider-socks5");
        if (!Authentication)
        {
            ADD_FAILURE() << "configured account services were missing";
            Summary->Failure = std::make_exception_ptr(std::runtime_error("account services missing"));
            return *Summary;
        }
        Input.Authentication.emplace("provider-socks5", *Authentication);
        Prism::Contract::DatagramServices Datagram;
        Datagram.Resolve = ResolveUdpBindingTarget;
        P::BindingServices Services{.Executor = Io.get_executor(),
            .Associations = Datagram,
            .Streams = MakeUnavailableMuxServices()};
        auto Prepared = P::Compile(std::move(Input), std::move(Services));
        if (!Prepared)
        {
            ADD_FAILURE() << Prepared.error().Path;
            return *Summary;
        }
        auto Frozen = Prepared->Freeze();
        EXPECT_TRUE(Frozen);
        if (!Frozen)
        {
            return *Summary;
        }
        auto Bound = Frozen->Bind({});
        EXPECT_TRUE(Bound);
        if (!Bound)
        {
            return *Summary;
        }
        auto BoundOwner = std::make_shared<P::BoundCatalog>(std::move(*Bound));
        A::ProtocolProfile::ProtocolFactoryContext Context{Phase->Generation->Configuration(),
            *Phase->Generation, Phase->Accounts, {}, {}, BoundOwner.get(), Datagram, {}};
        const auto Profiles = A::ProtocolProfile::MakeTcpProfiles(Context);
        EXPECT_TRUE(Profiles);
        if (!Profiles)
        {
            return *Summary;
        }
        EXPECT_EQ((*Profiles)->Entries.size(), 1U);
        if ((*Profiles)->Entries.size() != 1U)
        {
            return *Summary;
        }
        const auto& Profile = (*Profiles)->Entries.begin()->second;
        EXPECT_TRUE(Profile.Profile);
        if (!Profile.Profile)
            return *Summary;
        EXPECT_EQ(Profile.Profile->CandidateCount(), 2U);
        if (Profile.Profile->CandidateCount() != 2U)
        {
            return *Summary;
        }
        const auto DisabledId = FindCandidateIdByName(Profile, "provider-socks5+binding-disabled");
        const auto EnabledId = FindCandidateIdByName(Profile, "provider-socks5+binding-enabled");
        EXPECT_TRUE(DisabledId.has_value());
        EXPECT_TRUE(EnabledId.has_value());
        EXPECT_NE(DisabledId, EnabledId);
        if (!DisabledId || !EnabledId)
        {
            return *Summary;
        }
        const auto DisabledFactory = Profile.ResolveCandidate(*DisabledId);
        const auto EnabledFactory = Profile.ResolveCandidate(*EnabledId);
        EXPECT_TRUE(DisabledFactory);
        EXPECT_TRUE(EnabledFactory);
        if (!DisabledFactory || !EnabledFactory)
        {
            return *Summary;
        }

        auto Driver = std::make_shared<UdpBindingDriver>();
        Driver->BoundOwner = std::move(BoundOwner);
        Driver->DisabledFactory = DisabledFactory;
        Driver->EnabledFactory = EnabledFactory;
        Driver->Summary = Summary;
        Net::co_spawn(Io, Driver->Run(),
            [Summary](std::exception_ptr Error)
            {
                if (Error && !Summary->Failure)
                    Summary->Failure = std::move(Error);
            });
        Io.run();
        if (Summary->Failure)
        {
            return *Summary;
        }
        const auto Record = Phase->Accounts.Store->FindById(Prism::AccountId{1});
        Summary->AccountReleased = Record && Record->Runtime()->ActiveConnections() == 0U &&
            Record->Runtime()->ActiveStreams() == 0U;
        return *Summary;
    }
} // namespace

TEST(ConfiguredMuxProvider, Socks5UdpAdmissionRemainsBindingSpecificInEitherOrder)
{
    for (const bool EnabledFirst : {false, true})
    {
        const auto Result = RunUdpBindingOrder(EnabledFirst);
        EXPECT_FALSE(Result.Failure);
        EXPECT_TRUE(Result.Drained);
        EXPECT_TRUE(Result.AccountReleased);
        EXPECT_FALSE(Result.Disabled.Failure);
        EXPECT_FALSE(Result.Enabled.Failure);
        EXPECT_TRUE(Result.Disabled.HasAcceptError);
        EXPECT_EQ(Result.Disabled.AcceptError.Code, Prism::Fault::Code::NotSupported);
        EXPECT_FALSE(Result.Disabled.AcceptError.Native);
        EXPECT_EQ(Result.Disabled.Reply, Prism::Socks5::ReplyCode::CommandNotSupported);
        EXPECT_FALSE(Result.Disabled.Accepted);
        EXPECT_TRUE(Result.Disabled.PeerClosed);
        EXPECT_TRUE(Result.Disabled.ClientCompleted);
        EXPECT_FALSE(Result.Disabled.TimedOut);
        EXPECT_TRUE(Result.Enabled.Accepted);
        EXPECT_TRUE(Result.Enabled.Datagram);
        EXPECT_TRUE(Result.Enabled.Lease);
        EXPECT_TRUE(Result.Enabled.OwnerDrained);
        EXPECT_TRUE(Result.Enabled.OwnerRetired);
        EXPECT_FALSE(Result.Enabled.OwnerDrainFailure.Failed());
        EXPECT_EQ(Result.Enabled.Reply, Prism::Socks5::ReplyCode::Success);
        EXPECT_TRUE(Result.Enabled.PeerClosed);
        EXPECT_TRUE(Result.Enabled.ClientCompleted);
        EXPECT_FALSE(Result.Enabled.TimedOut);
    }
}
