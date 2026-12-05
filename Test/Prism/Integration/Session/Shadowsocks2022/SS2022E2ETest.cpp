#include <Prism/Net/Services/DialEgress.hpp>
#include <TestSupport/Prism/ProvBind.hpp>
/**
 * @file SS2022E2ETest.cpp
 * @brief Shadowsocks2022 TCP 接入、回显和识别预读测试。
 */

#include <gtest/gtest.h>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <expected>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <Prism/Composition/Recognition/CandFact.hpp>
#include <Prism/Composition/Recognition/ProfBuild.hpp>
#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Net/Dialer/Stream.hpp>
#include <Prism/Protocols/Anytls/Ingress.hpp>
#include <Prism/Protocols/Vless/Ingress.hpp>
#include <Prism/Protocols/Trojan/IngressFac.hpp>
#include <Prism/Protocols/Vmess/IngressFac.hpp>
#include <Prism/Runtime/TcpListen.hpp>
#include <Test/Prism/Runtime/Session/AdmitHelp.hpp>
#include <Prism/Runtime/Session.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <Prism/Protocols/Shadowsocks2022/Ss2022.hpp>
#include <TestSupport/Fixtures/RunHelp.hpp>

namespace
{

    namespace Net = boost::asio;
    namespace Composition = Prism::Composition::Recognition;
    namespace Fault = Prism::Fault;
    namespace Network = Prism::Network;
    namespace Recognition = Prism::Recognition;
    namespace Runtime = Prism::Runtime;
    namespace Shadowsocks2022 = Prism::Shadowsocks2022;
    using Tcp = Net::ip::tcp;
    using Prism::SharedIoCarrier;

    // 公共样板（RunCoro/echo 上游见 <TestSupport/Fixtures/RunHelp.hpp>）
    using Prism::Testing::AcceptEchoLoop;
    using Prism::Testing::ChainState;
    using ConnectResult = Prism::Testing::ConnectResult;
    using Prism::Testing::RunCoro;
    using Prism::Testing::TcpEchoServer;

    [[nodiscard]] auto SelectWriteFailure(const Fault::Failure &WriteFailure)
        -> Fault::Failure
    {
        if (WriteFailure.Failed())
        {
            return WriteFailure;
        }
        return Fault::Failure{Fault::Code::ProtocolError};
    }

    inline constexpr std::array<std::uint8_t, 16> E2ePsk{
        0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
        0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40};
    inline constexpr std::array<std::uint8_t, 16> WrongE2ePsk{
        0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
        0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F, 0x50};
    inline constexpr std::string_view PipelinedSs2022Payload =
        "ss2022 recognition tail record";

    /// SS2022 纵向测试共享状态（复用公共 Prism::Testing::ChainState）
    using ss2022_chain_state = Prism::Testing::ChainState;

    /// 连接 SS2022 纵向测试的回环上游（复用公共 DialUpstream）
    auto DialSs2022Upstream(
        const std::shared_ptr<ss2022_chain_state> &State,
        const Network::Target &Target)
        -> Net::awaitable<std::expected<SharedIoCarrier, Fault::Failure>>
    {
        co_return co_await Prism::Testing::DialUpstream(State, Target);
    }

    /** @brief 提供 SS2022 会话工厂的链路、配置和流量观察输入。 */
    struct Ss2022SessionRequest final
    {
        std::shared_ptr<ss2022_chain_state> State;
        Shadowsocks2022::ServerConfig Configuration;
        std::shared_ptr<Prism::Testing::TrafficRecorder> Traffic;
        bool UseRecognition{false};
    };

    /** @brief 构造固定 SS2022 server binding 与共享上游 dial owner。 */
    auto MakeSs2022Session(Ss2022SessionRequest Request)
        -> std::shared_ptr<Runtime::Session>
    {
        Runtime::SessionOptions Options;
        Options.Services->Bytes = std::make_shared<Prism::Memory::BytePool>(
            Prism::Memory::BytePoolOptions{.BlockCount = 8});
        auto Binding = Prism::Testing::MakeSs2022Binding(Request.Configuration);
        if (Request.UseRecognition)
        {
            constexpr Recognition::CandidateId CandidateId{17};
            auto Built = Composition::ProfBuild::Build(
                Composition::CandFact::MakeSs2022(
                    Composition::CandidateOptions{CandidateId}, Binding),
                Composition::ProfileBuilderOptions{
                    .Mode = Recognition::RecognitionMode::Configured,
                    .ConfiguredCandidate = CandidateId});
            if (!Built)
            {
                throw std::runtime_error("SS2022 recognition profile compile failed");
            }
            Options.Services->Profile = Built->Profile;
            Options.Services->ResolveCandidate = std::move(Built->Resolver);
        }
        else
        {
            Options.Services->AcceptProtocol = std::move(Binding);
        }
        Options.Services->Dial = [State = std::move(Request.State)](const Network::Target &Target)
            -> Net::awaitable<std::expected<Prism::Network::DialStream, Fault::Failure>>
        {
            auto Dialed = co_await DialSs2022Upstream(State, Target);
            if (!Dialed) co_return std::unexpected(Dialed.error());
            co_return Prism::Network::DialStream{std::move(*Dialed)};
        };
        if (Request.Traffic)
        {
            Options.Services->Traffic = std::move(Request.Traffic);
        }
        return std::make_shared<Runtime::Session>(std::move(Options));
    }

    /** @brief 构造连接拒绝用 SS2022 binding 与上游服务。 */
    auto MakeRefusedSs2022Session()
        -> std::shared_ptr<Runtime::Session>
    {
        Runtime::SessionOptions Options;
        Options.Services->Bytes = std::make_shared<Prism::Memory::BytePool>(
            Prism::Memory::BytePoolOptions{.BlockCount = 8});
        Options.Services->AcceptProtocol = Prism::Testing::MakeSs2022Binding(
            Shadowsocks2022::ServerConfig{E2ePsk});
        Options.Services->Dial = [](const Network::Target &)
            -> Net::awaitable<std::expected<Prism::Network::DialStream, Fault::Failure>>
        {
            co_return std::unexpected(Fault::Failure{Fault::Code::ConnectionRefused});
        };
        return std::make_shared<Runtime::Session>(std::move(Options));
    }

    /** @brief 组织 SS2022 建连场景；借用对象须保持至协程结束。 */
    struct Ss2022ConnectScenario final
    {
        Runtime::TcpListen &Listener;
        Tcp::acceptor &EchoAcceptor;
        std::shared_ptr<ss2022_chain_state> State;
        Shadowsocks2022::Address Target;
        Shadowsocks2022::ClientConfig ClientConfiguration;
        ConnectResult &Output;
    };

    /**
     * @brief 运行 SS2022 监听、握手和上游回显场景。
     * @param Scenario 按值接收的场景参数；其中的引用须保持有效直至协程结束。
     * @return 执行场景和监听器收口尝试的异步任务。
     * @note 写入和读取失败未全部写入 Output.Failure。
     */
    auto RunSs2022ConnectScenario(Ss2022ConnectScenario Scenario)
        -> Net::awaitable<void>
    {
        const auto StartResult = co_await Scenario.Listener.Start(
            Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
        if (StartResult != Fault::Code::Success)
        {
            Scenario.Output.Failure = {StartResult, {}};
            co_return;
        }
        const auto ListenPort = Scenario.Listener.LocalEndpoint().port();
        Network::DialEgress Dialer({Scenario.EchoAcceptor.get_executor(), {}, std::chrono::seconds(10)});
        auto Raw = co_await Dialer.Connect(
            {*Prism::Network::ParseHost("127.0.0.1"), ListenPort});
        if (!Raw)
        {
            Scenario.Output.Failure = Raw.error();
            Scenario.Listener.Stop();
            co_return;
        }
        auto ProxyResult = co_await Shadowsocks2022::Connect(
            std::move(*Raw), Scenario.ClientConfiguration, Scenario.Target);
        if (!ProxyResult)
        {
            Scenario.Output.Failure = ProxyResult.error();
            Scenario.Listener.Stop();
            co_return;
        }
        Scenario.Output.Failure = {};
        auto Proxy = std::move(*ProxyResult);

        const std::string Payload = "ss2022 runtime payload";
        const auto WriteResult = co_await Proxy->WriteExact(
            std::span<const std::byte>(
                reinterpret_cast<const std::byte *>(Payload.data()), Payload.size()));
        if (!WriteResult.Failure.Failed())
        {
            const auto HalfClose = co_await Proxy->WriteShutdown();
            if (!HalfClose && Scenario.Output.Failure.Succeeded())
            {
                Scenario.Output.Failure = HalfClose.error();
            }
        }
        std::array<std::byte, 64> Buffer{};
        std::size_t Received = 0;
        Prism::IoResult ReadResult{};
        while (!WriteResult.Failure.Failed() && Received < Payload.size())
        {
            ReadResult = co_await Proxy->ReadSome(
                std::span<std::byte>(Buffer).subspan(Received));
            if (ReadResult.Bytes == 0)
            {
                break;
            }
            Received += ReadResult.Bytes;
            if (ReadResult.Failure.Failed())
            {
                break;
            }
        }
        Scenario.Output.Echo.assign(reinterpret_cast<const char *>(Buffer.data()), Received);
        Scenario.Output.Host = Scenario.State->RequestedHost;
        Scenario.Output.Port = Scenario.State->RequestedPort;
        Proxy->Close();
        const auto Shutdown = co_await Scenario.Listener.Shutdown();
        if (!Shutdown && Scenario.Output.Failure.Succeeded())
        {
            Scenario.Output.Failure = Shutdown.error();
        }
        boost::system::error_code CloseError;
        Scenario.EchoAcceptor.close(CloseError);
    }

    /** @brief 组织拨号拒绝场景；借用对象须保持至协程结束。 */
    struct Ss2022RefusedScenario final
    {
        Runtime::TcpListen &Listener;
        bool &SawClose;
    };

    /** @brief 观察 SS2022 上游拒绝后的读取结果并请求停止监听器。 */
    auto RunSs2022RefusedScenario(Ss2022RefusedScenario Scenario)
        -> Net::awaitable<void>
    {
        const auto StartResult = co_await Scenario.Listener.Start(
            Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
        EXPECT_EQ(StartResult, Fault::Code::Success);
        const auto ListenPort = Scenario.Listener.LocalEndpoint().port();
        Network::DialEgress Dialer({co_await Net::this_coro::executor, {}, std::chrono::seconds(10)});
        auto Raw = co_await Dialer.Connect(
            {*Prism::Network::ParseHost("127.0.0.1"), ListenPort});
        if (!Raw)
        {
            co_return;
        }
        auto ProxyResult = co_await Shadowsocks2022::Connect(
            std::move(*Raw), Shadowsocks2022::ClientConfig{E2ePsk},
            Shadowsocks2022::Address{Shadowsocks2022::AddressType::Domain, "example.com", 80});
        if (!ProxyResult)
        {
            Scenario.Listener.Stop();
            co_return;
        }
        auto Proxy = std::move(*ProxyResult);
        std::array<std::byte, 8> Buffer{};
        const auto ReadResult = co_await Proxy->ReadSome(Buffer);
        Scenario.SawClose = (ReadResult.Bytes == 0 || ReadResult.Failure.Failed());
        Proxy->Close();
        Scenario.Listener.Stop();
    }

    /** @brief 组织流量报告场景；借用对象须保持至协程结束。 */
    struct Ss2022TrafficScenario final
    {
        Runtime::TcpListen &Listener;
        Tcp::acceptor &EchoAcceptor;
        std::shared_ptr<Prism::Testing::TrafficRecorder> Recorder;
    };

    /** @brief 完成 SS2022 echo 后收集唯一 traffic recorder 的事件与字节数。 */
    auto RunSs2022TrafficScenario(Ss2022TrafficScenario Scenario)
        -> Net::awaitable<void>
    {
        const auto StartResult = co_await Scenario.Listener.Start(
            Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
        EXPECT_EQ(StartResult, Fault::Code::Success);
        const auto ListenPort = Scenario.Listener.LocalEndpoint().port();
        Network::DialEgress Dialer({co_await Net::this_coro::executor, {}, std::chrono::seconds(10)});
        auto Raw = co_await Dialer.Connect(
            {*Prism::Network::ParseHost("127.0.0.1"), ListenPort});
        if (!Raw)
        {
            co_return;
        }
        auto ProxyResult = co_await Shadowsocks2022::Connect(
            std::move(*Raw), Shadowsocks2022::ClientConfig{E2ePsk},
            Shadowsocks2022::Address{Shadowsocks2022::AddressType::Domain, "example.com", 80});
        if (!ProxyResult)
        {
            Scenario.Listener.Stop();
            co_return;
        }
        auto Proxy = std::move(*ProxyResult);
        const std::string Payload = "traffic Probe";
        const auto WriteResult = co_await Proxy->WriteExact(
            std::span<const std::byte>(
                reinterpret_cast<const std::byte *>(Payload.data()), Payload.size()));
        EXPECT_FALSE(WriteResult.Failure.Failed());
        EXPECT_EQ(WriteResult.Bytes, Payload.size());
        std::array<std::byte, 64> Buffer{};
        std::size_t Received = 0;
        Prism::IoResult ReadResult{};
        while (!WriteResult.Failure.Failed() && Received < Payload.size())
        {
            ReadResult = co_await Proxy->ReadSome(
                std::span<std::byte>(Buffer).subspan(Received));
            if (ReadResult.Bytes == 0)
            {
                break;
            }
            Received += ReadResult.Bytes;
            if (ReadResult.Failure.Failed())
            {
                break;
            }
        }
        EXPECT_FALSE(ReadResult.Failure.Failed());
        EXPECT_EQ(Received, Payload.size());
        EXPECT_EQ(std::string(reinterpret_cast<const char *>(Buffer.data()), Received), Payload);
        Proxy->Close();
        co_await Scenario.Listener.Shutdown();
        boost::system::error_code CloseError;
        Scenario.EchoAcceptor.close(CloseError);
    }

    /** @brief 配置流水线请求的填充和空记录。 */
    struct Ss2022PipelinedOptions final
    {
        std::uint16_t Padding;
        bool IncludeEmpty;
    };

    [[nodiscard]] auto MakePipelinedSs2022Request(std::string_view Payload, Ss2022PipelinedOptions Options)
        -> std::vector<std::uint8_t>
    {
        constexpr std::array<std::uint8_t, 16> Salt{0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88,
            0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E, 0x8F};
        const Shadowsocks2022::Address Target{Shadowsocks2022::AddressType::Domain, "recognition.example",
            443};
        const auto Key = Shadowsocks2022::SessionKey(E2ePsk, Salt, 16);
        const auto Variable = Shadowsocks2022::BuildVarHeader(Target, Options.Padding);
        const auto Fixed = Shadowsocks2022::ParseFixedHeader(Shadowsocks2022::HeaderTypeClient,
            static_cast<std::uint64_t>(std::time(nullptr)), static_cast<std::uint16_t>(Variable.size()));
        Shadowsocks2022::ChunkCodec HandshakeCodec(Key);
        const auto FixedWire = HandshakeCodec.SealRaw(Fixed);
        const auto VariableWire = HandshakeCodec.SealRaw(Variable);
        Shadowsocks2022::ChunkCodec RecordCodec(Key, 2);
        std::vector<std::uint8_t> EmptyWire;
        if (Options.IncludeEmpty)
            EmptyWire = RecordCodec.Seal(std::span<const std::uint8_t>{});
        const auto PayloadBytes = std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(Payload.data()), Payload.size());
        const auto RecordWire = RecordCodec.Seal(PayloadBytes);

        std::vector<std::uint8_t> Wire;
        Wire.reserve(
            Salt.size() + FixedWire.size() + VariableWire.size() + EmptyWire.size() + RecordWire.size());
        Wire.insert(Wire.end(), Salt.begin(), Salt.end());
        Wire.insert(Wire.end(), FixedWire.begin(), FixedWire.end());
        Wire.insert(Wire.end(), VariableWire.begin(), VariableWire.end());
        Wire.insert(Wire.end(), EmptyWire.begin(), EmptyWire.end());
        Wire.insert(Wire.end(), RecordWire.begin(), RecordWire.end());
        return Wire;
    }

    [[nodiscard]] auto ReadSs2022Exact(const SharedIoCarrier& Client, std::span<std::uint8_t> Destination)
        -> Net::awaitable<Prism::IoResult>
    {
        co_return co_await Client->ReadExact(std::as_writable_bytes(Destination));
    }

    /**
     * @brief 读取并解码 SS2022 回显，校验内容与预期一致。
     * @param Client 借用的客户端句柄，须保持有效直至协程结束。
     * @param Expected 借用的预期载荷，须保持有效直至协程结束。
     * @return 匹配时返回回显；读取或协议检查失败时返回错误。
     */
    [[nodiscard]] auto ReadSs2022Echo(
        const SharedIoCarrier &Client,
        std::string_view Expected)
        -> Net::awaitable<std::expected<std::string, Fault::Failure>>
    {
        constexpr std::size_t SaltSize = 16U;
        std::array<std::uint8_t, SaltSize + Shadowsocks2022::RespFixedHdrSize> Head{};
        auto Read = co_await ReadSs2022Exact(Client, Head);
        if (Read.Failure.Failed())
        {
            co_return std::unexpected(Read.Failure);
        }

        const auto ResponseKey =
            Shadowsocks2022::SessionKey(E2ePsk, std::span<const std::uint8_t>(Head).first(SaltSize), 16);
        Shadowsocks2022::ChunkCodec Codec(ResponseKey);
        const auto FixedPlain = Codec.OpenRaw(
            std::span<const std::uint8_t>(Head).subspan(SaltSize, Shadowsocks2022::RespFixedHdrSize));
        if (FixedPlain.size() != Shadowsocks2022::RespFixedHdrPlain ||
            FixedPlain.front() != Shadowsocks2022::HeaderTypeServer)
        {
            co_return std::unexpected(Fault::Failure{Fault::Code::ProtocolError});
        }

        constexpr auto LengthOffset = Shadowsocks2022::RespFixedHdrPlain - 2U;
        auto PayloadLength = static_cast<std::size_t>(FixedPlain[LengthOffset]) << 8U;
        PayloadLength |= FixedPlain[LengthOffset + 1U];
        std::string Echo;
        if (PayloadLength == 0U)
        {
            std::array<std::uint8_t, Shadowsocks2022::AeadTagLen> EmptyWire{};
            Read = co_await ReadSs2022Exact(Client, EmptyWire);
            std::vector<std::uint8_t> EmptyPlain;
            if (Read.Failure.Failed() || !Codec.OpenRaw(EmptyWire, EmptyPlain))
            {
                co_return std::unexpected(Fault::Failure{Fault::Code::ProtocolError});
            }
        }
        else
        {
            std::vector<std::uint8_t> Encoded(PayloadLength + Shadowsocks2022::AeadTagLen);
            Read = co_await ReadSs2022Exact(Client, Encoded);
            if (Read.Failure.Failed())
            {
                co_return std::unexpected(Read.Failure);
            }
            const auto Plain = Codec.OpenRaw(Encoded);
            if (Plain.size() != PayloadLength || Plain.size() > Expected.size())
            {
                co_return std::unexpected(Fault::Failure{Fault::Code::ProtocolError});
            }
            Echo.assign(reinterpret_cast<const char *>(Plain.data()), Plain.size());
        }

        while (Echo.size() < Expected.size())
        {
            std::array<std::uint8_t, Shadowsocks2022::LenBlockSize> LengthWire{};
            Read = co_await ReadSs2022Exact(Client, LengthWire);
            if (Read.Failure.Failed())
            {
                co_return std::unexpected(Read.Failure);
            }
            const auto ChunkLength = Codec.OpenLen(LengthWire);
            if (!ChunkLength)
            {
                co_return std::unexpected(Fault::Failure{Fault::Code::ProtocolError});
            }
            if (*ChunkLength == 0U)
            {
                break;
            }
            if (*ChunkLength > Expected.size() - Echo.size())
            {
                co_return std::unexpected(Fault::Failure{Fault::Code::ProtocolError});
            }
            std::vector<std::uint8_t> Encoded(*ChunkLength + Shadowsocks2022::AeadTagLen);
            Read = co_await ReadSs2022Exact(Client, Encoded);
            std::vector<std::uint8_t> Plain;
            if (Read.Failure.Failed() || Codec.OpenPayload(Encoded, Plain) != *ChunkLength)
            {
                co_return std::unexpected(Fault::Failure{Fault::Code::ProtocolError});
            }
            Echo.append(reinterpret_cast<const char *>(Plain.data()), Plain.size());
        }
        if (std::string_view(Echo) != Expected)
        {
            co_return std::unexpected(Fault::Failure{Fault::Code::ProtocolError});
        }
        co_return Echo;
    }

    /**
     * @brief 等待对端 EOF 或五秒期限。
     * @param Client 借用的客户端句柄，须保持有效直至协程结束。
     * @return 零字节 EOF 返回成功，其他读取结果返回 ProtocolError，超时返回 Timeout。
     * @note 超时时请求关闭客户端。
     */
    [[nodiscard]] auto WaitForSs2022PeerClose(const SharedIoCarrier &Client)
        -> Net::awaitable<std::expected<void, Fault::Failure>>
    {
        using boost::asio::experimental::awaitable_operators::operator||;
        std::array<std::byte, 1> Tail{};
        Net::steady_timer Watchdog(Client->Executor());
        Watchdog.expires_after(std::chrono::seconds(5));
        auto Completed = co_await (Client->ReadSome(Tail) || Watchdog.async_wait(Net::use_awaitable));
        if (Completed.index() == 1U)
        {
            (void)Client->Close();
            co_return std::unexpected(Fault::Failure{Fault::Code::Timeout});
        }
        const auto Read = std::get<0>(Completed);
        if (Read.Bytes != 0U || Read.Failure.Code != Fault::Code::Eof)
        {
            co_return std::unexpected(Fault::Failure{Fault::Code::ProtocolError});
        }
        co_return std::expected<void, Fault::Failure>{};
    }

    /** @brief 记录流水线场景的错误、回显和关闭状态。 */
    struct Ss2022PipelinedOutcome final
    {
        Fault::Failure Failure{};
        std::string Echo;
        bool Closed{false};
    };

    /** @brief 单次写入握手和 nonce=2 record，并消费 recognition 预读后的真实回放。 */
    auto DriveSs2022PipelinedScenario(const SharedIoCarrier& Client, Ss2022PipelinedOutcome& Output,
        Ss2022PipelinedOptions Options)
        -> Net::awaitable<void>
    {
        const auto Wire = MakePipelinedSs2022Request(PipelinedSs2022Payload, Options);
        auto Write = co_await Client->WriteExact(std::as_bytes(std::span(Wire)));
        if (Write.Failure.Failed() || Write.Bytes != Wire.size())
        {
            Output.Failure = SelectWriteFailure(Write.Failure);
            co_return;
        }
        const auto HalfClose = co_await Client->WriteShutdown();
        if (!HalfClose)
        {
            Output.Failure = HalfClose.error();
            co_return;
        }

        auto Echo = co_await ReadSs2022Echo(Client, PipelinedSs2022Payload);
        if (!Echo)
        {
            Output.Failure = Echo.error();
            co_return;
        }
        Output.Echo = std::move(*Echo);
        const auto Closed = co_await WaitForSs2022PeerClose(Client);
        if (!Closed)
        {
            Output.Failure = Closed.error();
            co_return;
        }
        Output.Closed = true;
    }

    /** @brief 组织流水线场景；借用对象须保持至协程结束。 */
    struct Ss2022PipelinedScenario final
    {
        Runtime::TcpListen& Listener;
        Tcp::acceptor& EchoAcceptor;
        std::shared_ptr<ss2022_chain_state> State;
        Ss2022PipelinedOutcome& Output;
        Ss2022PipelinedOptions Options;
    };

    /** @brief 经 configured recognition 跑真实 TCP SS2022 合包握手、record 和关闭。 */
    auto RunSs2022PipelinedScenario(Ss2022PipelinedScenario Scenario)
        -> Net::awaitable<void>
    {
        const auto StartResult =
            co_await Scenario.Listener.Start(Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
        if (StartResult != Fault::Code::Success)
        {
            Scenario.Output.Failure = {StartResult};
            co_return;
        }
        const auto ListenPort = Scenario.Listener.LocalEndpoint().port();
        Network::DialEgress Dialer({co_await Net::this_coro::executor, {}, std::chrono::seconds(10)});
        auto Client = co_await Dialer.Connect({*Prism::Network::ParseHost("127.0.0.1"), ListenPort});
        if (Client)
        {
            co_await DriveSs2022PipelinedScenario(*Client, Scenario.Output, Scenario.Options);
            const auto LocalClose = (*Client)->Close();
            if (!LocalClose && Scenario.Output.Failure.Succeeded())
            {
                Scenario.Output.Failure = LocalClose.error();
            }
        }
        else
        {
            Scenario.Output.Failure = Client.error();
        }
        const auto Shutdown = co_await Scenario.Listener.Shutdown();
        if (!Shutdown && Scenario.Output.Failure.Succeeded())
        {
            Scenario.Output.Failure = Shutdown.error();
        }
        boost::system::error_code CloseError;
        Scenario.EchoAcceptor.close(CloseError);
    }

    auto run_ss2022_connect(const Shadowsocks2022::Address &Target,
                            Shadowsocks2022::ClientConfig ccfg = Shadowsocks2022::ClientConfig{},
                            Shadowsocks2022::ServerConfig scfg = Shadowsocks2022::ServerConfig{})
        -> ConnectResult
    {
        ConnectResult out;
        Net::io_context ioc;
        Tcp::acceptor echo_acceptor(ioc, Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
        const auto echo_port = echo_acceptor.local_endpoint().port();
        auto StateObj = std::make_shared<ss2022_chain_state>(
            ss2022_chain_state{ioc.get_executor(), echo_port});
        Net::co_spawn(ioc.get_executor(), Prism::Testing::AcceptEchoLoop(echo_acceptor),
                      [](const std::exception_ptr &) {});

        Runtime::TcpListen listener(
            Runtime::TcpListen::Options{
            .Executor = ioc.get_executor(),
            .Factory = [StateObj, scfg](Prism::Runtime::SessionAdmission)
            {
                return MakeSs2022Session(Ss2022SessionRequest{StateObj, scfg, {}});
            },
            .Publication = Prism::Testing::Runtime::MakeListenerTestPublication(
                Prism::GenerationId{1})});

        RunCoro(ioc, RunSs2022ConnectScenario(
            Ss2022ConnectScenario{listener, echo_acceptor, StateObj, Target, ccfg, out}));
        return out;
    }

    TEST(TcpListener, SS2022TcpConnectFullChain)
    {
        const auto r = run_ss2022_connect(
            Shadowsocks2022::Address{Shadowsocks2022::AddressType::Domain, "example.com", 443},
            Shadowsocks2022::ClientConfig{E2ePsk},
            Shadowsocks2022::ServerConfig{E2ePsk});
        EXPECT_TRUE(r.Failure.Succeeded());
        EXPECT_EQ(r.Failure.Code, Fault::Code::Success);
        EXPECT_EQ(r.Echo, "ss2022 runtime payload");
        EXPECT_EQ(r.Host, "example.com");
        EXPECT_EQ(r.Port, "443");
    }

    TEST(TcpListener, SS2022TcpConnectIpv4)
    {
        const auto r = run_ss2022_connect(
            Shadowsocks2022::Address{Shadowsocks2022::AddressType::Ipv4, "1.2.3.4", 80},
            Shadowsocks2022::ClientConfig{E2ePsk},
            Shadowsocks2022::ServerConfig{E2ePsk});
        EXPECT_TRUE(r.Failure.Succeeded());
        EXPECT_EQ(r.Failure.Code, Fault::Code::Success);
        EXPECT_EQ(r.Echo, "ss2022 runtime payload");
        EXPECT_EQ(r.Host, "1.2.3.4");
        EXPECT_EQ(r.Port, "80");
    }

    TEST(TcpListener, SS2022TcpConnectBadPassword)
    {
        const auto r = run_ss2022_connect(
            Shadowsocks2022::Address{Shadowsocks2022::AddressType::Domain, "example.net", 22},
            Shadowsocks2022::ClientConfig{WrongE2ePsk},
            Shadowsocks2022::ServerConfig{E2ePsk});
        EXPECT_TRUE(r.Failure.Failed());
        EXPECT_TRUE(r.Echo.empty());
    }

    TEST(TcpListener, SS2022TcpConnectDialRefused)
    {
        Net::io_context ioc;
        Runtime::TcpListen listener(
            Runtime::TcpListen::Options{
            .Executor = ioc.get_executor(),
            .Factory = [](Prism::Runtime::SessionAdmission)
            {
                return MakeRefusedSs2022Session();
            },
            .Publication = Prism::Testing::Runtime::MakeListenerTestPublication(
                Prism::GenerationId{2})});
        bool saw_close = false;
        RunCoro(ioc, RunSs2022RefusedScenario(Ss2022RefusedScenario{listener, saw_close}));
        EXPECT_TRUE(saw_close);
    }

    TEST(TcpListener, SS2022TrafficIdentity)
    {
        Net::io_context ioc;
        Tcp::acceptor echo_acceptor(ioc, Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
        const auto echo_port = echo_acceptor.local_endpoint().port();
        auto StateObj = std::make_shared<ss2022_chain_state>(ss2022_chain_state{ioc.get_executor(), echo_port});
        auto recorder = std::make_shared<Prism::Testing::TrafficRecorder>();
        Net::co_spawn(ioc.get_executor(), Prism::Testing::AcceptEchoLoop(echo_acceptor),
                      [](const std::exception_ptr &) {});
        Runtime::TcpListen listener(
            Runtime::TcpListen::Options{
            .Executor = ioc.get_executor(),
            .Factory = [StateObj, recorder](Prism::Runtime::SessionAdmission)
            {
                return MakeSs2022Session(Ss2022SessionRequest{
                    StateObj, Shadowsocks2022::ServerConfig{E2ePsk}, recorder});
            },
            .Publication = Prism::Testing::Runtime::MakeListenerTestPublication(
                Prism::GenerationId{3})});
        RunCoro(ioc, RunSs2022TrafficScenario(
            Ss2022TrafficScenario{listener, echo_acceptor, recorder}));
        EXPECT_EQ(recorder->LastEvent.Kind, Prism::Foundation::TrafficEventKind::Completed);
        EXPECT_EQ(recorder->LastEvent.Account, Prism::AccountId{1});
        EXPECT_GT(recorder->Up, 0u);
        EXPECT_GT(recorder->Down, 0u);
    }

    TEST(TcpListener, SS2022ConfiguredRecognitionReplaysCoalescedRecord)
    {
        for (const auto Padding : {std::uint16_t{1}, std::uint16_t{16U * 1024U}})
        {
            for (const auto IncludeEmpty : {false, true})
            {
                SCOPED_TRACE(Padding);
                SCOPED_TRACE(IncludeEmpty);
                Net::io_context ioc;
                Tcp::acceptor echo_acceptor(ioc, Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
                const auto echo_port = echo_acceptor.local_endpoint().port();
                auto State =
                    std::make_shared<ss2022_chain_state>(ss2022_chain_state{ioc.get_executor(), echo_port});
                Net::co_spawn(ioc.get_executor(), Prism::Testing::AcceptEchoLoop(echo_acceptor),
                    [](const std::exception_ptr&) {});
                Runtime::TcpListen listener(Runtime::TcpListen::Options{.Executor = ioc.get_executor(),
                    .Factory =
                        [State](Prism::Runtime::SessionAdmission)
                    {
                        return MakeSs2022Session(
                            Ss2022SessionRequest{State, Shadowsocks2022::ServerConfig{E2ePsk}, {}, true});
                    },
                    .Publication =
                        Prism::Testing::Runtime::MakeListenerTestPublication(Prism::GenerationId{4})});
                Ss2022PipelinedOutcome Outcome;
                RunCoro(ioc,
                    RunSs2022PipelinedScenario(Ss2022PipelinedScenario{listener, echo_acceptor, State,
                        Outcome, {Padding, IncludeEmpty}}));

                EXPECT_TRUE(Outcome.Failure.Succeeded());
                EXPECT_EQ(Outcome.Echo, std::string(PipelinedSs2022Payload));
                EXPECT_TRUE(Outcome.Closed);
                EXPECT_EQ(State->RequestedHost, "recognition.example");
                EXPECT_EQ(State->RequestedPort, "443");
            }
        }
    }

} // namespace
