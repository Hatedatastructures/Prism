/** @file GateNet.cpp @brief 验证真实 UDP 监听器经分发器进入 SS2022 网关。 */
#include "GateFix.hpp"

#include <Prism/Boundary/Contract/DgramDisp.hpp>
#include <Prism/Contract/Ingress/Datagram/DgramSel.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace Prism::Testing::Shadowsocks2022Gateway
{
    namespace
    {
        /** @brief 保存监听回退通知和测试协程的完成状态。 */
        struct NetworkObservation final
        {
            explicit NetworkObservation(Net::any_io_executor Executor) : Rejected(Executor, 1U) {}

            /** @brief 通知测试协程收到不匹配网关的数据报。 */
            Net::experimental::channel<void(boost::system::error_code)> Rejected;
            /** @brief 被分发器交给回退处理的报文数。 */
            std::size_t Fallbacks{0U};
            /** @brief 完成所有预期往返时为 true。 */
            bool Finished{false};
            /** @brief 期限到达并请求取消时为 true。 */
            bool TimedOut{false};
            /** @brief 保存通信协程产生的异常。 */
            std::exception_ptr Failure;
            /** @brief 是否追加域名目标往返。 */
            bool DomainRound{false};
        };

        /** @brief 使用真实数据报关联，并在测试中记录和解析目标。 */
        class DomainFact final : public Prism::Contract::DatagramAssociationFactory
        {
        public:
            Udp::endpoint Resolved;
            std::optional<Prism::Network::Target> LastTarget;

            [[nodiscard]] auto Open(Net::any_io_executor Executor,
                Prism::Contract::DatagramAssociationLimits Limits)
                -> std::expected<std::unique_ptr<Prism::Contract::DgramAssoc>, Prism::Fault::Failure> override
            {
                return Inner_.Open(std::move(Executor), Limits);
            }

            [[nodiscard]] auto Resolve(Prism::Network::Target Target)
                -> Net::awaitable<std::expected<Udp::endpoint, Prism::Fault::Failure>> override
            {
                LastTarget = std::move(Target);
                co_return Resolved;
            }

        private:
            Prism::Network::AssocFact Inner_{nullptr};
        };

        /**
         * @brief 为同一配置代次构造真实数据报路由选择。
         * @param Fixture 调用期间借用的网关夹具。
         * @return 持有网关及其代次的选择快照。
         */
        [[nodiscard]] auto MakeSelection(const GateFix& Fixture)
            -> std::shared_ptr<const Prism::Contract::DgramSel>
        {
            const auto Raw = std::make_shared<const Prism::Contract::RawDatagramIngressSnapshot>(
                Prism::Contract::RawDatagramIngressSnapshot::Options{
                    Fixture.Pin->Id(), Fixture.UseState, {{Fixture.Gateway, Fixture.UseState}}, {}});
            Prism::Contract::ReqMeta Metadata;
            Metadata.TaskIdentity.Generation = Fixture.Pin->Id();
            const auto Quic = std::make_shared<const Prism::Contract::QuicIngressBindingSnapshot>(
                Prism::Contract::QuicIngressBindingSnapshot::Options{
                    Fixture.Pin, Fixture.UseState, std::move(Metadata), {}});
            return std::make_shared<const Prism::Contract::DgramSel>(
                Prism::Contract::DgramSel::Options{
                    Fixture.Pin, Fixture.UseState, Raw, Quic});
        }

        /** @brief 一次服务端回复应回显的客户端会话及服务端包序号。 */
        struct ReplyExpectation final
        {
            /** @brief 应由服务端回显的客户端会话。 */
            std::array<std::uint8_t, Ss::SessionIdLen> ClientSession;
            /** @brief 本关联下一份服务端回复的序号。 */
            std::uint64_t PacketId;
            /** @brief 借用的预期载荷，须存活至读取结束。 */
            std::string_view Payload;
        };

        /**
         * @brief 接收服务端回复并检查源端点、载荷、会话和包序号。
         * @param Fixture 借用的网关夹具，须存活至等待结束。
         * @param Client 借用的客户端 socket，须存活至等待结束。
         * @param Expected 按值持有的预期会话和服务端包序号。
         * @return 等待回复读取和断言完成；I/O 异常向调用方传播。
         */
        auto ReceiveReply(GateFix& Fixture, Udp::socket& Client, ReplyExpectation Expected)
            -> Net::awaitable<void>
        {
            std::array<std::uint8_t, 4096> Wire{};
            Udp::endpoint Peer;
            const auto Size = co_await Client.async_receive_from(Net::buffer(Wire), Peer, Net::use_awaitable);
            EXPECT_EQ(Peer, Fixture.Receiver->LocalEndpoint());
            Ss::Address Source;
            std::vector<std::uint8_t> Payload;
            std::array<std::uint8_t, Ss::SessionIdLen> RemoteSession{};
            std::uint64_t PacketId = 0;
            std::uint8_t Type = 0;
            const auto Parsed = Ss::ParseUdpPacket(Ss::UdpParseInput{
                Fixture.Key, std::span(Wire).first(Size), &Source, &Payload, nullptr, &PacketId, nullptr,
                &Type, &RemoteSession});
            EXPECT_EQ(Parsed, Prism::Error::None);
            EXPECT_EQ(Type, Ss::HeaderTypeServer);
            EXPECT_EQ(RemoteSession, Expected.ClientSession);
            EXPECT_EQ(PacketId, Expected.PacketId);
            EXPECT_EQ(Source.Type, Ss::AddressType::Ipv4);
            EXPECT_EQ(Source.Host, "127.0.0.1");
            EXPECT_EQ(Source.Port, Fixture.Echo.local_endpoint().port());
            EXPECT_EQ(std::string(Payload.begin(), Payload.end()), Expected.Payload);
        }

        /**
         * @brief 接收并原样返回目标数据报，包括空载荷。
         * @param Fixture 借用的网关夹具，须存活至等待结束。
         * @param Expected 借用的预期载荷，须存活至等待结束。
         * @return 等待接收和发送完成；I/O 异常向调用方传播。
         */
        auto EchoPayload(GateFix& Fixture, std::string_view Expected)
            -> Net::awaitable<void>
        {
            std::array<std::byte, 2048> Bytes{};
            Udp::endpoint Peer;
            const auto Size = co_await Fixture.Echo.async_receive_from(
                Net::buffer(Bytes), Peer, Net::use_awaitable);
            EXPECT_EQ(std::string_view(reinterpret_cast<const char*>(Bytes.data()), Size), Expected);
            const auto Sent = co_await Fixture.Echo.async_send_to(
                Net::buffer(Bytes.data(), Size), Peer, Net::use_awaitable);
            EXPECT_EQ(Sent, Size);
        }

        /** @brief 保存一次往返使用的客户端、会话和包序号。 */
        struct RoundRequest final
        {
            /** @brief 借用的客户端 socket。 */
            Udp::socket& Client;
            /** @brief 按值持有的客户端会话。 */
            GateFix::PeerIdentity Identity;
            /** @brief 本次发送的包序号。 */
            std::uint64_t PacketId;
            /** @brief 是否在报文中使用域名目标。 */
            bool Domain{false};
            /** @brief 借用的载荷，须存活至往返结束。 */
            std::string_view Payload{"account-linked-raw-udp"};
        };

        /**
         * @brief 从一个客户端发送报文并等待目标和客户端均完成往返。
         * @param Fixture 借用的网关夹具，须存活至等待结束。
         * @param Request 按值接收的请求，客户端 socket 须存活至等待结束。
         * @return 等待往返和断言完成；I/O 异常向调用方传播。
         */
        auto RoundTrip(GateFix& Fixture, RoundRequest Request)
            -> Net::awaitable<void>
        {
            Ss::Address Target{
                Ss::AddressType::Ipv4, "127.0.0.1", Fixture.Echo.local_endpoint().port()};
            if (Request.Domain)
            {
                Target = {Ss::AddressType::Domain, "gateway-test.example", Fixture.Echo.local_endpoint().port()};
            }
            const auto Wire = Ss::BuildUdpPacket(Ss::UdpBuildInput{
                Fixture.Key, Request.PacketId, &Target,
                std::span<const std::uint8_t>(
                    reinterpret_cast<const std::uint8_t*>(Request.Payload.data()), Request.Payload.size()),
                std::span<const std::uint8_t>(Request.Identity.ClientSession)});
            EXPECT_FALSE(Wire.empty());
            const auto Sent = co_await Request.Client.async_send_to(
                Net::buffer(Wire), Fixture.Receiver->LocalEndpoint(), Net::use_awaitable);
            EXPECT_EQ(Sent, Wire.size());
            using Net::experimental::awaitable_operators::operator&&;
            co_await (EchoPayload(Fixture, Request.Payload) &&
                      ReceiveReply(Fixture, Request.Client,
                                   {Request.Identity.ClientSession, Request.PacketId, Request.Payload}));
        }

        /**
         * @brief 验证合法认证的服务端报文不能作为客户端请求进入网关。
         * @param Fixture 借用的网关夹具，须存活至等待结束。
         * @param Request 按值接收的报文身份，客户端 socket 须存活至等待结束。
         * @param Observation 按值持有的回退观察者。
         * @return 等待监听器将报文交给回退处理；I/O 异常向调用方传播。
         */
        auto RejectServerFrame(GateFix& Fixture, RoundRequest Request,
                               std::shared_ptr<NetworkObservation> Observation)
            -> Net::awaitable<void>
        {
            const Ss::Address Source{
                Ss::AddressType::Ipv4, "127.0.0.1", Fixture.Echo.local_endpoint().port()};
            const std::string_view Payload{"account-linked-raw-udp"};
            const auto Wire = Ss::BuildUdpPacket(Ss::UdpBuildInput{
                Fixture.Key, Request.PacketId, &Source,
                std::span<const std::uint8_t>(
                    reinterpret_cast<const std::uint8_t*>(Payload.data()), Payload.size()),
                Request.Identity.ClientSession, 0, Request.Identity.ClientSession, Ss::HeaderTypeServer});
            EXPECT_FALSE(Wire.empty());
            if (Wire.empty())
            {
                co_return;
            }
            Ss::Address ParsedSource;
            std::vector<std::uint8_t> ParsedPayload;
            std::uint8_t HeaderType = 0;
            EXPECT_EQ(Ss::ParseUdpPacket(Ss::UdpParseInput{
                          Fixture.Key, Wire, &ParsedSource, &ParsedPayload, nullptr, nullptr, nullptr,
                          &HeaderType}),
                      Prism::Error::None);
            EXPECT_EQ(HeaderType, Ss::HeaderTypeServer);
            const auto Sent = co_await Request.Client.async_send_to(
                Net::buffer(Wire), Fixture.Receiver->LocalEndpoint(), Net::use_awaitable);
            EXPECT_EQ(Sent, Wire.size());
            co_await Observation->Rejected.async_receive(Net::use_awaitable);
            EXPECT_EQ(Observation->Fallbacks, 3U);
        }

        /**
         * @brief 以两个客户端验证损坏报文拒绝和合法会话隔离。
         * @param Fixture 借用的网关夹具，须存活至等待结束。
         * @param Other 借用的第二个客户端 socket，须存活至等待结束。
         * @param Observation 按引用借用的观察所有者，须存活至等待结束。
         * @return 等待全部往返结束；I/O 异常向调用方传播。
         */
        auto Exchange(GateFix& Fixture, Udp::socket& Other,
                      const std::shared_ptr<NetworkObservation>& Observation)
            -> Net::awaitable<void>
        {
            GateFix::PeerIdentity First{.Peer = Fixture.Client.local_endpoint()};
            GateFix::PeerIdentity Second{.Peer = Other.local_endpoint()};
            First.ClientSession.fill(0x31U);
            Second.ClientSession.fill(0x62U);
            co_await RoundTrip(Fixture, {Fixture.Client, First, 0U});

            auto Invalid = Fixture.PacketWithIdentity(Fixture.Key, Second, 0U).Payload;
            Invalid.back() ^= std::byte{0x01};
            const auto Sent = co_await Other.async_send_to(
                Net::buffer(Invalid), Fixture.Receiver->LocalEndpoint(), Net::use_awaitable);
            EXPECT_EQ(Sent, Invalid.size());
            co_await Observation->Rejected.async_receive(Net::use_awaitable);
            EXPECT_EQ(Observation->Fallbacks, 1U);

            auto WrongKey = Fixture.Key;
            WrongKey.front() ^= 0xFFU;
            auto WrongPassword = Fixture.PacketWithIdentity(WrongKey, Second, 0U).Payload;
            const auto WrongSent = co_await Other.async_send_to(
                Net::buffer(WrongPassword), Fixture.Receiver->LocalEndpoint(), Net::use_awaitable);
            EXPECT_EQ(WrongSent, WrongPassword.size());
            co_await Observation->Rejected.async_receive(Net::use_awaitable);
            EXPECT_EQ(Observation->Fallbacks, 2U);

            co_await RejectServerFrame(Fixture, {Other, Second, 0U}, Observation);
            co_await RoundTrip(Fixture, {Other, Second, 0U});
            co_await RoundTrip(Fixture, {Fixture.Client, First, 1U});
            co_await RoundTrip(Fixture, {Fixture.Client, First, 2U, false, std::string_view{}});
            if (Observation->DomainRound)
            {
                co_await RoundTrip(Fixture, {Fixture.Client, First, 3U, true});
            }
        }

        /**
         * @brief 记录通信完成或异常，供统一关闭路径检查。
         * @param Fixture 借用的网关夹具，须存活至等待结束。
         * @param Other 借用的第二个客户端 socket，须存活至等待结束。
         * @param Observation 按值持有的观察所有者。
         * @return 等待通信结束，结果写入观察所有者。
         */
        auto ObserveExchange(GateFix& Fixture, Udp::socket& Other,
                             std::shared_ptr<NetworkObservation> Observation)
            -> Net::awaitable<void>
        {
            try
            {
                co_await Exchange(Fixture, Other, Observation);
                Observation->Finished = true;
            }
            catch (...)
            {
                Observation->Failure = std::current_exception();
            }
        }

        /**
         * @brief 超时后取消本次测试的等待，并请求网关与监听器停止。
         * @param Fixture 借用的网关夹具，须存活至等待结束。
         * @param Other 借用的第二个客户端 socket，须存活至等待结束。
         * @param Observation 按值持有的观察所有者。
         * @return 等待期限到达并提交停止请求；计时器异常向调用方传播。
         */
        auto Expire(GateFix& Fixture, Udp::socket& Other,
                    std::shared_ptr<NetworkObservation> Observation)
            -> Net::awaitable<void>
        {
            Net::steady_timer Timer(Fixture.Io);
            Timer.expires_after(std::chrono::seconds(3));
            co_await Timer.async_wait(Net::use_awaitable);
            Observation->TimedOut = true;
            Fixture.Receiver->Stop({false});
            Fixture.Binding->Close();
            boost::system::error_code Error;
            Fixture.Client.cancel(Error);
            Other.cancel(Error);
            Fixture.Echo.cancel(Error);
            Observation->Rejected.close();
        }

        /**
         * @brief 启动真实监听及分发，通信后等待网关和 socket 退休。
         * @param Fixture 借用的网关夹具，须存活至等待结束。
         * @return 等待通信与关闭尝试结束；启动和生命周期结果由测试断言。
         */
        auto ExerciseListener(GateFix& Fixture, bool DomainRound = false)
            -> Net::awaitable<void>
        {
            auto Observation = std::make_shared<NetworkObservation>(Fixture.Io.get_executor());
            Observation->DomainRound = DomainRound;
            auto Selection = MakeSelection(Fixture);
            EXPECT_TRUE(Selection->IsValid());
            auto Dispatcher = std::make_shared<Prism::Boundary::DgramDisp>(
                Prism::Boundary::DgramDisp::Options{
                    .Datagram = [Observation](Prism::Boundary::BoundaryPacket)
                    {
                        ++Observation->Fallbacks;
                        (void)Observation->Rejected.try_send(boost::system::error_code{});
                    }});
            auto Demux = std::make_shared<Prism::Boundary::DatagramClassifier>();
            std::exception_ptr Failure;
            try
            {
                const auto Started = co_await Fixture.Receiver->Start(
                    Prism::Boundary::DatagramListener::StartRequest{
                        Udp::endpoint(Net::ip::address_v4::loopback(), 0), Demux,
                        [Dispatcher, Selection](const Prism::Boundary::BoundaryPacketView& Packet)
                        { Dispatcher->Dispatch(Packet, Selection); }, {}});
                EXPECT_TRUE(Started.Succeeded());
                if (Started.Succeeded())
                {
                    Udp::socket Other(Fixture.Io, Udp::endpoint(Net::ip::address_v4::loopback(), 0));
                    using Net::experimental::awaitable_operators::operator||;
                    (void)co_await (ObserveExchange(Fixture, Other, Observation) ||
                                    Expire(Fixture, Other, Observation));
                    EXPECT_FALSE(Observation->TimedOut);
                    EXPECT_TRUE(Observation->Finished);
                }
            }
            catch (...)
            {
                Failure = std::current_exception();
            }

            Fixture.Receiver->Stop({false});
            EXPECT_TRUE((co_await Fixture.Receiver->Drain()).Completed);
            Fixture.Binding->Close();
            EXPECT_TRUE(co_await Fixture.Binding->Drain());
            Fixture.Receiver->Stop({true});
            EXPECT_TRUE((co_await Fixture.Receiver->Drain()).Completed);
            EXPECT_EQ(Fixture.UseState->Outstanding(), 0U);
            ReportCoroutineFailure(Failure);
            ReportCoroutineFailure(Observation->Failure);
        }

        TEST(Ss2022Gateway, ListenerDispatchesTwoPeersAndRejectsTampering)
        {
            GateFix Fixture({.MaxConnections = 4U, .Listener = ListenerMode::Boundary});
            Fixture.Run(ExerciseListener(Fixture));
        }

        TEST(Ss2022Gateway, ListenerRoutesDomainThroughAssociationFactory)
        {
            auto Factory = std::make_shared<DomainFact>();
            GateFix Fixture({.Associations = Factory, .MaxConnections = 4U,
                .Listener = ListenerMode::Boundary});
            Factory->Resolved = Fixture.Echo.local_endpoint();
            Fixture.Run(ExerciseListener(Fixture, true));

            ASSERT_TRUE(Factory->LastTarget);
            const auto* Domain = std::get_if<Prism::Network::DomainName>(&Factory->LastTarget->Host.Get());
            ASSERT_NE(Domain, nullptr);
            EXPECT_EQ(Domain->View(), "gateway-test.example");
            EXPECT_EQ(Factory->LastTarget->Port, Fixture.Echo.local_endpoint().port());
        }
    } // namespace
} // namespace Prism::Testing::Shadowsocks2022Gateway
