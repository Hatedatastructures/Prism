/** @file TrafficSig.hpp @brief SS2022 网关测试的流量完成通知。 */
#pragma once

#include <Prism/Contracts/Packet/Association.hpp>
#include <Prism/Network/Dns/Resolver.hpp>
#include <Prism/Network/Packet/AssociationFactory.hpp>
#include <Prism/Network/Packet/Classifier.hpp>
#include <Prism/Network/Packet/Listener.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Detail/AdmissionBatch.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/steady_timer.hpp>
#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <latch>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <TestSupport/Fixtures/Runtime/RunHelp.hpp>
#include <TestSupport/Prism/Ingress/AccountAdmission.hpp>
#include <TestSupport/Prism/Provider/ProvBind.hpp>
#include <thread>
#include <utility>
#include <vector>

#include "../Gateway/GateFix.hpp"

namespace Prism::Testing::Shadowsocks2022Gateway
{
    /** @brief 收到流量完成事件时通知仍存活的测试通道。 */
    class TrafficSig final : public Prism::Testing::TrafficRecorder
    {
    public:
        /** @brief 流量完成事件使用的单槽通知通道。 */
        using CompletionSignal = Net::experimental::channel<void(boost::system::error_code)>;

        /**
         * @brief 登记要接收完成通知的共享通道。
         * @param Signal 接收完成通知的共享通道。
         */
        auto Watch(const std::shared_ptr<CompletionSignal>& Signal) noexcept
            -> void
        {
            Signal_ = Signal;
        }

        /**
         * @brief 记录流量事件并在完成时通知监听通道。
         * @param Event 按值接收的流量事件。
         */
        auto Report(Prism::Foundation::TrafficEvent Event) noexcept
            -> void override
        {
            Prism::Testing::TrafficRecorder::Report(Event);
            if (Event.Kind != Prism::Foundation::TrafficEventKind::Completed)
            {
                return;
            }
            try
            {
                if (const auto Signal = Signal_.lock())
                {
                    (void)Signal->try_send(boost::system::error_code{});
                }
            }
            catch (...)
            {
            }
        }

    private:
        /** @brief 接收流量完成通知的弱持有通道。 */
        std::weak_ptr<CompletionSignal> Signal_;
    };

    /** @brief 关闭夹具绑定并验证异步排空成功。 */
    inline auto CloseAndDrainFixture(GateFix& F)
        -> Net::awaitable<void>
    {
        F.Binding->Close();
        EXPECT_TRUE(co_await F.Binding->Drain());
    }

    /** @brief 保存服务端应答的载荷、来源和客户端会话标识。 */
    struct ServerReply final
    {
        std::vector<std::uint8_t> Payload;
        Ss::Address Source;
        std::array<std::uint8_t, Ss::SessionIdLen> ClientSession{};
    };

    /** @brief 接收并解析一条服务端加密 UDP 应答。 */
    inline auto ReceiveServerReply(Udp::socket& Client, std::span<const std::uint8_t> Key)
        -> Net::awaitable<ServerReply>
    {
        std::array<std::uint8_t, 4096> Wire{};
        Udp::endpoint Peer;
        const auto Size = co_await Client.async_receive_from(Net::buffer(Wire), Peer, Net::use_awaitable);
        Ss::Address Source;
        std::vector<std::uint8_t> Payload;
        std::array<std::uint8_t, Ss::SessionIdLen> Session{};
        std::array<std::uint8_t, Ss::SessionIdLen> RemoteSession{};
        std::uint8_t Type = 0;
        EXPECT_EQ(Ss::ParseUdpPacket(Ss::UdpParseInput{Key, std::span(Wire).first(Size), &Source, &Payload,
                      &Session, nullptr, nullptr, &Type, &RemoteSession}),
            Prism::Error::None);
        EXPECT_EQ(Type, Ss::HeaderTypeServer);
        co_return ServerReply{std::move(Payload), std::move(Source), RemoteSession};
    }

    /** @brief 一次回复校验借用的载荷和客户端会话。 */
    struct ReplyExpectation final
    {
        /** @brief 预期载荷，只在校验时借用。 */
        std::string_view Payload;
        /** @brief 预期客户端会话，只在校验时借用。 */
        const std::array<std::uint8_t, Ss::SessionIdLen>& Session;
    };

    /**
     * @brief 校验回复载荷、会话和来源地址。
     * @param Reply 收到的服务端回复。
     * @param Expected 借用的预期载荷和会话。
     * @param Source 预期来源端点。
     */
    inline auto ExpectServerReply(const ServerReply& Reply, ReplyExpectation Expected,
        const Udp::endpoint& Source)
        -> void
    {
        const auto Payload = Expected.Payload;
        const auto& Session = Expected.Session;
        EXPECT_EQ(std::string(Reply.Payload.begin(), Reply.Payload.end()), Payload);
        EXPECT_EQ(Reply.ClientSession, Session);
        EXPECT_EQ(Reply.Source.Type, Ss::AddressType::Ipv4);
        EXPECT_EQ(Reply.Source.Host, Source.address().to_string());
        EXPECT_EQ(Reply.Source.Port, Source.port());
    }
} // namespace Prism::Testing::Shadowsocks2022Gateway
