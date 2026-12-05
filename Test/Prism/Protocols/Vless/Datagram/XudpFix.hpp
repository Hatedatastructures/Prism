/** @file XudpFix.hpp @brief VLESS XUDP 会话所有权测试的 fixture 与流量观察。 */
#pragma once

#include <Prism/Account/Account.hpp>
#include <Prism/Account/AcctBind.hpp>
#include <Prism/Contract/Ingress/MuxSession.hpp>
#include <Prism/Foundation/Generation/Lifetime.hpp>
#include <Prism/Foundation/Utility/FlowSink.hpp>
#include <Prism/Net/Dns/Resolver.hpp>
#include <Prism/Protocols/Vless/Ingress.hpp>
#include <Prism/Protocols/Vless/Xudp/Detail/RootSess.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>
#include <TestSupport/Prism/Protocol/Ingress.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <utility>

namespace
{
    /** @brief XUDP fixture 使用的 Boost.Asio 命名别名。 */
    namespace Net = boost::asio;
    /** @brief XUDP fixture 使用的 UDP endpoint 与 socket 命名别名。 */
    using Udp = Net::ip::udp;

    /** @brief 选择 XUDP 所有权测试执行的关联生命周期。 */
    enum class Lifecycle
    {
        /** @brief 执行普通数据报与关联结束流程。 */
        Ordinary,
        /** @brief 在 DNS 查询挂起时触发 idle deadline。 */
        DnsDeadline,
        /** @brief 在 DNS 查询挂起时显式取消 owner。 */
        DnsCancel,
        /** @brief 在 DNS 查询挂起时发送关联 END。 */
        DnsEnd,
        /** @brief 在 DNS 查询挂起时耗尽数据报字节预算。 */
        DnsByteBudget,
        /** @brief 触发流数量配额拒绝。 */
        Quota,
        /** @brief 从 IPv4 目标切换到 IPv6 目标。 */
        FamilySwitch,
        /** @brief 发送未知 keep frame 并确认拒绝。 */
        UnknownKeep,
        /** @brief 复位首个关联并保留同辈流。 */
        Reset,
        /** @brief 完成数据后执行写半关闭。 */
        HalfClose
    };

    /** @brief 选择 XUDP 所有权测试的传输和生命周期场景。 */
    struct Options
    {
        /** @brief 为 true 时使用 Silent 端点并跳过首个响应。 */
        bool HeadOfLine{false};
        /** @brief 为 true 时 Echo 为同一数据生成两个响应。 */
        bool MultipleReplies{false};
        /** @brief 为 true 时按 BurstCount 批量发送帧。 */
        bool Burst{false};
        /** @brief 为 true 时使用原生回环 socket 场景。 */
        bool RealSocket{false};
        /** @brief 为 true 时给服务端设置 2 秒超时。 */
        bool WithTimeout{false};
        /** @brief 本次场景执行的生命周期分支。 */
        Lifecycle Action{Lifecycle::Ordinary};
    };

    /** @brief 记录 XUDP 测试的交付、所有权与排空观察结果。 */
    struct Result
    {
        /** @brief 接入平面完成认证并持有账户租约。 */
        bool Authenticated{false};
        /** @brief 收到首个测试响应。 */
        bool First{false};
        /** @brief 收到第二个测试响应。 */
        bool Second{false};
        /** @brief 首个关联结束后同辈关联仍可传输。 */
        bool SurvivedEnd{false};
        /** @brief 根运行协程正常完成。 */
        bool RootCompleted{false};
        /** @brief 测试 watchdog 在完成前到期。 */
        bool TimedOut{false};
        /** @brief DNS 查询已真实退出。 */
        bool DnsExited{false};
        /** @brief DNS 查询在触发点仍处于挂起状态。 */
        bool DnsWasPending{false};
        /** @brief 预期拒绝已发生。 */
        bool Rejected{false};
        /** @brief IPv6 回环 socket 已成功打开并绑定。 */
        bool Ipv6Ready{false};
        /** @brief 流量事件期间观察到 owner 尚未退休。 */
        bool OwnerWasActiveDuringTraffic{false};
        /** @brief DNS 查询期间观察到 owner 尚未退休。 */
        bool OwnerWasActiveDuringDns{false};
        /** @brief 流量事件期间观察到 owner 已退休。 */
        bool OwnerRetiredDuringTraffic{false};
        /** @brief DNS 查询期间观察到 owner 已退休。 */
        bool OwnerRetiredDuringDns{false};
        /** @brief 场景结束后 owner 已退休。 */
        bool OwnerRetiredAfterRun{false};
        /** @brief 场景结束后 ingress factory 已退休。 */
        bool FactoryRetiredAfterRun{false};
        /** @brief 运行协程报告了测试失败。 */
        bool RunFailed{false};
        /** @brief 流量期间观察到 XUDP 使用借用载体。 */
        bool BorrowedDuringTraffic{false};
        /** @brief 半关闭路径观察到 EOF。 */
        bool HalfCloseSawEof{false};
        /** @brief 运行期间观察到的最大 generation 使用数。 */
        std::size_t GenerationUsesDuringRun{0};
        /** @brief DNS 期间记录到的 generation 使用数。 */
        std::size_t GenerationUsesDuringDns{0};
        /** @brief 场景结束后的 generation 使用数。 */
        std::size_t GenerationUsesAfterRun{0};
        /** @brief Redirector 调用测试解析器的次数。 */
        std::size_t ResolveCalls{0};
        /** @brief 关联排空后剩余的活动流数量。 */
        std::size_t AfterDrainStreams{0};
        /** @brief IPv4 Echo 收到的载荷字节数。 */
        std::size_t EchoReceived{0};
        /** @brief IPv6 Echo 收到的载荷字节数。 */
        std::size_t Echo6Received{0};
        /** @brief 首个关联完成后的活动流快照。 */
        std::size_t StreamsAfterFirst{0};
        /** @brief 已完成的流量报告数量。 */
        std::size_t Reports{0};
        /** @brief 流量事件 Up 值累计。 */
        std::size_t Up{0};
        /** @brief 流量事件 Down 值累计。 */
        std::size_t Down{0};
        /** @brief Burst 场景收到的响应数量。 */
        std::size_t BurstReceived{0};
        /** @brief 未知 keep frame 被拒绝。 */
        bool UnknownKeepRejected{false};
        /** @brief 测试账户绑定记录。 */
        std::shared_ptr<const Prism::Account::AcctBind> Record;
        /** @brief 不延长 MuxSession 寿命的 owner 观察句柄。 */
        std::weak_ptr<Prism::Contract::MuxSession> WeakOwner;
        /** @brief 测试协程转交的首个异常。 */
        std::exception_ptr Failure;
    };

    /** @brief 装配 XUDP 会话所有权测试的载体、套接字和观察状态。 */
    struct Fixture final : Result
    {
        /**
         * @brief 创建内存传输、回环 socket、账户和 generation 观察状态。
         * @param Ex 所有 socket、timer 与 channel 使用的执行器。
         * @param Quota 为 true 时账户最大流数限制为一。
         * @param NeedIpv6 为 true 时打开并绑定 IPv6 回环 socket。
         */
        explicit Fixture(Net::any_io_executor Ex,bool Quota=false,bool NeedIpv6=false) : Echo(Ex, Udp::endpoint(Udp::v4(), 0)),
            Echo6(Ex), Silent(Ex, Udp::endpoint(Udp::v4(), 0)),
            DnsSocket(Ex,Udp::endpoint(Udp::v4(),0)), Deadline(Ex), Finished(Ex,8), DnsDone(Ex,1)
        {
            auto [ClientRaw, ServerRaw] = Prism::MakeMemoryPair(Ex);
            Client = std::make_shared<Prism::MemStream>(std::move(ClientRaw));
            Server = std::make_shared<Prism::MemStream>(std::move(ServerRaw));
            Uuid.fill(0x41);
            std::array<std::byte, 16> Credential{};
            Credential.fill(std::byte{0x41});
            auto MaxStreams = 2U;
            if (Quota)
            {
                MaxStreams = 1U;
            }
            Directory = Prism::Testing::ProviderAccount(
                Prism::Account::Credential::Uuid(Credential), Prism::AccountId{4401},
                {.MaxConnections = 1, .MaxStreams = MaxStreams});
            Record = Directory->Store->FindById(Prism::AccountId{4401});
            GenerationUse = std::make_shared<Prism::Foundation::GenerationUseState>();
            EXPECT_TRUE(Record);
            if (NeedIpv6)
            {
                boost::system::error_code Error;
                Echo6.open(Udp::v6(), Error);
                if (!Error) Echo6.bind(Udp::endpoint(Udp::v6(), 0), Error);
                Ipv6Ready = !Error;
            }
        }

        /** @brief 取消根任务并关闭测试载体、socket 和 DNS 通道。 */
        auto Close()
            -> void
        {
            RootCancel.emit(Net::cancellation_type::all);
            (void)Client->Close();
            if (Server) (void)Server->Close();
            if (Owner) { Owner->Cancel(); (void)Owner->Close(); }
            boost::system::error_code Ignored;
            Echo.close(Ignored); Echo6.close(Ignored); Silent.close(Ignored); DnsSocket.close(Ignored); Deadline.cancel();
            DnsDone.close();
        }
        /** @brief IPv4 Echo 测试 socket。 */
        Udp::socket Echo;
        /** @brief IPv6 Echo 测试 socket。 */
        Udp::socket Echo6;
        /** @brief 用于头阻塞场景且不回送的 socket。 */
        Udp::socket Silent;
        /** @brief 提供 DNS 查询流量的测试 socket。 */
        Udp::socket DnsSocket;
        /** @brief 关联完成事件通道。 */
        Net::experimental::channel<void(boost::system::error_code)> Finished;
        /** @brief DNS 场景结束事件通道。 */
        Net::experimental::channel<void(boost::system::error_code)> DnsDone;
        /** @brief 测试 DNS resolver。 */
        std::shared_ptr<Prism::Network::Dns::Resolver> Resolver;
        /** @brief 场景 watchdog timer。 */
        Net::steady_timer Deadline;
        /** @brief 用于取消根测试协程的信号。 */
        Net::cancellation_signal RootCancel;
        /** @brief 发起 XUDP 请求的客户端载体。 */
        Prism::SharedIoCarrier Client;
        /** @brief 提供协议接入的服务端载体。 */
        Prism::SharedIoCarrier Server;
        /** @brief 当前 XUDP MuxSession owner。 */
        std::shared_ptr<Prism::Contract::MuxSession> Owner;
        /** @brief 测试期间跟踪 generation 引用的共享状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> GenerationUse;
        /** @brief VLESS 用户 UUID 凭据。 */
        std::array<std::uint8_t, 16> Uuid{};
        /** @brief 提供测试账户凭据的目录。 */
        std::shared_ptr<Prism::Testing::ProvAcct> Directory;
        /** @brief 是否使用 Silent 端点测试头阻塞。 */
        bool HeadOfLine{false};
        /** @brief 是否让 Echo 返回两个响应。 */
        bool MultipleReplies{false};
        /** @brief 是否执行批量帧发送。 */
        bool Burst{false};
        /** @brief 是否给服务端启用 2 秒超时。 */
        bool WithTimeout{false};
        /** @brief Burst 场景发送的帧数量。 */
        std::size_t BurstCount{64U};
        /** @brief 当前执行的生命周期分支。 */
        Lifecycle Action{Lifecycle::Ordinary};
    };

    /** @brief 记录测试期间流量与会话所有者的状态。 */
    class Traffic final : public Prism::Foundation::FlowSink
    {
    public:
        /**
         * @brief 弱持有 fixture，避免流量观察延长测试状态寿命。
         * @param Value 要观察的 fixture 弱句柄。
         */
        explicit Traffic(std::weak_ptr<Fixture> Value) : Value_(std::move(Value)) {}

        /**
         * @brief 记录流量、generation、owner 借用与退休观察。
         * @param Event 当前流量事件。
         */
        auto Report(Prism::Foundation::TrafficEvent Event) noexcept
            -> void override
        {
            if (const auto S = Value_.lock())
            {
                const auto Uses = S->GenerationUse->Outstanding();
                if (Uses > S->GenerationUsesDuringRun) S->GenerationUsesDuringRun = Uses;
                if (S->Owner)
                {
                    const auto XudpOwner = std::dynamic_pointer_cast<Prism::Vless::Xudp::RootSess>(S->Owner);
                    if (XudpOwner && XudpOwner->UsesBorrowedCarrier()) S->BorrowedDuringTraffic = true;
                    const bool Retired = S->Owner->IsRetired();
                    S->OwnerRetiredDuringTraffic = S->OwnerRetiredDuringTraffic || Retired;
                    if (!Retired) S->OwnerWasActiveDuringTraffic = true;
                }
                S->Up += Event.Up;
                S->Down += Event.Down;
                if (Event.Kind == Prism::Foundation::TrafficEventKind::Completed)
                {
                    ++S->Reports;
                    (void)S->Finished.try_send(boost::system::error_code{});
                }
            }
        }

        /**
         * @brief 完成测试观察器退休；不执行额外资源释放。
         * @param Owner 由流量基础设施移交的退休信息。
         * @return 等待结束返回成功值。
         */
        auto Retire(Prism::Foundation::TrafficRetirement Owner)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        { (void)Owner; co_return std::expected<void, Prism::Fault::Failure>{}; }
    private:
        /** @brief 不延长 fixture 寿命的观察句柄。 */
        std::weak_ptr<Fixture> Value_;
    };
} // namespace
