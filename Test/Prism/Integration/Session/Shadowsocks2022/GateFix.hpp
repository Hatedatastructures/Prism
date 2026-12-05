/** @file GateFix.hpp @brief SS2022 数据报网关夹具与共用观察设施。 */
#pragma once

#include <gtest/gtest.h>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include <TestSupport/Prism/ProvBind.hpp>
#include <TestSupport/Prism/Account/Admission.hpp>
#include <TestSupport/Fixtures/RunHelp.hpp>
#include <Prism/Boundary/Datagram/Listener.hpp>
#include <Prism/Contract/Services/Datagram/DgramAssoc.hpp>
#include <Prism/Net/Datagram/AssocFact.hpp>
#include <Prism/Net/Dns/Resolver.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>

namespace Prism::Testing::Shadowsocks2022Gateway
{
    /** @brief Boost.Asio 网络类型别名。 */
    namespace Net = boost::asio;
    /** @brief Shadowsocks 2022 协议类型别名。 */
    namespace Ss = Prism::Shadowsocks2022;
    /** @brief 测试使用的 UDP 协议类型。 */
    using Udp = Net::ip::udp;

    /**
     * @brief 选择显式 association 工厂或按 resolver 新建工厂。
     * @param[in,out] Associations 可移动选出的显式 association 工厂。
     * @param[in,out] Resolver 可移动的 resolver；仅在未提供 association 时移动。
     * @return 显式 association 存在时返回该工厂，否则返回新建工厂。
     */
    [[nodiscard]] inline auto SelectAssociations(
        std::shared_ptr<Prism::Contract::DatagramAssociationFactory> &Associations,
        std::shared_ptr<Prism::Network::Dns::Resolver> &Resolver)
        -> std::shared_ptr<Prism::Contract::DatagramAssociationFactory>
    {
        if (Associations)
        {
            return std::move(Associations);
        }
        return std::make_shared<Prism::Network::AssocFact>(std::move(Resolver));
    }

    /**
     * @brief 将协程异常记录为 GoogleTest 失败。
     * @param Error 协程完成时交付的异常；空指针表示正常完成。
     */
    inline auto ReportCoroutineFailure(std::exception_ptr Error)
        -> void
    {
        if (!Error)
            return;
        try
        {
            std::rethrow_exception(Error);
        }
        catch (const std::exception& Exception)
        {
            ADD_FAILURE() << Exception.what();
        }
        catch (...)
        {
            ADD_FAILURE() << "unknown exception";
        }
    }

    /** @brief 选择测试直接注入或使用真实 UDP 监听器。 */
    enum class ListenerMode
    {
        /** @brief 测试直接向网关注入已拥有的数据报。 */
        Direct,
        /** @brief 使用 Boundary 的真实 UDP 监听器接收数据报。 */
        Boundary,
    };

    /** @brief 配置网关测试的关联工厂、空闲期限、流量观察和连接上限。 */
    struct FixtureOptions final
    {
        /** @brief 可选的关联工厂；为空时使用默认工厂。 */
        std::shared_ptr<Prism::Contract::DatagramAssociationFactory> Associations{};
        /** @brief 每个对端会话允许空闲的时长。 */
        std::chrono::milliseconds PeerIdleTimeout{60000};
        /** @brief 接收网关流量事件的观察者。 */
        std::shared_ptr<Prism::Foundation::FlowSink> Traffic{};
        /** @brief 网关允许的最大连接数。 */
        std::uint32_t MaxConnections{1U};
        /** @brief 选择网关接收测试数据报的方式。 */
        ListenerMode Listener{ListenerMode::Direct};
    };

    /** @brief 持有网关测试的事件循环、套接字、账户与绑定资源。 */
    struct GateFix final
    {
        /** @brief 保留未完成的关闭资源。 */
        std::shared_ptr<Prism::Executor::CloseStore> Storage =
            std::make_shared<Prism::Executor::CloseStore>();
        /** @brief 持有本夹具的 I/O 上下文和关闭状态。 */
        std::shared_ptr<Prism::Executor::IoCtxOwner> Context =
            Prism::Executor::IoCtxOwner::Create(Storage);
        /** @brief 夹具共用的事件循环，生命周期由 Context 保持。 */
        Net::io_context& Io = Context->Io;
        /** @brief 接收并回送测试数据报的 IPv4 回环 socket。 */
        Udp::socket Echo{Io, Udp::endpoint(Net::ip::address_v4::loopback(), 0)};
        /** @brief 向网关发送数据报并接收回复的 IPv4 回环 socket。 */
        Udp::socket Client{Io, Udp::endpoint(Net::ip::address_v4::loopback(), 0)};
        /** @brief 真实监听模式下持有 Boundary 监听器。 */
        std::shared_ptr<Prism::Boundary::DatagramListener> Receiver;
        /** @brief 回包 sender 使用的 socket；监听模式下由 Receiver 关闭。 */
        std::shared_ptr<Udp::socket> Listener;
        /** @brief 测试网关所属的 provider 代次。 */
        Prism::Foundation::GenerationPin Pin = Prism::Testing::ProviderPin();
        /** @brief 为构造的数据报取得独立活动租约。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState =
            std::make_shared<Prism::Foundation::GenerationUseState>();
        /** @brief 保存测试网关使用的账户。 */
        std::shared_ptr<Prism::Account::AccountStore> Accounts =
            std::make_shared<Prism::Account::AccountStore>();
        /** @brief 当前账户范围编译出的凭据索引。 */
        Prism::Account::CredentialIndexView Credentials;
        /** @brief 第一个测试账户的 16 字节 PSK。 */
        std::array<std::uint8_t, 16> Key{};
        /** @brief 第二个测试账户的 16 字节 PSK。 */
        std::array<std::uint8_t, 16> OtherKey{};
        /** @brief 持有已准备并绑定的 SS2022 网关。 */
        std::shared_ptr<Ss::Binding> Binding;
        /** @brief 接收测试数据报的原始入站接口。 */
        std::shared_ptr<Prism::Contract::RawDatagramIngress> Gateway;

        /**
         * @brief 将一个数据报交给网关入站接口。
         * @param Packet 按值接收并移交给网关的数据报及其租约。
         */
        auto Consume(Prism::Contract::DatagramPacket Packet)
            -> void
        {
            std::array<Prism::Contract::DatagramPacket, 1> Packets{std::move(Packet)};
            (void)Gateway->Consume(Packets);
        }

        /**
         * @brief 建立账户、关联服务和 SS2022 数据报网关。
         * @param Options 网关监听方式、连接配额和可选服务。
         * @details 授权或网关准备失败会抛异常。
         */
        explicit GateFix(FixtureOptions Options = {})
        {
            if (Options.Listener == ListenerMode::Boundary)
            {
                Receiver = std::make_shared<Prism::Boundary::DatagramListener>(Io.get_executor());
                Listener = Receiver->SharedSocket();
            }
            else
            {
                Listener =
                    std::make_shared<Udp::socket>(Io, Udp::endpoint(Net::ip::address_v4::loopback(), 0));
            }
            Key.fill(0x32);
            OtherKey.fill(0x77);
            for (const auto& [Id, Bytes] : std::array{std::pair{1, Key}, std::pair{2, OtherKey}})
            {
                std::vector<Prism::Account::CredentialMaterial> Materials;
                Materials.push_back({Prism::Account::CredScope{1U}, {},
                    Prism::Account::Credential::Psk(
                        std::string_view(reinterpret_cast<const char*>(Bytes.data()), Bytes.size()))});
                auto Owned = std::make_shared<const Prism::Account::AcctMat>(
                    Prism::Account::AcctMat::CreateRequest{
                        Prism::AccountId{static_cast<std::uint64_t>(Id)}, "ss2022-gateway-account",
                        std::move(Materials)});
                auto Prepared = Accounts->PrepareUpsert(Prism::Account::AccountDefinition{
                    std::move(Owned), {.Quota = {.MaxConnections = Options.MaxConnections}}});
                EXPECT_TRUE(Prepared);
                if (!Prepared)
                    continue;
                EXPECT_TRUE(Accounts->Commit(*Prepared));
            }
            const auto Authority =
                Prism::Testing::AttachAccountAdmissionAuthority(Accounts->RuntimeRegistry());
            if (!Authority)
                throw std::runtime_error("account authority attachment failed");
            auto View = Accounts->CompileScope(Prism::Account::CredScope{1U});
            EXPECT_TRUE(View);
            if (View)
                Credentials = std::move(*View);
            auto Resolver = std::make_shared<Prism::Network::Dns::Resolver>(Io.get_executor());
            auto Prepared =
                Ss::Prepare({"raw", Pin, {.RawUdp = true, .PeerIdleTimeout = Options.PeerIdleTimeout}},
                    {Io.get_executor(),
                        {Pin, Credentials,
                            std::make_shared<Prism::DirectoryAuthenticator>(Credentials)},
                        SelectAssociations(Options.Associations, Resolver),
                        std::make_shared<Prism::Boundary::DatagramSender>(Listener),
                        std::move(Options.Traffic)});
            if (!Prepared)
                throw std::runtime_error("gateway prepare failed");
            Binding = *Ss::Bind(std::move(*Prepared), {});
            Gateway = Binding->RawIngress();
        }

        /** @brief Peer 只决定回程地址；association 身份由凭据与 SS2022 客户端会话组成。 */
        struct PeerIdentity final
        {
            /** @brief 接收网关回包的 UDP 对端。 */
            Udp::endpoint Peer;
            /** @brief SS2022 请求使用的客户端会话标识。 */
            std::array<std::uint8_t, Ss::SessionIdLen> ClientSession{};
        };

        /**
         * @brief 用夹具客户端地址构造 SS2022 UDP 请求。
         * @param Bytes 构造数据报使用的 16 字节账户密钥。
         * @param Id 写入数据报并用于重放判定的包序号。
         * @return 返回拥有帧字节、对端、序号及成功取得租约的数据报。
         */
        auto Packet(const std::array<std::uint8_t, 16>& Bytes, std::uint64_t Id = 0)
            -> Prism::Contract::DatagramPacket
        {
            const PeerIdentity Identity{.Peer = Client.local_endpoint()};
            return PacketWithIdentity(Bytes, Identity, Id);
        }

        /**
         * @brief 为指定对端和会话身份构造 SS2022 UDP 请求。
         * @param Bytes 构造数据报使用的 16 字节账户密钥。
         * @param Identity 请求的回程对端及客户端会话标识。
         * @param PacketId 写入数据报并用于重放判定的包序号。
         * @return 返回拥有帧字节、指定身份及成功取得租约的数据报。
         */
        auto PacketWithIdentity(const std::array<std::uint8_t, 16>& Bytes,
            const PeerIdentity& Identity, const std::uint64_t PacketId = 0)
            -> Prism::Contract::DatagramPacket
        {
            const Ss::Address Target{
                Ss::AddressType::Ipv4, "127.0.0.1", Echo.local_endpoint().port()};
            const std::string Payload = "account-linked-raw-udp";
            auto Wire = Ss::BuildUdpPacket(Ss::UdpBuildInput{Bytes, PacketId, &Target,
                std::span<const std::uint8_t>(
                    reinterpret_cast<const std::uint8_t*>(Payload.data()), Payload.size()),
                std::span<const std::uint8_t>(Identity.ClientSession)});
            Prism::Contract::DatagramPacket Result{
                {reinterpret_cast<const std::byte*>(Wire.data()),
                    reinterpret_cast<const std::byte*>(Wire.data() + Wire.size())},
                Identity.Peer, PacketId};
            auto Lease = UseState->Acquire();
            EXPECT_TRUE(Lease);
            if (Lease)
                Result.GenerationUse = std::move(*Lease);
            return Result;
        }

        /**
         * @brief 为重放场景复制数据报并取得独立代次租约。
         * @param Original 保留原始帧、对端和序号的数据报。
         * @return 返回相同帧身份且尝试附加新租约的数据报副本。
         */
        auto CloneWithNewUseLease(const Prism::Contract::DatagramPacket& Original)
            -> Prism::Contract::DatagramPacket
        {
            Prism::Contract::DatagramPacket Copy{
                Original.Payload, Original.Peer, Original.Sequence};
            auto Lease = UseState->Acquire();
            EXPECT_TRUE(Lease);
            if (Lease)
                Copy.GenerationUse = std::move(*Lease);
            return Copy;
        }

        /**
         * @brief 接收一个测试数据报并将原载荷回送给来源端。
         * @return 等待收发及内容断言完成；异步 I/O 异常由协程完成回调接收。
         */
        auto EchoOnce()
            -> Net::awaitable<void>
        {
            std::array<std::byte, 2048> Bytes{};
            Udp::endpoint Peer;
            const auto Size =
                co_await Echo.async_receive_from(Net::buffer(Bytes), Peer, Net::use_awaitable);
            EXPECT_EQ(
                std::string(reinterpret_cast<const char*>(Bytes.data()), Size),
                "account-linked-raw-udp");
            co_await Echo.async_send_to(
                Net::buffer(Bytes.data(), Size), Peer, Net::use_awaitable);
        }

        /**
         * @brief 接收并检查一个 SS2022 服务端回复。
         * @param Bytes 解码回复所用的 16 字节账户密钥，须保持有效至协程完成。
         * @return 等待收到回复并完成解析断言；异步 I/O 异常向完成回调传播。
         */
        auto Receive(const std::array<std::uint8_t, 16>& Bytes)
            -> Net::awaitable<void>
        {
            std::array<std::uint8_t, 4096> Wire{};
            Udp::endpoint Peer;
            const auto Size =
                co_await Client.async_receive_from(Net::buffer(Wire), Peer, Net::use_awaitable);
            Ss::Address Target;
            std::vector<std::uint8_t> Payload;
            std::uint8_t Type = 0;
            EXPECT_EQ(Ss::ParseUdpPacket(
                          Ss::UdpParseInput{Bytes, std::span(Wire).first(Size), &Target, &Payload,
                              nullptr, nullptr, nullptr, &Type}),
                Prism::Error::None);
            EXPECT_EQ(Type, Ss::HeaderTypeServer);
            EXPECT_EQ(
                std::string(Payload.begin(), Payload.end()), "account-linked-raw-udp");
        }

        /**
         * @brief 投递测试协程并驱动夹具事件循环。
         * @param Operation 按值移交给 co_spawn 的测试协程。
         */
        auto Run(Net::awaitable<void> Operation)
            -> void
        {
            Net::co_spawn(Io, std::move(Operation), ReportCoroutineFailure);
            Io.run();
        }
    };

    /** @brief 保存测试上游收到的载荷和来源端点。 */
    struct TargetRequest final
    {
        /** @brief 拥有的载荷文本。 */
        std::string Payload;
        /** @brief 数据报来源端点。 */
        Udp::endpoint Source;
    };

    /**
     * @brief 等待测试上游收到一个数据报。
     * @param Echo 借用的 socket，须保持有效直至协程完成。
     * @return 接收后返回载荷副本和来源端点；接收异常向调用方传播。
     */
    inline auto ReceiveTargetRequest(Udp::socket& Echo)
        -> Net::awaitable<TargetRequest>
    {
        std::array<std::byte, 2048> Bytes{};
        Udp::endpoint Source;
        const auto Size =
            co_await Echo.async_receive_from(Net::buffer(Bytes), Source, Net::use_awaitable);
        co_return TargetRequest{
            std::string(reinterpret_cast<const char*>(Bytes.data()), Size), std::move(Source)};
    }

    /**
     * @brief 等待测试操作或接收超时，超时时关闭并排空绑定。
     * @param F 借用的夹具，须保持有效直至协程完成。
     * @param Operation 按值接收的测试协程。
     * @param Timeout 接收等待的时限。
     * @return 操作或超时收尾结束后完成。
     */
    inline auto RunWithReceiveWatchdog(GateFix& F, Net::awaitable<void> Operation,
        const std::chrono::milliseconds Timeout = std::chrono::milliseconds{2000})
        -> Net::awaitable<void>
    {
        using Net::experimental::awaitable_operators::operator||;
        Net::steady_timer Watchdog(F.Io);
        Watchdog.expires_after(Timeout);
        const auto Result =
            co_await(std::move(Operation) || Watchdog.async_wait(Net::use_awaitable));
        if (Result.index() != 1U)
        {
            co_return;
        }
        ADD_FAILURE() << "SS2022 receive watchdog expired";
        F.Binding->Close();
        EXPECT_TRUE(co_await F.Binding->Drain());
    }

    /** @brief 以 Boost 错误码通知测试观察者的通道类型。 */
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;

    /**
     * @brief 尝试向可选信号通道发送错误码。
     * @param Event 目标通道；为空时不执行发送。
     * @param Error 随信号发送的错误码；默认表示无错误。
     */
    inline auto Notify(const std::shared_ptr<Signal>& Event,
        const boost::system::error_code Error = {}) noexcept
        -> void
    {
        if (!Event)
        {
            return;
        }
        try
        {
            (void)Event->try_send(Error);
        }
        catch (...)
        {
        }
    }

    /** @brief 保存关联工厂的调用计数、脚本结果及同步信号。 */
    struct ObservedFactoryState final
    {
        /** @brief 创建信号通道所用的 I/O 上下文 owner。 */
        std::shared_ptr<Prism::Executor::IoCtxOwner> Context;
        /** @brief 已成功创建的关联数。 */
        std::atomic<std::size_t> Opens{0U};
        /** @brief 已调用的目标解析次数。 */
        std::atomic<std::size_t> Resolves{0U};
        /** @brief 已调用的发送次数。 */
        std::atomic<std::size_t> Sends{0U};
        /** @brief 已调用的接收及收包次数。 */
        std::atomic<std::size_t> Receives{0U};
        /** @brief 已成功完成的关联关闭次数。 */
        std::atomic<std::size_t> Closes{0U};
        /** @brief 已成功完成的关联排空次数。 */
        std::atomic<std::size_t> Drains{0U};
        /** @brief 被取消的脚本化发送是否观察到操作取消。 */
        std::atomic<bool> SendAborted{false};
        /** @brief 是否以本状态中的结果替代真实关联操作。 */
        bool Scripted{false};
        /** @brief 是否让脚本化发送等待计时器取消或到期。 */
        bool HoldSend{false};
        /** @brief 是否让首次脚本化发送返回 I/O 错误。 */
        bool FailFirstSend{false};
        /** @brief 脚本化解析返回的 UDP 目标。 */
        Udp::endpoint ResolveTo{Udp::v4(), 9U};
        /** @brief 脚本化发送返回的数据和错误。 */
        Prism::Contract::DatagramSendResult SendResult{};
        /** @brief 按先进先出顺序交付的脚本化回复。 */
        std::deque<Prism::Contract::DatagramPacketResult> Replies;
        /** @brief 关联成功打开时发送的通知。 */
        std::shared_ptr<Signal> Opened;
        /** @brief 发送操作开始时发送的通知。 */
        std::shared_ptr<Signal> SendStarted;
        /** @brief 注入首次发送失败时发送的通知。 */
        std::shared_ptr<Signal> SendFailed;
        /** @brief 关联关闭成功时发送的通知。 */
        std::shared_ptr<Signal> Closed;
        /** @brief 关联排空成功时发送的通知。 */
        std::shared_ptr<Signal> Drained;

        /**
         * @brief 保存 I/O owner 并创建观察信号通道。
         * @param Owner 信号通道使用的 I/O 上下文 owner。
         */
        auto Observe(std::shared_ptr<Prism::Executor::IoCtxOwner> Owner)
            -> void
        {
            Context = std::move(Owner);
            const auto Executor = Context->Io.get_executor();
            Opened = std::make_shared<Signal>(Executor, 16U);
            SendStarted = std::make_shared<Signal>(Executor, 16U);
            SendFailed = std::make_shared<Signal>(Executor, 1U);
            Closed = std::make_shared<Signal>(Executor, 16U);
            Drained = std::make_shared<Signal>(Executor, 16U);
        }
    };

    /** @brief 包装数据报关联并记录或脚本化其收发操作。 */
    class ObservedAssociation final : public Prism::Contract::DgramAssoc
    {
    public:
        /**
         * @brief 接管真实关联并共享其观察状态。
         * @param Inner 按值移交的底层数据报关联。
         * @param State 记录操作结果并发布同步信号的共享状态。
         */
        ObservedAssociation(std::unique_ptr<Prism::Contract::DgramAssoc> Inner,
            std::shared_ptr<ObservedFactoryState> State)
            : Inner_(std::move(Inner)), State_(std::move(State))
        {
        }

        /**
         * @brief 获取底层关联使用的执行器。
         * @return 底层关联的执行器副本。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Inner_->Executor();
        }

        /**
         * @brief 记录发送并按配置转交或生成脚本结果。
         * @param Target 按值移交给底层关联的 UDP 目标。
         * @param Payload 借用的载荷，须保持有效且不变至协程完成。
         * @return 等待底层或脚本发送结束并交付字节数与错误。
         */
        [[nodiscard]] auto Send(Udp::endpoint Target, std::span<const std::uint8_t> Payload)
            -> Net::awaitable<Prism::Contract::DatagramSendResult> override
        {
            const auto SendIndex = ++State_->Sends;
            Notify(State_->SendStarted);
            if (!State_->Scripted)
            {
                co_return co_await Inner_->Send(std::move(Target), Payload);
            }
            if (State_->FailFirstSend && SendIndex == 1U)
            {
                Notify(State_->SendFailed);
                co_return Prism::Contract::DatagramSendResult{0U, {Prism::Fault::Code::IoError}};
            }
            if (State_->HoldSend)
            {
                Net::steady_timer Wait(co_await Net::this_coro::executor);
                Wait.expires_after(std::chrono::seconds(30));
                boost::system::error_code Error;
                co_await Wait.async_wait(Net::redirect_error(Net::use_awaitable, Error));
                State_->SendAborted = Error == Net::error::operation_aborted;
                co_return Prism::Contract::DatagramSendResult{};
            }
            co_return State_->SendResult;
        }

        /**
         * @brief 记录接收调用并转交给底层关联。
         * @param Family 本次接收使用的地址族。
         * @param Buffer 借用的接收缓冲区，须保持有效至协程完成。
         * @return 等待底层接收并交付接收结果。
         */
        [[nodiscard]] auto Receive(Prism::Contract::DatagramAddressFamily Family,
            std::span<std::uint8_t> Buffer)
            -> Net::awaitable<Prism::Contract::DatagramReceiveResult> override
        {
            ++State_->Receives;
            co_return co_await Inner_->Receive(Family, Buffer);
        }

        /**
         * @brief 记录收包调用并转交或弹出脚本回复。
         * @param Family 本次接收使用的地址族。
         * @param Scratch 借用的暂存区，须保持有效至底层接收完成。
         * @return 等待并交付数据报；脚本队列为空时等待结束并返回 Canceled。
         */
        [[nodiscard]] auto ReceivePacket(Prism::Contract::DatagramAddressFamily Family,
            std::span<std::uint8_t> Scratch)
            -> Net::awaitable<Prism::Contract::DatagramPacketResult> override
        {
            ++State_->Receives;
            if (!State_->Scripted)
            {
                co_return co_await Inner_->ReceivePacket(Family, Scratch);
            }
            if (!State_->Replies.empty())
            {
                auto Result = std::move(State_->Replies.front());
                State_->Replies.pop_front();
                co_return Result;
            }
            Net::steady_timer Wait(co_await Net::this_coro::executor);
            Wait.expires_after(std::chrono::seconds(30));
            boost::system::error_code Error;
            co_await Wait.async_wait(Net::redirect_error(Net::use_awaitable, Error));
            co_return Prism::Contract::DatagramPacketResult{
                .Failure = {Prism::Fault::Code::Canceled}};
        }

        /**
         * @brief 关闭底层关联并在成功时发布关闭观察。
         * @return 关闭成功时返回空值；底层拒绝时返回其错误。
         */
        [[nodiscard]] auto Close() noexcept
            -> std::expected<void, Prism::Fault::Failure> override
        {
            auto Result = Inner_->Close();
            if (Result)
            {
                ++State_->Closes;
                Notify(State_->Closed);
            }
            return Result;
        }

        /**
         * @brief 排空底层关联并在成功时发布排空观察。
         * @return 等待排空完成；成功返回空值，失败返回底层错误。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            auto Result = co_await Inner_->Drain();
            if (Result)
            {
                ++State_->Drains;
                Notify(State_->Drained);
            }
            co_return Result;
        }

    private:
        /** @brief 由包装器独占持有的底层关联。 */
        std::unique_ptr<Prism::Contract::DgramAssoc> Inner_;
        /** @brief 与工厂共享的调用计数、脚本结果和信号。 */
        std::shared_ptr<ObservedFactoryState> State_;
    };

    /** @brief 创建受观察的数据报关联并共享计数与脚本状态。 */
    class ObservedAssociationFactory final : public Prism::Contract::DatagramAssociationFactory
    {
    public:
        /** @brief 创建独立的关联观察状态。 */
        ObservedAssociationFactory() : State_(std::make_shared<ObservedFactoryState>())
        {
        }

        /**
         * @brief 打开并包装底层数据报关联。
         * @param Executor 关联操作使用的执行器。
         * @param Limits 传给底层关联工厂的资源限制。
         * @return 成功时返回包装关联；失败时返回底层打开错误。
         */
        [[nodiscard]] auto Open(Net::any_io_executor Executor,
            Prism::Contract::DatagramAssociationLimits Limits)
            -> std::expected<std::unique_ptr<Prism::Contract::DgramAssoc>,
                Prism::Fault::Failure> override
        {
            auto Inner = Inner_.Open(std::move(Executor), Limits);
            if (!Inner)
            {
                return std::unexpected(Inner.error());
            }
            ++State_->Opens;
            Notify(State_->Opened);
            return std::unique_ptr<Prism::Contract::DgramAssoc>(
                new ObservedAssociation(std::move(*Inner), State_));
        }

        /**
         * @brief 解析目标并记录解析调用。
         * @param Target 按值接收并传给底层解析器的网络目标。
         * @return 等待解析完成；脚本模式返回配置端点，其他情况交付底层结果。
         */
        [[nodiscard]] auto Resolve(Prism::Network::Target Target)
            -> Net::awaitable<
                std::expected<Udp::endpoint, Prism::Fault::Failure>> override
        {
            ++State_->Resolves;
            if (State_->Scripted)
            {
                co_return State_->ResolveTo;
            }
            co_return co_await Inner_.Resolve(std::move(Target));
        }

        /**
         * @brief 借用工厂共享的观察状态句柄。
         * @return 指向成员句柄的常量引用；工厂销毁后引用失效。
         */
        [[nodiscard]] auto State() const noexcept
            -> const std::shared_ptr<ObservedFactoryState>&
        {
            return State_;
        }

    private:
        /** @brief 由工厂及其关联包装器共享的观察状态。 */
        std::shared_ptr<ObservedFactoryState> State_;
        /** @brief 执行真实解析和关联创建的底层工厂。 */
        Prism::Network::AssocFact Inner_{nullptr};
    };
} // namespace Prism::Testing::Shadowsocks2022Gateway
