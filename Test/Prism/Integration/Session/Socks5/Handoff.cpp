#include <TestSupport/Prism/ProvBind.hpp>
/**
 * @file Handoff.cpp
 * @brief 验证 SOCKS5 认证、CONNECT 与类型化数据面交接。
 * @details 覆盖握手失败和账户租约释放。
 */

#include <gtest/gtest.h>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <Prism/Account/Account.hpp>
#include <Prism/Contract/Ingress/StrmFact.hpp>
#include <Prism/Account/AuthPort.hpp>
#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Protocols/Socks5/Socks5.hpp>
#include <Prism/Contract/Ingress/DataPlane.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>
#include <TestSupport/Fixtures/Transport.hpp>
#include <TestSupport/Fixtures/RunHelp.hpp>

namespace
{
    namespace Net = boost::asio;
    namespace Fault = Prism::Fault;
    namespace Socks5 = Prism::Socks5;

    using Prism::MakeMemoryPair;
    using Prism::MemStream;
    using Prism::SharedIoCarrier;
    using Prism::Testing::RunCoro;

    [[nodiscard]] auto SelectAcceptCode(
        const std::expected<Prism::Contract::ProtocolDataPlane, Prism::Fault::Failure> &Result)
        -> Prism::Fault::Code
    {
        if (Result)
        {
            return Prism::Fault::Code::Success;
        }
        return Result.error().Code;
    }

    auto MakeSocks5AcceptInput(SharedIoCarrier Inbound)
        -> Prism::Contract::StreamAcceptInput
    {
        return {
            std::move(Inbound), {},
            std::make_shared<Prism::Memory::BytePool>(
                Prism::Memory::BytePoolOptions{.BlockCount = 8}),
            {}};
    }

    auto FinalizeSocks5Transport(Net::io_context &Io, SharedIoCarrier Transport)
        -> void
    {
        if (!Transport)
        {
            return;
        }
        if (Transport->IsOpen())
        {
            Prism::Testing::ExpectFixtureCloseReceipt(
                Prism::Testing::DriveClose(Io, std::move(Transport)));
            return;
        }
        EXPECT_TRUE(Prism::Testing::DriveDrain(Io, std::move(Transport)));
    }

    auto MakeSocks5BindingForDirectory(Net::io_context &Io,
        const std::shared_ptr<Prism::Testing::ProvAcct> &Directory,
        Socks5::ServerConfig Config)
        -> std::shared_ptr<Socks5::Binding>
    {
        auto Prepared = Socks5::Prepare(
            {"fixture", Directory->Generation, std::move(Config)},
            {Io.get_executor(),
                {Directory->Generation, Directory->Credentials, Directory->Authenticator}, {}});
        if (!Prepared)
        {
            throw std::runtime_error("SOCKS5 typed handoff fixture prepare failed");
        }
        auto Bound = Socks5::Bind(std::move(*Prepared), {});
        if (!Bound)
        {
            throw std::runtime_error("SOCKS5 typed handoff fixture bind failed");
        }
        return *Bound;
    }

    using CompletionChannel =
        Net::experimental::channel<void(boost::system::error_code, bool)>;
    using MemoryPair =
        std::pair<std::shared_ptr<MemStream>, std::shared_ptr<MemStream>>;

    /** @brief 持有握手载体、看门狗信号及退出状态。 */
    struct HandshakeWatchdogState final
    {
        std::shared_ptr<MemStream> Client;
        std::shared_ptr<MemStream> Server;
        std::shared_ptr<Net::steady_timer> Timer;
        std::shared_ptr<CompletionChannel> AcceptWake;
        std::shared_ptr<CompletionChannel> ServerExited;
        std::shared_ptr<CompletionChannel> WatchdogExited;
        bool ServerFinished{false};
        bool ServerFailed{false};
        bool AcceptStarted{false};
        bool WatchdogStarted{false};
        bool WatchdogFailed{false};
        bool ServerExitObserved{false};
        bool WatchdogExitObserved{false};
        bool TimedOut{false};
        bool Finished{false};
        bool ClientCloseStarted{false};
        bool ServerCloseStarted{false};
    };

    auto CloseSocks5Transport(SharedIoCarrier Transport)
        -> Net::awaitable<void>
    {
        const auto Receipt = co_await Prism::Testing::CloseFixture(std::move(Transport));
        Prism::Testing::ExpectFixtureCloseReceipt(Receipt);
    }

    auto CloseHandshakeTransports(
        const std::shared_ptr<HandshakeWatchdogState> &State)
        -> Net::awaitable<void>
    {
        if (!State->ClientCloseStarted)
        {
            State->ClientCloseStarted = true;
            co_await CloseSocks5Transport(State->Client);
        }
        if (!State->ServerCloseStarted)
        {
            State->ServerCloseStarted = true;
            co_await CloseSocks5Transport(State->Server);
        }
    }

    auto MakeHandshakeWatchdogState(Net::io_context &Io, const MemoryPair &Endpoints)
        -> std::shared_ptr<HandshakeWatchdogState>
    {
        auto State = std::make_shared<HandshakeWatchdogState>();
        State->Client = Endpoints.first;
        State->Server = Endpoints.second;
        State->Timer = std::make_shared<Net::steady_timer>(Io);
        State->AcceptWake = std::make_shared<CompletionChannel>(Io.get_executor(), 1);
        State->ServerExited = std::make_shared<CompletionChannel>(Io.get_executor(), 1);
        State->WatchdogExited = std::make_shared<CompletionChannel>(Io.get_executor(), 1);
        return State;
    }

    auto RunHandshakeWatchdog(
        const std::shared_ptr<HandshakeWatchdogState> &State)
        -> Net::awaitable<void>
    {
        boost::system::error_code ErrorCode;
        co_await State->Timer->async_wait(
            Net::redirect_error(Net::use_awaitable, ErrorCode));
        if (!ErrorCode && !State->Finished)
        {
            State->TimedOut = true;
            co_await CloseHandshakeTransports(State);
            if (!State->ServerFinished)
            {
                (void)State->AcceptWake->try_send(
                    boost::system::error_code{}, false);
            }
        }
        (void)State->WatchdogExited->try_send(
            boost::system::error_code{}, true);
    }

    auto StartHandshakeWatchdog(
        const std::shared_ptr<HandshakeWatchdogState> &State,
        std::chrono::milliseconds Timeout)
        -> void
    {
        State->Timer->expires_after(Timeout);
        Net::co_spawn(
            State->Timer->get_executor(),
            RunHandshakeWatchdog(State),
            [State](const std::exception_ptr &ErrorValue)
            {
                if (ErrorValue)
                {
                    State->WatchdogFailed = true;
                    (void)State->WatchdogExited->try_send(
                        boost::system::error_code{}, true);
                }
            });
        State->WatchdogStarted = true;
    }

    /**
     * @brief 等待尚未观察到的服务端退出通知。
     * @param State 借用的状态句柄，引用及对象须保持至协程结束。
     * @return 已观察退出时立即返回，否则等待并记录通知。
     */
    auto WaitForServerExit(const std::shared_ptr<HandshakeWatchdogState> &State)
        -> Net::awaitable<void>
    {
        if (!State->ServerExitObserved)
        {
            (void)co_await State->ServerExited->async_receive(Net::use_awaitable);
            State->ServerExitObserved = true;
        }
    }

    /**
     * @brief 标记握手结束并取消看门狗定时器。
     * @param State 借用的状态句柄，引用及对象须保持至协程结束。
     * @return 看门狗已启动且尚未观察退出时等待退出通知。
     */
    auto FinishHandshake(const std::shared_ptr<HandshakeWatchdogState> &State)
        -> Net::awaitable<void>
    {
        State->Finished = true;
        State->Timer->cancel();
        if (State->WatchdogStarted && !State->WatchdogExitObserved)
        {
            (void)co_await State->WatchdogExited->async_receive(Net::use_awaitable);
            State->WatchdogExitObserved = true;
        }
    }

    /**
     * @brief 中止握手并等待已启动任务的退出通知。
     * @param State 借用的状态句柄，引用及对象须保持至协程结束。
     * @return 等待两端关闭及已启动任务的退出通知。
     */
    auto AbortHandshake(const std::shared_ptr<HandshakeWatchdogState> &State)
        -> Net::awaitable<void>
    {
        State->Finished = true;
        co_await CloseHandshakeTransports(State);
        State->Timer->cancel();
        if (State->AcceptStarted)
        {
            co_await WaitForServerExit(State);
        }
        if (State->WatchdogStarted && !State->WatchdogExitObserved)
        {
            (void)co_await State->WatchdogExited->async_receive(Net::use_awaitable);
            State->WatchdogExitObserved = true;
        }
    }

    auto AwaitSocks5BindingDrain(std::shared_ptr<Socks5::Binding> Binding,
        std::expected<void, Fault::Failure> &Receipt, bool &Completed)
        -> Net::awaitable<void>
    {
        Receipt = co_await Binding->Drain();
        Completed = true;
    }

    auto FinalizeSocks5Binding(Net::io_context &Io,
        const std::shared_ptr<Socks5::Binding> &Binding) noexcept
        -> void
    {
        if (!Binding) return;
        Binding->Close();
        std::expected<void, Fault::Failure> Receipt;
        bool Completed = false;
        try
        {
            Io.restart();
            RunCoro(Io, AwaitSocks5BindingDrain(Binding, Receipt, Completed));
        }
        catch (...) { ADD_FAILURE() << "SOCKS5 binding drain threw"; return; }
        EXPECT_TRUE(Completed) << "SOCKS5 binding drain did not complete";
        if (!Completed) return;
        if (!Receipt) ADD_FAILURE() << "SOCKS5 binding drain failed: code="
                                    << static_cast<unsigned>(Receipt.error().Code);
        EXPECT_TRUE(Binding->IsRetired());
    }

    /** @brief 持有握手清理资源；借用的事件循环和上下文须保持至清理结束。 */
    struct Socks5ScenarioCleanupState final
    {
        Net::io_context &Io;
        std::shared_ptr<Socks5::Binding> Binding;
        Prism::Contract::ProtocolDataPlane &Context;
        SharedIoCarrier Server;
        SharedIoCarrier Client;
        std::shared_ptr<HandshakeWatchdogState> Watchdog;
    };

    /** @brief 在场景结束时驱动握手中止并清理资源。 */
    class Socks5ScenarioCleanup final
    {
    public:
        explicit Socks5ScenarioCleanup(Socks5ScenarioCleanupState State)
            : State_(std::move(State))
        {
        }

        ~Socks5ScenarioCleanup()
        {
            Finalize();
        }

        auto Finalize() noexcept
            -> void
        {
            if (Finalized_)
            {
                return;
            }
            Finalized_ = true;
            if (!State_.Watchdog->Finished)
            {
                try
                {
                    State_.Io.restart();
                    RunCoro(State_.Io, AbortHandshake(State_.Watchdog));
                }
                catch (...) { ADD_FAILURE() << "SOCKS5 handshake abort cleanup failed"; }
            }
            EXPECT_FALSE(State_.Watchdog->WatchdogFailed);
            const auto Finalize = [this](SharedIoCarrier Transport)
            {
                try { FinalizeSocks5Transport(State_.Io, std::move(Transport)); }
                catch (...) { ADD_FAILURE() << "SOCKS5 transport finalization failed"; }
            };
            Finalize(State_.Context.Transport());
            State_.Context = {};
            Finalize(State_.Server);
            Finalize(State_.Client);
            FinalizeSocks5Binding(State_.Io, State_.Binding);
        }

    private:
        Socks5ScenarioCleanupState State_;
        bool Finalized_{false};
    };

    auto MakeMemoryPairShared(Net::io_context &Io)
        -> MemoryPair
    {
        auto [A, B] = MakeMemoryPair(Io.get_executor());
        return {std::make_shared<MemStream>(std::move(A)),
                std::make_shared<MemStream>(std::move(B))};
    }

    auto MakeAccountRecord(Prism::AccountId AccountId, std::string_view Password)
        -> std::shared_ptr<Prism::Testing::ProvAcct>
    {
        return Prism::Testing::ProviderAccount(
            Prism::Account::Credential::Password(Password), AccountId,
            {.MaxConnections = 1});
    }

    /**
     * @brief 借用字节向量作为只读 wire 视图。
     * @param Value 持有数据的向量。
     * @return 指向向量存储的视图，失效条件与该存储相同。
     */
    auto AsWire(const std::vector<std::uint8_t> &Value)
        -> std::span<const std::byte>
    {
        return std::as_bytes(std::span<const std::uint8_t>(Value));
    }

    /**
     * @brief 向载体写入完整 wire 数据。
     * @param Connection 按值持有的载体。
     * @param Wire 借用的待写字节，须保持至协程结束。
     * @return 等待写入；错误码为空且字节数匹配时返回 true，否则返回 false。
     */
    auto WriteWire(SharedIoCarrier Connection, std::span<const std::byte> Wire)
        -> Net::awaitable<bool>
    {
        std::error_code ErrorCode;
        const auto Written = co_await Connection->WriteExact(Wire);
        ErrorCode = Prism::Fault::ToNative(Written.Failure);
        co_return !ErrorCode && Written.Bytes == Wire.size();
    }

    /**
     * @brief 从载体读取完整 wire 数据。
     * @param Connection 按值持有的载体。
     * @param Wire 接收数据的缓冲，须保持至协程结束。
     * @return 等待读取；错误码为空且字节数匹配时返回 true，否则返回 false。
     */
    auto ReadWire(SharedIoCarrier Connection, std::span<std::byte> Wire)
        -> Net::awaitable<bool>
    {
        std::error_code ErrorCode;
        const auto Read = co_await Connection->ReadExact(Wire);
        ErrorCode = Prism::Fault::ToNative(Read.Failure);
        co_return !ErrorCode && Read.Bytes == Wire.size();
    }

    auto MakeUserPass(std::string_view User, std::string_view Password)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Wire{0x01, static_cast<std::uint8_t>(User.size())};
        Wire.insert(Wire.end(), User.begin(), User.end());
        Wire.push_back(static_cast<std::uint8_t>(Password.size()));
        Wire.insert(Wire.end(), Password.begin(), Password.end());
        return Wire;
    }

    auto MakeConnectRequest(std::string_view Host, std::uint16_t Port)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Wire{
            0x05,
            0x01,
            0x00,
            0x03,
            static_cast<std::uint8_t>(Host.size())};
        Wire.insert(Wire.end(), Host.begin(), Host.end());
        Wire.push_back(static_cast<std::uint8_t>(Port >> 8));
        Wire.push_back(static_cast<std::uint8_t>(Port & 0xff));
        return Wire;
    }

    /** @brief 组织协议接入操作；借用对象须保持至协程结束。 */
    struct Socks5AcceptTask final
    {
        std::shared_ptr<Prism::Contract::StrmFact> Accept;
        SharedIoCarrier &Inbound;
        Prism::Contract::ProtocolDataPlane &Context;
        Fault::Code &Code;
        std::shared_ptr<HandshakeWatchdogState> Watchdog;
    };

    /**
     * @brief 运行 SOCKS5 接受任务并尝试发送完成及退出通知。
     * @param Flow 按值接收的任务输入；其中引用须保持至协程结束。
     * @return 接受结束后记录结果或异常，并尝试发出两个通知。
     */
    auto RunSocks5AcceptTask(Socks5AcceptTask Flow)
        -> Net::awaitable<void>
    {
        try
        {
            auto Accepted = co_await Flow.Accept->Accept(
                MakeSocks5AcceptInput(std::move(Flow.Inbound)));
            Flow.Code = SelectAcceptCode(Accepted);
            if (Accepted)
            {
                Flow.Context = std::move(*Accepted);
            }
        }
        catch (...)
        {
            Flow.Watchdog->ServerFailed = true;
        }
        Flow.Watchdog->ServerFinished = true;
        (void)Flow.Watchdog->AcceptWake->try_send(
            boost::system::error_code{}, true);
        (void)Flow.Watchdog->ServerExited->try_send(
            boost::system::error_code{}, true);
    }

    /** @brief 组织类型化接入交接；借用对象须保持至协程结束。 */
    struct Socks5TypedHandoffScenario final
    {
        Net::io_context &Io;
        std::shared_ptr<MemStream> Client;
        SharedIoCarrier &Inbound;
        Prism::Contract::ProtocolDataPlane &Context;
        Fault::Code &Code;
        std::shared_ptr<HandshakeWatchdogState> Watchdog;
    };

    /**
     * @brief 驱动用户名密码认证、CONNECT 和延迟回复。
     * @param Scenario 输入和结果，须保持至协程结束。
     * @return 等待握手完成或中止清理；观察结果保存在 Scenario 中。
     */
    auto RunSocks5TypedHandoffScenario(Socks5TypedHandoffScenario &Scenario)
        -> Net::awaitable<void>
    {
                const std::vector<std::uint8_t> Greeting{0x05, 0x01, 0x02};
                if (!co_await WriteWire(Scenario.Client, AsWire(Greeting)))
                {
                    ADD_FAILURE() << "SOCKS5 greeting write failed";
                    co_await AbortHandshake(Scenario.Watchdog);
                    co_return;
                }
                std::array<std::byte, 2> Method{};
                if (!co_await ReadWire(Scenario.Client, Method))
                {
                    ADD_FAILURE() << "SOCKS5 method reply read failed";
                    co_await AbortHandshake(Scenario.Watchdog);
                    co_return;
                }
                EXPECT_EQ(std::to_integer<std::uint8_t>(Method[0]), 0x05);
                EXPECT_EQ(std::to_integer<std::uint8_t>(Method[1]), 0x02);

                const auto Credentials = MakeUserPass("provider-fixture", "socks5-password");
                if (!co_await WriteWire(Scenario.Client, AsWire(Credentials)))
                {
                    ADD_FAILURE() << "SOCKS5 UserPass write failed";
                    co_await AbortHandshake(Scenario.Watchdog);
                    co_return;
                }
                std::array<std::byte, 2> AuthenticationReply{};
                if (!co_await ReadWire(Scenario.Client, AuthenticationReply))
                {
                    ADD_FAILURE() << "SOCKS5 UserPass reply read failed";
                    co_await AbortHandshake(Scenario.Watchdog);
                    co_return;
                }
                EXPECT_EQ(std::to_integer<std::uint8_t>(AuthenticationReply[1]), 0x00);

                const auto Request = MakeConnectRequest("example.com", 443);
                if (!co_await WriteWire(Scenario.Client, AsWire(Request)))
                {
                    ADD_FAILURE() << "SOCKS5 CONNECT write failed";
                    co_await AbortHandshake(Scenario.Watchdog);
                    co_return;
                }
                (void)co_await Scenario.Watchdog->AcceptWake->async_receive(Net::use_awaitable);
                co_await WaitForServerExit(Scenario.Watchdog);
                if (Scenario.Watchdog->TimedOut || Scenario.Watchdog->ServerFailed)
                {
                    const char *FailureMessage = "SOCKS5 accept coroutine failed";
                    if (Scenario.Watchdog->TimedOut)
                    {
                        FailureMessage = "SOCKS5 UserPass/CONNECT handshake timed out";
                    }
                    ADD_FAILURE() << FailureMessage;
                    co_await AbortHandshake(Scenario.Watchdog);
                    co_return;
                }
                EXPECT_EQ(Scenario.Code, Fault::Code::Success);
                EXPECT_TRUE(Scenario.Context.PostDial);
                if (!Scenario.Context.PostDial)
                {
                    co_await AbortHandshake(Scenario.Watchdog);
                    co_return;
                }
                auto PostDial = std::move(Scenario.Context.PostDial);
                Scenario.Context.PostDial = {};
                EXPECT_FALSE(Scenario.Context.PostDial);
                const auto PostDialFailure =
                    co_await PostDial(Scenario.Context.Transport(), Fault::Failure{});
                EXPECT_TRUE(PostDialFailure.Succeeded());

                std::array<std::byte, 10> Reply{};
                const auto ReplyRead = co_await ReadWire(Scenario.Client, Reply);
                EXPECT_TRUE(ReplyRead);
                if (!ReplyRead)
                {
                    co_await AbortHandshake(Scenario.Watchdog);
                    co_return;
                }
                if (Scenario.Watchdog->TimedOut)
                {
                    ADD_FAILURE() << "SOCKS5 deferred CONNECT reply timed out";
                    co_await AbortHandshake(Scenario.Watchdog);
                    co_return;
                }
                EXPECT_EQ(std::to_integer<std::uint8_t>(Reply[0]), 0x05);
                EXPECT_EQ(std::to_integer<std::uint8_t>(Reply[1]), 0x00);
                co_await FinishHandshake(Scenario.Watchdog);

    }
    TEST(Socks5TypedHandoff, RealUserPassConnectTransfersLeaseAndReplyCallback)
    {
        Net::io_context Io;
        auto [Client, Server] = MakeMemoryPairShared(Io);
        const auto AccountId = Prism::AccountId{7302};
        auto Directory = MakeAccountRecord(AccountId, "socks5-password");
        const auto Record = Directory->Store->FindById(AccountId);
        ASSERT_TRUE(Record);

        Socks5::ServerConfig Config;
        Config.EnableTcp = true;
        Config.EnableUdp = false;
        Config.EnableAuth = true;
        Config.DeferConnectReply = true;
        Config.Authenticator = Directory->Authenticator;
        auto Accept = MakeSocks5BindingForDirectory(Io, Directory, std::move(Config));
        Prism::Contract::ProtocolDataPlane Context;
        SharedIoCarrier Inbound = Server;
        Fault::Code Code = Fault::Code::IoError;
        const auto Watchdog =
            MakeHandshakeWatchdogState(Io, MemoryPair{Client, Server});
        Socks5ScenarioCleanup Cleanup({Io, Accept, Context, Server, Client, Watchdog});
        StartHandshakeWatchdog(Watchdog, std::chrono::seconds{3});

        Net::co_spawn(
            Io.get_executor(),
            RunSocks5AcceptTask(Socks5AcceptTask{
                Accept, Inbound, Context, Code, Watchdog}),
            [Watchdog](const std::exception_ptr &ErrorValue)
            {
                if (ErrorValue)
                {
                    Watchdog->ServerFailed = true;
                }
            });
        Watchdog->AcceptStarted = true;

        Socks5TypedHandoffScenario Scenario{Io, Client, Inbound, Context, Code, Watchdog};
        RunCoro(Io, RunSocks5TypedHandoffScenario(Scenario));

        EXPECT_FALSE(Watchdog->TimedOut)
            << "watchdog must terminate stalled SOCKS5 success handshakes";
        if (Watchdog->TimedOut)
        {
            Cleanup.Finalize();
            return;
        }
        EXPECT_EQ(Code, Fault::Code::Success);
        if (Code != Fault::Code::Success || Watchdog->ServerFailed)
        {
            Cleanup.Finalize();
            return;
        }
        EXPECT_EQ(Context.AccountId, AccountId);
        ASSERT_TRUE(Context.AccountLease);
        EXPECT_EQ(Record->Runtime()->ActiveConnections(), 1U);
        auto Transport = Context.Transport();
        ASSERT_TRUE(Transport);
        EXPECT_TRUE(Transport->IsOpen());

        Context.AccountLease.Release();
        EXPECT_EQ(Record->Runtime()->ActiveConnections(), 0U);
        Transport.reset();
        Cleanup.Finalize();
        EXPECT_FALSE(Server->IsOpen());
    }

    /** @brief 持有错误账号密码握手所需的客户端和看门狗。 */
    struct Socks5InvalidUserPassFlow final
    {
        std::shared_ptr<MemStream> Client;
        std::shared_ptr<HandshakeWatchdogState> Watchdog;
    };

    /**
     * @brief 驱动无效用户名密码握手并等待服务端退出。
     * @param Flow 按值持有的客户端和看门狗状态。
     * @return 等待认证回复及服务端退出，失败时等待中止清理。
     */
    auto RunSocks5InvalidUserPassFlow(Socks5InvalidUserPassFlow Flow)
        -> Net::awaitable<void>
    {
        const std::vector<std::uint8_t> Greeting{0x05, 0x01, 0x02};
        const auto Credentials = MakeUserPass("provider-fixture", "wrong-password");
        if (!co_await WriteWire(Flow.Client, AsWire(Greeting)))
        {
            ADD_FAILURE() << "SOCKS5 greeting write failed";
            co_await AbortHandshake(Flow.Watchdog);
            co_return;
        }
        std::array<std::byte, 2> Method{};
        if (!co_await ReadWire(Flow.Client, Method))
        {
            ADD_FAILURE() << "SOCKS5 method reply read failed";
            co_await AbortHandshake(Flow.Watchdog);
            co_return;
        }
        if (!co_await WriteWire(Flow.Client, AsWire(Credentials)))
        {
            ADD_FAILURE() << "SOCKS5 invalid UserPass write failed";
            co_await AbortHandshake(Flow.Watchdog);
            co_return;
        }
        std::array<std::byte, 2> AuthenticationReply{};
        const auto ReplyRead = co_await ReadWire(Flow.Client, AuthenticationReply);
        EXPECT_TRUE(ReplyRead);
        if (!ReplyRead)
        {
            co_await AbortHandshake(Flow.Watchdog);
            co_return;
        }
        EXPECT_EQ(std::to_integer<std::uint8_t>(AuthenticationReply[0]), 0x01);
        EXPECT_EQ(std::to_integer<std::uint8_t>(AuthenticationReply[1]), 0x01);
        co_await WaitForServerExit(Flow.Watchdog);
        if (Flow.Watchdog->TimedOut || Flow.Watchdog->ServerFailed)
        {
            const char *FailureMessage = "SOCKS5 accept coroutine failed";
            if (Flow.Watchdog->TimedOut)
            {
                FailureMessage = "SOCKS5 invalid UserPass handshake timed out";
            }
            ADD_FAILURE() << FailureMessage;
            co_await AbortHandshake(Flow.Watchdog);
            co_return;
        }
        co_await FinishHandshake(Flow.Watchdog);
    }

    TEST(Socks5TypedHandoff, RealInvalidUserPassClosesAndReleasesLease)
    {
        Net::io_context Io;
        auto [Client, Server] = MakeMemoryPairShared(Io);
        auto Directory = MakeAccountRecord(Prism::AccountId{7303}, "valid-password");
        const auto Record = Directory->Store->FindById(Prism::AccountId{7303});
        ASSERT_TRUE(Record);

        Socks5::ServerConfig Config;
        Config.EnableTcp = true;
        Config.EnableUdp = false;
        Config.EnableAuth = true;
        Config.Authenticator = Directory->Authenticator;
        auto Accept = MakeSocks5BindingForDirectory(Io, Directory, std::move(Config));
        Prism::Contract::ProtocolDataPlane Context;
        SharedIoCarrier Inbound = Server;
        Fault::Code Code = Fault::Code::IoError;
        const auto Watchdog =
            MakeHandshakeWatchdogState(Io, MemoryPair{Client, Server});
        Socks5ScenarioCleanup Cleanup({Io, Accept, Context, Server, Client, Watchdog});
        StartHandshakeWatchdog(Watchdog, std::chrono::seconds{3});

        Net::co_spawn(
            Io.get_executor(),
            RunSocks5AcceptTask(Socks5AcceptTask{
                Accept, Inbound, Context, Code, Watchdog}),
            [Watchdog](const std::exception_ptr &ErrorValue)
            {
                if (ErrorValue)
                {
                    Watchdog->ServerFailed = true;
                }
            });
        Watchdog->AcceptStarted = true;

        RunCoro(Io, RunSocks5InvalidUserPassFlow(
            Socks5InvalidUserPassFlow{Client, Watchdog}));

        EXPECT_FALSE(Watchdog->TimedOut)
            << "watchdog must terminate stalled SOCKS5 auth failures";
        if (Watchdog->TimedOut)
        {
            Cleanup.Finalize();
            return;
        }
        EXPECT_EQ(Code, Fault::Code::AuthFailed);
        EXPECT_FALSE(Context.HasTransport());
        EXPECT_FALSE(Context.PostDial);
        EXPECT_FALSE(Context.AccountLease);
        EXPECT_EQ(Record->Runtime()->ActiveConnections(), 0U);
        EXPECT_FALSE(Server->IsOpen())
            << "SOCKS5 admission must close inbound after authentication failure";
        Cleanup.Finalize();
    }
} // namespace
