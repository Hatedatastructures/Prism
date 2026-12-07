/**
 * @file FlowHelp.hpp
 * @brief 会话识别测试的配置与客户端构造辅助。
 */
#pragma once

#include "../Commit/FlowBase.hpp"

namespace
{
    /**
     * @brief 创建对端已关闭并排空的上游内存流。
     * @param Executor 内存流使用的执行器。
     * @return 等待对端活动排空后返回上游载体；关闭或排空失败时返回错误。
     */
    auto MakeClosedPeerUpstream(Net::any_io_executor Executor)
        -> Net::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>>
    {
        auto [UpstreamValue, PeerValue] = Prism::MakeMemoryPair(std::move(Executor));
        auto Upstream = std::make_shared<Prism::MemStream>(std::move(UpstreamValue));
        auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerValue));
        const auto Closed = Peer->Close();
        if (!Closed)
            co_return std::unexpected(Closed.error());
        const auto Retired = co_await Peer->Activity()->Drain();
        if (!Retired)
            co_return std::unexpected(Retired.error());
        co_return std::static_pointer_cast<Prism::IoTransport>(std::move(Upstream));
    }

    /**
     * @brief 运行配置识别会话与客户端流程并统计解析调用。
     * @param Options 按值移交的会话选项，服务须非空。
     * @param Flow 按值移交的客户端流程。
     * @return 事件循环结束后返回会话、客户端和解析次数；操作异常传播。
     */
    auto RunProfileFlow(Prism::Runtime::SessionOptions Options, ClientFlow Flow)
        -> ProfileFlowResult
    {
        Net::io_context Io;
        auto Owner = std::make_shared<ProfileSessionOwner>(Io.get_executor());
        auto ResolverCalls = std::make_shared<std::size_t>(0);
        auto ExistingResolver = Options.Services->ResolveCandidate;
        Options.Services->ResolveCandidate =
            [ExistingResolver, ResolverCalls](
                Core::CandidateId Id) -> std::shared_ptr<Prism::Contract::StreamFactory>
        {
            ++*ResolverCalls;
            if (ExistingResolver)
            {
                return ExistingResolver(Id);
            }
            return std::shared_ptr<Prism::Contract::StreamFactory>{};
        };
        const auto Executor = Io.get_executor();
        Options.Services->Dial = [Executor](const Prism::Network::Target&)
            -> Net::awaitable<std::expected<Prism::Network::DialStream, Prism::Fault::Failure>>
        {
            auto Dialed = co_await MakeClosedPeerUpstream(Executor);
            if (!Dialed)
                co_return std::unexpected(Dialed.error());
            co_return Prism::Network::DialStream{std::move(*Dialed)};
        };

        ProfileFlowResult Result;
        auto Operation = [Owner, &Result, Options = std::move(Options),
                             Flow = std::move(Flow)]() mutable -> Net::awaitable<void>
        { Result = co_await Owner->RunProfile(std::move(Options), std::move(Flow)); };
        DriveSessionOperation(Io, Operation());
        Result.ResolverCalls = *ResolverCalls;
        return Result;
    }

    /**
     * @brief 查找受支持 provider 的代次使用状态。
     * @param Binding 同步借用的候选绑定。
     * @return 匹配 Vless、Trojan 或 Vmess 工厂时返回其状态，否则为空。
     */
    auto ProviderGenerationUseState(const Composition::CandidateBinding& Binding)
        -> std::shared_ptr<Prism::Foundation::GenerationUseState>;

    /**
     * @brief 查询候选中共同的 provider 代次使用状态。
     * @param Bindings 同步借用的候选绑定列表。
     * @return 返回共同状态；没有状态或发现不同状态时为空，冲突会记录测试失败。
     */
    auto CommonProviderGenerationUseState(const std::vector<Composition::CandidateBinding>& Bindings)
        -> std::shared_ptr<Prism::Foundation::GenerationUseState>;

    /**
     * @brief 创建会话识别测试的有界预读池。
     * @return 新建的共享字节池。
     */
    auto MakeSessionRecognitionBytePool()
        -> std::shared_ptr<Prism::Memory::BytePool>
    {
        return std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{64U * 1024U, 64U});
    }

    /**
     * @brief 构造配置模式的会话选项。
     * @param Binding 按值移交的候选绑定。
     * @return 包含字节池及编译成功时识别配置的会话选项。
     * @note 配置编译失败会记录测试断言。
     */
    auto MakeConfiguredOptions(Composition::CandidateBinding Binding)
        -> Prism::Runtime::SessionOptions
    {
        auto UseState = ProviderGenerationUseState(Binding);
        Composition::ProfileBuilderOptions BuilderOptions;
        BuilderOptions.Mode = Core::RecognitionMode::Configured;
        auto Built = Composition::ProfileBuilder::Build(std::move(Binding), std::move(BuilderOptions));
        EXPECT_TRUE(Built.has_value());
        Prism::Runtime::SessionOptions Options;
        Options.Services->Bytes = MakeSessionRecognitionBytePool();
        if (Built)
        {
            Options.Services->Profile = Built->Profile;
            Options.Services->ResolveCandidate = Built->Resolver;
            Options.Services->GenerationUseState = std::move(UseState);
        }
        return Options;
    }

    /**
     * @brief 从候选类型的接收端取得代次复用状态。
     * @param Binding 查询期间借用的候选绑定。
     * @return 支持的协议返回其共享状态；其他协议返回空指针。
     */
    auto ProviderGenerationUseState(const Composition::CandidateBinding& Binding)
        -> std::shared_ptr<Prism::Foundation::GenerationUseState>
    {
        if (const auto Factory = std::dynamic_pointer_cast<Prism::Vless::Ingress>(Binding.Accept))
        {
            return Factory->GenerationUseState();
        }
        if (const auto Factory = std::dynamic_pointer_cast<Prism::Trojan::IngressFac>(Binding.Accept))
        {
            return Factory->GenerationUseState();
        }
        if (const auto Factory = std::dynamic_pointer_cast<Prism::Vmess::IngressFac>(Binding.Accept))
        {
            return Factory->GenerationUseState();
        }
        return {};
    }

    /**
     * @brief 验证全部候选共享同一代次复用状态。
     * @param Bindings 查询期间借用的候选绑定列表。
     * @return 全部候选共享的状态；未找到状态或状态冲突时返回空指针。
     */
    auto CommonProviderGenerationUseState(const std::vector<Composition::CandidateBinding>& Bindings)
        -> std::shared_ptr<Prism::Foundation::GenerationUseState>
    {
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState;
        for (const auto& Binding : Bindings)
        {
            const auto CandidateState = ProviderGenerationUseState(Binding);
            if (!CandidateState)
                continue;
            if (UseState && UseState != CandidateState)
            {
                ADD_FAILURE() << "provider candidates do not share one generation use state";
                return {};
            }
            UseState = CandidateState;
        }
        return UseState;
    }

    /**
     * @brief 构造混合试探模式的会话选项。
     * @param Bindings 按值移交的候选绑定列表。
     * @return 包含字节池及编译成功时识别配置的会话选项。
     * @note 配置编译失败或 provider 状态冲突会记录测试断言。
     */
    auto MakeMixedOptions(std::vector<Composition::CandidateBinding> Bindings)
        -> Prism::Runtime::SessionOptions
    {
        auto UseState = CommonProviderGenerationUseState(Bindings);
        Composition::ProfileBuilderOptions BuilderOptions;
        BuilderOptions.Mode = Core::RecognitionMode::MixedTrial;
        BuilderOptions.Budget.MaxCandidates = 2;
        auto Built = Composition::ProfileBuilder::Build(std::move(Bindings), std::move(BuilderOptions));
        EXPECT_TRUE(Built.has_value());
        Prism::Runtime::SessionOptions Options;
        Options.Services->Bytes = MakeSessionRecognitionBytePool();
        if (Built)
        {
            Options.Services->Profile = Built->Profile;
            Options.Services->ResolveCandidate = Built->Resolver;
            Options.Services->GenerationUseState = std::move(UseState);
        }
        return Options;
    }

    /**
     * @brief 构造确定性模式的会话选项。
     * @param Bindings 按值移交的候选绑定列表。
     * @return 包含字节池及编译成功时识别配置的会话选项。
     * @note 配置编译失败或 provider 状态冲突会记录测试断言。
     */
    auto MakeDeterministicOptions(std::vector<Composition::CandidateBinding> Bindings)
        -> Prism::Runtime::SessionOptions
    {
        auto UseState = CommonProviderGenerationUseState(Bindings);
        Composition::ProfileBuilderOptions BuilderOptions;
        BuilderOptions.Mode = Core::RecognitionMode::Deterministic;
        BuilderOptions.Budget.MaxCandidates = 2;
        auto Built = Composition::ProfileBuilder::Build(std::move(Bindings), std::move(BuilderOptions));
        EXPECT_TRUE(Built.has_value());
        Prism::Runtime::SessionOptions Options;
        Options.Services->Bytes = MakeSessionRecognitionBytePool();
        if (Built)
        {
            Options.Services->Profile = Built->Profile;
            Options.Services->ResolveCandidate = Built->Resolver;
            Options.Services->GenerationUseState = std::move(UseState);
        }
        return Options;
    }

    /**
     * @brief 连接测试 Socks5 目标并请求关闭载体。
     * @param Client 按值移交的客户端载体。
     * @param Config 按值接收的客户端配置。
     * @return 连接成功后等待活动排空；连接、关闭或排空失败时返回错误。
     */
    auto RunSocks5Client(Prism::SharedIoTransport Client, Prism::Socks5::ClientConfig Config)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        const Prism::Socks5::Address Target{Prism::Socks5::AddressType::Domain, "example.com", 443};
        auto Connected = co_await Prism::Socks5::Connect(
            Prism::Socks5::ConnectParameters{std::move(Client), Config, Target});
        if (!Connected)
        {
            co_return std::unexpected(Connected.error());
        }
        if (!*Connected)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
        }
        auto Conn = std::move(*Connected);
        const auto Close = Conn->Close();
        const auto Drain = co_await Conn->Activity()->Drain();
        if (!Close)
            co_return std::unexpected(Close.error());
        if (!Drain)
            co_return std::unexpected(Drain.error());
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    /**
     * @brief 连接测试 Vless 目标并请求关闭载体。
     * @param Client 按值移交的客户端载体。
     * @param Config 按值接收的客户端配置。
     * @return 连接成功后等待活动排空；连接、关闭或排空失败时返回错误。
     */
    auto RunVlessClient(Prism::SharedIoTransport Client, Prism::Vless::ClientConfig Config)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        const Prism::Vless::Address Target{Prism::Vless::AddressType::Domain, "example.com", 443};
        auto Result = co_await Prism::Vless::Connect(
            Prism::Vless::ConnectParameters{std::move(Client), Config, Target});
        if (!Result)
        {
            co_return std::unexpected(Result.error());
        }
        if (!*Result)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        auto Connection = std::move(*Result);
        const auto Close = Connection->Close();
        const auto Drain = co_await Connection->Activity()->Drain();
        if (!Close)
            co_return std::unexpected(Close.error());
        if (!Drain)
            co_return std::unexpected(Drain.error());
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    /**
     * @brief 连接测试 Trojan 目标并请求关闭载体。
     * @param Client 按值移交的客户端载体。
     * @param Password 按值接收的客户端密码。
     * @return 连接成功后等待活动排空；连接、关闭或排空失败时返回错误。
     */
    auto RunTrojanClient(Prism::SharedIoTransport Client, std::string Password)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        const Prism::Trojan::Address Target{Prism::Trojan::AddressType::Domain, "example.com", 443};
        Prism::Trojan::ClientConfig Config{std::move(Password)};
        auto Result = co_await Prism::Trojan::Connect(
            Prism::Trojan::ConnectParameters{std::move(Client), Config, Target});
        if (!Result)
        {
            co_return std::unexpected(Result.error());
        }
        if (!*Result)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        auto Connection = std::move(*Result);
        const auto Close = Connection->Close();
        const auto Drain = co_await Connection->Activity()->Drain();
        if (!Close)
            co_return std::unexpected(Close.error());
        if (!Drain)
            co_return std::unexpected(Drain.error());
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    /**
     * @brief 连接测试 Vmess 目标并请求关闭载体。
     * @param Client 按值移交的客户端载体。
     * @param Config 按值接收的客户端配置。
     * @return 连接成功后等待活动排空；连接、关闭或排空失败时返回错误。
     */
    auto RunVmessClient(Prism::SharedIoTransport Client, Prism::Vmess::ClientConfig Config)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        const Prism::Vmess::Address Target{Prism::Vmess::AddressType::Domain, "example.com", 443};
        auto Result = co_await Prism::Vmess::Connect(
            Prism::Vmess::ConnectParameters{std::move(Client), Config, Target});
        if (!Result)
        {
            co_return std::unexpected(Result.error());
        }
        if (!*Result)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        auto Connection = std::move(*Result);
        const auto Close = Connection->Close();
        const auto Drain = co_await Connection->Activity()->Drain();
        if (!Close)
            co_return std::unexpected(Close.error());
        if (!Drain)
            co_return std::unexpected(Drain.error());
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    /**
     * @brief 向测试目标发送 SS2022 握手并请求关闭。
     * @param Client 按值移交的非空客户端载体。
     * @param Psk 按值接收的握手密钥。
     * @return 等待握手及活动排空；按握手、关闭、排空的顺序返回首个失败。
     */
    auto RunSs2022Client(Prism::SharedIoTransport Client, std::array<std::uint8_t, 16> Psk)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        const Prism::Shadowsocks2022::Address Target{Prism::Shadowsocks2022::AddressType::Domain,
            "example.com", 443};
        auto Conn = std::make_shared<Prism::Shadowsocks2022::Conn<>>(
            Prism::Shadowsocks2022::ConnOpts{.Executor = Client->Executor(), .Psk = Psk});
        const auto HandshakeError = co_await Conn->WriteHandshake(std::move(Client), Target);
        const auto Close = Conn->Close();
        const auto Drain = co_await Conn->Activity()->Drain();
        if (HandshakeError.Failed())
        {
            co_return std::unexpected(HandshakeError);
        }
        if (!Close)
            co_return std::unexpected(Close.error());
        if (!Drain)
            co_return std::unexpected(Drain.error());
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    /**
     * @brief 驱动 HTTP 测试会话及客户端交换。
     * @param Options 按值移交的会话选项，服务须非空。
     * @return 事件循环结束后返回会话结果码；操作异常传播。
     */
    auto RunHttpSession(Prism::Runtime::SessionOptions Options)
        -> Prism::Fault::Code
    {
        Net::io_context Io;
        auto Owner = std::make_shared<ProfileSessionOwner>(Io.get_executor());
        // CONNECT 200 只能在 Dial 成功后发送；Profile 与直接接入分支
        // 共用本夹具，不能把拨号之前的响应当作候选 resolver 契约。
        const bool ExpectResponse = static_cast<bool>(Options.Services->Profile) &&
            !static_cast<bool>(Options.Services->AcceptProtocol);
        Prism::Fault::Code Result = Prism::Fault::Code::Success;
        auto Operation = [Owner, &Result, Options = std::move(Options),
                             ExpectResponse]() mutable -> Net::awaitable<void>
        { Result = co_await Owner->RunHttp(std::move(Options), ExpectResponse); };
        DriveSessionOperation(Io, Operation());
        return Result;
    }

} // namespace
