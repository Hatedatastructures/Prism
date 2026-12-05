#include <TestSupport/Prism/Protocol/Ingress.hpp>
/**
 * @file SesCanTest.cpp
 * @brief 按功能拆分的 GoogleTest 行为契约。
 */

#include "FlowHelp.hpp"

namespace
{
    /**
     * @brief 运行 Session owner 并写入最终 Fault 分类。
     * @param Inbound 按值接收的入站内存流。
     * @param Options 按值接收的会话选项。
     * @param[out] SessionCode 借用的结果位置，须保持至协程结束。
     * @return Session.Run 完成并写入错误分类后完成；完成通知由外部回调发送。
     */
    auto RunSessionOwner(std::shared_ptr<Prism::MemStream> Inbound, Prism::Runtime::SessionOptions Options,
                         Prism::Fault::Code& SessionCode)
        -> Net::awaitable<void>
    {
        Prism::Runtime::Session Session(std::move(Options));
        SessionCode = (co_await Session.Run(std::move(Inbound))).Code;
    }

    /** @brief 记录 Session owner 首异常并发布唯一完成通知。 */
    struct SessionRunCompletion final
    {
        /** @brief 接收会话结果的共享通道。 */
        std::shared_ptr<CodeChannel> SessionDone;
        /** @brief 借用的会话结果，须保持至完成回调结束。 */
        Prism::Fault::Code& SessionCode;

        /**
         * @brief 将异常映射为 IoError 并尝试发送会话结果。
         * @param Failure 协程完成时提供的异常；为空时保留已有结果。
         */
        auto operator()(std::exception_ptr Failure) const
            -> void
        {
            if (Failure)
            {
                SessionCode = Prism::Fault::Code::IoError;
            }
            (void)SessionDone->try_send(boost::system::error_code{}, SessionCode);
        }
    };

    /** @brief 阻塞 recognition prepare，等待取消测试释放并发布完成通知。 */
    struct CancellationPrepareOperation final
    {
        /** @brief 通知 prepare 已进入的通道。 */
        std::shared_ptr<Net::experimental::channel<void(boost::system::error_code)>> Entered;
        /** @brief 等待测试释放的通道。 */
        std::shared_ptr<Net::experimental::channel<void(boost::system::error_code)>> Release;
        /** @brief 通知 prepare 等待结束的通道。 */
        std::shared_ptr<Net::experimental::channel<void(boost::system::error_code)>> Completed;

        /**
         * @brief 通知进入并等待释放后报告完成。
         * @param Context 按值接收但未使用的 prepare 输入。
         * @return 释放通道等待结束后返回 Accepted；接收错误同样继续返回该状态。
         */
        auto operator()(Core::PrepareContext Context) const
            -> Net::awaitable<Core::PrepareResult>
        {
            (void)Context;
            (void)Entered->try_send(boost::system::error_code{});
            boost::system::error_code Error;
            co_await Release->async_receive(Net::redirect_error(Net::use_awaitable, Error));
            (void)Completed->try_send(boost::system::error_code{});
            Core::PrepareResult Result;
            Result.Status = Core::RecognitionStatus::Accepted;
            co_return Result;
        }
    };

    /**
     * @brief 持有 cancellation admission 场景的全部 channel、transport 和观察结果。
     */
    struct SessionCancellationRequest final
    {
        /** @brief 借用的事件循环，须覆盖场景及其启动的会话任务。 */
        Net::io_context& Io;
        /** @brief 写入识别前缀的客户端流。 */
        std::shared_ptr<Prism::MemStream> Client;
        /** @brief 会话使用的入站流。 */
        std::shared_ptr<Prism::MemStream> Inbound;
        /** @brief 请求取消会话的共享控制器。 */
        std::shared_ptr<Prism::Runtime::SessCtrl> Control;
        /** @brief 接收 prepare 进入通知的通道。 */
        std::shared_ptr<Net::experimental::channel<void(boost::system::error_code)>> PrepareEntered;
        /** @brief 释放 prepare 等待的通道。 */
        std::shared_ptr<Net::experimental::channel<void(boost::system::error_code)>> ReleasePrepare;
        /** @brief 接收 prepare 完成通知的通道。 */
        std::shared_ptr<Net::experimental::channel<void(boost::system::error_code)>> PrepareCompleted;
        /** @brief 接收会话完成结果的通道。 */
        std::shared_ptr<CodeChannel> SessionDone;
        /** @brief 按值移交给会话的选项。 */
        Prism::Runtime::SessionOptions Options;
        /** @brief 借用的会话错误分类，须覆盖会话完成回调。 */
        Prism::Fault::Code& SessionCode;
        /** @brief 借用的看门狗结果，须覆盖场景协程。 */
        bool& TimedOut;
    };

    /**
     * @brief 在 prepare 阻塞时取消会话并释放 prepare。
     * @param Request 按值接收的场景参数；其中借用对象须覆盖其各自的异步使用。
     * @return 会话完成通道接收或看门狗竞速结束后，再等待 prepare 完成通道接收结束。
     * @note 看门狗胜出时请求关闭入站流，但这里不再等待 SessionDone。
     */
    auto RunSessionCancellationScenario(SessionCancellationRequest Request)
        -> Net::awaitable<void>
    {
        Net::co_spawn(Request.Io,
                      RunSessionOwner(Request.Inbound, std::move(Request.Options), Request.SessionCode),
                      SessionRunCompletion{Request.SessionDone, Request.SessionCode});

        std::array<std::byte, 1> Prefix{std::byte{0x42}};
        const auto WriteResult = co_await Request.Client->WriteSome(Prefix);
        EXPECT_FALSE(WriteResult.Failure.Failed());
        EXPECT_EQ(WriteResult.Bytes, Prefix.size());

        boost::system::error_code EnteredError;
        co_await Request.PrepareEntered->async_receive(Net::redirect_error(Net::use_awaitable, EnteredError));
        Request.Control->Cancel();
        (void)Request.ReleasePrepare->try_send(boost::system::error_code{});

        Net::steady_timer Watchdog(Request.Io);
        Watchdog.expires_after(std::chrono::seconds(2));
        boost::system::error_code DoneError;
        using Net::experimental::awaitable_operators::operator||;
        auto Race = co_await (
            Request.SessionDone->async_receive(Net::redirect_error(Net::use_awaitable, DoneError)) ||
            Watchdog.async_wait(Net::use_awaitable));
        if (Race.index() == 1U)
        {
            Request.TimedOut = true;
            Request.Inbound->Close();
        }
        boost::system::error_code PrepareError;
        co_await Request.PrepareCompleted->async_receive(
            Net::redirect_error(Net::use_awaitable, PrepareError));
    }
}

TEST(SessionRecognitionMode, MixedTrialProfileResolvesAuthenticatedWinner)
{
    const auto GoodUuid = Prism::Testing::RecognitionWire::MakeUuid(31);
    auto UseState = Prism::Testing::MakeProtocolIngressUseState();
    std::vector<Composition::CandidateBinding> Bindings;
    Bindings.push_back(
        Prism::Testing::MakeVlessCandidate(Prism::Composition::Recognition::CandidateOptions{18},
                                           Prism::Vless::ServerConfig{GoodUuid}, UseState));
    Bindings.push_back(Prism::Testing::MakeVmessCandidate(
        Prism::Composition::Recognition::CandidateOptions{19},
        Prism::Vmess::ServerConfig{Prism::Testing::RecognitionWire::MakeUuid(32)}, UseState));
    auto Options = MakeMixedOptions(std::move(Bindings));
    const auto Flow = [GoodUuid](Prism::SharedIoCarrier Client)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    { co_return co_await RunVlessClient(std::move(Client), Prism::Vless::ClientConfig{GoodUuid}); };

    const auto Result = RunProfileFlow(std::move(Options), Flow);

    EXPECT_FALSE(Result.ClientFailure.Failed());
    EXPECT_EQ(Result.ResolverCalls, 1U);
}

TEST(SessionRecognitionMode, DeterministicProfileResolvesByStructuralSelector)
{
    std::vector<Composition::CandidateBinding> Bindings;
    auto HttpFactory = std::make_shared<Prism::Http11::Binding>(
        Prism::Http11::PreparedBinding{.Instance = "session-recognition-http",
                                       .Executor = Net::system_executor(),
                                       .RequireAuth = false});
    Bindings.push_back(Composition::CandFact::MakeHttp(
        Prism::Composition::Recognition::CandidateOptions{20}, std::move(HttpFactory)));
    Bindings.push_back(Composition::CandFact::MakeSocks5(Composition::CandidateOptions{21},
                                                                 Prism::Testing::MakeSocks5Binding({})));
    auto Options = MakeDeterministicOptions(std::move(Bindings));
    const auto Flow =
        [](Prism::SharedIoCarrier Client) -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    { co_return co_await RunSocks5Client(std::move(Client), Prism::Socks5::ClientConfig{}); };

    const auto Result = RunProfileFlow(std::move(Options), Flow);

    EXPECT_FALSE(Result.ClientFailure.Failed());
    EXPECT_EQ(Result.ResolverCalls, 1U);
}

TEST(SessionRecognitionMode, WrongTypedSs2022PskDoesNotReachResolver)
{
    const auto Psk = Prism::Testing::RecognitionWire::MakePsk(0x61);
    Prism::Shadowsocks2022::ServerConfig Config;
    Config.Psk = Prism::Testing::RecognitionWire::MakePsk(0x62);
    auto Options = MakeConfiguredOptions(Composition::CandFact::MakeSs2022(
        Composition::CandidateOptions{17}, Prism::Testing::MakeSs2022Binding(Config)));
    const auto Flow =
        [Psk](Prism::SharedIoCarrier Client) -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    { co_return co_await RunSs2022Client(std::move(Client), Psk); };
    const auto Result = RunProfileFlow(std::move(Options), Flow);
    EXPECT_TRUE(Result.ClientFailure.Failed());
    EXPECT_NE(Result.SessionCode, Prism::Fault::Code::Success);
    EXPECT_EQ(Result.ResolverCalls, 0U);
}

TEST(SessionRecognitionMode, SessionCancellationStopsRecognitionBeforeAccept)
{
    Net::io_context Io;
    auto [Writer, Reader] = Prism::MakeMemoryPair(Io.get_executor());
    auto Client = std::make_shared<Prism::MemStream>(std::move(Writer));
    auto Inbound = std::make_shared<Prism::MemStream>(std::move(Reader));
    auto Control = std::make_shared<Prism::Runtime::SessCtrl>(Io.get_executor());
    auto PrepareEntered =
        std::make_shared<Net::experimental::channel<void(boost::system::error_code)>>(Io.get_executor(), 1);
    auto ReleasePrepare =
        std::make_shared<Net::experimental::channel<void(boost::system::error_code)>>(Io.get_executor(), 1);
    auto PrepareCompleted =
        std::make_shared<Net::experimental::channel<void(boost::system::error_code)>>(Io.get_executor(), 1);
    auto SessionDone = std::make_shared<CodeChannel>(Io.get_executor(), 1);
    auto AcceptCalls = std::make_shared<std::size_t>(0);

    Composition::CandidateBinding Binding;
    Binding.Spec.Id = 60;
    Binding.Spec.Name = "blocked-opaque";
    Binding.Spec.Protocol = Prism::Contract::ProtocolType::Http;
    Binding.Spec.Kind = Core::CandidateKind::Opaque;
    Binding.Spec.FirstBytes = {0x42U};
    Binding.Spec.MinimumBytes = 1;
    Binding.Spec.RequiresAuthentication = true;
    Binding.Spec.Inspect = [](const Core::ProbeSnapshot&) { return Core::MatchState::Structural; };
    Binding.Spec.Prepare = CancellationPrepareOperation{PrepareEntered, ReleasePrepare, PrepareCompleted};
    Binding.Spec.Commit = [](Core::CommitContext Context) -> Net::awaitable<Core::CommitResult>
    {
        Core::CommitResult Result;
        Result.Status = Core::RecognitionStatus::Accepted;
        Result.Transport = std::move(Context.Inbound);
        co_return Result;
    };
    Binding.Accept = std::make_shared<Prism::Testing::StreamFact>(
        [AcceptCalls](
            Prism::Contract::StreamAcceptInput Input) -> Net::awaitable<Prism::Contract::AcceptOutcome>
        {
            ++*AcceptCalls;
            Prism::Contract::ProtocolDataPlane Plane;
            Plane.Root = Prism::Contract::StreamDataPlane{std::move(Input.Inbound)};
            co_return Plane;
        });
    auto Built = Composition::ProfBuild::Build(std::move(Binding));
    ASSERT_TRUE(Built.has_value());

    Prism::Runtime::SessionOptions Options;
    Options.Control = Control;
    Options.Services->Bytes = MakeSessionRecognitionBytePool();
    Options.Services->Profile = Built->Profile;
    Options.Services->ResolveCandidate = Built->Resolver;

    Prism::Fault::Code SessionCode = Prism::Fault::Code::IoError;
    bool TimedOut = false;
    Prism::Testing::RunCoro(Io,
                            RunSessionCancellationScenario(SessionCancellationRequest{
                                Io, Client, Inbound, Control, PrepareEntered, ReleasePrepare,
                                PrepareCompleted, SessionDone, std::move(Options), SessionCode, TimedOut}));

    EXPECT_FALSE(TimedOut);
    EXPECT_EQ(SessionCode, Prism::Fault::Code::Canceled);
    EXPECT_EQ(*AcceptCalls, 0U);
}

TEST(SessionNativeTls, FallbackDeadlineCoversHandshakeAfterCompleteClientHello)
{
    Net::io_context Io;
    auto ClientHello = MakeTls13ClientHello();
    ASSERT_FALSE(ClientHello.empty());

    auto Raw = std::make_shared<Prism::MockTrans>(Io.get_executor());
    Raw->ToRead = std::move(ClientHello);
    auto Services = std::make_shared<Prism::Runtime::SessionServices>();
    Services->Bytes = MakeSessionRecognitionBytePool();
    Services->NativeTls = MakeSessionNativeTlsContext();
    Services->HandshakeTimeout = std::chrono::milliseconds(20);

    auto AcceptCalls = std::make_shared<std::size_t>(0);
    const auto Accept = std::make_shared<Prism::Testing::StreamFact>(
        std::bind_front(CountSessionNativeTlsAccept, AcceptCalls));
    Services->AcceptProtocol = Accept;
    Prism::Runtime::SessionOptions Options;
    Options.Services = Services;
    Options.Services->AcceptProtocol = Accept;
    auto Session = std::make_shared<Prism::Runtime::Session>(std::move(Options));
    auto Done = std::make_shared<CodeChannel>(Io.get_executor(), 1);
    auto Result = std::make_shared<SessionNativeTlsProbeResult>();

    Prism::Testing::RunCoro(Io,
                            RunSessionNativeTlsProbe(
                                SessionNativeTlsProbeRequest{Io.get_executor(), Session, Raw, Done, Result}));

    EXPECT_TRUE(Result->CompletedBeforeWatchdog);
    EXPECT_TRUE(Result->SessionCompleted);
    EXPECT_EQ(Result->Code, Prism::Fault::Code::Timeout);
    EXPECT_FALSE(Raw->IsOpen());
    EXPECT_FALSE(Raw->Written.empty());
    EXPECT_TRUE(Result->FallbackWriteObserved);
    EXPECT_EQ(*AcceptCalls, 0U);
}
