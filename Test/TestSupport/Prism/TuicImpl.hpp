/** @file TuicImpl.hpp @brief TUIC 测试 fixture 的内联实现。 */
#pragma once

#include <TestSupport/Prism/TuicFix.hpp>

namespace Prism::Testing::TuicFactory
{

    namespace
    {
        /**
         * @brief 生成测试账户使用的固定 UUID。
         * @return 固定 UUID 字节。
         */
        [[nodiscard]] auto MakeUuid()
            -> std::array<std::uint8_t, Prism::Tuic::UuidLen>
        {
            return {0x12, 0x3e, 0x45, 0x67, 0xe8, 0x9b, 0x12, 0xd3,
                    0xa4, 0x56, 0x42, 0x66, 0x14, 0x17, 0x40, 0x00};
        }

        /**
         * @brief 把动态字节向量转换为 std::byte。
         * @param Data 调用期间借用的源字节。
         * @return 复制的 std::byte 向量。
         */
        [[nodiscard]] auto ToBytes(const std::vector<std::uint8_t> &Data)
            -> std::vector<std::byte>
        {
            std::vector<std::byte> Result;
            Result.reserve(Data.size());
            for (const auto Byte : Data)
            {
                Result.push_back(static_cast<std::byte>(Byte));
            }
            return Result;
        }

        /**
         * @brief 把固定大小字节数组转换为 std::byte。
         * @tparam Size 源数组长度。
         * @param Data 调用期间借用的源数组。
         * @return 复制的 std::byte 向量。
         */
        template <std::size_t Size>
        [[nodiscard]] auto ToBytes(const std::array<std::uint8_t, Size> &Data)
            -> std::vector<std::byte>
        {
            std::vector<std::byte> Result;
            Result.reserve(Data.size());
            for (const auto Byte : Data)
            {
                Result.push_back(static_cast<std::byte>(Byte));
            }
            return Result;
        }

        /**
         * @brief 构造指定 UUID 和 token 的认证 wire。
         * @param Uuid 调用期间借用的 UUID。
         * @param Token 调用期间借用的认证 token。
         * @return 拥有型认证帧字节。
         */
        [[nodiscard]] auto MakeAuthWire(
            const std::array<std::uint8_t, Prism::Tuic::UuidLen> &Uuid,
            const std::array<std::uint8_t, Prism::Tuic::TokenLen> &Token)
            -> std::vector<std::byte>
        {
            return ToBytes(Prism::Tuic::BuildAuthenticate(Uuid, Token));
        }
    } // namespace

    /** @brief 持有脚本流的输入、写入和活动状态。 */
    class ScriptedStreamProvider::Impl final
    {
    public:
        /**
         * @brief 初始化脚本输入、执行器和测试活动。
         * @param Executor 操作使用的执行器。
         * @param Input 按值移交的顺序读取内容。
         */
        Impl(Net::any_io_executor Executor, std::vector<std::byte> Input)
            : Executor_(std::move(Executor)), Input_(std::move(Input)),
              Activity_(std::make_shared<Prism::Testing::Quic::StreamAct>(Executor_))
        {
        }

        /** @brief 操作及其完成回调使用的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 尚未读取的预设输入。 */
        std::vector<std::byte> Input_;
        /** @brief 已保存的写入字节。 */
        std::vector<std::byte> Written_;
        /** @brief 首次读取前可选等待的门控。 */
        std::shared_ptr<Gate> Gate_;
        /** @brief 预设输入中已消费的字节数。 */
        std::size_t ReadOffset_{0};
        /** @brief 已发起的读取次数。 */
        std::size_t ReadCalls_{0};
        /** @brief 固定返回的测试流标识。 */
        std::int64_t StreamId_{7};
        /** @brief 是否已调用 Close。 */
        bool Closed_{false};
        /** @brief 是否已提交写半关闭。 */
        bool WriteShutdown_{false};
        /** @brief 跟踪操作和关闭的活动句柄。 */
        std::shared_ptr<Prism::Testing::Quic::StreamAct> Activity_;
    };

    inline ScriptedStreamProvider::ScriptedStreamProvider(
        Net::any_io_executor Executor,
        std::vector<std::byte> Input)
        : Impl_(std::make_unique<Impl>(std::move(Executor), std::move(Input)))
    {
    }

    inline ScriptedStreamProvider::~ScriptedStreamProvider() = default;

    inline auto ScriptedStreamProvider::SetGate(std::shared_ptr<Gate> GateValue)
        -> void
    {
        Impl_->Gate_ = std::move(GateValue);
    }

    inline auto ScriptedStreamProvider::Executor() const
        -> Net::any_io_executor
    {
        return Impl_->Executor_;
    }

    inline auto ScriptedStreamProvider::Activity() const noexcept
        -> std::shared_ptr<Prism::Contract::CarrAct>
    {
        return Impl_->Activity_;
    }

    inline auto ScriptedStreamProvider::Read(
        std::span<std::byte> Buffer,
        std::error_code &Error)
        -> Net::awaitable<std::size_t>
    {
        const auto Operation = Impl_->Activity_->BeginOperation();
        Error.clear();
        if (!Operation)
        {
            Error = std::make_error_code(std::errc::operation_canceled);
            co_return 0;
        }
        const auto Call = Impl_->ReadCalls_++;
        if (Impl_->Gate_ && Call == 0U)
        {
            (void)co_await Impl_->Gate_->async_receive(Net::use_awaitable);
        }
        if (Impl_->Closed_ || Impl_->ReadOffset_ == Impl_->Input_.size())
        {
            Error = std::make_error_code(std::errc::io_error);
            co_return 0;
        }
        const auto Count = (std::min)(Buffer.size(), Impl_->Input_.size() - Impl_->ReadOffset_);
        std::copy_n(
            Impl_->Input_.begin() + static_cast<std::ptrdiff_t>(Impl_->ReadOffset_),
            Count,
            Buffer.begin());
        Impl_->ReadOffset_ += Count;
        co_return Count;
    }

    inline auto ScriptedStreamProvider::Write(
        std::span<const std::byte> Buffer,
        std::error_code &Error)
        -> Net::awaitable<std::size_t>
    {
        Error.clear();
        if (Impl_->Closed_)
        {
            Error = std::make_error_code(std::errc::broken_pipe);
            co_return 0;
        }
        const auto Operation = Impl_->Activity_->BeginOperation();
        if (!Operation)
        {
            Error = std::make_error_code(std::errc::operation_canceled);
            co_return 0;
        }
        Impl_->Written_.insert(Impl_->Written_.end(), Buffer.begin(), Buffer.end());
        co_return Buffer.size();
    }

    inline auto ScriptedStreamProvider::Close()
        -> Prism::Quic::StreamProvider::ControlResult
    {
        Impl_->Closed_ = true;
        if (Impl_->Gate_)
        {
            (void)Impl_->Gate_->try_send(boost::system::error_code{});
        }
        Impl_->Activity_->CompleteClose();
        return {};
    }

    inline auto ScriptedStreamProvider::ShutdownWrite()
        -> Net::awaitable<Prism::Quic::StreamProvider::ShutdownResult>
    {
        const auto Operation = Impl_->Activity_->BeginOperation();
        if (!Operation)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        }
        Impl_->WriteShutdown_ = true;
        co_return Prism::Quic::StreamProvider::ShutdownResult{};
    }

    inline auto ScriptedStreamProvider::WaitForWriteAcknowledgement()
        -> Net::awaitable<Prism::Quic::StreamProvider::ShutdownResult>
    {
        const auto Operation = Impl_->Activity_->BeginOperation();
        if (!Operation)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        }
        if (!Impl_->WriteShutdown_)
        {
            co_return std::unexpected(
                Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        co_return Prism::Quic::StreamProvider::ShutdownResult{};
    }

    inline auto ScriptedStreamProvider::StreamId() const noexcept
        -> std::int64_t
    {
        return Impl_->StreamId_;
    }

    inline auto ScriptedStreamProvider::IsClosed() const noexcept
        -> bool
    {
        return Impl_->Closed_;
    }

    inline auto ScriptedStreamProvider::ReadCalls() const noexcept
        -> std::size_t
    {
        return Impl_->ReadCalls_;
    }

    /** @brief 持有数据报测试提供者的收发与关闭状态。 */
    class RecordingDatagramProvider::Impl final
    {
    public:
        /**
         * @brief 保存数据报完成回调使用的执行器。
         * @param Executor 回调和提供者操作使用的执行器。
         */
        explicit Impl(Net::any_io_executor Executor) : Executor_(std::move(Executor))
        {
        }

        /** @brief 提供者操作和完成回调使用的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 按注入顺序等待接收的数据报。 */
        std::deque<std::vector<std::byte>> Queue_;
        /** @brief 成功 Send 保存的拥有型载荷。 */
        std::vector<std::vector<std::byte>> Sent_;
        /** @brief Receive 已经执行的次数。 */
        std::size_t ReceiveCalls_{0};
        /** @brief Close 已经执行的次数。 */
        std::size_t CloseCalls_{0};
        /** @brief 是否已收到关闭请求。 */
        bool Closed_{false};
        /** @brief 是否已调用 Cancel；当前不影响 Send 或 Receive。 */
        bool Canceled_{false};
    };

    inline RecordingDatagramProvider::RecordingDatagramProvider(Net::any_io_executor Executor)
        : Impl_(std::make_unique<Impl>(std::move(Executor)))
    {
    }

    inline RecordingDatagramProvider::~RecordingDatagramProvider() = default;

    inline auto RecordingDatagramProvider::Inject(std::vector<std::byte> Data)
        -> void
    {
        Impl_->Queue_.push_back(std::move(Data));
    }

    inline auto RecordingDatagramProvider::Executor() const
        -> Net::any_io_executor
    {
        return Impl_->Executor_;
    }

    inline auto RecordingDatagramProvider::Receive(
        std::span<std::byte> Buffer,
        std::error_code &Error)
        -> Net::awaitable<std::size_t>
    {
        Error.clear();
        ++Impl_->ReceiveCalls_;
        if (Impl_->Closed_ || Impl_->Queue_.empty())
        {
            Error = std::make_error_code(std::errc::io_error);
            co_return 0;
        }
        auto Data = std::move(Impl_->Queue_.front());
        Impl_->Queue_.pop_front();
        const auto Count = (std::min)(Buffer.size(), Data.size());
        std::copy_n(Data.begin(), Count, Buffer.begin());
        co_return Count;
    }

    inline auto RecordingDatagramProvider::Send(
        std::span<const std::byte> Buffer,
        std::error_code &Error)
        -> Net::awaitable<std::size_t>
    {
        Error.clear();
        if (Impl_->Closed_)
        {
            Error = std::make_error_code(std::errc::broken_pipe);
            co_return 0;
        }
        Impl_->Sent_.emplace_back(Buffer.begin(), Buffer.end());
        co_return Buffer.size();
    }

    inline auto RecordingDatagramProvider::Close()
        -> void
    {
        Impl_->Closed_ = true;
        ++Impl_->CloseCalls_;
    }

    inline auto RecordingDatagramProvider::Cancel()
        -> void
    {
        Impl_->Canceled_ = true;
    }

    inline auto RecordingDatagramProvider::IsClosed() const noexcept
        -> bool
    {
        return Impl_->Closed_;
    }

    inline auto RecordingDatagramProvider::ReceiveCalls() const noexcept
        -> std::size_t
    {
        return Impl_->ReceiveCalls_;
    }

    inline auto RecordingDatagramProvider::SendCalls() const noexcept
        -> std::size_t
    {
        return Impl_->Sent_.size();
    }

    inline auto RecordingDatagramProvider::CloseCalls() const noexcept
        -> std::size_t
    {
        return Impl_->CloseCalls_;
    }

    /** @brief 持有认证代理及其账户和调用观察状态。 */
    class RecordingAuthenticator::Impl final
    {
    public:
        /**
         * @brief 创建目录认证委托并保存账户观察记录。
         * @param Accounts 非空共享账户目录。
         * @param Record 被观察的账户绑定记录。
         */
        Impl(
            std::shared_ptr<Prism::Testing::ProvAcct> Accounts,
            std::shared_ptr<const Prism::Account::AcctBind> Record)
            : AccountsOwner_(std::move(Accounts)),
              Delegate_(AccountsOwner_->Credentials),
              Record_(std::move(Record))
        {
        }

        /** @brief 保持账户目录的共享所有权。 */
        std::shared_ptr<Prism::Testing::ProvAcct> AccountsOwner_;
        /** @brief 转发凭据识别和认证的目录认证器。 */
        Prism::DirectoryAuthenticator Delegate_;
        /** @brief 用于观察成功认证后活动连接数的账户记录。 */
        std::shared_ptr<const Prism::Account::AcctBind> Record_;
        /** @brief Authenticate 已经执行的次数。 */
        std::size_t Calls_{0};
        /** @brief 最近一次成功认证时是否观察到租约。 */
        bool LeaseHeldAtSuccess_{false};
    };

    inline RecordingAuthenticator::RecordingAuthenticator(
        std::shared_ptr<Prism::Testing::ProvAcct> Accounts,
        std::shared_ptr<const Prism::Account::AcctBind> Record)
        : Impl_(std::make_unique<Impl>(std::move(Accounts), std::move(Record)))
    {
    }

    inline RecordingAuthenticator::~RecordingAuthenticator() = default;

    inline auto RecordingAuthenticator::InspectCredential(
        const Prism::Account::CredentialView &Credential) const noexcept
        -> std::expected<bool, Prism::Fault::Failure>
    {
        return Impl_->Delegate_.InspectCredential(Credential);
    }

    inline auto RecordingAuthenticator::Authenticate(
        const Prism::AuthenticationRequest &Request) const noexcept
        -> Prism::AuthenticationResult
    {
        ++Impl_->Calls_;
        auto Result = Impl_->Delegate_.Authenticate(Request);
        Impl_->LeaseHeldAtSuccess_ =
            static_cast<bool>(Result) && Impl_->Record_->Runtime()->ActiveConnections() == 1U;
        return Result;
    }

    inline auto RecordingAuthenticator::Calls() const noexcept
        -> std::size_t
    {
        return Impl_->Calls_;
    }

    inline auto RecordingAuthenticator::LeaseHeldAtSuccess() const noexcept
        -> bool
    {
        return Impl_->LeaseHeldAtSuccess_;
    }

    /**
     * @brief 生成确定性的 TUIC 导出器测试字节。
     * @param[out] Output 要覆写的导出缓冲。
     * @param Label 参与种子计算的标签字节。
     * @param Context 参与种子计算的上下文文本。
     * @return 始终返回 true。
     */
    inline auto TestExporter(
        std::span<std::uint8_t> Output,
        std::span<const std::uint8_t> Label,
        std::string_view Context)
        -> bool
    {
        std::uint8_t State = 0x5A;
        for (const auto Byte : Label)
        {
            State = static_cast<std::uint8_t>((State * 33U) ^ Byte);
        }
        for (const auto Character : Context)
        {
            State = static_cast<std::uint8_t>(
                (State * 33U) ^ static_cast<std::uint8_t>(Character));
        }
        for (std::size_t Index = 0; Index < Output.size(); ++Index)
        {
            State = static_cast<std::uint8_t>(
                State * 33U + static_cast<std::uint8_t>(Index));
            Output[Index] = State;
        }
        return true;
    }

    /**
     * @brief 构造发往示例域名的 CONNECT 帧。
     * @return 序列化的示例 CONNECT 帧字节。
     */
    inline auto MakeConnectWire()
        -> std::vector<std::byte>
    {
        Prism::Tuic::Message Message;
        Message.Cmd = Prism::Tuic::CmdConnect;
        Message.dst = {Prism::Tuic::AddressType::Domain, "example.com", 443};
        return ToBytes(Prism::Tuic::Build(Message));
    }

    /**
     * @brief 构造带示例载荷的 PACKET 帧。
     * @return 序列化的示例 PACKET 帧字节。
     */
    inline auto MakePacketWire()
        -> std::vector<std::byte>
    {
        Prism::Tuic::Message Message;
        Message.Cmd = Prism::Tuic::CmdPacket;
        Message.dst = {Prism::Tuic::AddressType::Domain, "example.com", 443};
        for (const auto Character : std::string_view{"udp-payload"})
        {
            Message.payload.push_back(static_cast<std::uint8_t>(Character));
        }
        return ToBytes(Prism::Tuic::Build(Message));
    }

    /** @brief 持有 TUIC 夹具的认证、绑定和会话资源。 */
    class TuicTestHarness::Impl final
    {
    public:
        /**
         * @brief 创建账户目录、认证器和默认 admission 配置。
         * @param Io fixture 持有且须延长到 Impl 销毁之后的事件循环。
         */
        explicit Impl(Net::io_context &Io) : Io_(Io), Directory_(Prism::Testing::ProviderAccount(
            Prism::Account::Credential::Token(Password_), Prism::AccountId{8101},
            {.MaxConnections = 4}))
        {
            Uuid_ = MakeUuid();
            Record_ = Directory_->Store->FindById(Prism::AccountId{8101});
            Installed_ = Record_ != nullptr;
            Authenticator_ = std::make_shared<RecordingAuthenticator>(Directory_, Record_);
            Binding_.Admission = Prism::Tuic::AdmissionOptions{
                .Executor = Io_.get_executor(),
                .Uuid = Uuid_,
                .ExporterContext = Password_,
                .Credential = std::make_shared<const Prism::Account::Credential>(
                    Prism::Account::Credential::Token(Password_)),
                .AuthenticatorOwner = Authenticator_,
                .MaxPendingBidiStreams = 8U};

            Binding_.Services.Dial = [Executor = Io_.get_executor()](Prism::Tuic::DialRequest)
                -> Net::awaitable<std::expected<Prism::SharedIoCarrier, Prism::Fault::Failure>>
            {
                auto Provider = std::make_shared<ScriptedStreamProvider>(
                    Executor, std::vector<std::byte>{});
                co_return std::make_shared<Prism::Quic::StreamLink>(
                    Executor, std::move(Provider));
            };
            Binding_.Services.Associations = std::make_shared<Prism::Testing::TuicAssociation::Factory>(
                std::make_shared<Prism::Testing::TuicAssociation::Probe>());
        }

        /**
         * @brief 创建设置关闭完成观察的接入 owner 和回调。
         * @return 持有 owner、输入回调和关闭通知的事件集合。
         */
        [[nodiscard]] auto Configure()
            -> AdmissionEvents
        {
            auto Config = Binding_.Admission;
            Config.CloseOwner = [this, Close = Config.CloseOwner]()
                -> std::expected<void, Prism::Fault::Failure>
            {
                ++CompletionCalls_;
                if (Close)
                {
                    return Close();
                }
                return std::expected<void, Prism::Fault::Failure>{};
            };
            auto OwnerResult = Prism::Tuic::ConnAdmit::Create(
                std::move(Config), Binding_.Services);
            if (!OwnerResult)
                throw std::system_error(Prism::Fault::ToNative(OwnerResult.error()));
            auto Owner = std::move(*OwnerResult);
            AdmissionEvents Events;
            Events.Owner = Owner;
            Events.OnExporter = [Owner](auto Exporter)
            { return Owner->OnExporter(std::move(Exporter)); };
            Events.OnUnidirectional = [Owner](auto Provider)
            { return Owner->OnUnidirectional(std::move(Provider)); };
            Events.OnStream = [Owner](auto Provider)
            { return Owner->OnBidirectional(std::move(Provider)); };
            Events.OnDatagram = [Owner](auto Provider)
            { return Owner->OnDatagram(std::move(Provider)); };
            Events.OnClosed = [Owner] { Owner->OnClosed(); };
            return Events;
        }

        /**
         * @brief 构造使用当前测试 exporter 的认证 wire。
         * @return 拥有型认证帧。
         */
        [[nodiscard]] auto ValidAuthWire() const
            -> std::vector<std::byte>
        {
            std::array<std::uint8_t, Prism::Tuic::TokenLen> Token{};
            (void)TestExporter(
                std::span<std::uint8_t>(Token),
                std::span<const std::uint8_t>(Uuid_),
                Password_);
            return MakeAuthWire(Uuid_, Token);
        }

        /**
         * @brief 翻转有效认证 wire 的末字节。
         * @return 拥有型无效认证帧。
         */
        [[nodiscard]] auto InvalidAuthWire() const
            -> std::vector<std::byte>
        {
            auto Wire = ValidAuthWire();
            Wire.back() ^= std::byte{0x01};
            return Wire;
        }

        /**
         * @brief 查询账户活动连接数。
         * @return 账户运行时当前活动连接数。
         */
        [[nodiscard]] auto AccountActiveConnections() const noexcept
            -> std::uint32_t
        {
            return Record_->Runtime()->ActiveConnections();
        }

        /**
         * @brief 查询账户活动流数。
         * @return 账户运行时当前活动流数。
         */
        [[nodiscard]] auto AccountActiveStreams() const noexcept
            -> std::uint32_t
        {
            return Record_->Runtime()->ActiveStreams();
        }

        /**
         * @brief 查询关闭完成观察回调次数。
         * @return 已执行的 fixture 完成回调数。
         */
        [[nodiscard]] auto CompletionCalls() const noexcept
            -> std::size_t
        {
            return CompletionCalls_;
        }

        /**
         * @brief 查询初始化时是否找到账户记录。
         * @return 账户记录非空时返回 true。
         */
        [[nodiscard]] auto Installed() const noexcept
            -> bool
        {
            return Installed_;
        }

        /**
         * @brief 借用当前 admission 配置与服务。
         * @return fixture 持有的配置。
         */
        [[nodiscard]] auto Binding()
            -> AdmissionFixtureOptions &
        {
            return Binding_;
        }

        /**
         * @brief 借用认证观察器。
         * @return fixture 持有的共享认证器引用。
         */
        [[nodiscard]] auto Authenticator() const
            -> const std::shared_ptr<RecordingAuthenticator> &
        {
            return Authenticator_;
        }

    private:
        /** @brief fixture 持有的事件循环。 */
        Net::io_context &Io_;
        /** @brief 测试账户和认证使用的固定密码。 */
        const std::string Password_{"tuic-password"};
        /** @brief 测试账户使用的固定 UUID。 */
        std::array<std::uint8_t, Prism::Tuic::UuidLen> Uuid_{};
        /** @brief 测试账户目录。 */
        std::shared_ptr<Prism::Testing::ProvAcct> Directory_;
        /** @brief 被观察的测试账户记录。 */
        std::shared_ptr<const Prism::Account::AcctBind> Record_;
        /** @brief 记录认证成功时租约状态的认证器。 */
        std::shared_ptr<RecordingAuthenticator> Authenticator_;
        /** @brief 当前 admission 配置与测试服务。 */
        AdmissionFixtureOptions Binding_;
        /** @brief 关闭完成观察回调次数。 */
        std::size_t CompletionCalls_{0};
        /** @brief 初始化时是否找到账户记录。 */
        bool Installed_{false};
    };

    inline TuicTestHarness::TuicTestHarness() : Io(), Impl_(std::make_unique<Impl>(Io))
    {
    }

    inline TuicTestHarness::~TuicTestHarness() = default;

    inline auto TuicTestHarness::Configure()
        -> AdmissionEvents
    {
        return Impl_->Configure();
    }

    /**
     * @brief 保留并输出真实执行域异常首因，供失败关闭链定位。
     * @param Context 要查询 fatal 状态的事件循环。
     */
    inline auto VerifyFatalState(Net::io_context &Context)
        -> void
    {
        const auto Fatal = Prism::Executor::FatalState::For(Context.get_executor());
        const auto Error = Fatal->Error();
        if (!Error) return;
        try { std::rethrow_exception(Error); }
        catch (const boost::system::system_error &Exception)
        {
            ADD_FAILURE() << "FatalNativeCategory=" << Exception.code().category().name()
                << " FatalNativeValue=" << Exception.code().value()
                << " FatalWhat=" << Exception.what();
        }
        catch (const std::exception &Exception)
        { ADD_FAILURE() << "FatalWhat=" << Exception.what(); }
        catch (...) { ADD_FAILURE() << "FatalUnknownException"; }
    }

    inline auto TuicTestHarness::CloseAndDrain(AdmissionEvents &Options)
        -> void
    {
        if (Options.OnClosed)
        {
            Options.OnClosed();
        }
        Io.restart();
        bool Drained = !Options.Owner;
        std::exception_ptr DrainException;
        Prism::Fault::Failure DrainFailure;
        if (Options.Owner)
        {
            auto Owner = Options.Owner;
            Net::co_spawn(Io, Owner->Drain(),
                [Owner, &Drained, &DrainException, &DrainFailure](std::exception_ptr Error,
                    std::expected<void, Prism::Fault::Failure> Result)
                {
                    DrainException = std::move(Error);
                    Drained = !DrainException && static_cast<bool>(Result);
                    if (!Result) DrainFailure = Result.error();
                });
        }
        Io.run();
        EXPECT_FALSE(DrainException);
        VerifyFatalState(Io);
        EXPECT_TRUE(Drained);
        if (!Drained)
            ADD_FAILURE() << "Code=" << static_cast<int>(DrainFailure.Code)
                << " NativeCategory=" << DrainFailure.Native.category().name()
                << " NativeValue=" << DrainFailure.Native.value();
        Options = AdmissionEvents{};
        Impl_->Binding().Services = {};
        Impl_->Binding().Admission.CloseOwner = {};
        Io.restart();
        Io.run();
    }

    inline auto TuicTestHarness::ValidAuthWire() const
        -> std::vector<std::byte>
    {
        return Impl_->ValidAuthWire();
    }

    inline auto TuicTestHarness::InvalidAuthWire() const
        -> std::vector<std::byte>
    {
        return Impl_->InvalidAuthWire();
    }

    inline auto TuicTestHarness::AccountActiveConnections() const noexcept
        -> std::uint32_t
    {
        return Impl_->AccountActiveConnections();
    }

    inline auto TuicTestHarness::AccountActiveStreams() const noexcept
        -> std::uint32_t
    {
        return Impl_->AccountActiveStreams();
    }

    inline auto TuicTestHarness::CompletionCalls() const noexcept
        -> std::size_t
    {
        return Impl_->CompletionCalls();
    }

    inline auto TuicTestHarness::Installed() const noexcept
        -> bool
    {
        return Impl_->Installed();
    }

    inline auto TuicTestHarness::Binding()
        -> AdmissionFixtureOptions &
    {
        return Impl_->Binding();
    }

    inline auto TuicTestHarness::Authenticator() const
        -> const std::shared_ptr<RecordingAuthenticator> &
    {
        return Impl_->Authenticator();
    }
} // namespace Prism::Testing::TuicFactory
