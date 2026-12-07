/** @file QuicSession.hpp @brief Hysteria2 的实际 Native/HTTP3/auth/admission owner，无 server 强环。 */
#pragma once
#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>
#include <Prism/Protocols/Http/V3/NativeServer.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Binding.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Detail/Admission.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Session/Admission.hpp>
#include <Prism/Protocols/Transport/Quic/Lifecycle.hpp>
#include <Prism/Telemetry/Diagnostic/Logger.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel_error.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <chrono>
#include <exception>
#include <expected>
#include <functional>
#include <memory>
#include <new>
#include <optional>
#include <string>
#include <system_error>
#include <utility>

namespace Prism::Hysteria2
{
    namespace Detail
    {
        struct NativeSessionTestAccess;

        /** @brief 只在测试中固定 protocol executor 的状态交接位置。 */
        struct NativeSessionTestHooks final
        {
            /** @brief 准入对象创建后调用的测试钩子。 */
            std::function<void()> AfterAdmission;
            /** @brief 协议执行域进入关闭流程时调用的测试钩子。 */
            std::function<void()> CloseEntered;
            /** @brief 协议执行域进入排空流程时调用的测试钩子。 */
            std::function<void()> DrainEntered;
        };

        /** @brief 将一次协议 owner 的最终化计入连接退休屏障。 */
        class ProtocolRetirementGuard final
        {
        public:
            /**
             * @brief 接管已进入的协议退休屏障预约。
             * @param Value 按值持有的退休屏障。
             */
            explicit ProtocolRetirementGuard(std::shared_ptr<Prism::Lifecycle::DrainFence> Value)
                : Barrier_(std::move(Value))
            {
            }

            /** @brief 归还持有的退休屏障预约。 */
            ~ProtocolRetirementGuard()
            {
                if (Barrier_)
                    Barrier_->Leave();
            }

        private:
            /** @brief 预约所属的退休屏障。 */
            std::shared_ptr<Prism::Lifecycle::DrainFence> Barrier_;
        };

        /** @brief 在 admission 的最后一个强引用删除后归还协议退休预约。 */
        struct AdmissionServiceFinalization final
        {
            /** @brief 可选的包会话结果报告回调。 */
            std::function<void(DatagramSessionReport)> Report;
            /** @brief 随回调所有者存活的协议退休预约。 */
            std::shared_ptr<ProtocolRetirementGuard> Retirement;

            /**
             * @brief 将包会话结果交给已配置的报告回调。
             * @param Value 按值接收的会话结果。
             */
            auto operator()(DatagramSessionReport Value) const
                -> void
            {
                if (Report)
                    Report(std::move(Value));
            }
        };

        /**
         * @brief 检查失败是否为预期的连接关闭结果。
         * @param Failure 待判断的失败值。
         * @return 受认可的取消或 broken pipe 返回 true，否则返回 false。
         */
        [[nodiscard]] inline auto IsExpectedConnectionClose(const Prism::Fault::Failure Failure) noexcept
            -> bool
        {
            const auto IsCancellation = Failure.Code == Prism::Fault::Code::Canceled &&
                (!Failure.Native ||
                    Failure.Native ==
                        static_cast<std::error_code>(
                            boost::system::error_code{boost::asio::experimental::error::channel_cancelled}));
            const auto IsBrokenPipe = Failure.Code == Prism::Fault::Code::IoError &&
                (Failure.Native == std::make_error_code(std::errc::broken_pipe) ||
                    Failure.Native ==
                        static_cast<std::error_code>(Prism::make_error_code(Prism::Error::BrokenPipe)));
            return IsCancellation || IsBrokenPipe;
        }
    } // namespace Detail

    /** @brief 管理原生 QUIC 连接上的 Hysteria2 会话。 */
    class QuicSession final : public Prism::Protocols::QuicLife
    {
    public:
        /**
         * @brief 保存协议配置并创建协议退休屏障。
         * @param PreparedValue 按值持有的预备配置；使用前须非空。
         * @param Input 按值移交的 QUIC 生命周期输入。
         */
        QuicSession(std::shared_ptr<const Prepared> PreparedValue, Prism::Protocols::QuicPrep Input)
            : QuicLife(std::move(Input)), Prepared_(std::move(PreparedValue)),
              Retirement_(std::make_shared<Prism::Lifecycle::DrainFence>(
                  Prism::Executor::ExecutorReaper::Create(ProtocolExecutor())))
        {
        }

        /** @brief 在 listener executor 构造真实 Native factory 回调，所有 owner 反向联系为 weak。 */
        auto Build()
            -> void
        {
            auto Value = Options();
            const auto& Config = Prepared_->Input.Config;
            Value.ExpectedAlpn = Config.Alpn;
            Value.ExpectedServerName = Config.ServerName;
            Value.MaxStreams = Config.MaxStreams;
            Value.MaxDatagrams = Config.MaxDatagrams;
            Value.HandshakeTimeout = std::chrono::milliseconds{Config.HandshakeTimeoutMs};
            Value.IdleTimeout = std::chrono::milliseconds{Config.IdleTimeoutMs};
            const auto Weak =
                std::weak_ptr<QuicSession>(std::static_pointer_cast<QuicSession>(shared_from_this()));
            Value.OnEstablished = [Weak](std::string) -> std::expected<void, Prism::Fault::Failure>
            {
                if (auto Owner = Weak.lock())
                    return Owner->StartHttp3();
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            };
            Value.OnDatagram = [Weak](Prism::Quic::SharedDatagramProvider Provider)
                -> std::expected<void, Prism::Fault::Failure>
            {
                if (auto Owner = Weak.lock(); Owner && Owner->Admission_)
                    return Owner->Admission_->OnDatagram(std::move(Provider));
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            };
            Install(std::move(Value));
        }

    private:
        /**
         * @brief 构造 HTTP/3 服务端会话选项及其回调。
         * @return 包含执行器、工厂和弱引用回调的选项。
         */
        auto MakeHttp3Options()
            -> Prism::Http3::NativeServerSessionOptions
        {
            Prism::Http3::NativeServerSessionOptions Options;
            Options.Executor = ProtocolExecutor();
            Options.Factory = Prepared_->Services.Http3;
            Options.MaxConcurrentStreams = Prepared_->Input.Config.MaxStreams;
            Options.Observer = [](Prism::Http3::NativeServerSessionEvent Event)
            {
                if (Event.Stage != Prism::Http3::NativeServerSessionStage::NewStream)
                    return;
                if (Event.Status != Prism::Fault::Code::ResourceUnavailable)
                    return;
                (void)Prism::Diagnose::Debug("Hysteria2Http3StreamQuotaRejected Stream={}", Event.StreamId);
            };
            const auto Weak = std::weak_ptr<Prism::Quic::Server>(NativeServer());
            Options.OpenUnidirectional = [Weak]()
                -> Net::awaitable<std::expected<Prism::Quic::SharedStreamProvider, Prism::Fault::Failure>>
            {
                auto Server = Weak.lock();
                if (!Server)
                {
                    co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
                }
                co_return co_await Server->OpenUnidirectionalStream();
            };
            Options.AcceptUnidirectional = [Weak]()
                -> Net::awaitable<std::expected<Prism::Quic::SharedStreamProvider, Prism::Fault::Failure>>
            {
                auto Server = Weak.lock();
                if (!Server)
                {
                    co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
                }
                co_return co_await Server->AcceptUnidirectionalStream();
            };
            Options.AcceptBidirectional = [Weak]()
                -> Net::awaitable<std::expected<Prism::Quic::SharedStreamProvider, Prism::Fault::Failure>>
            {
                auto Server = Weak.lock();
                if (!Server)
                {
                    co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
                }
                co_return co_await Server->AcceptBidirectionalStream();
            };
            Options.OnEvent =
                [WeakAdmission = std::weak_ptr<ConnAdmit>(Admission_)](
                    Prism::Http3::ServerEvent Event) -> Net::awaitable<Prism::Http3::SessionAction>
            {
                auto Admission = WeakAdmission.lock();
                if (!Admission)
                {
                    co_return Prism::Http3::SessionAction{};
                }
                co_return co_await Admission->HandleEvent(std::move(Event));
            };
            return Options;
        }

        /**
         * @brief 创建准入和 HTTP/3 会话并启动协议任务。
         * @return 会话已存在或启动成功时成功；关闭、准备或退休预约失败时返回错误。
         */
        auto StartHttp3()
            -> std::expected<void, Prism::Fault::Failure>
        {
            if (Http3_)
                return {};
            if (ProtocolCloseIssued_)
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            if (!Prepared_)
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            Auth_ = std::make_shared<Http3Auth>(Http3AuthSessionOptions{ProtocolExecutor(),
                Prepared_->Services.Authentication.Authenticator});
            auto AdmissionOptionsValue = AdmissionOptions{ProtocolExecutor(), Auth_,
                Prepared_->Input.Config.MaxStreams, 1, {}, Metadata()};
            const auto WeakOwner =
                std::weak_ptr<QuicSession>(std::static_pointer_cast<QuicSession>(shared_from_this()));
            AdmissionOptionsValue.CloseOwner = [WeakOwner]() -> std::expected<void, Prism::Fault::Failure>
            {
                if (auto Owner = WeakOwner.lock())
                    return Owner->RequestClose();
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            };
            if (Prepared_->Input.Generation)
                AdmissionOptionsValue.Metadata.TaskIdentity.Generation = Prepared_->Input.Generation->Id();
            auto Services = BindServices(Prepared_->Services.Network);
            auto AdmissionRetirement = ReserveProtocolRetirement();
            if (!AdmissionRetirement)
            {
                AdmissionFailure_ = AdmissionRetirement.error();
                RecordProtocolFailure(*AdmissionFailure_);
                (void)RequestClose();
                return std::unexpected(*AdmissionFailure_);
            }
            auto ReportDatagram = std::move(Services.ReportDatagram);
            try
            {
                Services.ReportDatagram = Detail::AdmissionServiceFinalization{std::move(ReportDatagram),
                    std::move(*AdmissionRetirement)};
            }
            catch (const std::bad_alloc&)
            {
                AdmissionFailure_ = Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable};
                RecordProtocolFailure(*AdmissionFailure_);
                (void)RequestClose();
                return std::unexpected(*AdmissionFailure_);
            }
            auto AdmissionResult = ConnAdmit::Create(std::move(AdmissionOptionsValue), std::move(Services));
            if (!AdmissionResult)
            {
                AdmissionFailure_ = AdmissionResult.error();
                RecordProtocolFailure(*AdmissionFailure_);
                (void)RequestClose();
                return std::unexpected(*AdmissionFailure_);
            }
            Admission_ = std::move(*AdmissionResult);
            if (TestHooks_ && TestHooks_->AfterAdmission)
                TestHooks_->AfterAdmission();
            Http3_ = std::make_shared<Prism::Http3::NativeSrv>(MakeHttp3Options());
            auto Session = Http3_;
            auto Http3Retirement = ReserveProtocolRetirement();
            if (!Http3Retirement)
            {
                Http3Failure_ = Http3Retirement.error();
                RecordProtocolFailure(*Http3Failure_);
                (void)RequestClose();
                return std::unexpected(*Http3Failure_);
            }
            Net::co_spawn(ProtocolExecutor(), Session->Run(),
                [Session, WeakOwner, Retirement = std::move(*Http3Retirement)](std::exception_ptr Error,
                    std::expected<void, Prism::Fault::Failure> Result) mutable noexcept
                {
                    (void)Session;
                    (void)Retirement;
                    if (auto Owner = WeakOwner.lock())
                        Owner->OnHttp3Complete(std::move(Error), std::move(Result));
                });
            return {};
        }

        /**
         * @brief 在协议执行域处理 HTTP/3 完成结果并请求关闭。
         * @param Error HTTP/3 协程异常，可为空。
         * @param Result 协程交付的结果。
         */
        auto OnHttp3Complete(std::exception_ptr Error,
            std::expected<void, Prism::Fault::Failure> Result) noexcept
            -> void
        {
            if (Error)
            {
                Http3Failure_ = Prism::Contract::InboundAdmission::ExceptionFailure(Error);
                const auto Context = Prism::Executor::IoContextOwner::Find(ProtocolExecutor());
                if (Context && Context->Fatal)
                    Context->Fatal->Publish(std::move(Error));
            }
            else if (!Result && BindingClosed() && !Detail::IsExpectedConnectionClose(Result.error()))
                Http3Failure_ = Result.error();
            if (Admission_)
                Admission_->Close();
            const auto Closed = RequestClose();
            if (!Closed)
                RecordProtocolFailure(Closed.error());
        }

        /** @brief control 只提交关闭动作；协议状态始终由 ProtocolExecutor 独占访问。 */
        auto CloseProtocol()
            -> void override
        {
            auto Self = std::static_pointer_cast<QuicSession>(shared_from_this());
            try
            {
                Net::post(ProtocolExecutor(),
                    [Self = std::move(Self)]() mutable noexcept { Self->CloseProtocolOnExecutor(); });
            }
            catch (...)
            {
                RecordProtocolFailure(
                    Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
            }
        }

        /** @brief 幂等关闭全部 protocol-owned 子 owner。 */
        auto CloseProtocolOnExecutor() noexcept
            -> void
        {
            if (ProtocolCloseIssued_)
                return;
            ProtocolCloseIssued_ = true;
            try
            {
                if (TestHooks_ && TestHooks_->CloseEntered)
                    TestHooks_->CloseEntered();
                if (Http3_)
                {
                    const auto Closed = Http3_->Close();
                    if (!Closed)
                        RecordProtocolFailure(Closed.error());
                }
                if (Admission_)
                    Admission_->Close();
            }
            catch (...)
            {
                RecordProtocolFailure(
                    Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
            }
        }

        /**
         * @brief 在协议执行域尝试关闭并排空协议资源。
         * @return 等待排空尝试结束；成功无值，失败或异常时返回错误。
         */
        auto DrainProtocol()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            auto Self = std::static_pointer_cast<QuicSession>(shared_from_this());
            try
            {
                co_return co_await Net::co_spawn(ProtocolExecutor(), Self->DrainProtocolOnExecutor(),
                    Net::use_awaitable);
            }
            catch (...)
            {
                co_return std::unexpected(
                    Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
            }
        }

        /**
         * @brief 在协议执行域关闭并排空 HTTP/3、准入和退休屏障。
         * @return 等待排空尝试结束；成功无值，失败或资源尚未退休时返回错误。
         */
        auto DrainProtocolOnExecutor()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            if (TestHooks_ && TestHooks_->DrainEntered)
                TestHooks_->DrainEntered();
            CloseProtocolOnExecutor();
            auto FirstFailure = std::expected<void, Prism::Fault::Failure>{};
            if (AdmissionFailure_)
            {
                FirstFailure = std::unexpected(*AdmissionFailure_);
            }
            if (Http3Failure_ && FirstFailure)
            {
                FirstFailure = std::unexpected(*Http3Failure_);
            }
            if (Http3_)
            {
                const auto Http3Drain = co_await Http3_->Drain();
                if (!Http3Drain && !Detail::IsExpectedConnectionClose(Http3Drain.error()) && FirstFailure)
                {
                    FirstFailure = std::unexpected(Http3Drain.error());
                }
                if (!Http3_->IsRetired() && FirstFailure)
                {
                    FirstFailure = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                }
            }
            if (Admission_)
            {
                const auto AdmissionDrain = co_await Admission_->Drain();
                if (!AdmissionDrain && FirstFailure)
                {
                    FirstFailure = std::unexpected(AdmissionDrain.error());
                }
            }
            Http3_.reset();
            Admission_.reset();
            const auto Retired = co_await Retirement_->Drain();
            if (Http3Failure_ && FirstFailure)
            {
                FirstFailure = std::unexpected(*Http3Failure_);
            }
            if (!Retired && FirstFailure)
            {
                FirstFailure = std::unexpected(Retired.error());
            }
            if (!FirstFailure)
            {
                co_return std::unexpected(FirstFailure.error());
            }
            Auth_.reset();
            Prepared_.reset();
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /**
         * @brief 为协议子资源取得退休屏障预约。
         * @return 成功返回共享预约；屏障已封止或分配失败时返回错误。
         */
        [[nodiscard]] auto ReserveProtocolRetirement()
            -> std::expected<std::shared_ptr<Detail::ProtocolRetirementGuard>, Prism::Fault::Failure>
        {
            if (!Retirement_->Enter())
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            try
            {
                return std::make_shared<Detail::ProtocolRetirementGuard>(Retirement_);
            }
            catch (const std::bad_alloc&)
            {
                Retirement_->Leave();
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
            }
        }

        /** @brief 尚未释放的预备协议配置与服务。 */
        std::shared_ptr<const Prepared> Prepared_;
        /** @brief HTTP/3 认证会话。 */
        std::shared_ptr<Http3Auth> Auth_;
        /** @brief 连接准入和包管理对象。 */
        std::shared_ptr<ConnAdmit> Admission_;
        /** @brief 原生 HTTP/3 服务端会话。 */
        std::shared_ptr<Prism::Http3::NativeSrv> Http3_;
        /** @brief 准入对象创建或退休预约的失败。 */
        std::optional<Prism::Fault::Failure> AdmissionFailure_{};
        /** @brief HTTP/3 任务或退休预约的失败。 */
        std::optional<Prism::Fault::Failure> Http3Failure_{};
        /** @brief 跟踪协议子资源最终化的退休屏障。 */
        std::shared_ptr<Prism::Lifecycle::DrainFence> Retirement_;
        /** @brief 可选的协议执行域测试钩子。 */
        std::shared_ptr<const Detail::NativeSessionTestHooks> TestHooks_;
        /** @brief 协议执行域是否已发出关闭。 */
        bool ProtocolCloseIssued_{false};

        friend struct Detail::NativeSessionTestAccess;
    };
} // namespace Prism::Hysteria2
