/** @file Session.hpp @brief Hysteria2 的实际 Native/HTTP3/auth/admission owner，无 server 强环。 */
#pragma once
#include <Prism/Contract/Ingress/InboundAdmission.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Executor/ExecutorReclaimer.hpp>
#include <Prism/Foundation/Utility/Diagnose/Facade.hpp>
#include <Prism/Lifecycle/DrainBarrier.hpp>
#include <Prism/Protocols/Http3/NativeServer.hpp>
#include <Prism/Protocols/Hysteria2/Admission.hpp>
#include <Prism/Protocols/Hysteria2/Binding.hpp>
#include <Prism/Protocols/Hysteria2/Detail/Binding.hpp>
#include <Prism/Protocols/Quic/QuicConnectionLifecycle.hpp>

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
            std::function<void()> AfterAdmission;
            std::function<void()> CloseEntered;
            std::function<void()> DrainEntered;
        };

        /** @brief 将一次协议 owner 的最终化计入连接退休屏障。 */
        class ProtocolRetirementGuard final
        {
        public:
            explicit ProtocolRetirementGuard(std::shared_ptr<Prism::Lifecycle::DrainBarrier> Value)
                : Barrier_(std::move(Value))
            {
            }

            ~ProtocolRetirementGuard()
            {
                if (Barrier_)
                    Barrier_->Leave();
            }

        private:
            std::shared_ptr<Prism::Lifecycle::DrainBarrier> Barrier_;
        };

        /** @brief 在 admission 的最后一个强引用删除后归还协议退休预约。 */
        struct AdmissionServiceFinalization final
        {
            std::function<void(DatagramSessionReport)> Report;
            std::shared_ptr<ProtocolRetirementGuard> Retirement;

            auto operator()(DatagramSessionReport Value) const -> void
            {
                if (Report)
                    Report(std::move(Value));
            }
        };

        /** @brief 关闭后的取消或 peer broken pipe 属于连接终止，不升级为 listener 级首因。 */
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

    class NativeSession final : public Prism::Protocols::QuicConnectionLifecycle
    {
    public:
        NativeSession(std::shared_ptr<const Prepared> PreparedValue,
            Prism::Protocols::QuicConnectionPreparation Input)
            : QuicConnectionLifecycle(std::move(Input)), Prepared_(std::move(PreparedValue)),
              Retirement_(std::make_shared<Prism::Lifecycle::DrainBarrier>(
                  Prism::Executor::ExecutorReclaimer::Create(ProtocolExecutor())))
        {
        }
        /** @brief 在 listener executor 构造真实 Native factory 回调，所有 owner 反向联系为 weak。 */
        auto Build() -> void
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
                std::weak_ptr<NativeSession>(std::static_pointer_cast<NativeSession>(shared_from_this()));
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
        /** @brief 构造一次 HTTP/3 server session；所有 native 回调只强持有必要 owner。 */
        auto MakeHttp3Options() -> Prism::Http3::NativeServerSessionOptions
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
                [WeakAdmission = std::weak_ptr<ConnectionAdmission>(Admission_)](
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

        auto StartHttp3() -> std::expected<void, Prism::Fault::Failure>
        {
            if (Http3_)
                return {};
            if (ProtocolCloseIssued_)
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            if (!Prepared_)
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            Auth_ = std::make_shared<Http3AuthSession>(Http3AuthSessionOptions{ProtocolExecutor(),
                Prepared_->Services.Authentication.Authenticator});
            auto AdmissionOptionsValue = AdmissionOptions{ProtocolExecutor(), Auth_,
                Prepared_->Input.Config.MaxStreams, 1, {}, Metadata()};
            const auto WeakOwner =
                std::weak_ptr<NativeSession>(std::static_pointer_cast<NativeSession>(shared_from_this()));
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
            auto AdmissionResult =
                ConnectionAdmission::Create(std::move(AdmissionOptionsValue), std::move(Services));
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
            Http3_ = std::make_shared<Prism::Http3::NativeServerSession>(MakeHttp3Options());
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
        /** @brief HTTP/3 completion 与协议状态保持在同一 protocol executor。 */
        auto OnHttp3Complete(std::exception_ptr Error,
            std::expected<void, Prism::Fault::Failure> Result) noexcept -> void
        {
            if (Error)
            {
                Http3Failure_ = Prism::Contract::InboundAdmission::ExceptionFailure(Error);
                const auto Context = Prism::Executor::ContextOwner::Find(ProtocolExecutor());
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
        auto CloseProtocol() -> void override
        {
            auto Self = std::static_pointer_cast<NativeSession>(shared_from_this());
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
        auto CloseProtocolOnExecutor() noexcept -> void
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

        /** @brief control 等待 protocol executor 完成真实 close/drain。 */
        auto DrainProtocol() -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            auto Self = std::static_pointer_cast<NativeSession>(shared_from_this());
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

        /** @brief protocol executor 独占 Http3/Admission/Retirement 的最终排空。 */
        auto DrainProtocolOnExecutor() -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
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
        std::shared_ptr<const Prepared> Prepared_;
        std::shared_ptr<Http3AuthSession> Auth_;
        std::shared_ptr<ConnectionAdmission> Admission_;
        std::shared_ptr<Prism::Http3::NativeServerSession> Http3_;
        std::optional<Prism::Fault::Failure> AdmissionFailure_{};
        std::optional<Prism::Fault::Failure> Http3Failure_{};
        std::shared_ptr<Prism::Lifecycle::DrainBarrier> Retirement_;
        std::shared_ptr<const Detail::NativeSessionTestHooks> TestHooks_;
        bool ProtocolCloseIssued_{false};

        friend struct Detail::NativeSessionTestAccess;
    };
} // namespace Prism::Hysteria2
