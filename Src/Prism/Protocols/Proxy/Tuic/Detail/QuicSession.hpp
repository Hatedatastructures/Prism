/**
 * @file QuicSession.hpp
 * @brief TUIC 的 Native/exporter/auth/stream/datagram owner 与统一关闭门。
 */
#pragma once
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>
#include <Prism/Protocols/Proxy/Tuic/Admission.hpp>
#include <Prism/Protocols/Proxy/Tuic/Binding.hpp>
#include <Prism/Protocols/Proxy/Tuic/Detail/Types.hpp>
#include <Prism/Protocols/Quic/Lifecycle.hpp>

#include <chrono>
#include <expected>
#include <memory>
#include <string>
#include <utility>

namespace Prism::Tuic
{
    /** @brief 管理单条 TUIC 原生连接及其准入退休。 */
    class QuicSession final : public Prism::Protocols::QuicLife
    {
    public:
        /**
         * @brief 创建连接生命周期并预约协议退休。
         * @param PreparedValue 共享持有的协议准备结果。
         * @param Input 移交给 QUIC 生命周期的准备信息。
         */
        QuicSession(std::shared_ptr<const Prepared> PreparedValue, Prism::Protocols::QuicPrep Input)
            : QuicLife(std::move(Input)), Prepared_(std::move(PreparedValue)),
              Retirement_(std::make_shared<Prism::Lifecycle::DrainFence>(
                  Prism::Executor::ExecutorReaper::Create(ProtocolExecutor())))
        {
            (void)Retirement_->Enter();
        }

        /**
         * @brief 装配单连接准入、TLS exporter 与流和包回调。
         * @return 成功无值；准入创建失败时归还本连接退休预约并返回提供者失败，不关闭所属协议绑定。
         */
        [[nodiscard]] auto Build()
            -> std::expected<void, Prism::Contract::ProviderFailure>
        {
            using Exporter = Prism::Quic::ServerOptions::KeyingMaterialExporter;
            using HandlerResult = std::expected<void, Prism::Fault::Failure>;
            auto Value = Options();
            const auto& Config = Prepared_->Input.Config;
            Value.ExpectedAlpn = Config.Alpn;
            Value.ExpectedServerName = Config.ServerName;
            Value.MaxStreams = Config.MaxStreams;
            Value.MaxDatagrams = Config.MaxDatagrams;
            Value.HandshakeTimeout = std::chrono::milliseconds{Config.HandshakeTimeoutMs};
            Value.IdleTimeout = std::chrono::milliseconds{Config.IdleTimeoutMs};
            const auto WeakOwner =
                std::weak_ptr<QuicSession>(std::static_pointer_cast<QuicSession>(shared_from_this()));
            const auto& Credential = Prepared_->Credential.Material().Credential.View();
            AdmissionOptions Admission;
            Admission.Executor = ProtocolExecutor();
            Admission.Uuid = Prepared_->Uuid;
            Admission.ExporterContext =
                std::string(reinterpret_cast<const char*>(Credential.Bytes().data()), Credential.Size());
            Admission.Credential = std::make_shared<const Prism::Account::Credential>(
                Prism::Account::Credential::Token(Admission.ExporterContext));
            Admission.AuthenticatorOwner = Prepared_->Services.Authentication.Authenticator;
            Admission.MaxPendingBidiStreams = Config.MaxStreams;
            Admission.Metadata = Metadata();
            Admission.OnAuthentication = TakeAuthenticationObserver();
            if (Prepared_->Input.Generation)
                Admission.Metadata.TaskIdentity.Generation = Prepared_->Input.Generation->Id();
            Admission.CloseOwner = [WeakOwner]() -> std::expected<void, Prism::Fault::Failure>
            {
                if (auto Owner = WeakOwner.lock())
                    return Owner->RequestClose();
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            };
            Admission.OnFinalized = [Weak = std::weak_ptr<Prism::Lifecycle::DrainFence>(Retirement_)]
            {
                if (auto Barrier = Weak.lock())
                    Barrier->Leave();
            };
            auto AdmissionResult = ConnAdmit::Create(std::move(Admission),
                BindServices(Prepared_->Services.Network, SourceIp()));
            if (!AdmissionResult)
            {
                const auto Instance = Prepared_->Input.Instance;
                AdmissionFailure_ = AdmissionResult.error();
                Retirement_->Leave();
                Prepared_.reset();
                return std::unexpected(Prism::Contract::ProviderFailure{
                    Prism::Contract::ProviderError::DispatchUnavailable, Instance, "Quic.Accept"});
            }
            Admission_ = std::move(*AdmissionResult);
            const auto Weak = std::weak_ptr<ConnAdmit>(Admission_);
            const auto AdmissionFailure = AdmissionFailure_;
            Value.OnClosed = [WeakOwner, Weak] { CompleteNativeClosed(Weak, WeakOwner); };
            Value.OnExporter = [Weak, AdmissionFailure](Exporter KeyingMaterial) -> HandlerResult
            {
                if (auto Owner = Weak.lock())
                    return Owner->OnExporter(std::move(KeyingMaterial));
                if (AdmissionFailure)
                    return std::unexpected(*AdmissionFailure);
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            };
            Value.OnUnidirectional =
                [Weak, AdmissionFailure](
                    Prism::Quic::SharedStreamProvider Provider) -> std::expected<void, Prism::Fault::Failure>
            {
                if (auto Owner = Weak.lock())
                    return Owner->OnUnidirectional(std::move(Provider));
                if (AdmissionFailure)
                    return std::unexpected(*AdmissionFailure);
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            };
            Value.OnStream =
                [Weak, AdmissionFailure](
                    Prism::Quic::SharedStreamProvider Provider) -> std::expected<void, Prism::Fault::Failure>
            {
                if (auto Owner = Weak.lock())
                    return Owner->OnBidirectional(std::move(Provider));
                if (AdmissionFailure)
                    return std::unexpected(*AdmissionFailure);
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            };
            Value.OnDatagram = [Weak, AdmissionFailure](Prism::Quic::SharedDatagramProvider Provider)
                -> std::expected<void, Prism::Fault::Failure>
            {
                if (auto Owner = Weak.lock())
                    return Owner->OnDatagram(std::move(Provider));
                if (AdmissionFailure)
                    return std::unexpected(*AdmissionFailure);
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            };
            Install(std::move(Value));
            return {};
        }

    private:
        /**
         * @brief 通知准入连接关闭，并请求关闭仍存活的会话。
         * @param Admission 用于交付关闭通知的准入弱引用。
         * @param Session 用于请求关闭并记录失败的会话弱引用。
         */
        static auto CompleteNativeClosed(std::weak_ptr<ConnAdmit> Admission,
            std::weak_ptr<QuicSession> Session)
            -> void
        {
            if (auto Owner = Admission.lock())
                Owner->OnClosed();
            if (auto Owner = Session.lock())
            {
                const auto Closed = Owner->RequestClose();
                if (!Closed)
                    Owner->RecordProtocolFailure(Closed.error());
            }
        }

        /** @brief 请求关闭已有准入 owner，不等待排空。 */
        auto CloseProtocol()
            -> void override
        {
            if (Admission_)
                Admission_->Close();
        }

        /**
         * @brief 等待准入 owner 和最终退休回执排空。
         * @return 排空成功后释放准入和准备资源；创建或排空失败时返回对应错误。
         */
        auto DrainProtocol()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            if (AdmissionFailure_)
                co_return std::unexpected(*AdmissionFailure_);
            if (Admission_)
            {
                const auto AdmissionDrain = co_await Admission_->Drain();
                if (!AdmissionDrain)
                    co_return std::unexpected(AdmissionDrain.error());
                Admission_.reset();
            }
            const auto Retired = co_await Retirement_->Drain();
            if (!Retired)
                co_return std::unexpected(Retired.error());
            Prepared_.reset();
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /** @brief 排空前共享持有的协议准备结果。 */
        std::shared_ptr<const Prepared> Prepared_;
        /** @brief 该连接拥有的准入 owner。 */
        std::shared_ptr<ConnAdmit> Admission_;
        /** @brief 准入创建失败时保存的错误。 */
        std::optional<Prism::Fault::Failure> AdmissionFailure_{};
        /** @brief 等待准入最终回执的退休屏障。 */
        std::shared_ptr<Prism::Lifecycle::DrainFence> Retirement_;
    };
} // namespace Prism::Tuic
