/**
 * @file Admission.cpp
 * @brief AnyTLS admission 与 session 发布实现。
 */
#include <Prism/Account/Auth/Retry.hpp>
#include <Prism/Contracts/Ingress/Retirement.hpp>
#include <Prism/Contracts/Transport/MuxRootTicket.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Admission.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Retire/Api.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Retire/Callback.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Retire/Runner.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Session/Session.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Session/State.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Write/Transfer.hpp>

#include <boost/asio/this_coro.hpp>

#include <exception>
#include <memory>
#include <string>
#include <utility>

namespace Prism::Anytls::Detail
{
    namespace
    {
        /**
         * @brief 创建 mux session，并按原次序移交预预约的 plane。
         * @param[in,out] Request 提供载体和租约的创建请求；成功时移交所有权。
         * @param Services 调用期间借用的流服务，创建会话时复制。
         * @param[in,out] Plane 成功时接收请求中的数据面，再移入返回结果。
         * @return 成功返回已移交的数据面，创建失败时返回错误。
         */
        [[nodiscard]] auto CreateAndPublishSession(Prism::Contract::MuxRootTicket& Request,
            const Prism::Contract::StreamServices& Services, Prism::Contract::ProtocolDataPlane& Plane)
            -> Prism::Contract::AcceptOutcome
        {
            auto Created = Session::Create(Request, Services);
            if (!Created)
            {
                return std::unexpected(Created.error());
            }
            auto AcceptedPlane = Request.TakePlane();
            Request.Transfer();
            Plane = std::move(AcceptedPlane);
            return Prism::Contract::AcceptOutcome{std::move(Plane)};
        }
    } // namespace

    /**
     * @brief 未能预约退休 owner 时尝试清理入站载体。
     * @param Inbound 借用的载体句柄，须保持有效至协程结束。
     * @param Primary 原始结果；已有失败优先保留。
     * @return 等待本轮取消、关闭和排空尝试；保留原失败，否则返回清理失败或原结果。
     * @note 清理期间禁用协程取消；失败不保证载体已退休。
     */
    auto RetireUnreservedWithFailure(const Prism::SharedIoTransport& Inbound, Prism::Fault::Failure Primary)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        bool CancelAttempted = false;
        bool CloseAttempted = false;
        const auto Cleanup =
            co_await Prism::Contract::RetireAdmissionTransport(Inbound, CancelAttempted, CloseAttempted);
        if (!Primary.Failed() && Cleanup.Error.Failed())
        {
            Primary = Cleanup.Error;
        }
        co_return Primary;
    }

    /**
     * @brief 保留退休 owner 并尝试关闭、排空其传输链。
     * @param Retirement 借用的非空退休 owner 句柄，须保持有效至协程结束。
     * @param Primary 原始结果；已有失败优先保留。
     * @return 等待本轮退休尝试；原结果成功时返回退休失败或成功值。
     * @note 发生异常时请求后续退休；失败不保证资源已退休。
     */
    auto RetireWithFailure(const std::shared_ptr<TransferRetire>& Retirement, Prism::Fault::Failure Primary)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        Retirement->RetainForRetry();
        try
        {
            const auto Retired = co_await Retirement->RetireAndDrain();
            if (!Retired && !Primary.Failed())
            {
                Primary = Retired.error();
            }
        }
        catch (...)
        {
            Retirement->RequestRetirement();
            const auto Cleanup = FailureFromException(std::current_exception());
            if (!Primary.Failed())
            {
                Primary = Cleanup;
            }
        }
        co_return Primary;
    }

} // namespace Prism::Anytls::Detail

namespace Prism::Anytls
{

    Ingress::Ingress(IngressOptions Options) : Options_(std::move(Options))
    {
    }

    auto Ingress::Accept(Prism::Contract::StreamAcceptInput Input)
        -> Net::awaitable<Prism::Contract::AcceptOutcome>
    {
        auto Inbound = std::move(Input.Inbound);
        [[maybe_unused]] auto Metadata = std::move(Input.Metadata);
        auto Bytes = std::move(Input.Bytes);
        auto GenerationUseState = std::move(Input.GenerationUseState);
        if (!Inbound || !Bytes)
        {
            if (Inbound)
            {
                auto Prepared = Detail::TransferRetire::Prepare();
                if (!Prepared)
                {
                    const auto Failure = co_await Detail::RetireUnreservedWithFailure(Inbound,
                        Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
                    co_return std::unexpected(Failure);
                }
                auto Retirement = std::move(*Prepared);
                auto Attached = Retirement->Attach(std::move(Inbound), Prism::Account::StreamLease{});
                if (!Attached)
                {
                    co_return std::unexpected(Attached.error());
                }
                Retirement->RetainForRetry();
                const auto Failure = co_await Detail::RetireWithFailure(Retirement,
                    Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
                co_return std::unexpected(Failure);
            }
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }

        auto Prepared = Detail::TransferRetire::Prepare();
        if (!Prepared)
        {
            const auto Failure = co_await Detail::RetireUnreservedWithFailure(Inbound, Prepared.error());
            co_return std::unexpected(Failure);
        }
        auto Retirement = std::move(*Prepared);
        auto Handshake =
            co_await Detail::AcceptWithRetirement(std::move(Inbound), Options_.Configuration, Retirement);
        if (!Handshake)
        {
            co_return std::unexpected(Handshake.error());
        }
        auto Connection = std::move(*Handshake);
        if (!Options_.Streams.Egress)
        {
            Retirement->RetainForRetry();
            const auto Failure = co_await Detail::RetireWithFailure(Retirement,
                Prism::Fault::Failure{Prism::Fault::Code::NotSupported});
            co_return std::unexpected(Failure);
        }

        Prism::Contract::ProtocolDataPlane Plane;
        if (Options_.Authenticator)
        {
            const auto Credential = Prism::Account::Credential::Password(Options_.Configuration.Password);
            auto Auth = Options_.Authenticator->Authenticate(
                Prism::AuthenticationRequest{.Credential = Credential.View()});
            if (!Auth && Prism::Account::IsAuthenticationBusy(Auth.error()))
            {
                auto Retry = [Owner = Options_.Authenticator,
                                 Password = Options_.Configuration.Password]() -> Prism::AuthenticationResult
                {
                    const auto Value = Prism::Account::Credential::Password(Password);
                    return Owner->Authenticate(Prism::AuthenticationRequest{.Credential = Value.View()});
                };
                Auth = co_await Prism::Account::RetryAuthentication(std::move(Retry), Auth.error());
            }
            if (!Auth)
            {
                Retirement->RetainForRetry();
                const auto Failure = co_await Detail::RetireWithFailure(Retirement, Auth.error());
                co_return std::unexpected(Failure);
            }
            Plane.AccountId = Auth->AccountId();
            Plane.Identity = std::string(Auth->Identity());
            Plane.DisplayIdentity = std::string(Auth->DisplayIdentity());
            Plane.AccountLease = std::move(*Auth);
        }

        Plane.Protocol = Prism::Contract::ProtocolType::AnyTls;
        Plane.ProtocolAuthenticated = true;
        Plane.Root = Prism::Contract::MuxRootDataPlane{Connection, {}};
        if (!GenerationUseState)
        {
            Retirement->AttachMuxRootPlane(std::move(Plane));
            Retirement->RetainForRetry();
            const auto Failure = co_await Detail::RetireWithFailure(Retirement,
                Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            co_return std::unexpected(Failure);
        }

        auto CreateRequest = Prism::Contract::MuxRootTicket::Prepare(Retirement,
            std::move(GenerationUseState), std::move(Plane));
        if (!CreateRequest)
        {
            if (Plane.HasTransport())
            {
                Retirement->AttachMuxRootPlane(std::move(Plane));
                Retirement->RetainForRetry();
                const auto Failure = co_await Detail::RetireWithFailure(Retirement, CreateRequest.error());
                co_return std::unexpected(Failure);
            }
            co_return std::unexpected(CreateRequest.error());
        }

        co_return Detail::CreateAndPublishSession(*CreateRequest, Options_.Streams, Plane);
    }

} // namespace Prism::Anytls
