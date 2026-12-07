/**
 * @file Handshake.cpp
 * @brief Native TLS 握手公开入口的实现。
 */
#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/Encrypted.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Transport/Tls/Handshake.hpp>

#include <boost/asio/awaitable.hpp>

#include <chrono>
#include <exception>
#include <expected>
#include <functional>
#include <memory>
#include <new>
#include <string>
#include <utility>

namespace Prism::Native
{
    namespace
    {
        /** @brief 执行一次严格 TLS 握手所需的输入。 */
        struct StrictHandshakeRequest final
        {
            /** @brief 参与握手的底层载体共享句柄。 */
            SharedIoTransport Inbound;
            /** @brief 借用的 TLS 上下文，须保持至相关 TLS 流销毁。 */
            std::reference_wrapper<Net::ssl::context> Context;
            /** @brief 客户端握手使用的服务器名称。 */
            std::string ServerName;
            /** @brief 本次握手使用的客户端或服务端角色。 */
            Prism::Transport::Encrypted::HandshakeRole Role{
                Prism::Transport::Encrypted::HandshakeRole::Server};
        };

        /**
         * @brief 执行 TLS 握手并处理准入结果。
         * @param Request 按值传入的握手输入；Context 借用至相关 TLS 流销毁。
         * @return 等待握手及必要的失败处理；成功返回载体和协商信息，失败返回 Fault。
         * @note 未退休的已预约资源由入站 owner 保留重试。
         */
        [[nodiscard]] auto RunStrictHandshake(StrictHandshakeRequest Request)
            -> Net::awaitable<AcceptResult>
        {
            if (!Request.Inbound)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            }
            auto Prepared = co_await Prism::Contract::InboundAdmission::Prepare(Request.Inbound);
            if (!Prepared)
            {
                co_return std::unexpected(Prepared.error());
            }
            auto Admission = std::move(*Prepared);
            std::exception_ptr Fatal;
            try
            {
                const auto Deadline =
                    std::chrono::steady_clock::now() + Prism::Transport::Encrypted::DefaultHandshakeTimeout;
                auto Handshake =
                    co_await Prism::Transport::Encrypted::SslHandshake({std::move(Request.Inbound),
                        Request.Context, Deadline, Request.Role, std::move(Request.ServerName)});
                if (!Handshake.Failure.Succeeded() || !Handshake.Stream)
                {
                    auto Failure = Handshake.Failure;
                    if (!Failure.Failed())
                    {
                        Failure = {Prism::Fault::Code::TlsHsfail};
                    }
                    if (Handshake.Stream)
                    {
                        auto TlsOwner =
                            std::make_shared<Prism::Transport::Encrypted>(std::move(Handshake.Stream));
                        auto Child = std::static_pointer_cast<Prism::IoTransport>(TlsOwner);
                        const auto Tracked = Admission.Track(Child);
                        if (!Tracked)
                        {
                            Prism::Contract::ProtocolDataPlane Plane;
                            Plane.Root = Prism::Contract::StreamDataPlane{Child, {}};
                            const auto Rejected = co_await Admission.Reject(std::move(Plane), Failure);
                            co_return std::unexpected(Rejected.error());
                        }
                    }
                    co_return std::unexpected(co_await Admission.Retire(Failure));
                }

                auto Transport = std::make_shared<Prism::Transport::Encrypted>(std::move(Handshake.Stream));
                auto Child = std::static_pointer_cast<Prism::IoTransport>(Transport);
                const auto Tracked = Admission.Track(Child);
                if (!Tracked)
                {
                    Prism::Contract::ProtocolDataPlane Plane;
                    Plane.Root = Prism::Contract::StreamDataPlane{Child, {}};
                    const auto Rejected = co_await Admission.Reject(std::move(Plane), Tracked.error());
                    co_return std::unexpected(Rejected.error());
                }
                NegotiatedTlsSession Negotiated;
                Negotiated.Transport = std::move(Transport);
                Negotiated.ServerName = std::move(Handshake.Negotiated.ServerName);
                Negotiated.Alpn = std::move(Handshake.Negotiated.Alpn);
                Negotiated.TlsVersion = std::move(Handshake.Negotiated.Version);
                Negotiated.EchAccepted = Handshake.Negotiated.EchAccepted;
                Admission.Release();
                co_return Negotiated;
            }
            catch (const std::bad_alloc&)
            {
                Fatal = std::current_exception();
            }
            auto Failure = Prism::Contract::InboundAdmission::ExceptionFailure(std::move(Fatal));
            Failure = co_await Admission.Retire(Failure);
            co_return std::unexpected(Failure);
        }
    } // namespace

    auto Accept(AcceptRequest Request)
        -> Net::awaitable<AcceptResult>
    {
        co_return co_await RunStrictHandshake(StrictHandshakeRequest{std::move(Request.Raw),
            Request.SslContext, {}, Prism::Transport::Encrypted::HandshakeRole::Server});
    }

    auto Connect(ConnectRequest Request)
        -> Net::awaitable<ConnectResult>
    {
        auto Result =
            co_await RunStrictHandshake(StrictHandshakeRequest{std::move(Request.Raw), Request.SslContext,
                std::move(Request.ServerName), Prism::Transport::Encrypted::HandshakeRole::Client});
        if (!Result)
        {
            co_return std::unexpected(Result.error());
        }
        co_return std::move(Result->Transport);
    }
} // namespace Prism::Native
