/**
 * @file Xhttp.cpp
 * @brief XHTTP 客户端与服务端统一工厂实现。
 */
#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Protocols/Xhttp/Split/Entry.hpp>
#include <Prism/Protocols/Xhttp/Stream/Server.hpp>
#include <Prism/Protocols/Xhttp/Xhttp.hpp>

#include <exception>
#include <expected>
#include <memory>
#include <new>
#include <utility>

namespace Prism::Xhttp
{
    auto Accept(AcceptRequest Request)
        -> Net::awaitable<ServerAcceptResult>
    {
        if (!Request.Raw)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        auto Prepared = co_await Prism::Contract::InboundAdmission::Prepare(Request.Raw);
        if (!Prepared)
        {
            co_return std::unexpected(Prepared.error());
        }
        auto Admission = std::move(*Prepared);
        if (!Request.Configuration.Enabled())
        {
            co_return std::unexpected(
                co_await Admission.Retire(Prism::Fault::Failure{Prism::Fault::Code::NotSupported}));
        }
        std::exception_ptr Fatal;
        try
        {
            if (Request.Configuration.IsSplit())
            {
                auto Handler = std::make_shared<Detail::SplitEntry>(Detail::XhttpSplitAcceptRequest{
                    std::move(Request.Raw), Request.SslContext, std::move(Request.Configuration)});
                co_return co_await Handler->Run(Admission);
            }
            auto Handler = std::make_shared<Detail::XhttpAccept>(Detail::XhttpAcceptRequest{
                std::move(Request.Raw), Request.SslContext, std::move(Request.Configuration)});
            co_return co_await Handler->Run(Admission);
        }
        catch (const std::bad_alloc&)
        {
            Fatal = std::current_exception();
        }
        co_return std::unexpected(
            co_await Admission.Retire(Prism::Contract::InboundAdmission::ExceptionFailure(std::move(Fatal))));
    }
} // namespace Prism::Xhttp
