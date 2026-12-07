/**
 * @file Types.hpp
 * @brief XHTTP 私有子模块共享类型与执行器别名。
 */

#pragma once

#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Http/V2/Session.hpp>
#include <Prism/Protocols/Transport/Xhttp/Types.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <exception>
#include <expected>
#include <memory>

namespace Prism::Xhttp::Detail
{

    namespace Net = boost::asio;
    namespace h2 = Prism::Http2;
    namespace h2detail = Prism::Http2::Detail;

    /// h2 会话共享指针。
    using SharedH2Session = std::shared_ptr<h2::Session>;

    /// 客户端响应通道同时交付 h2 接收状态与首个 typed I/O failure。
    using ResponseChannel =
        Net::experimental::channel<void(boost::system::error_code, Prism::Fault::Failure, bool)>;
    /** @brief 交付驱动完成时的错误。 */
    using DriverCompletionChannel =
        Net::experimental::channel<void(boost::system::error_code, Prism::Fault::Failure)>;

    /**
     * @brief 在 XHTTP 工厂边界将异常映射为故障。
     * @param Exception 待映射的异常指针。
     * @return 映射后的故障，保留支持的原生错误。
     */
    [[nodiscard]] inline auto FailureFromException(std::exception_ptr Exception) noexcept
        -> Prism::Fault::Failure
    {
        return Prism::Contract::InboundAdmission::ExceptionFailure(std::move(Exception));
    }

    /**
     * @brief 为失败接入准备 owner 并尝试退休载体。
     * @param Inbound 按值接收的载体共享 owner，可为空。
     * @param Cause 原有失败原因。
     * @return 等待准备及退休尝试结束，交付原有原因或清理错误。
     */
    [[nodiscard]] inline auto RetireFactoryInput(SharedIoTransport Inbound, Prism::Fault::Failure Cause)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        if (!Inbound)
            co_return Cause;
        auto Prepared = co_await Prism::Contract::InboundAdmission::Prepare(Inbound);
        if (!Prepared)
        {
            if (Cause.Failed())
                co_return Cause;
            co_return Prepared.error();
        }
        auto Admission = std::move(*Prepared);
        co_return co_await Admission.Retire(Cause);
    }

    using boost::asio::experimental::awaitable_operators::operator||;

} // namespace Prism::Xhttp::Detail
