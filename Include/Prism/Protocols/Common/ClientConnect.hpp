/**
 * @file ClientConnect.hpp
 * @brief 带入口准入保护与失败退休的协议客户端连接握手公共模板。
 */
#pragma once

#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Common/ExactIo.hpp>

#include <boost/asio/awaitable.hpp>

#include <exception>
#include <expected>
#include <memory>
#include <utility>

namespace Prism::Protocol::Common
{
    namespace Net = boost::asio;

    /**
     * @brief 在准入保护下构造协议连接并执行客户端握手，任一步失败时统一退休传输。
     * @tparam ConnType 具体协议连接类型，须派生自 Prism::IoTransport。
     * @tparam MakeConnFn 接收 SharedIoTransport 并返回 std::shared_ptr<ConnType> 的工厂。
     * @tparam WriteHandshakeFn 接收 ConnType& 并返回 awaitable<expected<void, Failure>> 的握手回调。
     * @param Upstream 按值移交的底层载体；为空时直接返回 NotOpen 故障。
     * @param MakeConn 构造协议连接实例的工厂回调。
     * @param WriteHandshake 执行协议客户端握手的协程回调。
     * @return 成功返回已握手的共享连接；失败返回退休后归并的首因。
     */
    template <typename ConnType, typename MakeConnFn, typename WriteHandshakeFn>
    [[nodiscard]] auto ConnectWithAdmission(Prism::SharedIoTransport Upstream, MakeConnFn MakeConn,
        WriteHandshakeFn WriteHandshake)
        -> Net::awaitable<std::expected<std::shared_ptr<ConnType>, Prism::Fault::Failure>>
    {
        if (!Upstream)
        {
            co_return std::unexpected(FailureFromProtocolError(Prism::Error::NotOpen));
        }
        auto Prepared = co_await Prism::Contract::InboundAdmission::Prepare(Upstream);
        if (!Prepared)
        {
            co_return std::unexpected(Prepared.error());
        }
        auto Admission = std::move(*Prepared);
        std::shared_ptr<ConnType> Connection;
        auto Construction = std::expected<void, Prism::Fault::Failure>{};
        try
        {
            Connection = MakeConn(std::move(Upstream));
        }
        catch (...)
        {
            Construction = std::unexpected(
                Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
        }
        if (!Construction)
        {
            const auto Failure = Construction.error();
            co_return std::unexpected(co_await Admission.Retire(Failure));
        }
        if (const auto Tracked = Admission.Track(Connection); !Tracked)
        {
            const auto Failure = Tracked.error();
            co_return std::unexpected(co_await Admission.Retire(Failure));
        }
        auto Handshake = std::expected<void, Prism::Fault::Failure>{};
        try
        {
            Handshake = co_await WriteHandshake(*Connection);
        }
        catch (...)
        {
            Handshake = std::unexpected(
                Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
        }
        if (!Handshake)
        {
            const auto Failure = Handshake.error();
            co_return std::unexpected(co_await Admission.Retire(Failure));
        }
        Admission.Release();
        co_return Connection;
    }
} // namespace Prism::Protocol::Common
