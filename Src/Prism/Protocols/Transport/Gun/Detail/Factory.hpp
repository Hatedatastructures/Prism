/**
 * @file Factory.hpp
 * @brief gRPC stream accept 工厂与握手失败退休 owner。
 * @details 握手成功后释放准入预约。
 */
#pragma once

#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Protocols/Transport/Gun/Detail/Driver.hpp>
#include <Prism/Protocols/Transport/Gun/Detail/Pipe.hpp>

#include <boost/asio/redirect_error.hpp>

#include <exception>
#include <expected>
#include <memory>
#include <system_error>
#include <utility>

namespace Prism::Gun::Grpc::Detail
{
    /**
     * @class GrpcFactory
     * @brief 唯一创建 gRPC stream transport 的正式工厂。
     */
    class GrpcFactory final
    {
    public:
        /**
         * @brief 接收 gRPC HTTP/2 stream 并完成首个 request headers 握手。
         * @param Lower 按值持有的下层传输；流使用其执行域。
         * @param ConfigValue 按值持有的 path 与 message 限额。
         * @return 握手成功时返回流；失败时返回首个错误及可用的原生原因。
         * @note 失败时通过准入 owner 尝试关闭和排空；成功后流负责下层关闭。
         */
        [[nodiscard]] static auto Accept(Prism::SharedIoTransport Lower, Config ConfigValue)
            -> Net::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>>;
    };
} // namespace Prism::Gun::Grpc::Detail
