/**
 * @file GrpcStream.hpp
 * @brief Gun gRPC stream endpoint 与 wire framing 入口。
 */
#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Gun/GrpcApi.hpp>
#include <Prism/Protocols/Gun/GrpcFrame.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/awaitable.hpp>

#include <expected>

namespace Prism::Gun::Grpc
{
    /**
     * @brief 构造接收 gRPC 流的载体。
     * @details 最终关闭由返回的载体负责。
     */
    class GrpcStream final
    {
    public:
        /**
         * @brief 接收 gRPC 流并完成首个请求头握手。
         * @param Lower 按值持有的下层载体；成功后由返回的载体负责关闭。
         * @param ConfigValue 按值传入的路径和消息大小配置。
         * @return 等待请求头处理结束；成功返回流载体，失败返回错误及已有的原生信息。
         * @note 失败时可能由准入 owner 保留资源以便重试；返回错误不保证已物理退休。
         */
        [[nodiscard]] static auto Accept(Prism::SharedIoCarrier Lower, Config ConfigValue)
            -> Net::awaitable<std::expected<Prism::SharedIoCarrier, Prism::Fault::Failure>>;
    };
}
