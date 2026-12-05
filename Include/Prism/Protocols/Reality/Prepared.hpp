/**
 * @file Prepared.hpp
 * @brief Reality 唯一已预读 ClientHello 的 typed 服务端握手接口。
 */
#pragma once

#include <Prism/Protocols/Reality/CarrTypes.hpp>

#include <boost/asio/awaitable.hpp>

#include <expected>

namespace Prism::Reality
{
    /**
     * @brief 认证预读的 ClientHello 并完成服务端握手。
     * @param Request 按值传入的握手材料；其中视图须保持有效至操作完成。
     * @return 等待握手完成；成功返回记录层载体，失败返回准入或握手错误。
     */
    [[nodiscard]] auto AcceptPrepared(PreparedRequest Request)
        -> Net::awaitable<std::expected<Prism::SharedIoCarrier, Prism::Fault::Failure>>;
} // namespace Prism::Reality
