/**
 * @file ClientConnect.hpp
 * @brief XHTTP 客户端连接工厂测试辅助接口。
 * @details TLS context 保活至操作完成。
 */
#pragma once

#include <Prism/Protocols/Xhttp/Types.hpp>

#include <boost/asio/awaitable.hpp>

namespace Prism::Xhttp
{
    /**
     * @brief 使用给定载体建立 XHTTP 客户端连接。
     * @param Request 建连配置和载体；TLS 上下文须保持有效至操作完成。
     * @return 等待建连完成；成功返回载体，失败返回配置、握手或传输错误。
     */
    [[nodiscard]] auto Connect(ClientConnectRequest Request)
        -> Net::awaitable<FactoryResult>;
} // namespace Prism::Xhttp
