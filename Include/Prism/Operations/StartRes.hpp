/**
 * @file StartRes.hpp
 * @brief Operations HTTP listener 启动结果契约。
 */

#pragma once

#include <boost/asio/ip/tcp.hpp>
#include <boost/system/error_code.hpp>

#include <expected>

namespace Prism::Operations
{
    /** @brief 成功时包含绑定的 TCP 端点，失败时包含 Boost.System 错误码。 */
    using StartRes = std::expected<boost::asio::ip::tcp::endpoint, boost::system::error_code>;
} // namespace Prism::Operations
