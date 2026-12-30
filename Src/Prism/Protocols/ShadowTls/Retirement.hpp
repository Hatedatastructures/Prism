/**
 * @file Retirement.hpp
 * @brief ShadowTLS 传输链关闭与排空适配。
 */
#pragma once

#include <Prism/Protocols/Common/ChainRetirement.hpp>
#include <Prism/Protocols/ShadowTls.hpp>

#include <boost/asio/awaitable.hpp>

#include <utility>

namespace Prism::Shadowtls::Detail
{
    struct Retirement final
    {
        [[nodiscard]] static auto RetireAndDrain(SharedIoTransport Transport)
            -> boost::asio::awaitable<Result<void>>
        {
            const auto Done =
                co_await Prism::Protocol::Common::ChainRetirement::RetireAndDrain(std::move(Transport));
            if (!Done)
            {
                co_return std::unexpected(Failure{Done.error().Code, Done.error().Native, 0});
            }
            co_return Result<void>{};
        }
    };
} // namespace Prism::Shadowtls::Detail
