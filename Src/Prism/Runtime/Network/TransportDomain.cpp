/**
 * @file TransportDomain.cpp
 * @brief 载体执行域证据校验实现。
 */
#include <Prism/Runtime/Network/TransportDomain.hpp>

#include <utility>

namespace Prism::Runtime
{
    TransportDomain::TransportDomain(boost::asio::any_io_executor Executor,
        std::shared_ptr<Prism::Contract::TransportAction> Activity)
        : Executor_(std::move(Executor)), Activity_(std::move(Activity))
    {
    }

    auto TransportDomain::Create(boost::asio::any_io_executor Executor,
        std::shared_ptr<Prism::Contract::TransportAction> Activity)
        -> std::expected<TransportDomain, Prism::Fault::Failure>
    {
        if (!Executor)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        if (Activity && Activity->Executor() != Executor)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        return TransportDomain(std::move(Executor), std::move(Activity));
    }
} // namespace Prism::Runtime
