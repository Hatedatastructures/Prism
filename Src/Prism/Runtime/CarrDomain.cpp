/** @file CarrDomain.cpp @brief 载体执行域证据校验实现。 */
#include <Prism/Runtime/CarrDomain.hpp>

#include <utility>

namespace Prism::Runtime
{
    CarrDomain::CarrDomain(boost::asio::any_io_executor Executor,
                                 std::shared_ptr<Prism::Contract::CarrAct> Activity)
        : Executor_(std::move(Executor)), Activity_(std::move(Activity))
    {
    }

    auto CarrDomain::Create(boost::asio::any_io_executor Executor,
                               std::shared_ptr<Prism::Contract::CarrAct> Activity)
        -> std::expected<CarrDomain, Prism::Fault::Failure>
    {
        if (!Executor)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        if (Activity && Activity->Executor() != Executor)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        return CarrDomain(std::move(Executor), std::move(Activity));
    }
}
