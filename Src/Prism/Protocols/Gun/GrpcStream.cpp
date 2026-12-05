/**
 * @file GrpcStream.cpp
 * @brief 通过 Gun gRPC 工厂完成 stream 接管的编译单元。
 */
#include <Prism/Protocols/Gun/GrpcStream.hpp>
#include <Prism/Protocols/Gun/Detail/GrpcFact.hpp>

#include <utility>

namespace Prism::Gun::Grpc
{
    auto GrpcStream::Accept(Prism::SharedIoCarrier Lower, Config ConfigValue)
        -> Net::awaitable<std::expected<Prism::SharedIoCarrier, Prism::Fault::Failure>>
    {
        co_return co_await Detail::GrpcFact::Accept(std::move(Lower), std::move(ConfigValue));
    }
}
