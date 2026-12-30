/**
 * @file Common.cpp
 * @brief TLS 传输 共用失败和输入退休实现。
 */

#include <Prism/Application/Composition/Recognition/Detail/Failure.hpp>
#include <Prism/Application/Composition/Recognition/Transport/TlsAdmission.hpp>
#include <Prism/Contracts/Ingress/InboundAdmission.hpp>

#include <system_error>
#include <utility>

namespace Prism::Composition::Recognition
{
    namespace Detail
    {
        [[nodiscard]] auto FailureFromProtocolError(Prism::Error Value) noexcept
            -> Prism::Fault::Failure
        {
            if (Value == Prism::Error::None)
                return {};
            const auto Native = Prism::make_error_code(Value);
            return {Prism::Fault::ToCode(Native), static_cast<std::error_code>(Native)};
        }

        auto SetTransportFailure(Core::TransportAcceptResult& Result, const Prism::Fault::Failure& Failure)
            -> void
        {
            Result.Code = Failure.Code;
            Result.NativeError = Failure.Native;
        }

        [[nodiscard]] auto RetireTransportInput(Prism::SharedIoTransport Inbound, Prism::Fault::Failure Cause)
            -> Net::awaitable<Prism::Fault::Failure>
        {
            if (!Inbound)
                co_return Cause;
            auto Prepared = co_await Prism::Contract::InboundAdmission::Prepare(std::move(Inbound));
            if (!Prepared)
                co_return Cause;
            auto Admission = std::move(*Prepared);
            co_return co_await Admission.Retire(Cause);
        }
    } // namespace Detail
} // namespace Prism::Composition::Recognition
