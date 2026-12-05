/** @file LayerMaker.cpp @brief TLS carrier 与内层候选的冷装配。 */

#include <Prism/Composition/Recognition/LayerMaker.hpp>
#include <Prism/Composition/Recognition/TlsFactory.hpp>
#include <Prism/Runtime/Recognition/InnerRoute.hpp>

#include <memory>
#include <utility>

namespace Prism::Composition::Recognition
{
    namespace Core = Prism::Recognition;

    auto LayerMaker::Make(TlsCandidateOptions Options, CarrierAcceptFn Carrier,
                                       CandidateBinding Inner)
        -> CandidateBinding
    {
        auto Tls = TlsFactory::Make(std::move(Options), std::move(Carrier));
        CandidateBinding Result;
        Result.Spec = std::move(Tls.Spec);
        Result.Spec.Protocol = Inner.Spec.Protocol;
        Result.Spec.Kind = Core::CandidateKind::TlsCarrier;
        Result.Inner = std::make_shared<const Core::InnerProtocolBinding>(
            Core::InnerProtocolBinding{Inner.Spec, Inner.Accept});
        Result.Accept = std::move(Inner.Accept);
        return Result;
    }

    auto LayerMaker::MakePrepared(TlsCandidateOptions Options, CarrierAcceptPreparedFn Carrier,
                                               CandidateBinding Inner)
        -> CandidateBinding
    {
        auto Tls = TlsFactory::MakePrepared(std::move(Options), std::move(Carrier));
        CandidateBinding Result;
        Result.Spec = std::move(Tls.Spec);
        Result.Spec.Protocol = Inner.Spec.Protocol;
        Result.Spec.Kind = Core::CandidateKind::TlsCarrier;
        Result.Inner = std::make_shared<const Core::InnerProtocolBinding>(
            Core::InnerProtocolBinding{Inner.Spec, Inner.Accept});
        Result.Accept = std::move(Inner.Accept);
        return Result;
    }

} // namespace Prism::Composition::Recognition
