/**
 * @file PeelChain.cpp
 * @brief 零拷贝进程内递归代理剥壳实现。
 */

#include <Prism/Runtime/Recognition/PeelChain.hpp>

#include <algorithm>
#include <utility>

namespace Prism::Recognition
{
    namespace
    {
        struct OuterRetirementNode final
        {
            std::shared_ptr<Prism::Contract::Ingress::SessionRetirementOwner> Owner{};
            Prism::Account::AccountLease Lease{};
            Prism::SharedIoTransport Transport{};
        };

        /**
         * @class ChainRetirementOwner
         * @brief 串联所有已剥离外层与最内层的逆序退休 owner。
         * @details 按从内到外严格逆序排空并释放外层租约。
         */
        class ChainRetirementOwner final : public Prism::Contract::Ingress::SessionRetirementOwner
        {
        public:
            ChainRetirementOwner(
                std::shared_ptr<Prism::Contract::Ingress::SessionRetirementOwner> InnerOwner,
                std::vector<OuterRetirementNode> OuterNodes) noexcept
                : InnerOwner_(std::move(InnerOwner)), OuterNodes_(std::move(OuterNodes))
            {
            }

            [[nodiscard]] auto Drain()
                -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
            {
                std::expected<void, Prism::Fault::Failure> FirstOutcome{};
                if (InnerOwner_)
                {
                    auto InnerResult = co_await InnerOwner_->Drain();
                    if (!InnerResult && FirstOutcome)
                    {
                        FirstOutcome = std::unexpected(InnerResult.error());
                    }
                }
                for (auto It = OuterNodes_.rbegin(); It != OuterNodes_.rend(); ++It)
                {
                    if (It->Owner)
                    {
                        auto OuterResult = co_await It->Owner->Drain();
                        if (!OuterResult && FirstOutcome)
                        {
                            FirstOutcome = std::unexpected(OuterResult.error());
                        }
                    }
                    if (It->Transport)
                    {
                        (void)It->Transport->Close();
                        (void)co_await It->Transport->AwaitCloseDispatch();
                    }
                    It->Lease = Prism::Account::AccountLease{};
                }
                Drained_ = true;
                co_return FirstOutcome;
            }

            [[nodiscard]] auto IsRetired() const noexcept
                -> bool override
            {
                if (InnerOwner_ && !InnerOwner_->IsRetired())
                {
                    return false;
                }
                for (const auto& Node : OuterNodes_)
                {
                    if (Node.Owner && !Node.Owner->IsRetired())
                    {
                        return false;
                    }
                }
                return Drained_;
            }

        private:
            std::shared_ptr<Prism::Contract::Ingress::SessionRetirementOwner> InnerOwner_{};
            std::vector<OuterRetirementNode> OuterNodes_{};
            bool Drained_{false};
        };

        [[nodiscard]] auto RetireOnFailure(Prism::SharedIoTransport ActiveTransport,
            std::shared_ptr<Prism::Contract::Ingress::SessionRetirementOwner> ActiveOwner,
            std::vector<OuterRetirementNode>& OuterNodes)
            -> Net::awaitable<void>
        {
            if (ActiveTransport)
            {
                (void)ActiveTransport->Close();
                (void)co_await ActiveTransport->AwaitCloseDispatch();
            }
            if (ActiveOwner)
            {
                (void)co_await ActiveOwner->Drain();
            }
            for (auto It = OuterNodes.rbegin(); It != OuterNodes.rend(); ++It)
            {
                if (It->Transport)
                {
                    (void)It->Transport->Close();
                    (void)co_await It->Transport->AwaitCloseDispatch();
                }
                if (It->Owner)
                {
                    (void)co_await It->Owner->Drain();
                }
                It->Lease = Prism::Account::AccountLease{};
            }
            OuterNodes.clear();
        }

        [[nodiscard]] auto MapRecognitionFailure(const RecognizeResult& Result) noexcept
            -> Prism::Fault::Failure
        {
            if (Result.FaultCode != Prism::Fault::Code::Success)
            {
                return Prism::Fault::Failure{
                    Result.FaultCode, static_cast<std::error_code>(Result.NativeError)};
            }
            if (Result.Status == RecognitionStatus::TimedOut)
            {
                return Prism::Fault::Failure{Prism::Fault::Code::Timeout};
            }
            if (Result.Status == RecognitionStatus::EndOfStream)
            {
                return Prism::Fault::Failure{Prism::Fault::Code::Eof};
            }
            if (Result.Status == RecognitionStatus::IoError)
            {
                return Prism::Fault::Failure{Prism::Fault::Code::IoError};
            }
            return Prism::Fault::Failure{Prism::Fault::Code::ProtocolError};
        }

    } // namespace

    PeelChain::PeelChain(PeelPolicy Policy, Prism::Diagnose::LogContext Trace)
        : Policy_(std::move(Policy)), Trace_(std::move(Trace))
    {
        if (Policy_.MaxDepth == 0)
        {
            Policy_.MaxDepth = 1;
        }
        else if (Policy_.MaxDepth > PeelPolicy::HardMaxDepth)
        {
            Policy_.MaxDepth = PeelPolicy::HardMaxDepth;
        }
    }

    auto PeelChain::Peel(Prism::Contract::ProtocolDataPlane InitialPlane,
        Prism::Contract::RequestMetadata Metadata) const
        -> Net::awaitable<std::expected<PeelOutcome, Prism::Fault::Failure>>
    {
        PeelOutcome Outcome{};
        Outcome.Plane = std::move(InitialPlane);

        if (!Policy_.ShouldPeel)
        {
            co_return Outcome;
        }

        std::vector<OuterRetirementNode> OuterNodes{};
        OuterNodes.reserve(Policy_.MaxDepth);

        while (Policy_.ShouldPeel(Outcome.Plane, Outcome.Depth))
        {
            if (Outcome.Depth >= Policy_.MaxDepth)
            {
                auto ActiveTransport = Outcome.Plane.Transport();
                auto ActiveOwner = std::move(Outcome.Plane.AdmissionOwner);
                co_await RetireOnFailure(std::move(ActiveTransport), std::move(ActiveOwner), OuterNodes);
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
            }

            if (!Outcome.Plane.IsStream() || !Outcome.Plane.HasTransport())
            {
                auto ActiveTransport = Outcome.Plane.Transport();
                auto ActiveOwner = std::move(Outcome.Plane.AdmissionOwner);
                co_await RetireOnFailure(std::move(ActiveTransport), std::move(ActiveOwner), OuterNodes);
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::NotSupported});
            }

            if (!Policy_.InnerProfile || !Policy_.Bytes || !Policy_.ResolveFactory)
            {
                auto ActiveTransport = Outcome.Plane.Transport();
                auto ActiveOwner = std::move(Outcome.Plane.AdmissionOwner);
                co_await RetireOnFailure(std::move(ActiveTransport), std::move(ActiveOwner), OuterNodes);
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            }

            auto OuterTransport = Outcome.Plane.Stream()->Transport;
            if (Outcome.Plane.PostDial)
            {
                auto PostDialFn = std::move(Outcome.Plane.PostDial);
                const auto ReplyFailure = co_await PostDialFn(OuterTransport, Prism::Fault::Failure{});
                if (ReplyFailure.Failed())
                {
                    auto ActiveOwner = std::move(Outcome.Plane.AdmissionOwner);
                    co_await RetireOnFailure(std::move(OuterTransport), std::move(ActiveOwner), OuterNodes);
                    co_return std::unexpected(ReplyFailure);
                }
            }

            PeeledLayer LayerRecord{};
            LayerRecord.Protocol = Outcome.Plane.Protocol;
            LayerRecord.CandidateName = std::string(Prism::Contract::ToStringView(Outcome.Plane.Protocol));
            LayerRecord.Target = std::move(Outcome.Plane.Target);
            Outcome.OuterLayers.push_back(std::move(LayerRecord));

            OuterNodes.push_back(OuterRetirementNode{
                std::move(Outcome.Plane.AdmissionOwner),
                std::move(Outcome.Plane.AccountLease),
                OuterTransport,
            });

            Pipeline InnerPipeline(Policy_.InnerProfile, Policy_.Bytes, Trace_);
            ProbeBuf InnerProbe(Policy_.InnerProfile->Budget().MaxProbeBytes, Policy_.Bytes);
            auto Recognized = co_await InnerPipeline.Recognize(OuterTransport, InnerProbe, Policy_.Control);
            if (Recognized.Status != RecognitionStatus::Accepted || !Recognized.transport)
            {
                co_await RetireOnFailure(std::move(Recognized.transport), {}, OuterNodes);
                co_return std::unexpected(MapRecognitionFailure(Recognized));
            }

            auto InnerFactory = Policy_.ResolveFactory(Recognized);
            if (!InnerFactory)
            {
                co_await RetireOnFailure(std::move(Recognized.transport), {}, OuterNodes);
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::NotSupported});
            }

            auto InnerCarrier = std::move(Recognized.transport);
            auto Accepted = co_await InnerFactory->Accept(Prism::Contract::StreamAcceptInput{
                InnerCarrier,
                Metadata,
                Policy_.Bytes,
                Policy_.GenerationUseState,
                std::move(Recognized.PreparedState),
            });
            if (!Accepted)
            {
                co_await RetireOnFailure(std::move(InnerCarrier), {}, OuterNodes);
                co_return std::unexpected(Accepted.error());
            }

            auto InnerPlane = std::move(*Accepted);
            const auto Valid = Prism::Contract::Validate(InnerPlane);
            if (Valid.Failed())
            {
                auto ActiveTransport = InnerPlane.Transport();
                auto ActiveOwner = std::move(InnerPlane.AdmissionOwner);
                co_await RetireOnFailure(std::move(ActiveTransport), std::move(ActiveOwner), OuterNodes);
                co_return std::unexpected(Valid);
            }

            Outcome.Plane = std::move(InnerPlane);
            ++Outcome.Depth;
        }

        if (!OuterNodes.empty())
        {
            auto InnerOwner = std::move(Outcome.Plane.AdmissionOwner);
            Outcome.Plane.AdmissionOwner = std::make_shared<ChainRetirementOwner>(
                std::move(InnerOwner), std::move(OuterNodes));
        }

        co_return Outcome;
    }

} // namespace Prism::Recognition
