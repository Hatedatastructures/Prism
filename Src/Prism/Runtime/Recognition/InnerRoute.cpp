/**
 * @file InnerRoute.cpp
 * @brief TLS 解包后的内层协议运行期分派。
 */

#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Runtime/Recognition/ProbeBuffer.hpp>
#include <Prism/Runtime/Recognition/Profile/Profile.hpp>

#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <expected>
#include <memory>
#include <string_view>
#include <utility>
#include <vector>

namespace Prism::Recognition
{
    namespace Net = boost::asio;

    namespace
    {
        /** @brief 内层协议探测总超时时长。 */
        constexpr auto InnerProbeTimeout = std::chrono::seconds{5};
        /** @brief 单连接内层协议认证/准备试探预算上限。 */
        constexpr std::size_t MaxInnerPrepareTrials = 32U;

        /** @brief 检查内层协议候选并将入站流交给选中的工厂。 */
        class InnerProtocolFactory final : public Prism::Contract::StreamFactory
        {
        private:
            /** @brief 借用通过检查的协议绑定并保存可选准备状态。 */
            struct AcceptedCandidate final
            {
                const InnerProtocolBinding* Binding;
                std::shared_ptr<const Prism::Contract::PreparedIngress> PreparedState;
            };

            /** @brief 汇集内层协议候选的检查结果。 */
            struct CandidateInspection final
            {
                std::vector<AcceptedCandidate> Accepted;
                bool NeedMore{false};
                bool Structural{false};
                bool BudgetExceeded{false};
            };

            /** @brief 持有入站交付资源并借用胜出协议绑定。 */
            struct WinnerDelivery final
            {
                Prism::Contract::StreamAcceptInput Input;
                Prism::Contract::InboundAdmission Admission;
                ProbeBuf Buffer;
                const InnerProtocolBinding* Winner;
                std::shared_ptr<const Prism::Contract::PreparedIngress> PreparedState;
                Prism::Fault::Failure PendingReadFailure;
            };

            [[nodiscard]] auto InspectCandidates(const ProbeSnapshot& Snapshot,
                std::vector<bool>& Rejected, std::size_t& PrepareTrials)
                -> Net::awaitable<CandidateInspection>
            {
                CandidateInspection Inspection;
                for (std::size_t Index = 0; Index < Candidates_.size(); ++Index)
                {
                    if (Rejected[Index])
                    {
                        continue;
                    }
                    const auto& Candidate = Candidates_[Index];
                    if (!Candidate || !Candidate->Spec.Inspect)
                    {
                        Rejected[Index] = true;
                        continue;
                    }
                    const auto State = Candidate->Spec.Inspect(Snapshot);
                    if (State == MatchState::NeedMore)
                    {
                        Inspection.NeedMore = true;
                        continue;
                    }
                    if (State != MatchState::Structural && State != MatchState::Authenticated)
                    {
                        Rejected[Index] = true;
                        continue;
                    }
                    Inspection.Structural = true;
                    if (!Candidate->Spec.Prepare || Candidate->Spec.InspectSatisfiesPrepare)
                    {
                        Inspection.Accepted.push_back({Candidate.get(), {}});
                        continue;
                    }
                    if (PrepareTrials >= MaxInnerPrepareTrials)
                    {
                        Inspection.BudgetExceeded = true;
                        co_return std::move(Inspection);
                    }
                    ++PrepareTrials;
                    PrepareResult Prepared;
                    if (Candidate->Spec.SyncPrepare)
                    {
                        Prepared = Candidate->Spec.SyncPrepare(
                            PrepareContext{Candidate->Spec.Id, Snapshot, {}});
                    }
                    else
                    {
                        Prepared =
                            co_await Candidate->Spec.Prepare(PrepareContext{Candidate->Spec.Id, Snapshot, {}});
                    }
                    if (Prepared.Status == RecognitionStatus::Accepted && !Prepared.Polluted)
                    {
                        Inspection.Accepted.push_back({Candidate.get(), std::move(Prepared.PreparedIngress)});
                    }
                    else if (Prepared.NeedMore && !Prepared.Polluted)
                    {
                        Inspection.NeedMore = true;
                    }
                    else
                    {
                        Rejected[Index] = true;
                    }
                }
                co_return std::move(Inspection);
            }

            [[nodiscard]] static auto ReadWithDeadline(ProbeBuf& Buffer, Prism::IoTransport& Inbound,
                const std::chrono::steady_clock::time_point Deadline)
                -> Net::awaitable<ProbeReadResult>
            {
                using Net::experimental::awaitable_operators::operator||;

                if (std::chrono::steady_clock::now() >= Deadline)
                {
                    co_return ProbeReadResult{RecognitionStatus::TimedOut, 0U,
                        Prism::Fault::Failure{Prism::Fault::Code::Timeout}};
                }
                Net::steady_timer Timer(Inbound.Executor());
                Timer.expires_at(Deadline);
                boost::system::error_code TimerError;
                auto Outcome = co_await (Buffer.ReadSomeWithTerminal(Inbound, ProbeBuf::InlineCapacity) ||
                    Timer.async_wait(Net::redirect_error(Net::use_awaitable, TimerError)));
                if (Outcome.index() == 1U)
                {
                    if (TimerError == Net::error::operation_aborted)
                    {
                        co_return ProbeReadResult{RecognitionStatus::IoError, 0U,
                            Prism::Fault::Failure{Prism::Fault::Code::Canceled}};
                    }
                    co_return ProbeReadResult{RecognitionStatus::TimedOut, 0U,
                        Prism::Fault::Failure{Prism::Fault::Code::Timeout}};
                }
                co_return std::get<0>(std::move(Outcome));
            }

            [[nodiscard]] static auto SelectWinner(const std::vector<AcceptedCandidate>& Accepted)
                -> std::expected<const AcceptedCandidate*, Prism::Fault::Failure>
            {
                if (Accepted.empty())
                {
                    return nullptr;
                }
                const auto Best =
                    std::max_element(Accepted.begin(), Accepted.end(), [](const auto& Left, const auto& Right)
                        { return Left.Binding->Spec.Priority < Right.Binding->Spec.Priority; });
                const auto BestPriority = Best->Binding->Spec.Priority;
                const auto BestCount = static_cast<std::size_t>(
                    std::count_if(Accepted.begin(), Accepted.end(), [BestPriority](const auto& Candidate)
                        { return Candidate.Binding->Spec.Priority == BestPriority; }));
                if (BestCount != 1U)
                {
                    return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
                }
                return &*Best;
            }

        public:
            explicit InnerProtocolFactory(std::vector<std::shared_ptr<const InnerProtocolBinding>> Candidates)
                : Candidates_(std::move(Candidates))
            {
            }

            auto Accept(Prism::Contract::StreamAcceptInput Input)
                -> Net::awaitable<Prism::Contract::AcceptOutcome> override
            {
                auto PreparedAdmission = co_await Prism::Contract::InboundAdmission::Prepare(Input.Inbound);
                if (!PreparedAdmission)
                {
                    co_return std::unexpected(PreparedAdmission.error());
                }
                co_return co_await AcceptPrepared(std::move(Input), std::move(*PreparedAdmission));
            }

            auto AcceptPrepared(Prism::Contract::StreamAcceptInput Input,
                Prism::Contract::InboundAdmission Admission)
                -> Net::awaitable<Prism::Contract::AcceptOutcome>
            {
                if (!Input.Inbound || !Input.Bytes || Candidates_.empty())
                {
                    co_return co_await Admission.Reject(
                        Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
                }
                ProbeBuf Buffer(ProbeBuf::MaxSupportedBytes, Input.Bytes);
                if (!Buffer.Bytes())
                {
                    co_return co_await Admission.Reject(Prism::Fault::Failure{Prism::Fault::Code::IoError});
                }
                auto PendingReadFailure = Prism::Fault::Failure{};
                const auto Deadline = std::chrono::steady_clock::now() + InnerProbeTimeout;
                std::vector<bool> Rejected(Candidates_.size(), false);
                std::size_t PrepareTrials = 0U;
                for (;;)
                {
                    if (Buffer.Empty())
                    {
                        const auto Fill = co_await ReadWithDeadline(Buffer, *Input.Inbound, Deadline);
                        if (Fill.Added == 0U)
                        {
                            co_return co_await Admission.Reject(FailureFromFill(Fill));
                        }
                        if (Fill.Status != RecognitionStatus::Accepted)
                        {
                            PendingReadFailure = FailureFromFill(Fill);
                        }
                    }
                    const auto Snapshot = ProbeSnapshot::FromBorrowed(Buffer.Data());
                    const auto Inspection = co_await InspectCandidates(Snapshot, Rejected, PrepareTrials);
                    if (Inspection.BudgetExceeded)
                    {
                        co_return co_await Admission.Reject(
                            Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
                    }
                    const auto WinnerResult = SelectWinner(Inspection.Accepted);
                    if (!WinnerResult)
                    {
                        co_return co_await Admission.Reject(WinnerResult.error());
                    }
                    if (const auto* Winner = *WinnerResult)
                    {
                        co_return co_await AdmitWinner(WinnerDelivery{std::move(Input), std::move(Admission),
                            std::move(Buffer), Winner->Binding, Winner->PreparedState, PendingReadFailure});
                    }
                    if (PendingReadFailure.Failed())
                    {
                        co_return co_await Admission.Reject(PendingReadFailure);
                    }
                    if (!Inspection.NeedMore && !Inspection.Structural)
                    {
                        co_return co_await Admission.Reject(
                            Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
                    }
                    if (Buffer.Size() >= ProbeBuf::MaxSupportedBytes)
                    {
                        co_return co_await Admission.Reject(
                            Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
                    }
                    const auto Fill = co_await ReadWithDeadline(Buffer, *Input.Inbound, Deadline);
                    if (Fill.Added == 0U)
                    {
                        co_return co_await Admission.Reject(FailureFromFill(Fill));
                    }
                    if (Fill.Status != RecognitionStatus::Accepted)
                    {
                        PendingReadFailure = FailureFromFill(Fill);
                    }
                }
            }

            [[nodiscard]] auto Name() const
                -> std::string_view override
            {
                return "tls-inner";
            }

        private:
            auto AdmitWinner(WinnerDelivery Request)
                -> Net::awaitable<Prism::Contract::AcceptOutcome>
            {
                auto Replay = Request.Buffer.Replay(Request.Input.Inbound, Request.PendingReadFailure);
                if (!Replay)
                {
                    co_return co_await Request.Admission.Reject(Replay.error());
                }
                Request.Input.Inbound = std::move(*Replay);
                if (const auto Tracked = Request.Admission.Track(Request.Input.Inbound); !Tracked)
                {
                    co_return co_await Request.Admission.Reject(Tracked.error());
                }
                if (!Request.Winner->Accept)
                {
                    co_return co_await Request.Admission.Reject(
                        Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
                }
                auto AcceptedPlane = co_await Request.Winner->Accept->Accept(
                    Prism::Contract::StreamAcceptInput{std::move(Request.Input.Inbound),
                        std::move(Request.Input.Metadata), std::move(Request.Input.Bytes),
                        std::move(Request.Input.GenerationUseState), std::move(Request.PreparedState)});
                if (!AcceptedPlane)
                {
                    co_return co_await Request.Admission.Reject(AcceptedPlane.error());
                }
                AcceptedPlane->Protocol = Request.Winner->Spec.Protocol;
                co_return co_await Request.Admission.Admit(std::move(*AcceptedPlane));
            }

            [[nodiscard]] static auto FailureFromFill(const ProbeReadResult& Fill) noexcept
                -> Prism::Fault::Failure
            {
                if (Fill.Failure.Failed())
                {
                    return Fill.Failure;
                }
                if (Fill.Status == RecognitionStatus::EndOfStream)
                {
                    return Prism::Fault::Failure{Prism::Fault::Code::Eof};
                }
                if (Fill.Status == RecognitionStatus::TimedOut)
                {
                    return Prism::Fault::Failure{Prism::Fault::Code::Timeout};
                }
                if (Fill.Status == RecognitionStatus::BudgetExceeded ||
                    Fill.Status == RecognitionStatus::Polluted)
                {
                    return Prism::Fault::Failure{Prism::Fault::Code::ProtocolError};
                }
                return Prism::Fault::Failure{Prism::Fault::Code::IoError};
            }

            std::vector<std::shared_ptr<const InnerProtocolBinding>> Candidates_;
        };
    } // namespace

    auto MakeInnerProtocolDispatch(std::vector<std::shared_ptr<const InnerProtocolBinding>> Candidates)
        -> std::shared_ptr<Prism::Contract::StreamFactory>
    {
        return std::make_shared<InnerProtocolFactory>(std::move(Candidates));
    }

} // namespace Prism::Recognition
