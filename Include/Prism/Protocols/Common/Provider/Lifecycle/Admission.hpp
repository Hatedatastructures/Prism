/**
 * @file Admission.hpp
 * @brief 提供者数据面接入与拒绝的模板实现。
 */
#pragma once

#include <Prism/Protocols/Common/Provider/Lifecycle/Owner.hpp>

namespace Prism::Protocols
{
    /**
     * @brief 拒绝一次接入并等待票据排空尝试结束。
     * @tparam Attempt 接入尝试的类型。
     * @param Admission 准入对象，须保持有效至等待结束。
     * @param[in,out] AttemptValue 接入预约，须保持有效至等待结束。
     * @param Failure 导致拒绝的失败。
     * @return 等待拒绝和排空尝试结束，返回所保留的失败。
     */
    template <class Attempt>
    [[nodiscard]] auto RejectProviderAccept(Prism::Contract::InboundAdmission& Admission,
        Attempt& AttemptValue, Prism::Fault::Failure Failure)
        -> Net::awaitable<Prism::Contract::AcceptOutcome>
    {
        const auto Ticket = AttemptValue.Owner();
        Ticket->RecordFailure(Failure);
        auto Rejected = co_await Admission.Reject(Failure);
        auto Primary = Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument};
        if (!Rejected)
            Primary = Rejected.error();
        const auto SessionFailure = Ticket->SessionFailure();
        if (SessionFailure.Failed())
            Primary = SessionFailure;
        Ticket->RecordFailure(Primary);
        AttemptValue.FinishProtocol();
        const auto Drain = co_await Ticket->Drain();
        if (!Drain)
            Ticket->RecordDrainFailure(Drain.error());
        AttemptValue.Complete();
        co_return std::unexpected(Primary);
    }

    /** @brief 保存被拒绝的协议数据面及其失败原因。 */
    struct RejectedProviderPlane final
    {
        /** @brief 移交给准入方拒绝的数据面。 */
        Prism::Contract::ProtocolDataPlane Plane;
        /** @brief 数据面被拒绝的原因。 */
        Prism::Fault::Failure Failure;
    };

    /**
     * @brief 拒绝已创建的数据面并等待票据排空尝试结束。
     * @tparam Attempt 接入尝试的类型。
     * @param Admission 准入对象，须保持有效至等待结束。
     * @param[in,out] AttemptValue 接入预约，须保持有效至等待结束。
     * @param Request 按值移交的数据面及失败。
     * @return 等待拒绝和排空尝试结束，返回所保留的失败。
     */
    template <class Attempt>
    [[nodiscard]] auto RejectProviderPlane(Prism::Contract::InboundAdmission& Admission,
        Attempt& AttemptValue, RejectedProviderPlane Request)
        -> Net::awaitable<Prism::Contract::AcceptOutcome>
    {
        const auto Ticket = AttemptValue.Owner();
        Ticket->RecordFailure(Request.Failure);
        auto Rejected = co_await Admission.Reject(std::move(Request.Plane), Request.Failure);
        auto Primary = Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument};
        if (!Rejected)
            Primary = Rejected.error();
        const auto SessionFailure = Ticket->SessionFailure();
        if (SessionFailure.Failed())
            Primary = SessionFailure;
        Ticket->RecordFailure(Primary);
        AttemptValue.FinishProtocol();
        const auto Drain = co_await Ticket->Drain();
        if (!Drain)
            Ticket->RecordDrainFailure(Drain.error());
        AttemptValue.Complete();
        co_return std::unexpected(Primary);
    }

    /**
     * @brief 发布并交付提供者数据面，失败时执行拒绝或排空。
     * @tparam Attempt 接入尝试的类型。
     * @param Admission 准入对象，须保持有效至等待结束。
     * @param[in,out] AttemptValue 接入预约，须保持有效至等待结束。
     * @param Plane 按值移交的数据面。
     * @return 等待接入结束，成功返回接入结果，失败返回原因。
     */
    template <class Attempt>
    [[nodiscard]] auto AdmitProviderPlane(Prism::Contract::InboundAdmission& Admission, Attempt& AttemptValue,
        Prism::Contract::ProtocolDataPlane Plane)
        -> Net::awaitable<Prism::Contract::AcceptOutcome>
    {
        const auto Ticket = AttemptValue.Owner();
        Plane.AdmissionOwner = Ticket;
        const auto Published = Ticket->Publish(Plane);
        if (!Published)
        {
            co_return co_await RejectProviderPlane(Admission, AttemptValue,
                RejectedProviderPlane{std::move(Plane), Published.error()});
        }
        auto Outcome = co_await Admission.Admit(std::move(Plane));
        if (!Outcome)
        {
            Ticket->RecordFailure(Outcome.error());
            AttemptValue.FinishProtocol();
            const auto Drain = co_await Ticket->Drain();
            if (!Drain)
                Ticket->RecordDrainFailure(Drain.error());
            AttemptValue.Complete();
            co_return std::unexpected(Outcome.error());
        }
        AttemptValue.Complete();
        co_return std::move(Outcome);
    }
} // namespace Prism::Protocols
