/** @file WorkerTestSupport.hpp @brief Runtime worker 生命周期测试的内部 owner 观察。 */
#pragma once

#include <Prism/Runtime/Detail/Mailbox.hpp>
#include <Prism/Runtime/Worker.hpp>

#include <expected>
#include <utility>

namespace Prism::Runtime
{
    /** @brief 仅供同模块多个测试 CPP 观察 worker 私有 mailbox 生命周期。 */
    class WorkerTestAccess final
    {
    public:
        static auto CloseMailbox(Worker& Value) noexcept -> void
        {
            Value.Mailbox_->Close();
        }

        [[nodiscard]] static auto ReserveMailboxPost(Worker& Value,
            const Prism::GenerationId Generation) noexcept
            -> std::expected<Detail::Mailbox::Reservation, WorkerDispatchResult>
        {
            return Value.Mailbox_->ReservePost(Generation);
        }

        [[nodiscard]] static auto PublishMailboxPost(Worker& Value, Detail::Mailbox::Reservation Reserved,
            WorkerDispatchCommand CommandValue) noexcept -> WorkerDispatchResult
        {
            const auto Outcome =
                Value.Mailbox_->PublishReserved(std::move(Reserved), std::move(CommandValue));
            return Value.CompleteDispatch(Outcome.Result, Outcome.Published);
        }

        [[nodiscard]] static auto IsMailboxClosed(const Worker& Value) noexcept -> bool
        {
            return Value.Mailbox_->IsClosed();
        }
    };
} // namespace Prism::Runtime
