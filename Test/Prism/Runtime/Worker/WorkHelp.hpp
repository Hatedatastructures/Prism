/** @file WorkHelp.hpp @brief Runtime worker 生命周期测试的内部 owner 观察。 */
#pragma once

#include <Prism/Runtime/Detail/Mailbox.hpp>
#include <Prism/Runtime/Worker.hpp>

#include <expected>
#include <utility>

namespace Prism::Runtime
{
    /** @brief 仅供同模块多个测试 CPP 观察 worker 私有 mailbox 生命周期。 */
    class WorkHelp final
    {
    public:
        /**
         * @brief 关闭 worker 的内部邮箱。
         * @param Value 测试中的 worker。
         */
        static auto CloseMailbox(Worker& Value) noexcept
            -> void
        {
            Value.Mailbox_->Close();
        }

        /**
         * @brief 为指定代次预约邮箱槽位。
         * @param Value 测试中的 worker。
         * @param Generation 待提交命令所属的代次。
         * @return 成功返回槽位预约；关闭、代次不匹配或已满时返回对应结果。
         */
        [[nodiscard]] static auto ReserveMailboxPost(Worker& Value,
                                                     const Prism::GenerationId Generation) noexcept
            -> std::expected<Detail::Mailbox::Reservation, WorkerDispatchResult>
        {
            return Value.Mailbox_->ReservePost(Generation);
        }

        /**
         * @brief 发布已预约的命令并尝试通知 worker。
         * @param Value 提供预约的 worker。
         * @param Reserved 该 worker 尚未发布的槽位预约。
         * @param CommandValue 待提交的命令。
         * @return 邮箱的提交结果，不表示命令已执行。
         */
        [[nodiscard]] static auto PublishMailboxPost(Worker& Value, Detail::Mailbox::Reservation Reserved,
                                                     WorkerDispatchCommand CommandValue) noexcept
            -> WorkerDispatchResult
        {
            const auto Outcome =
                Value.Mailbox_->PublishReserved(std::move(Reserved), std::move(CommandValue));
            return Value.CompleteDispatch(Outcome.Result, Outcome.Published);
        }

        /**
         * @brief 查询内部邮箱是否已关闭。
         * @param Value 测试中的 worker。
         * @return 邮箱已关闭时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto IsMailboxClosed(const Worker& Value) noexcept
            -> bool
        {
            return Value.Mailbox_->IsClosed();
        }
    };
} // namespace Prism::Runtime
