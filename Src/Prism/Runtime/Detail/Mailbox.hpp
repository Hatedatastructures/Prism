/**
 * @file Mailbox.hpp
 * @brief Worker 专用固定容量 MPSC mailbox 私有状态。
 */
#pragma once

#include <Prism/Infra/Support/EntityId.hpp>
#include <Prism/Runtime/Control/GenerationPublish.hpp>
#include <Prism/Runtime/PostCode.hpp>

#include <atomic>
#include <cstddef>
#include <expected>
#include <memory>

namespace Prism::Runtime
{
    class WorkHelp;
}

namespace Prism::Runtime::Detail
{
    /** @brief 为工作线程管理有界的多生产者、单消费者命令邮箱。 */
    class Mailbox final
    {
    public:
        /** @brief 邮箱传递的工作线程命令。 */
        using Command = WorkerDispatchCommand;

        /** @brief 配置邮箱容量和用于校验的代次发布源。 */
        struct Options final
        {
            /** @brief 请求的槽位数；零会调整为一。 */
            std::size_t Capacity{64};
            /** @brief 没有代次发布源时用于校验的代次。 */
            Prism::GenerationId Generation{};
            /** @brief 用于检查活动及保留代次的可选发布源。 */
            std::shared_ptr<GenPublish> Publication;
        };

        /** @brief 一次入队尝试的业务结果与实际槽位发布事实。 */
        struct PostOutcome final
        {
            /** @brief 提交命令得到的结果。 */
            WorkerDispatchResult Result{WorkerDispatchResult::Closed};
            /** @brief 是否发布了预留槽位；关闭竞争时该槽位可为空命令。 */
            bool Published{false};
        };

        /** @brief `Tail_` 已预留、槽位尚待发布的线性化票据。 */
        struct Reservation final
        {
            /** @brief 已预留的队尾位置。 */
            std::size_t Position{0};
        };

        /** @brief 使用默认容量和代次创建邮箱。 */
        Mailbox();

        /**
         * @brief 按配置创建固定容量邮箱。
         * @param Value 容量、代次及可选发布源。
         */
        explicit Mailbox(Options Value);

        /** @brief 销毁邮箱及其槽位；调用方须先结束对邮箱的并发访问。 */
        ~Mailbox() noexcept;

        /**
         * @brief 禁止复制邮箱。
         * @param 1 被禁止复制的邮箱。
         */
        Mailbox(const Mailbox&) = delete;

        /**
         * @brief 禁止复制赋值邮箱。
         * @param 1 被禁止复制的邮箱。
         * @return 操作已删除，无法调用。
         */
        auto operator=(const Mailbox&) -> Mailbox& = delete;

        /**
         * @brief 禁止移动邮箱。
         * @param 1 被禁止移动的邮箱。
         */
        Mailbox(Mailbox&&) = delete;

        /**
         * @brief 禁止移动赋值邮箱。
         * @param 1 被禁止移动的邮箱。
         * @return 操作已删除，无法调用。
         */
        auto operator=(Mailbox&&) -> Mailbox& = delete;

        /**
         * @brief 尝试向邮箱提交命令。
         * @param Generation 命令所属代次。
         * @param CommandValue 按值接收的命令。
         * @return 返回提交、关闭、代次拒绝或容量已满的结果；提交只表示槽位发布。
         */
        [[nodiscard]] auto Post(Prism::GenerationId Generation, Command CommandValue) noexcept
            -> WorkerDispatchResult;

        /**
         * @brief 尝试提交命令并报告槽位是否发布。
         * @param Generation 命令所属代次。
         * @param CommandValue 按值接收的命令。
         * @return 返回提交结果及槽位发布状态。
         */
        [[nodiscard]] auto TryPost(Prism::GenerationId Generation, Command CommandValue) noexcept
            -> PostOutcome;

        /**
         * @brief 由消费者尝试取出队首已发布的槽位。
         * @param[out] CommandValue 接收槽位中的命令；关闭竞争时可能为空命令，未取到时不改变。
         * @return 队首槽位已发布时返回 true，否则返回 false。
         */
        [[nodiscard]] auto TryReceive(Command& CommandValue) noexcept
            -> bool;

        /**
         * @brief 查询当前队首槽位是否已发布。
         * @return 已发布时返回 true，否则返回 false。
         */
        [[nodiscard]] auto HasPublished() const noexcept
            -> bool;

        /** @brief 标记邮箱关闭；并发提交仍可能受理或发布空槽，不等待消费结束。 */
        auto Close() noexcept
            -> void;

        /**
         * @brief 查询邮箱关闭标志。
         * @return 已关闭时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsClosed() const noexcept
            -> bool;

        /**
         * @brief 查询邮箱槽位容量。
         * @return 配置生效后的槽位数。
         */
        [[nodiscard]] auto Capacity() const noexcept
            -> std::size_t;

        /**
         * @brief 估算已预留但尚未消费的槽位数。
         * @return 按队首和队尾采样计算的槽位数。
         */
        [[nodiscard]] auto Size() const noexcept
            -> std::size_t;

        /**
         * @brief 读取当前代次或配置的后备代次。
         * @return 发布源存在当前代次时返回其标识，否则返回后备标识。
         */
        [[nodiscard]] auto Generation() const noexcept
            -> Prism::GenerationId;

    private:
        friend class Prism::Runtime::WorkHelp;

        /** @brief 保存邮箱槽位的序号与命令。 */
        struct Slot final
        {
            /** @brief 用于判断槽位是否已发布的序号。 */
            std::atomic<std::size_t> Sequence{0};
            /** @brief 槽位中等待消费者取出的命令。 */
            Command Value{};
        };

        /**
         * @brief 检查关闭状态、代次和容量并预留队尾位置。
         * @param Generation 命令所属代次。
         * @return 成功时返回预约；关闭、代次不符或已满时返回相应结果。
         */
        [[nodiscard]] auto ReservePost(Prism::GenerationId Generation) noexcept
            -> std::expected<Reservation, WorkerDispatchResult>;

        /**
         * @brief 发布已预留的槽位。
         * @param Reserved 尚未发布的队尾预约。
         * @param CommandValue 按值接收的命令。
         * @return 返回命令受理或关闭结果，并标记槽位已发布。
         */
        [[nodiscard]] auto PublishReserved(Reservation Reserved, Command CommandValue) noexcept
            -> PostOutcome;

        /** @brief 生效的槽位容量。 */
        const std::size_t Capacity_;
        /** @brief 没有当前发布代次时使用的后备代次。 */
        const Prism::GenerationId Generation_;
        /** @brief 用于代次校验的可选发布源。 */
        std::shared_ptr<GenPublish> Publication_;
        /** @brief 固定容量的环形槽位数组。 */
        std::unique_ptr<Slot[]> Slots_;
        /** @brief 消费者下一次读取的位置。 */
        alignas(64) std::atomic<std::size_t> Head_{0};
        /** @brief 生产者下一次预留的位置。 */
        alignas(64) std::atomic<std::size_t> Tail_{0};
        /** @brief 邮箱是否已标记关闭。 */
        alignas(64) std::atomic<bool> Closed_{false};
    };
} // namespace Prism::Runtime::Detail
