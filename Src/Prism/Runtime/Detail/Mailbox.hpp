/**
 * @file Mailbox.hpp
 * @brief Worker 专用固定容量 MPSC mailbox 私有状态。
 */
#pragma once

#include <Prism/Foundation/Identifier/Id.hpp>
#include <Prism/Runtime/GenerationPublication.hpp>
#include <Prism/Runtime/WorkerDispatchResult.hpp>

#include <atomic>
#include <cstddef>
#include <expected>
#include <memory>

namespace Prism::Runtime
{
    class WorkerTestAccess;
}

namespace Prism::Runtime::Detail
{
    class Mailbox final
    {
    public:
        using Command = WorkerDispatchCommand;

        struct Options final
        {
            std::size_t Capacity{64};
            Prism::GenerationId Generation{};
            std::shared_ptr<GenerationPublication> Publication;
        };

        /** @brief 一次入队尝试的业务结果与实际槽位发布事实。 */
        struct PostOutcome final
        {
            WorkerDispatchResult Result{WorkerDispatchResult::Closed};
            bool Published{false};
        };

        /** @brief `Tail_` 已预留、槽位尚待发布的线性化票据。 */
        struct Reservation final
        {
            std::size_t Position{0};
        };

        Mailbox();
        explicit Mailbox(Options Value);
        ~Mailbox() noexcept;
        Mailbox(const Mailbox&) = delete;
        auto operator=(const Mailbox&) -> Mailbox& = delete;
        Mailbox(Mailbox&&) = delete;
        auto operator=(Mailbox&&) -> Mailbox& = delete;

        [[nodiscard]] auto Post(Prism::GenerationId Generation, Command CommandValue) noexcept
            -> WorkerDispatchResult;
        [[nodiscard]] auto TryPost(Prism::GenerationId Generation, Command CommandValue) noexcept
            -> PostOutcome;
        [[nodiscard]] auto TryReceive(Command& CommandValue) noexcept -> bool;
        [[nodiscard]] auto HasPublished() const noexcept -> bool;
        auto Close() noexcept -> void;
        [[nodiscard]] auto IsClosed() const noexcept -> bool;
        [[nodiscard]] auto Capacity() const noexcept -> std::size_t;
        [[nodiscard]] auto Size() const noexcept -> std::size_t;
        [[nodiscard]] auto Generation() const noexcept -> Prism::GenerationId;

    private:
        friend class Prism::Runtime::WorkerTestAccess;

        struct Slot final
        {
            std::atomic<std::size_t> Sequence{0};
            Command Value{};
        };

        [[nodiscard]] auto ReservePost(Prism::GenerationId Generation) noexcept
            -> std::expected<Reservation, WorkerDispatchResult>;
        [[nodiscard]] auto PublishReserved(Reservation Reserved, Command CommandValue) noexcept
            -> PostOutcome;

        const std::size_t Capacity_;
        const Prism::GenerationId Generation_;
        std::shared_ptr<GenerationPublication> Publication_;
        std::unique_ptr<Slot[]> Slots_;
        std::atomic<std::size_t> Head_{0};
        std::atomic<std::size_t> Tail_{0};
        std::atomic<bool> Closed_{false};
    };
} // namespace Prism::Runtime::Detail
