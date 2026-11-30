/** @file ConnectionLifetime.hpp @brief 连接两方向的取消、操作持有和关闭排空。 */
#pragma once

#include <Prism/Transport/IByteStream.hpp>

#include <boost/asio/async_result.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/deferred.hpp>

#include <array>
#include <cassert>
#include <cstddef>
#include <memory>
#include <new>
#include <optional>
#include <thread>
#include <type_traits>
#include <utility>

namespace Prism::Transport
{
    /**
     * @brief 绑定一个 worker 的连接生命周期；每个方向只允许取得一次 guard。
     * @details owner 必须在原 executor 上调用成员，并持有本对象到两个 guard 及 Drain 均退出。
     *          Cancel 向每个方向各自的 cancellation slot 发送取消；guard 只在整条泵退出后归还，
     *          因而不会按数据块申请或释放预约。BeginDrain 在关闭路径封止并取消连接；若还有 guard，
     *          owner 关闭取消异常并等待 WaitForIdle 完成；等待本身不监听调用者取消。等待 handler
     *          只在关闭路径构造，最后一项 I/O 退出后回到原 worker 排队交付，避免在 guard 析构栈恢复。
     *          若关闭通知无法排队，等待者继续保留 owner，不会把未完成的排空当作成功。
     *          本对象不拥有 stream，不执行半关闭或最终 socket close；连接 owner 在排空后关闭。
     */
    class ConnectionLifetime final
    {
    public:
        enum class Direction : std::size_t
        {
            First = 0,
            Second = 1
        };

        /** @brief 独占一个方向的泵预约；持有至该泵和其实际 I/O 退栈。 */
        class IoGuard final
        {
        public:
            IoGuard(const IoGuard&) = delete;
            auto operator=(const IoGuard&) -> IoGuard& = delete;
            IoGuard(IoGuard&& Other) noexcept;
            auto operator=(IoGuard&& Other) noexcept -> IoGuard&;
            ~IoGuard();

        private:
            friend class ConnectionLifetime;
            IoGuard(ConnectionLifetime& Owner, std::size_t Index) noexcept;
            auto Release() noexcept -> void;
            ConnectionLifetime* Owner_;
            std::size_t Index_;
        };

        /**
         * @brief 一次取得的两个方向预约，可从握手 owner 移交给 relay。
         * @details 两个 guard 必须在原 worker 退出实际 I/O 后释放；本对象借用 Lifetime，
         *          调用者须保活该 Lifetime。移动后原对象不再拥有预约。
         */
        class Directions final
        {
        public:
            Directions(const Directions&) = delete;
            auto operator=(const Directions&) -> Directions& = delete;
            Directions(Directions&& Other) noexcept;
            auto operator=(Directions&& Other) noexcept -> Directions&;

            /** @brief 验证两个方向仍完整且属于指定连接。 */
            [[nodiscard]] auto IsFor(const ConnectionLifetime& Owner) const noexcept -> bool;
            /** @brief 一次性移交第一方向预约；重复调用返回空。 */
            [[nodiscard]] auto TakeFirst() noexcept -> std::optional<IoGuard>;
            /** @brief 一次性移交第二方向预约；重复调用返回空。 */
            [[nodiscard]] auto TakeSecond() noexcept -> std::optional<IoGuard>;

        private:
            friend class ConnectionLifetime;
            Directions(ConnectionLifetime& Owner, IoGuard First, IoGuard Second) noexcept;
            ConnectionLifetime* Owner_;
            std::optional<IoGuard> First_;
            std::optional<IoGuard> Second_;
        };

        explicit ConnectionLifetime(Net::any_io_executor Executor);
        ConnectionLifetime(const ConnectionLifetime&) = delete;
        auto operator=(const ConnectionLifetime&) -> ConnectionLifetime& = delete;
        ~ConnectionLifetime();

        /** @brief 原子预约两个方向，供握手和 relay 依次持有；失败不消费任何方向。 */
        [[nodiscard]] auto AcquireDirections() noexcept -> std::optional<Directions>;
        /** @brief 返回方向取消槽；必须在同一执行域为对应泵绑定一次。 */
        [[nodiscard]] auto Slot(Direction Value) noexcept -> Net::cancellation_slot;
        /** @brief 一次性发布取消，真实 I/O 完成和泵退出由 Drain 等待。 */
        auto Cancel() noexcept -> void;
        /** @brief 原 worker 查询持久取消状态；后启动的方向不得忽略早先的取消。 */
        [[nodiscard]] auto IsCanceled() const noexcept -> bool
        {
            return Canceled_;
        }
        /** @brief 返回连接固定的 worker 执行器；取消和排空必须在该执行域调用。 */
        [[nodiscard]] auto Executor() const noexcept -> Net::any_io_executor
        {
            return Executor_;
        }
        /** @brief 返回发送取消信号时的首个失败；失败不代替真实 I/O 排空。 */
        [[nodiscard]] auto CancellationFailure() const noexcept -> Prism::Fault::Failure
        {
            return CancellationFailure_;
        }
        /** @brief 封止并取消连接；返回 true 表示须在原执行域等待 WaitForIdle。
         * @details 取消失败通过 CancellationFailure 报告，不改变真实 I/O 排空要求。 */
        [[nodiscard]] auto BeginDrain() noexcept -> std::expected<bool, Prism::Fault::Failure>;
        /** @brief 仅在 BeginDrain 返回 true 后调用；调用者须先关闭 co_await 取消异常。 */
        [[nodiscard]] auto WaitForIdle()
        {
            auto Token = Net::deferred;
            return Net::async_initiate<decltype(Token), void()>([this](auto Handler) noexcept
                { InstallWaiter(std::move(Handler)); }, Token);
        }

    private:
        /** @brief 检查两个方向是否都仍可一次性预约。 */
        [[nodiscard]] auto CanAcquireDirections() const noexcept -> bool;
        auto Release(std::size_t Index) noexcept -> void;
        [[nodiscard]] auto IsIdle() const noexcept -> bool;
        template <class Handler>
        auto InstallWaiter(Handler HandlerValue) noexcept -> void
        {
            using Value = std::decay_t<Handler>;
            static_assert(sizeof(Value) <= WaiterCapacity && alignof(Value) <= alignof(std::max_align_t));
            static_assert(std::is_nothrow_move_constructible_v<Value>);
            assert(Draining_ && !Wake_);
            if (ExecutorThread_ == std::thread::id{})
                ExecutorThread_ = std::this_thread::get_id();
            std::construct_at(reinterpret_cast<Value*>(WaiterStorage_), std::move(HandlerValue));
            Wake_ = [](void* Storage)
            {
                auto* Held = std::launder(reinterpret_cast<Value*>(Storage));
                Value Completion(std::move(*Held));
                std::destroy_at(Held);
                std::move(Completion)();
            };
            if (IsIdle())
                QueueWake();
        }

        auto QueueWake() noexcept -> void;

        auto RecordCancellationFailure(Prism::Fault::Failure Failure) noexcept -> void
        {
            if (CancellationFailure_.Succeeded() && Failure.Failed())
                CancellationFailure_ = Failure;
        }

        static constexpr std::size_t WaiterCapacity = 128;
        Net::any_io_executor Executor_;
        std::array<Net::cancellation_signal, 2U> Signals_;
        bool Acquired_{false};
        std::array<bool, 2> Active_{};
        alignas(std::max_align_t) std::byte WaiterStorage_[WaiterCapacity];
        void (*Wake_)(void*){nullptr};
        bool Canceled_{false};
        bool Draining_{false};
        bool WakePosted_{false};
        std::thread::id ExecutorThread_{};
        Prism::Fault::Failure CancellationFailure_{};
    };
} // namespace Prism::Transport
