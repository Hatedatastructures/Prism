/**
 * @file ConnLifetime.hpp
 * @brief 连接两方向的取消、操作持有和关闭排空。
 */
#pragma once

#include <Prism/Network/Transport/Stream/ByteStream.hpp>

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
     * @brief 管理单个连接的双向预约、取消与排空。
     * @details 成员须在绑定的执行域调用。
     * @note owner 须保活本对象直到两个方向的预约和排空等待退出。
     *       本对象不拥有 stream，也不执行半关闭或最终 socket 关闭。
     */
    class ConnLifetime final
    {
    public:
        /** @brief 两个独立的泵方向。 */
        enum class Direction : std::size_t
        {
            /** @brief 第一个方向。 */
            First = 0,

            /** @brief 第二个方向。 */
            Second = 1
        };

        /**
         * @brief 独占一个方向的泵预约。
         * @note 调用方须保活被借用的 ConnLifetime，并持有预约至该泵及实际 I/O 退栈。
         */
        class IoGuard final
        {
        public:
            /**
             * @brief 禁止复制方向预约。
             * @param 1 被禁止复制的预约。
             */
            IoGuard(const IoGuard&) = delete;

            /**
             * @brief 禁止复制赋值方向预约。
             * @param 1 被禁止复制的预约。
             * @return 此操作已禁用。
             */
            auto operator=(const IoGuard&) -> IoGuard& = delete;

            /**
             * @brief 移交方向预约。
             * @param Other 移出预约的 guard。
             */
            IoGuard(IoGuard&& Other) noexcept;

            /**
             * @brief 释放当前预约并接管另一预约。
             * @param Other 移出预约的 guard。
             * @return 当前 guard。
             */
            auto operator=(IoGuard&& Other) noexcept -> IoGuard&;

            /** @brief 归还仍持有的方向预约。 */
            ~IoGuard();

        private:
            friend class ConnLifetime;

            /**
             * @brief 创建一个借用连接的方向预约。
             * @param Owner 须保活至预约归还的连接生命周期。
             * @param Index 方向索引，须对应已预约的方向。
             */
            IoGuard(ConnLifetime& Owner, std::size_t Index) noexcept;

            /** @brief 归还仍持有的预约，并清空连接指针。 */
            auto Release() noexcept
                -> void;

            /** @brief 借用的连接；移出或归还后为空。 */
            ConnLifetime* Owner_;
            /** @brief 持有的方向索引。 */
            std::size_t Index_;
        };

        /**
         * @brief 一次取得的两个方向预约，可从握手 owner 移交给 relay。
         * @details 调用方须保活所借用的 ConnLifetime。
         * @note 各方向须在对应泵及实际 I/O 退出后归还预约。
         */
        class Directions final
        {
        public:
            /**
             * @brief 禁止复制方向预约集合。
             * @param 1 被禁止复制的预约集合。
             */
            Directions(const Directions&) = delete;

            /**
             * @brief 禁止复制赋值方向预约集合。
             * @param 1 被禁止复制的预约集合。
             * @return 此操作已禁用。
             */
            auto operator=(const Directions&) -> Directions& = delete;

            /**
             * @brief 移交两个方向的剩余预约。
             * @param Other 移出预约的对象。
             */
            Directions(Directions&& Other) noexcept;

            /**
             * @brief 释放当前预约并接管另一对象的预约。
             * @param Other 移出预约的对象。
             * @return 当前对象。
             */
            auto operator=(Directions&& Other) noexcept -> Directions&;

            /**
             * @brief 检查两个方向的预约是否完整且属于指定连接。
             * @param Owner 要核对的连接生命周期。
             * @return 连接匹配且两个预约均在时为 true，否则为 false。
             */
            [[nodiscard]] auto IsFor(const ConnLifetime& Owner) const noexcept
                -> bool;

            /**
             * @brief 移交第一方向预约。
             * @return 尚未移出时返回 guard，否则返回空值。
             */
            [[nodiscard]] auto TakeFirst() noexcept
                -> std::optional<IoGuard>;

            /**
             * @brief 移交第二方向预约。
             * @return 尚未移出时返回 guard，否则返回空值。
             */
            [[nodiscard]] auto TakeSecond() noexcept
                -> std::optional<IoGuard>;

        private:
            friend class ConnLifetime;

            /**
             * @brief 接收同一连接的两个方向预约。
             * @param Owner 须保活至两个预约归还的连接生命周期。
             * @param First 按值接管的第一方向预约。
             * @param Second 按值接管的第二方向预约。
             */
            Directions(ConnLifetime& Owner, IoGuard First, IoGuard Second) noexcept;

            /** @brief 借用的连接；移出后为空。 */
            ConnLifetime* Owner_;
            /** @brief 尚未移出的第一方向预约。 */
            std::optional<IoGuard> First_;
            /** @brief 尚未移出的第二方向预约。 */
            std::optional<IoGuard> Second_;
        };

        /**
         * @brief 绑定连接的执行域。
         * @param Executor 取消和排空使用的执行器，调用方须保活其上下文。
         */
        explicit ConnLifetime(Net::any_io_executor Executor);

        /**
         * @brief 禁止复制连接生命周期。
         * @param 1 被禁止复制的对象。
         */
        ConnLifetime(const ConnLifetime&) = delete;

        /**
         * @brief 禁止复制赋值连接生命周期。
         * @param 1 被禁止复制的对象。
         * @return 此操作已禁用。
         */
        auto operator=(const ConnLifetime&) -> ConnLifetime& = delete;

        /** @brief 销毁生命周期；调用方须先归还方向预约并完成排空唤醒。 */
        ~ConnLifetime();

        /**
         * @brief 一次预约两个方向，供握手和 relay 依次持有。
         * @return 成功返回预约；已取消或已取得过预约时返回空值。
         */
        [[nodiscard]] auto AcquireDirections() noexcept
            -> std::optional<Directions>;

        /**
         * @brief 获取一个方向的取消槽。
         * @param Value 要绑定的方向。
         * @return 对应的取消槽；方向无效时返回空槽，使用期间须保活本对象。
         * @details 对应泵须在同一执行域绑定一次。
         */
        [[nodiscard]] auto Slot(Direction Value) noexcept
            -> Net::cancellation_slot;

        /** @brief 一次性向两个方向发布取消；重复调用不再发送，失败可通过 CancellationFailure 查询。 */
        auto Cancel() noexcept
            -> void;

        /**
         * @brief 查询是否已请求取消。
         * @return 已请求时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsCanceled() const noexcept
            -> bool
        {
            return Canceled_;
        }

        /**
         * @brief 获取连接绑定的执行器。
         * @return worker 执行器句柄。
         */
        [[nodiscard]] auto Executor() const noexcept
            -> Net::any_io_executor
        {
            return Executor_;
        }

        /**
         * @brief 查询取消派发或排空唤醒时记录的首个失败。
         * @return 首个失败；未记录失败时为成功值。
         * @details 失败不代替真实 I/O 排空。
         */
        [[nodiscard]] auto CancellationFailure() const noexcept
            -> Prism::Fault::Failure
        {
            return CancellationFailure_;
        }

        /**
         * @brief 停止后续方向预约并发送取消，开始排空。
         * @return 有方向预约在途时返回 true，已空闲时返回 false；已有排空等待时返回 Blocked。
         * @details 取消信号的失败单独记录。
         */
        [[nodiscard]] auto BeginDrain() noexcept
            -> std::expected<bool, Prism::Fault::Failure>;

        /**
         * @brief 等待所有方向预约归还。
         * @return 延迟发起的异步等待；完成表示方向预约均已归还且唤醒已执行。
         * @details 仅在 BeginDrain 返回 true 后调用。
         * @note 只允许一个等待者；调用方须关闭 co_await 的取消异常，并保活本对象至等待结束。
         */
        [[nodiscard]] auto WaitForIdle()
        {
            auto Token = Net::deferred;
            return Net::async_initiate<decltype(Token), void()>([this](auto Handler) noexcept
                { InstallWaiter(std::move(Handler)); }, Token);
        }

    private:
        /**
         * @brief 检查两个方向是否仍可一次性预约。
         * @return 尚未取消且从未预约时为 true，否则为 false。
         */
        [[nodiscard]] auto CanAcquireDirections() const noexcept
            -> bool;

        /**
         * @brief 归还一个已预约方向，必要时请求唤醒排空等待者。
         * @param Index 已预约方向的索引。
         */
        auto Release(std::size_t Index) noexcept
            -> void;

        /**
         * @brief 检查两个方向预约是否均已归还。
         * @return 均已归还时为 true，否则为 false。
         */
        [[nodiscard]] auto IsIdle() const noexcept
            -> bool;

        /**
         * @brief 安装唯一排空等待者，并在已空闲时请求唤醒。
         * @tparam Handler 完成处理器类型。
         * @param HandlerValue 按值接收的无参数完成处理器。
         * @note 处理器须满足预留存储的大小、对齐和无异常移动约束。
         */
        template <class Handler>
        auto InstallWaiter(Handler HandlerValue) noexcept
            -> void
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

        /** @brief 尝试投递或降级派发排空唤醒；两者均失败时记录错误。 */
        auto QueueWake() noexcept
            -> void;

        /**
         * @brief 尚无失败时记录第一个非成功错误。
         * @param Failure 待记录的失败值。
         */
        auto RecordCancellationFailure(Prism::Fault::Failure Failure) noexcept
            -> void
        {
            if (CancellationFailure_.Succeeded() && Failure.Failed())
                CancellationFailure_ = Failure;
        }

        /** @brief 内嵌等待处理器存储容量，单位为字节。 */
        static constexpr std::size_t WaiterCapacity = 128;
        /** @brief 绑定的连接执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 两个方向各自使用的取消信号。 */
        std::array<Net::cancellation_signal, 2U> Signals_;
        /** @brief 是否曾取得两个方向的预约。 */
        bool Acquired_{false};
        /** @brief 两个方向的预约是否尚未归还。 */
        std::array<bool, 2> Active_{};
        /** @brief 存放唯一排空等待处理器的对齐存储。 */
        alignas(std::max_align_t) std::byte WaiterStorage_[WaiterCapacity];
        /**
         * @brief 唤醒并销毁等待处理器的函数；无等待者时为空。
         * @param 1 等待处理器的存储地址。
         */
        void (*Wake_)(void*){nullptr};
        /** @brief 是否已请求取消。 */
        bool Canceled_{false};
        /** @brief 是否存在进行中的排空等待。 */
        bool Draining_{false};
        /** @brief 排空唤醒是否已投递或派发。 */
        bool WakePosted_{false};
        /** @brief 首次预约或排空时记录的线程，用于唤醒降级判断。 */
        std::thread::id ExecutorThread_{};
        /** @brief 首个取消派发或唤醒失败。 */
        Prism::Fault::Failure CancellationFailure_{};
    };
} // namespace Prism::Transport
