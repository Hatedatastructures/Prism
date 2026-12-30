/**
 * @file Strand.hpp
 * @brief 适配 any_io_executor 小对象优化的轻量 strand 构造辅助。
 * @details 优先用底层执行器构造 strand，避免小对象溢出。
 */
#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/execution/executor.hpp>
#include <boost/asio/execution/outstanding_work.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/prefer.hpp>
#include <boost/asio/query.hpp>
#include <boost/asio/require.hpp>
#include <boost/asio/strand.hpp>

#include <array>
#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>
#include <type_traits>
#include <utility>

namespace Prism::Executor
{
    static_assert(sizeof(boost::asio::strand<boost::asio::io_context::executor_type>) <=
            sizeof(boost::asio::execution::detail::any_executor_base::object_type),
        "strand<io_context::executor_type> must fit in any_io_executor SOO buffer");

    /** @brief 带 tracked 工作属性的 io_context 执行器类型。 */
    using TrackedIoExecutor = decltype(boost::asio::require(
        std::declval<boost::asio::io_context::executor_type>(),
        boost::asio::execution::outstanding_work.tracked));

    /**
     * @brief 面向单线程 worker io_context(1) 的零锁串行执行器包装。
     * @details 识别单线程 worker 域并免锁调度。
     */
    template <typename InnerExecutor = boost::asio::io_context::executor_type>
    class BasicSerialIoExecutor
    {
    public:
        /** @brief 被包装的底层 io_context 执行器类型。 */
        using inner_executor_type = InnerExecutor;

        /** @brief 默认构造空串行执行器。 */
        BasicSerialIoExecutor() noexcept = default;

        /**
         * @brief 从单线程 io_context 执行器构造零锁串行执行器。
         * @param Inner 须由单个 OS 线程驱动的 io_context 执行器。
         */
        explicit BasicSerialIoExecutor(InnerExecutor Inner) noexcept : Inner_(std::move(Inner))
        {
        }

        /** @brief 获取底层 io_context 执行器引用。 */
        [[nodiscard]] auto get_inner_executor() const noexcept -> const InnerExecutor&
        {
            return Inner_;
        }

        /** @brief 获取所属 io_context。 */
        [[nodiscard]] auto context() const noexcept -> boost::asio::io_context&
        {
            return Inner_.context();
        }

        /** @brief 判断当前线程是否正在驱动底层 io_context。 */
        [[nodiscard]] auto running_in_this_thread() const noexcept -> bool
        {
            return Inner_.running_in_this_thread();
        }

        /** @brief 直接向底层单线程 io_context 投递任务，无 strand 锁。 */
        template <typename Function>
        auto execute(Function&& Fn) const -> void
        {
            Inner_.execute(std::forward<Function>(Fn));
        }

        /** @brief 转发执行器属性查询到底层执行器。 */
        template <typename Property>
            requires boost::asio::can_query_v<const InnerExecutor&, Property>
        [[nodiscard]] decltype(auto) query(const Property& Prop) const
            noexcept(boost::asio::is_nothrow_query_v<const InnerExecutor&, Property>)
        {
            return boost::asio::query(Inner_, Prop);
        }

        /** @brief 转发执行器属性要求并保持串行执行器包装类型。 */
        template <typename Property>
            requires boost::asio::can_require_v<const InnerExecutor&, Property>
        [[nodiscard]] auto require(const Property& Prop) const
            noexcept(boost::asio::is_nothrow_require_v<const InnerExecutor&, Property>)
        {
            using Result = std::decay_t<decltype(boost::asio::require(Inner_, Prop))>;
            return BasicSerialIoExecutor<Result>(boost::asio::require(Inner_, Prop));
        }

        /** @brief 转发执行器属性偏好并保持串行执行器包装类型。 */
        template <typename Property>
            requires boost::asio::can_prefer_v<const InnerExecutor&, Property>
        [[nodiscard]] auto prefer(const Property& Prop) const
            noexcept(boost::asio::is_nothrow_prefer_v<const InnerExecutor&, Property>)
        {
            using Result = std::decay_t<decltype(boost::asio::prefer(Inner_, Prop))>;
            return BasicSerialIoExecutor<Result>(boost::asio::prefer(Inner_, Prop));
        }

        /** @brief 比较两个串行执行器是否指向同一底层 io_context。 */
        friend auto operator==(const BasicSerialIoExecutor& Lhs, const BasicSerialIoExecutor& Rhs) noexcept
            -> bool = default;

    private:
        /** @brief 底层单线程 io_context 执行器。 */
        InnerExecutor Inner_{};
    };

    /** @brief 1 字节零分配三态 futex 互斥锁；无竞争时单指令原子操作，竞争时短暂自旋后走内核休眠，避免抢占下自旋抖动与 MinGW winpthreads 句柄开销。 */
    class SpinMutex final
    {
    public:
        auto lock() noexcept -> void
        {
            std::uint8_t Expected = 0U;
            if (Locked_.compare_exchange_strong(Expected, 1U, std::memory_order_acquire,
                    std::memory_order_relaxed))
            {
                return;
            }
            for (std::uint32_t Spins = 0U; Spins < 16U; ++Spins)
            {
                if (Locked_.load(std::memory_order_relaxed) == 0U)
                {
                    Expected = 0U;
                    if (Locked_.compare_exchange_weak(Expected, 1U, std::memory_order_acquire,
                            std::memory_order_relaxed))
                    {
                        return;
                    }
                }
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(__i386)
                __builtin_ia32_pause();
#endif
            }
            while (Locked_.exchange(2U, std::memory_order_acquire) != 0U)
            {
                Locked_.wait(2U, std::memory_order_relaxed);
            }
        }

        auto unlock() noexcept -> void
        {
            if (Locked_.exchange(0U, std::memory_order_release) == 2U)
            {
                Locked_.notify_one();
            }
        }

    private:
        std::atomic<std::uint8_t> Locked_{0U};
    };

    /** @brief 默认未跟踪的零锁单线程 worker 执行器。 */
    using SerialIoExecutor = BasicSerialIoExecutor<boost::asio::io_context::executor_type>;

    static_assert(sizeof(SerialIoExecutor) <=
            sizeof(boost::asio::execution::detail::any_executor_base::object_type),
        "SerialIoExecutor must fit in any_io_executor SOO buffer");
    static_assert(boost::asio::execution::is_executor_v<SerialIoExecutor>,
        "SerialIoExecutor must satisfy boost::asio::execution::is_executor");

    /** @brief 检查指定属性位组合的 BasicSerialIoExecutor 并回调访问器。 */
    template <std::uintptr_t Bit, typename Visitor>
    [[nodiscard]] inline auto CheckSerialIoExecutorBit(const boost::asio::any_io_executor& Executor,
        Visitor&& Fn) noexcept -> bool
    {
        using Inner = boost::asio::io_context::basic_executor_type<std::allocator<void>, Bit>;
        if (const auto* Serial = Executor.target<BasicSerialIoExecutor<Inner>>())
        {
            Fn(*Serial);
            return true;
        }
        return false;
    }

    /** @brief 匹配所有属性位组合（blocking/relationship/outstanding_work）的 BasicSerialIoExecutor。 */
    template <typename Visitor>
    [[nodiscard]] inline auto VisitSerialIoExecutor(const boost::asio::any_io_executor& Executor,
        Visitor&& Fn) noexcept -> bool
    {
        return CheckSerialIoExecutorBit<0>(Executor, Fn) || CheckSerialIoExecutorBit<1>(Executor, Fn) ||
            CheckSerialIoExecutorBit<2>(Executor, Fn) || CheckSerialIoExecutorBit<3>(Executor, Fn) ||
            CheckSerialIoExecutorBit<4>(Executor, Fn) || CheckSerialIoExecutorBit<5>(Executor, Fn) ||
            CheckSerialIoExecutorBit<6>(Executor, Fn) || CheckSerialIoExecutorBit<7>(Executor, Fn);
    }

    /** @brief 检查指定属性位组合的 io_context::basic_executor_type 并回调访问器。 */
    template <std::uintptr_t Bit, typename Visitor>
    [[nodiscard]] inline auto CheckIoExecutorBit(const boost::asio::any_io_executor& Executor,
        Visitor&& Fn) noexcept -> bool
    {
        using Inner = boost::asio::io_context::basic_executor_type<std::allocator<void>, Bit>;
        if (const auto* Io = Executor.target<Inner>())
        {
            Fn(*Io);
            return true;
        }
        return false;
    }

    /** @brief 匹配所有属性位组合的 io_context::basic_executor_type。 */
    template <typename Visitor>
    [[nodiscard]] inline auto VisitIoExecutor(const boost::asio::any_io_executor& Executor,
        Visitor&& Fn) noexcept -> bool
    {
        return CheckIoExecutorBit<0>(Executor, Fn) || CheckIoExecutorBit<1>(Executor, Fn) ||
            CheckIoExecutorBit<2>(Executor, Fn) || CheckIoExecutorBit<3>(Executor, Fn) ||
            CheckIoExecutorBit<4>(Executor, Fn) || CheckIoExecutorBit<5>(Executor, Fn) ||
            CheckIoExecutorBit<6>(Executor, Fn) || CheckIoExecutorBit<7>(Executor, Fn);
    }

    /** @brief 检查指定属性位组合的 strand<io_context::basic_executor_type> 并回调访问器。 */
    template <std::uintptr_t Bit, typename Visitor>
    [[nodiscard]] inline auto CheckIoStrandBit(const boost::asio::any_io_executor& Executor,
        Visitor&& Fn) noexcept -> bool
    {
        using Inner = boost::asio::io_context::basic_executor_type<std::allocator<void>, Bit>;
        if (const auto* Strand = Executor.target<boost::asio::strand<Inner>>())
        {
            Fn(*Strand);
            return true;
        }
        return false;
    }

    /** @brief 匹配所有属性位组合的轻量 strand<io_context::basic_executor_type>。 */
    template <typename Visitor>
    [[nodiscard]] inline auto VisitIoStrand(const boost::asio::any_io_executor& Executor,
        Visitor&& Fn) noexcept -> bool
    {
        return CheckIoStrandBit<0>(Executor, Fn) || CheckIoStrandBit<1>(Executor, Fn) ||
            CheckIoStrandBit<2>(Executor, Fn) || CheckIoStrandBit<3>(Executor, Fn) ||
            CheckIoStrandBit<4>(Executor, Fn) || CheckIoStrandBit<5>(Executor, Fn) ||
            CheckIoStrandBit<6>(Executor, Fn) || CheckIoStrandBit<7>(Executor, Fn);
    }

    /**
     * @brief 复用已有串行执行器/strand，或优先拆包底层 io_context 执行器建立轻量 strand。
     * @param Executor 原执行器。
     * @return 若原执行器已是串行域或 strand 则原样返回，否则返回适配 SOO 的新 strand。
     */
    [[nodiscard]] inline auto MakeStrand(boost::asio::any_io_executor Executor)
        -> boost::asio::any_io_executor
    {
        if (VisitSerialIoExecutor(Executor, [](const auto&) noexcept {}) ||
            VisitIoStrand(Executor, [](const auto&) noexcept {}) ||
            Executor.target<boost::asio::strand<boost::asio::any_io_executor>>())
        {
            return Executor;
        }
        boost::asio::any_io_executor Result;
        if (VisitIoExecutor(Executor, [&Result](const auto& Io)
                { Result = boost::asio::make_strand(Io.context().get_executor()); }))
        {
            return Result;
        }
        return boost::asio::make_strand(std::move(Executor));
    }

    /**
     * @brief 总是创建新 strand，但对单线程 worker SerialIoExecutor 直接复用免锁，其余拆包适配 SOO。
     * @param Executor 原执行器。
     * @return 单线程 worker 执行器或新建的独立 strand。
     */
    [[nodiscard]] inline auto MakeNewStrand(boost::asio::any_io_executor Executor)
        -> boost::asio::any_io_executor
    {
        if (VisitSerialIoExecutor(Executor, [](const auto&) noexcept {}))
        {
            return Executor;
        }
        boost::asio::any_io_executor Result;
        if (VisitIoExecutor(Executor, [&Result](const auto& Io)
                { Result = boost::asio::make_strand(Io.context().get_executor()); }))
        {
            return Result;
        }
        if (VisitIoStrand(Executor, [&Result](const auto& Strand)
                { Result = boost::asio::make_strand(Strand.get_inner_executor().context().get_executor()); }))
        {
            return Result;
        }
        if (const auto* Strand = Executor.target<boost::asio::strand<boost::asio::any_io_executor>>())
        {
            return MakeNewStrand(Strand->get_inner_executor());
        }
        return boost::asio::make_strand(std::move(Executor));
    }

    /**
     * @brief 检查执行器是否为受支持的串行执行器或 strand 类型。
     * @param Executor 待检查的执行器。
     * @return 执行器为串行 worker 执行器或 strand 时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto IsStrand(const boost::asio::any_io_executor& Executor) noexcept
        -> bool
    {
        return VisitSerialIoExecutor(Executor, [](const auto&) noexcept {}) ||
            VisitIoStrand(Executor, [](const auto&) noexcept {}) ||
            Executor.target<boost::asio::strand<boost::asio::any_io_executor>>() != nullptr;
    }

    /**
     * @brief 检查当前线程是否正在运行给定串行执行器或 strand。
     * @param Executor 待检查的执行器。
     * @return 执行器为串行域/strand 且当前线程正在执行它时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto RunningInThisThread(const boost::asio::any_io_executor& Executor) noexcept
        -> bool
    {
        bool Running = false;
        if (VisitSerialIoExecutor(Executor,
                [&Running](const auto& Serial) noexcept { Running = Serial.running_in_this_thread(); }))
        {
            return Running;
        }
        if (VisitIoStrand(Executor,
                [&Running](const auto& Strand) noexcept { Running = Strand.running_in_this_thread(); }))
        {
            return Running;
        }
        if (const auto* Strand = Executor.target<boost::asio::strand<boost::asio::any_io_executor>>())
        {
            return Strand->running_in_this_thread();
        }
        return false;
    }

    /**
     * @brief 检查当前线程是否正在运行给定的串行执行器、strand 或底层 io_context。
     * @param Executor 待检查的执行器。
     * @return 任一受支持执行域正在当前线程运行时为 true，否则为 false。
     */
    [[nodiscard]] inline auto RunningInThisThreadOrIo(const boost::asio::any_io_executor& Executor) noexcept
        -> bool
    {
        if (RunningInThisThread(Executor))
        {
            return true;
        }
        bool Running = false;
        if (VisitIoExecutor(Executor,
                [&Running](const auto& Io) noexcept { Running = Io.running_in_this_thread(); }))
        {
            return Running;
        }
        return false;
    }

    /**
     * @brief 从串行执行器、strand 或 io_context 执行器中提取未跟踪的 io_context::executor_type。
     * @param Executor 待拆包的类型擦除执行器。
     * @return 提取到的底层 io_context 执行器，无法识别时返回空。
     */
    [[nodiscard]] inline auto ExtractIoExecutor(const boost::asio::any_io_executor& Executor) noexcept
        -> std::optional<boost::asio::io_context::executor_type>
    {
        std::optional<boost::asio::io_context::executor_type> Extracted;
        if (VisitSerialIoExecutor(Executor,
                [&Extracted](const auto& Serial) noexcept { Extracted = Serial.context().get_executor(); }))
        {
            return Extracted;
        }
        if (VisitIoExecutor(Executor,
                [&Extracted](const auto& Io) noexcept { Extracted = Io.context().get_executor(); }))
        {
            return Extracted;
        }
        if (VisitIoStrand(Executor, [&Extracted](const auto& Strand) noexcept
                { Extracted = Strand.get_inner_executor().context().get_executor(); }))
        {
            return Extracted;
        }
        if (const auto* Strand = Executor.target<boost::asio::strand<boost::asio::any_io_executor>>())
        {
            return ExtractIoExecutor(Strand->get_inner_executor());
        }
        return std::nullopt;
    }

    /**
     * @brief 以 1 字节自旋锁保护的轻量共享指针，规避 libstdc++ 16 桶全局 atomic<shared_ptr> 锁竞争。
     * @tparam T 托管对象类型。
     */
    template <class T>
    class SpinSharedPtr final
    {
    public:
        SpinSharedPtr() noexcept = default;
        explicit SpinSharedPtr(std::shared_ptr<T> Value) noexcept : Value_(std::move(Value))
        {
        }

        SpinSharedPtr(const SpinSharedPtr&) = delete;
        auto operator=(const SpinSharedPtr&) -> SpinSharedPtr& = delete;

        [[nodiscard]] auto load(std::memory_order = std::memory_order_seq_cst) const noexcept
            -> std::shared_ptr<T>
        {
            std::lock_guard Lock(Mutex_);
            return Value_;
        }

        auto store(std::shared_ptr<T> Next, std::memory_order = std::memory_order_seq_cst) noexcept
            -> void
        {
            std::shared_ptr<T> Old;
            {
                std::lock_guard Lock(Mutex_);
                Old = std::move(Value_);
                Value_ = std::move(Next);
            }
        }

        [[nodiscard]] auto exchange(std::shared_ptr<T> Next,
            std::memory_order = std::memory_order_seq_cst) noexcept
            -> std::shared_ptr<T>
        {
            std::lock_guard Lock(Mutex_);
            auto Old = std::move(Value_);
            Value_ = std::move(Next);
            return Old;
        }

    private:
        mutable SpinMutex Mutex_{};
        std::shared_ptr<T> Value_{};
    };

    /**
     * @brief 64 分片读者免跨核争用的只读为主共享指针，用于全局快照与协议绑定材料。
     * @tparam T 托管对象类型。
     */
    template <class T>
    class ShardedSharedPtr final
    {
        static constexpr std::size_t ShardCount{64U};

        struct alignas(64) ReaderShard final
        {
            mutable SpinMutex Mutex{};
        };

        [[nodiscard]] static auto ReaderSlot() noexcept
            -> std::size_t
        {
            static std::atomic<std::size_t> Next{0U};
            thread_local const std::size_t Slot =
                Next.fetch_add(1U, std::memory_order_relaxed) & (ShardCount - 1U);
            return Slot;
        }

    public:
        ShardedSharedPtr() noexcept = default;
        explicit ShardedSharedPtr(std::shared_ptr<T> Value) noexcept : Value_(std::move(Value))
        {
        }

        ShardedSharedPtr(const ShardedSharedPtr&) = delete;
        auto operator=(const ShardedSharedPtr&) -> ShardedSharedPtr& = delete;

        [[nodiscard]] auto load(std::memory_order = std::memory_order_seq_cst) const noexcept
            -> std::shared_ptr<T>
        {
            std::lock_guard Lock(Shards_[ReaderSlot()].Mutex);
            return Value_;
        }

        auto store(std::shared_ptr<T> Next, std::memory_order = std::memory_order_seq_cst) noexcept
            -> void
        {
            std::shared_ptr<T> Old;
            for (std::size_t Index = 0U; Index < ShardCount; ++Index)
                Shards_[Index].Mutex.lock();
            Old = std::move(Value_);
            Value_ = std::move(Next);
            for (std::size_t Index = ShardCount; Index > 0U; --Index)
                Shards_[Index - 1U].Mutex.unlock();
        }

    private:
        mutable std::array<ReaderShard, ShardCount> Shards_{};
        std::shared_ptr<T> Value_{};
    };
} // namespace Prism::Executor
