/**
 * @file Callback.hpp
 * @brief 正式结果及 Asio 关联属性的窄完成适配器。
 */
#pragma once
#include <Prism/Contracts/Io/Result.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Infra/Fault/Category.hpp>
#include <Prism/Network/Transport/Io/Allocator.hpp>

#include <boost/asio/any_completion_handler.hpp>
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/associated_allocator.hpp>
#include <boost/asio/associated_cancellation_slot.hpp>
#include <boost/asio/associated_executor.hpp>
#include <boost/asio/bind_allocator.hpp>
#include <boost/asio/bind_executor.hpp>
#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/detail/config.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/recycling_allocator.hpp>
#include <boost/asio/strand.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <atomic>
#include <concepts>
#include <cstddef>
#include <exception>
#include <limits>
#include <memory>
#include <new>
#include <type_traits>
#include <utility>

namespace Prism::Transport::Detail
{
    /** @brief 复用 64 KiB 多缓冲读取暂存区，避免逐次堆分配。 */
    struct ScatterCache final
    {
        /** @brief 多缓冲读取暂存区的最大字节数。 */
        static constexpr std::size_t Capacity{64U * 1024U};
        /** @brief 缓存的空闲暂存块；非空时由本对象拥有。 */
        std::atomic<std::byte*> Slot{nullptr};

        /** @brief 释放仍保留在缓存中的暂存块。 */
        ~ScatterCache() noexcept
        {
            delete[] Slot.load(std::memory_order_relaxed);
        }

        /**
         * @brief 取得一个可用暂存块，优先复用缓存。
         * @return 拥有型 64 KiB 暂存块，分配失败时返回空指针。
         */
        [[nodiscard]] auto Acquire() noexcept
            -> std::unique_ptr<std::byte[]>
        {
            if (auto* Cached = Slot.exchange(nullptr, std::memory_order_acquire))
            {
                return std::unique_ptr<std::byte[]>(Cached);
            }
            return std::unique_ptr<std::byte[]>(new (std::nothrow) std::byte[Capacity]);
        }

        /**
         * @brief 归还暂存块以供后续读取复用；槽位已满时直接释放。
         * @param Buffer 按值归还的暂存块。
         */
        auto Release(std::unique_ptr<std::byte[]> Buffer) noexcept
            -> void
        {
            if (!Buffer)
            {
                return;
            }
            std::byte* Expected = nullptr;
            if (Slot.compare_exchange_strong(Expected, Buffer.get(), std::memory_order_release,
                    std::memory_order_relaxed))
            {
                (void)Buffer.release();
            }
        }
    };

    /**
     * @brief 在 Asio 边界转换失败信息。
     * @param Failure 待转换的失败，优先使用其中的原生错误。
     * @return 优先映射原生错误；否则返回由失败码映射的 Asio 错误码。
     */
    [[nodiscard]] auto ToAsioFailure(const Prism::Fault::Failure& Failure)
        -> boost::system::error_code;

    /** @brief 一次性 IoResult completion；allocator_type 独立持有关联分配器材料，供异步操作分配使用。 */
    class IoCallback final
    {
        /** @brief 接收 I/O 结果的类型擦除处理器。 */
        using ErasedHandler = boost::asio::any_completion_handler<void(Prism::IoResult)>;

    public:
        /** @brief 处理器关联执行器的类型。 */
        using executor_type = boost::asio::associated_executor_t<ErasedHandler>;
        /** @brief 独立保活材料的关联分配器类型。 */
        using allocator_type = CompletionAllocator<std::byte>;
        /** @brief 处理器关联取消槽的类型。 */
        using cancellation_slot_type = boost::asio::associated_cancellation_slot_t<ErasedHandler>;
        /** @brief 创建空完成处理器。 */
        IoCallback() noexcept = default;

        /**
         * @brief 移交完成处理器和分配器材料。
         * @param Value 被移交的处理器。
         */
        IoCallback(IoCallback&& Value) noexcept;

        /**
         * @brief 丢弃当前处理器并移交另一处理器。
         * @param Value 被移交的处理器；自赋值时保持原状。
         * @return 当前对象的引用。
         */
        auto operator=(IoCallback&& Value) noexcept -> IoCallback&;

        /**
         * @brief 丢弃未调用的处理器及其分配，再释放材料所有权。
         * @param 1 用于置空的空指针标记。
         * @return 当前对象的引用。
         */
        auto operator=(std::nullptr_t) noexcept -> IoCallback&;

        /**
         * @brief 禁止复制一次性处理器。
         * @param 1 被禁止复制的处理器。
         */
        IoCallback(const IoCallback&) = delete;

        /**
         * @brief 禁止复制赋值一次性处理器。
         * @param 1 被禁止复制的处理器。
         * @return 操作已删除，无法调用。
         */
        auto operator=(const IoCallback&) -> IoCallback& = delete;

        /**
         * @brief 接管类型化完成处理器及其关联分配器。
         * @tparam Handler 原处理器类型。
         * @param Callback 待接管的类型化处理器。
         */
        template <class Handler>
            requires(!std::same_as<std::remove_cvref_t<Handler>, IoCallback> &&
                        !std::same_as<std::remove_cvref_t<Handler>, ErasedHandler>)
        IoCallback(Handler&& Callback)
            : Allocator_(CaptureCompletionAllocator(
                  boost::asio::get_associated_allocator(Callback, boost::asio::recycling_allocator<void>()))),
              Handler_(MakeErasedHandler(Allocator_, std::forward<Handler>(Callback)))
        {
        }

        /**
         * @brief 禁止从类型擦除处理器构造。
         * @param 1 被禁止接管的类型擦除处理器。
         */
        IoCallback(ErasedHandler&&) = delete;
        /**
         * @brief 查询是否持有处理器。
         * @return 持有处理器时返回 true，否则返回 false。
         */
        [[nodiscard]] explicit operator bool() const noexcept;
        /**
         * @brief 查询是否为空处理器。
         * @return 为空时返回 true，否则返回 false。
         */
        [[nodiscard]] auto operator!() const noexcept
            -> bool;

        /**
         * @brief 查询处理器的关联执行器。
         * @return 处理器关联执行器。
         */
        [[nodiscard]] auto get_executor() const noexcept
            -> executor_type;

        /**
         * @brief 查询处理器的关联分配器。
         * @return 按值返回保活材料的分配器。
         */
        [[nodiscard]] auto get_allocator() const noexcept
            -> allocator_type;

        /**
         * @brief 查询处理器的关联取消槽。
         * @return 处理器关联取消槽。
         */
        [[nodiscard]] auto get_cancellation_slot() const noexcept
            -> cancellation_slot_type;

        /**
         * @brief 直接向持有的一次性处理器交付结果。
         * @param Result 同次操作的字节数和失败；调用前须确认处理器非空。
         */
        auto operator()(Prism::IoResult Result)
            -> void;

    private:
        /**
         * @brief 拆包 any_io_executor 中的轻量具体执行器再构造 any_completion_handler，避免 any_completion_executor 72 字节堆分配。
         * @tparam Handler 原始完成处理器类型。
         * @param Allocator 关联分配器。
         * @param Callback 原始完成处理器。
         * @return 适配 SOO 的类型擦除完成处理器。
         */
        template <class Handler>
        [[nodiscard]] static auto MakeErasedHandler(const allocator_type& Allocator, Handler&& Callback)
            -> ErasedHandler
        {
            using Ex = boost::asio::associated_executor_t<std::remove_cvref_t<Handler>>;
            if constexpr (std::same_as<Ex, boost::asio::any_io_executor>)
            {
                using UntrackedIo = boost::asio::io_context::executor_type;
                using TrackedIo = Prism::Executor::TrackedIoExecutor;
                const auto Executor = boost::asio::get_associated_executor(Callback);
                if (const auto* Serial = Executor.template target<Prism::Executor::SerialIoExecutor>())
                {
                    return ErasedHandler(boost::asio::bind_executor(*Serial,
                        boost::asio::bind_allocator(Allocator, std::forward<Handler>(Callback))));
                }
                if (const auto* Serial =
                        Executor.template target<Prism::Executor::BasicSerialIoExecutor<TrackedIo>>())
                {
                    return ErasedHandler(
                        boost::asio::bind_executor(Prism::Executor::SerialIoExecutor(Serial->context().get_executor()),
                            boost::asio::bind_allocator(Allocator, std::forward<Handler>(Callback))));
                }
                if (const auto* Strand = Executor.template target<boost::asio::strand<UntrackedIo>>())
                {
                    return ErasedHandler(boost::asio::bind_executor(*Strand,
                        boost::asio::bind_allocator(Allocator, std::forward<Handler>(Callback))));
                }
                if (const auto* Strand = Executor.template target<boost::asio::strand<TrackedIo>>())
                {
                    const auto Normalized =
                        boost::asio::prefer(*Strand, boost::asio::execution::outstanding_work.untracked);
                    return ErasedHandler(boost::asio::bind_executor(Normalized,
                        boost::asio::bind_allocator(Allocator, std::forward<Handler>(Callback))));
                }
                if (const auto* Io = Executor.template target<UntrackedIo>())
                {
                    return ErasedHandler(boost::asio::bind_executor(*Io,
                        boost::asio::bind_allocator(Allocator, std::forward<Handler>(Callback))));
                }
                if (const auto* Io = Executor.template target<TrackedIo>())
                {
                    return ErasedHandler(boost::asio::bind_executor(Io->context().get_executor(),
                        boost::asio::bind_allocator(Allocator, std::forward<Handler>(Callback))));
                }
            }
            return ErasedHandler(boost::asio::bind_allocator(Allocator, std::forward<Handler>(Callback)));
        }

        /** @brief 完成处理器使用的关联分配器；自定义材料可独立保活。 */
        allocator_type Allocator_;
        /** @brief 待调用或丢弃的一次性类型擦除处理器。 */
        ErasedHandler Handler_;
    };

    /**
     * @brief 持有完成处理器并转交其关联属性。
     * @tparam Handler 被持有的完成处理器类型。
     * @details 不拥有处理器借用的缓冲区。
     */
    template <class Handler>
    class AssociatedCompletion
    {
    public:
        /** @brief 被持有处理器的关联执行器类型。 */
        using executor_type = boost::asio::associated_executor_t<Handler>;
        /** @brief 被持有处理器的关联分配器类型。 */
        using allocator_type = boost::asio::associated_allocator_t<Handler>;
        /** @brief 被持有处理器的关联取消槽类型。 */
        using cancellation_slot_type = boost::asio::associated_cancellation_slot_t<Handler>;

        /**
         * @brief 接管完成处理器。
         * @param Completion 按值接管的处理器。
         */
        explicit AssociatedCompletion(Handler Completion) : Handler_(std::move(Completion))
        {
        }

        /**
         * @brief 查询持有处理器的关联执行器。
         * @return 持有处理器的关联执行器。
         */
        [[nodiscard]] auto get_executor() const noexcept
            -> executor_type
        {
            return boost::asio::get_associated_executor(Handler_);
        }

        /**
         * @brief 查询持有处理器的关联分配器。
         * @return 持有处理器的关联分配器。
         */
        [[nodiscard]] auto get_allocator() const noexcept
            -> allocator_type
        {
            return boost::asio::get_associated_allocator(Handler_);
        }

        /**
         * @brief 查询持有处理器的关联取消槽。
         * @return 持有处理器的关联取消槽。
         */
        [[nodiscard]] auto get_cancellation_slot() const noexcept
            -> cancellation_slot_type
        {
            return boost::asio::get_associated_cancellation_slot(Handler_);
        }

    protected:
        /** @brief 共享关联属性并等待交付的处理器。 */
        Handler Handler_;
    };

    /**
     * @brief 将 Asio 完成值转换为 IoResult 并交付。
     * @details 保留同次字节数与原生错误。
     * @note 交付次数和时机由实际发起链保证。
     */
    class NativeCompletion final : public AssociatedCompletion<IoCallback>
    {
    public:
        /**
         * @brief 接管结果处理器。
         * @param Handler 接收转换结果的处理器。
         */
        explicit NativeCompletion(IoCallback Handler);

        /**
         * @brief 交付没有字节数的完成结果。
         * @param Error Asio 错误码，字节数按零交付。
         */
        auto operator()(boost::system::error_code Error)
            -> void;

        /**
         * @brief 交付包含字节数的完成结果。
         * @param Error Asio 错误码。
         * @param Bytes 同次操作完成的字节数。
         */
        auto operator()(boost::system::error_code Error, std::size_t Bytes)
            -> void;
    };

    /**
     * @brief 持有完成处理器和结果以供队列交付。
     * @details 交付保留处理器的关联属性。
     */
    class ResultDelivery final : public AssociatedCompletion<IoCallback>
    {
    public:
        /**
         * @brief 接管处理器和待交付结果。
         * @param Handler 结果处理器。
         * @param Result 待交付的结果。
         */
        ResultDelivery(IoCallback Handler, Prism::IoResult Result);

        /** @brief 调用持有的处理器并交付结果。 */
        auto operator()()
            -> void;

    private:
        /** @brief 等待交付的结果。 */
        Prism::IoResult Result_;
    };

    /**
     * @brief 将结果处理器投递到指定执行器。
     * @param QueueExecutor 接收投递的执行器。
     * @param Handler 按值接管的处理器；为空时不投递。
     * @param Result 按值接管的完成结果。
     * @details 交付沿用处理器的关联属性。
     */
    auto PostResult(boost::asio::any_io_executor QueueExecutor, IoCallback Handler, Prism::IoResult Result)
        -> void;

    /**
     * @brief 持有原执行器，并将结果投递给用户处理器。
     * @details 最终交付使用处理器的关联执行器。
     */
    class OriginalCompletion final : public AssociatedCompletion<IoCallback>
    {
    public:
        /** @brief 保存中间状态机原执行器的类型。 */
        using executor_type = boost::asio::any_io_executor;
        /**
         * @brief 接管原执行器和用户处理器。
         * @param Executor 中间状态机使用的执行器。
         * @param Handler 接收结果的处理器。
         */
        OriginalCompletion(executor_type Executor, IoCallback Handler);

        /**
         * @brief 查询结果投递使用的原执行器。
         * @return 所保存的原执行器。
         */
        [[nodiscard]] auto get_executor() const noexcept
            -> executor_type;

        /**
         * @brief 投递完成结果。
         * @param Result 要交付的结果。
         */
        auto operator()(Prism::IoResult Result)
            -> void;

    private:
        /** @brief 用于投递结果的原执行器。 */
        executor_type Executor_;
    };

    /**
     * @brief 持有处理器并提供支持完全取消的子状态。
     * @details 交付时同步调用持有的处理器。
     */
    class QueuedCompletion final : public AssociatedCompletion<IoCallback>
    {
    public:
        /** @brief 子取消状态所用的取消槽类型。 */
        using cancellation_slot_type = boost::asio::cancellation_slot;
        /**
         * @brief 接管处理器并建立子取消状态。
         * @param Handler 接收结果的处理器。
         */
        explicit QueuedCompletion(IoCallback Handler);

        /**
         * @brief 查询子取消状态的取消槽。
         * @return 子取消槽。
         */
        [[nodiscard]] auto get_cancellation_slot() const noexcept
            -> cancellation_slot_type;

        /**
         * @brief 取得子取消状态。
         * @return 按值返回的取消状态。
         */
        [[nodiscard]] auto Cancellation() const noexcept
            -> boost::asio::cancellation_state;

        /**
         * @brief 向处理器交付结果。
         * @param Result 要交付的结果。
         */
        auto operator()(Prism::IoResult Result)
            -> void;

    private:
        /** @brief 为队列操作建立的子取消状态。 */
        boost::asio::cancellation_state Cancellation_;
    };

    /** @brief 作用域退出时将暂存块归还给共享缓存。 */
    struct ScatterGuard final
    {
        /** @brief 归还目标缓存，为空时不归还。 */
        std::shared_ptr<ScatterCache> Pool;
        /** @brief 当前持有的暂存块。 */
        std::unique_ptr<std::byte[]> Storage;

        /** @brief 若同时持有缓存和暂存块则归还。 */
        ~ScatterGuard()
        {
            if (Pool && Storage)
            {
                Pool->Release(std::move(Storage));
            }
        }
    };

    /**
         * @brief 配置组合操作的取消检查。
         * @tparam State 组合操作状态类型。
         * @param[in,out] Operation 待配置的操作状态。
         * @details 普通取消由操作结果返回。
         */
    template <class State>
    auto ConfigureIo(State& Operation)
        -> void
    {
        Operation.throw_if_cancelled(false);
        Operation.reset_cancellation_state(boost::asio::enable_total_cancellation());
    }
} // namespace Prism::Transport::Detail
