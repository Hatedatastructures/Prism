/**
 * @file Actions.hpp
 * @brief 载体的完整读写及异步操作发起实现。
 */
#pragma once

#include <Prism/Network/Transport/Io/Request.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/associated_allocator.hpp>
#include <boost/asio/associated_executor.hpp>
#include <boost/asio/async_result.hpp>
#include <boost/asio/bind_allocator.hpp>
#include <boost/asio/bind_executor.hpp>
#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/co_composed.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <cstddef>
#include <memory>
#include <span>
#include <tuple>
#include <utility>

namespace Prism
{
    /**
     * @brief 在一段顺序 I/O 期间持有载体预约。
     * @details 须在全部借用缓冲的操作返回后销毁。
     * @note 预约不能代替下层 I/O 完成或 Drain；它不负责取消或关闭，释放发生在原 executor。
     */
    class IoTransport::IoSequence final
    {
    public:
        /**
         * @brief 接管活动预约。
         * @param Operation 移入的本层活动预约。
         */
        explicit IoSequence(Transport::Detail::IoActivity::Operation Operation) noexcept;

        /**
         * @brief 禁止复制预约。
         * @param 1 不可复制的源预约。
         */
        IoSequence(const IoSequence&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 不可复制的源预约。
         * @return 此操作不可调用。
         */
        auto operator=(const IoSequence&) -> IoSequence& = delete;

        /**
         * @brief 移动预约。
         * @param 1 被移动的源预约。
         */
        IoSequence(IoSequence&&) noexcept = default;

        /** @brief 标记预约操作已返回，交由原执行域回收。 */
        ~IoSequence();

    private:
        /** @brief 顺序操作持有的本层活动预约。 */
        Transport::Detail::IoActivity::Operation Operation_;
    };

    /** @brief 保存完成处理器及其取消状态。 */
    struct IoTransport::ReadyCompletion final
    {
        /** @brief 保留关联属性的完成回调。 */
        Completion Handler;
        /** @brief 回调关联的取消状态。 */
        Net::cancellation_state Cancellation;
    };

    /** @brief 保存完整读取所需的载体和借用缓冲；缓冲须有效至完成处理返回。 */
    struct IoTransport::ReadInput final
    {
        /** @brief 完整读取期间保活的载体。 */
        std::shared_ptr<IoTransport> Carrier;
        /** @brief 借用的接收缓冲。 */
        std::span<std::byte> Buffer;
    };

    /** @brief 保存完整写入所需的载体和借用缓冲；缓冲须有效且不变至完成处理返回。 */
    struct IoTransport::WriteInput final
    {
        /** @brief 完整写入期间保活的载体。 */
        std::shared_ptr<IoTransport> Carrier;
        /** @brief 借用且须保持不变的输入缓冲。 */
        std::span<const std::byte> Buffer;
    };

    /** @brief 绑定处理器并发起载体操作或步骤。 */
    struct IoTransport::Initiation
    {
        /** @brief 发起期间保活的载体；可能为空。 */
        std::shared_ptr<IoTransport> Carrier;
        /** @brief 待发起的操作请求。 */
        Transport::Detail::IoRequest Input;
        /** @brief 回调无关联执行器时使用的执行器。 */
        ExecutorType Fallback;
        /** @brief 为 true 时复用已有预约发起步骤。 */
        bool IsStep{false};

        /**
         * @brief 绑定回调并发起操作或步骤。
         * @tparam Handler Asio 完成处理器类型。
         * @param Callback 接收 I/O 结果的处理器。
         */
        template <class Handler>
        auto operator()(Handler&& Callback)
            -> void
        {
            const auto Executor = Net::get_associated_executor(Callback, Fallback);
            Completion Bound(Net::bind_executor(Executor, std::forward<Handler>(Callback)));
            if (!Carrier)
            {
                PostResult(Fallback, std::move(Bound), {0, {Fault::Code::InvalidArgument}});
                return;
            }
            if (IsStep)
                Carrier->BeginStep(Input, std::move(Bound));
            else
                Carrier->Begin(Input, std::move(Bound));
        }
    };

    template <class Token>
    inline auto IoTransport::Initiate(Transport::Detail::IoRequest Input, Token&& Handler)
    {
        return Net::async_initiate<Token, void(IoResult)>(
            Initiation{weak_from_this().lock(), Input, Activity_->Executor(), false}, Handler);
    }

    template <class Token>
    inline auto IoTransport::Step(Transport::Detail::IoRequest Input, Token&& Handler)
    {
        return Net::async_initiate<Token, void(IoResult)>(
            Initiation{weak_from_this().lock(), Input, Activity_->Executor(), true}, Handler);
    }

    /**
     * @brief 在原执行域执行附加操作并处理发起前取消。
     * @tparam Work 附加操作的类型。
     */
    template <class Work>
    struct IoTransport::Auxiliary final : Transport::Detail::AssociatedCompletion<Completion>
    {
        /** @brief Asio 关联执行器所用的类型名。 */
        using executor_type = ExecutorType;
        /** @brief 启动附加操作的原执行域。 */
        ExecutorType Domain;
        /** @brief 等待调用的派生载体操作。 */
        Work Operation;
        /** @brief 发起前检查的取消状态。 */
        Net::cancellation_state Cancellation;

        /**
         * @brief 保存执行器、操作和已准备的回调。
         * @param Executor 接收任务的执行器。
         * @param Value 要调用的操作。
         * @param Ready 已包装的回调及取消状态。
         */
        Auxiliary(ExecutorType Executor, Work Value, ReadyCompletion Ready)
            : Transport::Detail::AssociatedCompletion<Completion>(std::move(Ready.Handler)),
              Domain(std::move(Executor)), Operation(std::move(Value)), Cancellation(Ready.Cancellation)
        {
        }

        /**
         * @brief 获取任务执行器。
         * @return 保存的原执行域执行器。
         */
        [[nodiscard]] auto get_executor() const noexcept
            -> executor_type
        {
            return Domain;
        }

        /** @brief 检查取消后调用操作，或异步交付取消结果。 */
        auto operator()()
            -> void
        {
            if (!!Cancellation.cancelled())
            {
                PostResult(Domain, std::move(this->Handler_), {0, {Fault::Code::Canceled}});
                return;
            }
            Operation(std::move(this->Handler_));
        }
    };

    template <class Work>
    inline auto IoTransport::StartOwned(Work Operation, Completion Handler)
        -> void
    {
        auto Self = weak_from_this().lock();
        if (!Self)
        {
            PostResult(Activity_->Executor(), std::move(Handler), {0, {Fault::Code::InvalidArgument}});
            return;
        }
        auto Reservation = Activity_->TryAcquire(Self);
        if (!Reservation)
        {
            PostResult(Activity_->Executor(), std::move(Handler), {0, Reservation.error()});
            return;
        }
        Completion Tracked(Transport::Detail::TrackedIo(std::move(*Reservation), std::move(Handler)));
        const auto Allocator = Net::get_associated_allocator(Tracked);
        Net::post(Activity_->Executor(),
            Net::bind_allocator(Allocator,
                Auxiliary<Work>(Activity_->Executor(), std::move(Operation), Ready(std::move(Tracked)))));
    }

    template <class Operation>
    inline auto IoTransport::ConfigureIo(Operation& Value)
        -> void
    {
        Value.throw_if_cancelled(false);
        Value.reset_cancellation_state(Net::enable_total_cancellation());
    }

    template <class Token>
    inline auto IoTransport::ReadSome(std::span<std::byte> Buffer, Token&& Handler)
    {
        return Initiate(Transport::Detail::ReadRequest{Buffer, false}, std::forward<Token>(Handler));
    }

    template <class Token>
    inline auto IoTransport::WriteSome(std::span<const std::byte> Buffer, Token&& Handler)
    {
        return Initiate(Transport::Detail::WriteRequest{Buffer, false}, std::forward<Token>(Handler));
    }

    template <class Token>
    inline auto IoTransport::ReadExact(std::span<std::byte> Buffer, Token&& Handler)
    {
        return Initiate(Transport::Detail::ReadRequest{Buffer, true}, std::forward<Token>(Handler));
    }

    template <class Token>
    inline auto IoTransport::WriteExact(std::span<const std::byte> Buffer, Token&& Handler)
    {
        return Initiate(Transport::Detail::WriteRequest{Buffer, true}, std::forward<Token>(Handler));
    }

    template <class Token>
    inline auto IoTransport::WriteShutdown(Token&& Handler)
    {
        return Initiate(Transport::Detail::ShutdownRequest{}, std::forward<Token>(Handler));
    }

    template <class T>
    [[nodiscard]] inline auto IoTransport::lowest_layer() noexcept
        -> T*
    {
        auto* Current = this;
        while (auto* Next = Current->NextLayer())
            Current = Next;
        return dynamic_cast<T*>(Current);
    }

    template <class T>
    [[nodiscard]] inline auto IoTransport::lowest_layer() const noexcept
        -> const T*
    {
        const auto* Current = this;
        while (const auto* Next = Current->NextLayer())
            Current = Next;
        return dynamic_cast<const T*>(Current);
    }

    /** @brief 分步读取并累计进度及失败原因。 */
    struct IoTransport::ExactRead final
    {
        /**
         * @brief 在已有预约内分步读取并通过组合操作交付结果。
         * @tparam State Asio 组合操作状态类型。
         * @param Operation 按值保存的组合操作状态。
         * @param Input 按值保存的载体和借用缓冲。
         */
        template <class State>
        auto operator()(State Operation, ReadInput Input) const
            -> void
        {
            IoTransport::ConfigureIo(Operation);
            IoResult Result;
            while (Result.Bytes < Input.Buffer.size())
            {
                if (!!Operation.cancelled())
                {
                    Result.Failure = {Fault::Code::Canceled};
                    co_return std::tuple{Result};
                }
                auto Part = co_await Input.Carrier->Step(
                    Transport::Detail::ReadRequest{Input.Buffer.subspan(Result.Bytes), false}, Net::deferred);
                if (Part.Bytes > Input.Buffer.size() - Result.Bytes)
                {
                    Result.Failure = {Fault::Code::InvalidArgument, Part.Failure.Native};
                    co_return std::tuple{Result};
                }
                Result.Bytes += Part.Bytes;
                Result.Failure = Part.Failure;
                if (Result.Failure.Failed())
                    co_return std::tuple{Result};
                if (Part.Bytes == 0)
                {
                    Result.Failure = {Fault::Code::WouldBlock};
                    co_return std::tuple{Result};
                }
            }
            co_return std::tuple{Result};
        }
    };

    /** @brief 分步写入并累计进度及失败原因。 */
    struct IoTransport::ExactWrite final
    {
        /**
         * @brief 在已有预约内分步写入并通过组合操作交付结果。
         * @tparam State Asio 组合操作状态类型。
         * @param Operation 按值保存的组合操作状态。
         * @param Input 按值保存的载体和借用缓冲。
         */
        template <class State>
        auto operator()(State Operation, WriteInput Input) const
            -> void
        {
            IoTransport::ConfigureIo(Operation);
            IoResult Result;
            while (Result.Bytes < Input.Buffer.size())
            {
                if (!!Operation.cancelled())
                {
                    Result.Failure = {Fault::Code::Canceled};
                    co_return std::tuple{Result};
                }
                auto Part = co_await Input.Carrier->Step(
                    Transport::Detail::WriteRequest{Input.Buffer.subspan(Result.Bytes), false},
                    Net::deferred);
                if (Part.Bytes > Input.Buffer.size() - Result.Bytes)
                {
                    Result.Failure = {Fault::Code::InvalidArgument, Part.Failure.Native};
                    co_return std::tuple{Result};
                }
                Result.Bytes += Part.Bytes;
                Result.Failure = Part.Failure;
                if (Result.Failure.Failed())
                    co_return std::tuple{Result};
                if (Part.Bytes == 0)
                {
                    Result.Failure = {Fault::Code::WouldBlock};
                    co_return std::tuple{Result};
                }
            }
            co_return std::tuple{Result};
        }
    };

    /** @brief 保存要在载体执行域发起的请求和处理器。 */
    struct IoTransport::Invocation final : Transport::Detail::AssociatedCompletion<Completion>
    {
        /** @brief Asio 关联执行器所用的类型名。 */
        using executor_type = ExecutorType;
        /** @brief 派发期间保活的载体。 */
        std::shared_ptr<IoTransport> Carrier;
        /** @brief 待执行的操作请求。 */
        Transport::Detail::IoRequest Input;
        /** @brief 发起前检查的取消状态。 */
        Net::cancellation_state Cancellation;

        /**
         * @brief 保存载体、请求和已准备的回调。
         * @param Owner 在派发期间保活的载体。
         * @param Value 按值保存的操作请求。
         * @param Ready 已包装的回调及取消状态。
         */
        Invocation(std::shared_ptr<IoTransport> Owner, Transport::Detail::IoRequest Value,
            ReadyCompletion Ready)
            : AssociatedCompletion(std::move(Ready.Handler)), Carrier(std::move(Owner)), Input(Value),
              Cancellation(Ready.Cancellation)
        {
        }

        /**
         * @brief 获取载体执行器。
         * @return 载体活动状态的原执行器。
         */
        [[nodiscard]] auto get_executor() const noexcept
            -> executor_type;

        /** @brief 检查取消后执行请求，或异步交付取消结果。 */
        auto operator()()
            -> void;
    };
} // namespace Prism
