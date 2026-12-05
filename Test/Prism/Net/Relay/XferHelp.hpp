/**
 * @file XferHelp.hpp
 * @brief TransferSession 测试的真实 socket 读取观察辅助。
 */
#pragma once

#include <Prism/Contract/Io/CarrAct.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Transport/ActOwner.hpp>
#include <Prism/Transport/Io/IoCallback.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <system_error>
#include <thread>
#include <utility>

namespace Prism::Test::Relay
{
    namespace Net = boost::asio;

    /** @brief 以非阻塞发送通知真实 socket 读取状态的测试通道。 */
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 测试辅助使用的 TCP 协议类型。 */
    using Tcp = Net::ip::tcp;

    /**
     * @brief 按条件复制选中的值。
     * @tparam Type 被选择并复制的值类型。
     * @param First 为 true 时选择第一个值。
     * @param FirstValue 条件为 true 时复制的值。
     * @param SecondValue 条件为 false 时复制的值。
     * @return 选中值的副本。
     */
    template <typename Type>
    [[nodiscard]] auto SelectCopy(const bool First, const Type& FirstValue, const Type& SecondValue)
        -> Type
    {
        if (First)
        {
            return FirstValue;
        }
        return SecondValue;
    }

    /**
     * @brief 为测试协程选择单线程或 strand executor。
     * @param Io 测试协程使用的事件循环。
     * @param MultipleThreads 为 true 时创建 strand executor。
     * @return 选中执行器的类型擦除副本。
     */
    [[nodiscard]] inline auto SelectExecutor(Net::io_context& Io, const bool MultipleThreads)
        -> Net::any_io_executor
    {
        if (MultipleThreads)
        {
            return Net::make_strand(Io);
        }
        return Io.get_executor();
    }

    /**
     * @brief 驱动一个中继测试协程并处理超时和异常。
     * @tparam Coro 待驱动的协程类型。
     * @param Io 测试协程使用的事件循环。
     * @param Work 按值持有的协程工作项。
     * @param MultipleThreads 为 true 时用三个线程共同驱动事件循环。
     * @note 超时或协程失败时抛出异常。
     */
    template <typename Coro>
    auto RunRelayCoro(Net::io_context& Io, Coro Work, const bool MultipleThreads = false)
        -> void
    {
        constexpr auto ScenarioTimeout = std::chrono::seconds{2};
        const Net::any_io_executor Executor = SelectExecutor(Io, MultipleThreads);
        std::exception_ptr Failure;
        bool Completed = false;
        bool TimedOut = false;
        Net::steady_timer Deadline(Executor);
        Deadline.expires_after(ScenarioTimeout);
        Deadline.async_wait(
            [&](const boost::system::error_code& Error)
            {
                if (!Error && !Completed)
                {
                    TimedOut = true;
                    Io.stop();
                }
            });
        Net::co_spawn(Executor, std::move(Work),
                      [&](std::exception_ptr Error)
                      {
                          Failure = std::move(Error);
                          Completed = true;
                          (void)Deadline.cancel();
                      });
        if (MultipleThreads)
        {
            std::jthread First([&Io] { Io.run(); });
            std::jthread Second([&Io] { Io.run(); });
            Io.run();
        }
        else
            Io.run();
        if (TimedOut)
        {
            throw std::runtime_error("StreamRelay scenario timed out");
        }
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    /**
     * @brief 在真实 Reliable socket 上观察已登记的原生读。
     * @details 关闭与取消由底层 Reliable 负责。
     */
    class ReadArmedTransmission final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 包装真实 Reliable 并建立读取观察状态。
         * @param Inner 被包装的非空 Reliable，须保持有效至包装器不再使用。
         */
        explicit ReadArmedTransmission(std::shared_ptr<Prism::Transport::Reliable> Inner)
            : IoCarrier(Inner->Executor()), Inner_(std::move(Inner)),
              Observation_(std::make_shared<Observation>(Inner_->Executor()))
        {
        }

        /**
         * @brief 借用下一层非空 IoCarrier。
         * @return 指向被包装 Reliable 的借用指针，有效期不超过本包装器。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> IoCarrier* override
        {
            return Inner_.get();
        }

        /**
         * @brief 借用下一层非空 IoCarrier。
         * @return 指向被包装 Reliable 的只读借用指针，有效期不超过本包装器。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const IoCarrier* override
        {
            return Inner_.get();
        }

        /**
         * @brief 查询被包装 Reliable 是否仍开放。
         * @return 底层开放时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return Inner_->IsOpen();
        }

        /**
         * @brief 借用观察真实 socket 读取通知的通道。
         * @return 通道引用，有效期不超过本包装器。
         */
        [[nodiscard]] auto ArmedReads() noexcept
            -> Signal&
        {
            return Observation_->Armed;
        }

        /**
         * @brief 查询当前是否有已登记但未完成的原生读。
         * @return 已登记读取尚未完成时返回 true，否则返回 false。
         */
        [[nodiscard]] auto HasPendingArmedRead() const noexcept
            -> bool
        {
            return Observation_->Pending.load(std::memory_order_acquire);
        }

    protected:
        /**
         * @brief 在真实 socket 上发起一次部分读取。
         * @param Buffer 调用方缓冲，借用至 Handler 开始执行。
         * @param Handler 接收实际读取字节数和读取结果。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (!Inner_->IsOpen())
            {
                PostResult(Executor(), std::move(Handler), {0, {Prism::Fault::Code::InvalidArgument}});
                return;
            }

            auto& Socket = Inner_->NativeSocket();
            boost::system::error_code BeforeError;
            const auto Before = Socket.available(BeforeError);
            Socket.async_read_some(Net::buffer(Buffer.data(), Buffer.size()),
                                   ProbeReadCompletion(Observation_, std::move(Handler)));
            boost::system::error_code AfterError;
            const auto After = Socket.available(AfterError);
            // 读取前后均无待读数据时尝试发送观察信号；发送可能失败。
            if (!BeforeError && !AfterError && Before == 0U && After == 0U)
            {
                Observation_->Pending.store(true, std::memory_order_release);
                (void)Observation_->Armed.try_send(boost::system::error_code{});
            }
        }

        /**
         * @brief 在真实 socket 上发起一次部分写入。
         * @param Buffer 调用方只读缓冲，借用至 Handler 开始执行。
         * @param Handler 接收实际写入字节数和写入结果。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (!Inner_->IsOpen())
            {
                PostResult(Executor(), std::move(Handler), {0, {Prism::Fault::Code::InvalidArgument}});
                return;
            }
            Inner_->NativeSocket().async_write_some(
                Net::buffer(Buffer.data(), Buffer.size()),
                Prism::Transport::Detail::NativeCompletion(std::move(Handler)));
        }

        /**
         * @brief 关闭真实 socket 的发送方向。
         * @param Handler 接收关闭结果；未开放时报告 bad_descriptor。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            boost::system::error_code Error;
            if (Inner_->IsOpen())
                Inner_->NativeSocket().shutdown(Tcp::socket::shutdown_send, Error);
            else
                Error = Net::error::bad_descriptor;
            PostResult(Executor(), std::move(Handler),
                       {0, Prism::Fault::FromNative(static_cast<std::error_code>(Error))});
        }

        /**
         * @brief 关闭被包装的 Reliable。
         * @return 成功表示关闭请求已受理，失败时返回底层错误。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return Inner_->Close();
        }

        /**
         * @brief 取消被包装 Reliable 上的活动操作。
         * @return 成功表示取消请求已受理，失败时返回底层错误。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return Inner_->Cancel();
        }

    private:
        /** @brief 保存读取预约的通知通道和待处理标记。 */
        struct Observation final
        {
            /**
             * @brief 创建绑定执行器的读取观察状态。
             * @param Executor 通知通道使用的执行器。
             */
            explicit Observation(ExecutorType Executor)
                : Executor(std::move(Executor)), Armed(this->Executor, 16U)
            {
            }

            /** @brief 通知通道使用的执行器副本。 */
            ExecutorType Executor;

            /** @brief 通知原生读取登记状态的有界通道。 */
            Signal Armed;

            /** @brief 指示已登记读取是否尚未完成。 */
            std::atomic_bool Pending{false};
        };

        /** @brief 读取完成时清除待处理标记并转交结果。 */
        class ProbeReadCompletion final : public Prism::Transport::Detail::AssociatedCompletion<Completion>
        {
        public:
            /**
             * @brief 创建读取完成探针并接管原 Handler。
             * @param Observation 完成回调期间须保持有效的观察状态。
             * @param Handler 最终接收读取结果的完成回调。
             */
            ProbeReadCompletion(std::shared_ptr<Observation> Observation, Completion Handler)
                : AssociatedCompletion(std::move(Handler)), Observation_(std::move(Observation))
            {
            }

            /**
             * @brief 清除待处理标记并转交原生读取结果。
             * @param Error 原生读取错误。
             * @param Bytes 实际读取的字节数。
             */
            auto operator()(boost::system::error_code Error, std::size_t Bytes)
                -> void
            {
                Observation_->Pending.store(false, std::memory_order_release);
                std::move(Handler_)({Bytes, Prism::Fault::FromNative(static_cast<std::error_code>(Error))});
            }

        private:
            /** @brief 完成回调期间持有的读取观察状态。 */
            std::shared_ptr<Observation> Observation_;
        };

        /** @brief 被包装并由包装器共享持有的 Reliable。 */
        std::shared_ptr<Prism::Transport::Reliable> Inner_;

        /** @brief 包装器持有的读取观察状态。 */
        std::shared_ptr<Observation> Observation_;
    };

    /**
     * @brief 第二次快照返回空值，其余快照报告空前缀状态。
     * @details 实际读写和关闭委托给底层。
     */
    class SecondTransferSnapshotFailure final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 包装载体并组合父子 activity。
         * @param Inner 被包装的非空载体，须保持有效至包装器不再使用。
         */
        explicit SecondTransferSnapshotFailure(Prism::SharedIoCarrier Inner)
            : Prism::IoCarrier(Inner->Executor()), Inner_(std::move(Inner)),
              Activity_(Prism::IoCarrier::Activity(), Inner_->Activity())
        {
        }

        /**
         * @brief 借用下一层非空 IoCarrier。
         * @return 指向被包装载体的借用指针，有效期不超过本包装器。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoCarrier* override
        {
            return Inner_.get();
        }

        /**
         * @brief 借用下一层非空 IoCarrier。
         * @return 指向被包装载体的只读借用指针，有效期不超过本包装器。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoCarrier* override
        {
            return Inner_.get();
        }

        /**
         * @brief 取得包装器与底层共享的组合活动。
         * @return 组合活动所有者；其有效期由返回的共享指针维持。
         */
        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::CarrAct> override
        {
            return Activity_.Activity();
        }

        /**
         * @brief 查询底层载体是否仍开放。
         * @return 底层存在且开放时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return Inner_ && Inner_->IsOpen();
        }

        /**
         * @brief 查询传输读取快照已调用次数。
         * @return 截至查询时的调用计数。
         */
        [[nodiscard]] auto SnapshotCalls() const noexcept
            -> std::size_t
        {
            return SnapshotCalls_.load(std::memory_order_acquire);
        }

    protected:
        /**
         * @brief 报告读取转发的空前缀长度。
         * @param 1 忽略的缓冲视图。
         * @return 固定返回零。
         */
        [[nodiscard]] auto ReadForwardingPrefix(std::span<std::byte>) noexcept
            -> std::size_t override
        {
            return 0;
        }

        /**
         * @brief 取得下一次读写使用的底层载体。
         * @return 共享持有的底层载体。
         */
        [[nodiscard]] auto AcquireTransferNext() noexcept
            -> Prism::SharedIoCarrier override
        {
            return Inner_;
        }

        /**
         * @brief 模拟读取快照，第二次查询返回空值。
         * @return 第一次及第三次以后返回默认快照，第二次返回空。
         */
        [[nodiscard]] auto SnapshotTransferRead() const noexcept
            -> std::optional<Prism::IoCarrier::TransferReadState> override
        {
            const auto Call = SnapshotCalls_.fetch_add(1, std::memory_order_acq_rel) + 1U;
            if (Call == 2U)
                return std::nullopt;
            return Prism::IoCarrier::TransferReadState{};
        }

        /** @brief 忽略读取快照提交。 */
        auto CommitTransferRead() noexcept
            -> void override
        {
        }

        /**
         * @brief 将部分读取转发给底层载体。
         * @param Buffer 调用方缓冲，借用至 Handler 开始执行。
         * @param Handler 接收读取字节数和结果。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Inner_->ReadSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 将部分写入转发给底层载体。
         * @param Buffer 调用方只读缓冲，借用至 Handler 开始执行。
         * @param Handler 接收写入字节数和结果。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Inner_->WriteSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 将发送方向关闭转发给底层载体。
         * @param Handler 接收关闭结果。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Inner_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 关闭底层载体，成功后登记组合活动的子项排空。
         * @return 成功表示关闭请求已受理，失败时返回底层错误。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            const auto Closed = Inner_->Close();
            if (Closed)
                Activity_.RequireChildDrain();
            return Closed;
        }

        /**
         * @brief 将取消请求转发给底层载体。
         * @return 成功表示取消请求已受理，失败时返回底层错误。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return Inner_->Cancel();
        }

    private:
        /** @brief 被包装并由包装器共享持有的底层载体。 */
        Prism::SharedIoCarrier Inner_;

        /** @brief 读取快照的并发调用计数。 */
        mutable std::atomic_size_t SnapshotCalls_{0};

        /** @brief 组合本包装器与底层载体的活动所有者。 */
        Prism::Transport::ActOwner Activity_;
    };
} // namespace Prism::Test::Relay
