/**
 * @file Framing.hpp
 * @brief AnyTLS 唯一完整帧 writer，拥有 encoded buffer 和每个 producer completion。
 */
#pragma once
#include <Prism/Infra/Lifecycle/TaskRegistry.hpp>
#include <Prism/Network/Transport/Encrypted.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Frame.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Write/Types.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>

#include <atomic>
#include <cstdint>
#include <deque>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <system_error>

namespace Prism::Anytls::Detail
{
    /**
     * @brief 在任务注册表的执行域内有界批量写出 AnyTLS 帧。
     * @note 调用者须保持写入器存活，直到发起的异步操作结束。
     */
    class FrameWrite final : public std::enable_shared_from_this<FrameWrite>
    {
    public:
        /**
         * @brief 使用下层传输、任务注册表和可选观察者创建写入器。
         * @param Stream 写入器持有的共享传输根。
         * @param Tasks 提供执行域、追踪和任务回收的注册表。
         * @param StartObserver 可选的冲刷任务启动观察者。
         */
        FrameWrite(Prism::SharedIoTransport Stream, std::shared_ptr<Prism::Lifecycle::TaskRegistry> Tasks,
            std::shared_ptr<Prism::Lifecycle::TaskIdentityObserver> StartObserver = {})
            : Stream_(std::move(Stream)), Fast_(
                                              [this]() -> std::unique_ptr<Prism::Transport::ByteStream>
                                              {
                                                  if (Stream_)
                                                  {
                                                      return Stream_->AcquireRelayStream();
                                                  }
                                                  return {};
                                              }()),
              Tasks_(std::move(Tasks)), StartObserver_(std::move(StartObserver))
        {
        }

        /**
         * @brief 设置后续冲刷任务的父身份。
         * @param Identity 要复制为后续冲刷任务父级的身份。
         */
        auto BindIdentity(Prism::Lifecycle::TaskIdentity Identity)
            -> void
        {
            Identity_ = Identity;
        }

        /**
         * @brief 提交拥有型帧并等待写入底层。
         * @param Value 按值移交的帧。
         * @return 写出后返回载荷字节数，失败时返回失败原因。
         */
        [[nodiscard]] auto Send(Frame Value)
            -> Net::awaitable<WriteResult>;

        /** @brief 在取得容量后将帧复制到批次。
         * @param Value 借用的帧；载荷须保持有效且不变至等待结束。
         * @param FlushNow 是否立即请求冲刷；批次达到阈值时也会请求冲刷。
         * @param FinSent 可选的共享 FIN 标记，容量等待后已置位时拒绝该帧。
         * @return 成功时返回已接纳的载荷字节数；失败时返回失败值。
         * @note 入批成功不表示帧已写出。
         * @note 不立即冲刷且未达阈值时，调用方须随后请求冲刷。
         */
        [[nodiscard]] auto QueueWindow(FrameView Value, bool FlushNow,
            std::shared_ptr<const bool> FinSent = {})
            -> Net::awaitable<WriteResult>;

        /**
         * @brief 等待到达写入执行域时已接纳的字节写出。
         * @return 已接纳字节全部写出时成功；关闭或写入失败时返回错误。
         */
        [[nodiscard]] auto Flush()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            co_await Net::dispatch(Tasks_->Executor(), Net::use_awaitable);
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            const auto Failure = co_await AwaitDelivery(AcceptedBytes_);
            if (Failure.Failed())
                co_return std::unexpected(Failure);
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /**
         * @brief 封止写入器、取消并关闭底层流。
         * @return 首次关闭返回成功或首个既有失败；重复关闭返回已记录的失败或成功。
         * @details 丢弃未冲刷批次，不等待在途任务退栈。
         */
        auto Close() noexcept
            -> std::expected<void, Prism::Fault::Failure>
        {
            if (Closed_)
            {
                if (FirstFailure_.Failed())
                    return std::unexpected(FirstFailure_);
                return std::expected<void, Prism::Fault::Failure>{};
            }
            Closed_ = true;
            if (Stream_)
            {
                try
                {
                    const auto Canceled = Stream_->Cancel();
                    if (!Canceled)
                        RecordFailure(Canceled.error());
                }
                catch (...)
                {
                    RecordFailure(WriterFailureFromException(std::current_exception()));
                }
                try
                {
                    const auto Closed = Stream_->Close();
                    if (!Closed)
                        RecordFailure(Closed.error());
                }
                catch (...)
                {
                    RecordFailure(WriterFailureFromException(std::current_exception()));
                }
            }
            const auto Discarded = Batch_.size();
            Batch_.clear();
            ReleaseBudget(Discarded);
            NotifyWaiters();
            if (FirstFailure_.Failed())
                return std::unexpected(FirstFailure_);
            return std::expected<void, Prism::Fault::Failure>{};
        }

        /**
         * @brief 借用已激活的数据面。
         * @return 已接管的数据面指针；未接管时为空，ReleasePlane 后失效。
         */
        [[nodiscard]] auto Plane() noexcept
            -> Prism::Transport::ByteStream*
        {
            return Plane_.get();
        }

        /** @brief 在 task tree 排空后、传输 drain 前归还数据面驱动权并释放直连 token。 */
        auto ReleasePlane() noexcept
            -> void
        {
            Plane_.reset();
        }

    private:
        /**
         * @brief 只保留首个写入失败。
         * @param Failure 候选 failure。
         */
        auto RecordFailure(Prism::Fault::Failure Failure) noexcept
            -> void
        {
            if (!FirstFailure_.Failed())
                FirstFailure_ = Failure;
        }

    public:
        /**
         * @brief 在帧循环启动前按需激活 TLS 数据面。
         * @return 无需激活或激活成功时成功；激活失败返回对应 failure。
         */
        [[nodiscard]] auto EnsurePlane()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            if (!Stream_ || !Fast_)
                co_return std::expected<void, Prism::Fault::Failure>{};
            auto* Next = Stream_->NextLayer();
            auto* Tls = dynamic_cast<Prism::Transport::Encrypted*>(Next);
            if (!Tls)
                co_return std::expected<void, Prism::Fault::Failure>{};
            auto Owner = std::static_pointer_cast<Prism::Transport::Encrypted>(Tls->shared_from_this());
            Fast_.reset();
            auto Result = co_await Prism::Transport::Encrypted::Activate(std::move(Owner));
            if (!Result)
                co_return std::unexpected(Result.error());
            Plane_ = std::move(*Result);
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

    private:
        /**
         * @brief 把块写入已激活数据面或回退传输。
         * @param Owner 提供写路径的保活写入器。
         * @param Chunk 借用至本次写入结束的待写字节。
         * @return 实际写出字节数与失败；无可用写路径时返回 I/O failure。
         * @details 数据面写入切换到其 executor。
         */
        [[nodiscard]] static auto WriteWire(const std::shared_ptr<FrameWrite>& Owner,
            std::span<const std::byte> Chunk)
            -> Net::awaitable<Prism::IoResult>
        {
            if (auto* Plane = Owner->Plane_.get())
            {
                co_return co_await Net::co_spawn(Plane->Executor(), Plane->WriteSome(Chunk),
                    Net::use_awaitable);
            }
            if (Owner->Fast_)
            {
                co_return co_await Owner->Fast_->WriteSome(Chunk);
            }
            if (Owner->Stream_)
            {
                co_return co_await Owner->Stream_->WriteSome(Chunk);
            }
            co_return Prism::IoResult{0, {Prism::Fault::Code::IoError}};
        }

        /** @brief 容量或交付完成使用的单次失败信号。 */
        using WaitSignal = Net::experimental::channel<void(boost::system::error_code, Prism::Fault::Failure)>;

        /** @brief 保存帧交付目标和等待通知。 */
        struct DeliveryWaiter final
        {
            /** @brief 需要达到的累计物理写出字节目标。 */
            std::uint64_t Target;
            /** @brief 达到目标或写入终止时收到通知的通道。 */
            std::shared_ptr<WaitSignal> Signal;
        };

        /**
         * @brief 分批预算在硬顶内时原子预约字节。
         * @param Bytes 要预约的批预算字节数。
         * @return 预约成功时返回 true，超过剩余硬顶时返回 false 且不占用预算。
         */
        [[nodiscard]] auto TryReserve(const std::size_t Bytes) noexcept
            -> bool
        {
            auto Used = TotalReserved_.load(std::memory_order_acquire);
            while (Used <= BatchWindowLimit && Bytes <= BatchWindowLimit - Used)
            {
                if (TotalReserved_.compare_exchange_weak(Used, Used + Bytes, std::memory_order_acq_rel,
                        std::memory_order_acquire))
                    return true;
            }
            return false;
        }

        /**
         * @brief 归还已预约的批预算。
         * @param Bytes 要归还的字节数；零不更新原子计数。
         */
        auto ReleaseBudget(const std::size_t Bytes) noexcept
            -> void
        {
            if (Bytes != 0U)
                (void)TotalReserved_.fetch_sub(Bytes, std::memory_order_acq_rel);
        }

        /** @brief 按累计写出、关闭或失败状态唤醒全部等待者。 */
        auto NotifyWaiters() noexcept
            -> void
        {
            const auto Failure = WriterFailureOr(FirstFailure_, Prism::Fault::Code::Canceled);
            for (auto Iterator = DeliveryWaiters_.begin(); Iterator != DeliveryWaiters_.end();)
            {
                if (Iterator->Target <= WrittenBytes_)
                {
                    (void)Iterator->Signal->try_send(boost::system::error_code{}, Prism::Fault::Failure{});
                    Iterator = DeliveryWaiters_.erase(Iterator);
                }
                else if (Closed_ || FirstFailure_.Failed())
                {
                    (void)Iterator->Signal->try_send(boost::system::error_code{}, Failure);
                    Iterator = DeliveryWaiters_.erase(Iterator);
                }
                else
                    ++Iterator;
            }
            for (const auto& Waiter : CapacityWaiters_)
            {
                if (Closed_ || FirstFailure_.Failed())
                {
                    (void)Waiter->try_send(boost::system::error_code{}, Prism::Fault::Failure{Failure});
                }
                else
                {
                    (void)Waiter->try_send(boost::system::error_code{}, Prism::Fault::Failure{});
                }
            }
            CapacityWaiters_.clear();
        }

        /**
         * @brief 为一个非空批次启动唯一受追踪冲刷任务。
         * @return 已启动、已冲刷或无需冲刷时成功；关闭、启动或已有首因时返回 failure。
         */
        [[nodiscard]] auto StartFlush()
            -> Prism::Fault::Failure
        {
            if (FirstFailure_.Failed())
                return FirstFailure_;
            if (Closed_)
                return {Prism::Fault::Code::Canceled};
            if (Flushing_ || Batch_.empty())
                return {};
            Flushing_ = true;
            const auto Generation = ++FlushGeneration_;
            try
            {
                Prism::Lifecycle::TaskRequest Request{.Context = Prism::Lifecycle::FromParent(Identity_),
                    .StartOnSubmit = true};
                Request.IdentityObserver = StartObserver_;
                auto Self = shared_from_this();
                const auto Started = Tasks_->SpawnTracked(std::move(Request), FlushBatch(Self));
                if (Started)
                {
                    Net::post(Tasks_->Executor(), [Self, Handle = *Started, Generation]
                        { Self->ObserveFlushStart(Handle, Generation); });
                    return {};
                }
                Flushing_ = false;
                RecordFailure(Started.error());
            }
            catch (...)
            {
                Flushing_ = false;
                RecordFailure(WriterFailureFromException(std::current_exception()));
            }
            (void)Close();
            return FirstFailure_;
        }

        /**
         * @brief 核对冲刷任务启动代次并处理启动期失败。
         * @param Handle 需要观察的受追踪冲刷任务。
         * @param Generation 启动时记录的冲刷代次。
         */
        auto ObserveFlushStart(const Prism::Lifecycle::TaskHandle& Handle, std::uint64_t Generation)
            -> void
        {
            if (!Flushing_ || Generation != FlushGeneration_)
                return;
            const auto State = Handle.Observation();
            if (State.Started && !State.DrainBlocked &&
                State.Result.Outcome == Prism::Lifecycle::TaskOutcome::Pending)
                return;
            const auto Failure = SelectFlushFailure(State.Result.Failure, State.DrainFailure);
            Flushing_ = false;
            RecordFailure(Failure);
            (void)Close();
        }

        /**
         * @brief 等待指定批预算可用并完成预约。
         * @param Bytes 单次构建批预算字节数。
         * @return 预约成功时返回成功；硬顶、关闭、失败或等待错误返回对应 failure。
         * @details 返回成功时调用方负责归还预算。
         */
        [[nodiscard]] auto AwaitCapacity(std::size_t Bytes)
            -> Net::awaitable<Prism::Fault::Failure>;

        /**
         * @brief 等待累计物理写出达到指定目标。
         * @param Target 累计 wire 字节目标。
         * @return 目标达到时成功；关闭、失败或等待错误返回对应 failure。
         */
        [[nodiscard]] auto AwaitDelivery(std::uint64_t Target)
            -> Net::awaitable<Prism::Fault::Failure>;

        /**
         * @brief 单个受追踪任务冲刷当前及后续累积批次。
         * @param Owner 冲刷期间保活的写入器。
         * @return 批次排空或关闭导致任务退出时完成；失败会记录并关闭写入器。
         */
        static auto FlushBatch(std::shared_ptr<FrameWrite> Owner)
            -> Net::awaitable<void>;

        /** @brief 写入器持有的共享传输根。 */
        Prism::SharedIoTransport Stream_;
        /** @brief 激活 TLS 数据面前使用的直连 relay 流。 */
        std::unique_ptr<Prism::Transport::ByteStream> Fast_;
        /** @brief 提供执行域、追踪和任务回收的注册表。 */
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Tasks_;
        /** @brief 可选的冲刷任务启动观察者。 */
        std::shared_ptr<Prism::Lifecycle::TaskIdentityObserver> StartObserver_;
        /** @brief 后续冲刷任务绑定的父任务身份。 */
        Prism::Lifecycle::TaskIdentity Identity_;
        /** @brief 写入器生命周期内保留的首个 failure。 */
        Prism::Fault::Failure FirstFailure_;
        /** @brief TLS 激活后接管的直连数据面。 */
        std::shared_ptr<Prism::Transport::ByteStream> Plane_;
        /** @brief 已受理但尚未移入冲刷区的构建字节。 */
        std::vector<std::byte> Batch_;
        /** @brief 当前冲刷任务正在写出的批次快照。 */
        std::vector<std::byte> Inflight_;
        /** @brief 等待累计物理写出目标的发送者。 */
        std::deque<DeliveryWaiter> DeliveryWaiters_;
        /** @brief 等待构建批预算的发送者。 */
        std::deque<std::shared_ptr<WaitSignal>> CapacityWaiters_;
        /** @brief 已受理构建 wire 的累计字节数。 */
        std::uint64_t AcceptedBytes_{0};
        /** @brief 已向底层交付的累计 wire 字节数。 */
        std::uint64_t WrittenBytes_{0};
        /** @brief 当前批次与飞行中数据占用的原子预算。 */
        std::atomic_size_t TotalReserved_{0};
        /** @brief true 表示已封止写入，false 表示仍可受理。 */
        bool Closed_{false};
        /** @brief 只有一个受追踪任务负责物理冲刷。 */
        bool Flushing_{false};
        /** @brief 用于拒绝陈旧启动观察回调的冲刷代次。 */
        std::uint64_t FlushGeneration_{0};

        /** @brief 达到一个满数据帧 wire 大小时请求立即冲刷。 */
        static constexpr std::size_t BatchThreshold = 65542U;
        /** @brief relay 窗口批次的内存硬顶：256KiB 窗口满载即冲刷，绝不无界增长。 */
        static constexpr std::size_t BatchWindowLimit = 256U * 1024U + 64U;
    };
} // namespace Prism::Anytls::Detail

#include <Prism/Protocols/Proxy/AnyTls/Write/FramingMethods.hpp>
