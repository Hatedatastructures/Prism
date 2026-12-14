/**
 * @file Handle.hpp
 * @brief 多路复用流句柄、接收队列和关闭状态。
 */

#pragma once

#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/TaskRegistry.hpp>
#include <Prism/Infra/Memory/Container.hpp>
#include <Prism/Infra/Memory/Pointer.hpp>
#include <Prism/Protocols/Multiplex/Stream/SessionBridge.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Mux
{
    namespace Net = boost::asio;

    /** @brief 单条真实 wire stream 的标识、预算与任务父上下文。 */
    struct StreamOptions final
    {
        /** @brief 流标识。 */
        std::uint32_t Id;
        /** @brief 接收队列的字节上限；零表示不限制。 */
        std::size_t MaxRxBytes{0};
        /** @brief 终止任务使用的父上下文。 */
        Prism::Lifecycle::TaskContext Context;
    };

    /**
     * @brief 持有多路复用虚拟流的接收和关闭状态。
     * @tparam Memory 会话内存策略。
     * @details Shutdown 请求 FIN，Reset 请求 RST。
     * @note Close 只关闭本地句柄；对端 FIN 是半关闭。
     */
    template <Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<>>
    class StreamHandle final : public std::enable_shared_from_this<StreamHandle<Memory>>
    {
    public:
        /** @brief 供嵌套层和测试使用的内存策略类型。 */
        using MemoryType = Memory;

        /**
         * @brief 构造虚拟流。
         * @param Options 流编号、接收预算和任务上下文。
         * @param Session 非空的所属会话，按值持有其共享所有权。
         */
        StreamHandle(StreamOptions Options, std::shared_ptr<SessionBridge> Session)
            : Id_(Options.Id), RequestContext_(Options.Context), Session_(std::move(Session)),
              Ex_(Session_->Executor()), Notify_(Ex_, 1), Timer_(Ex_), MaxRxBytes_(Options.MaxRxBytes)
        {
        }

        /**
         * @brief 获取流标识
         * @return 流标识符
         */
        [[nodiscard]] auto Id() const noexcept
            -> std::uint32_t
        {
            return Id_;
        }

        /**
         * @brief 从接收队列读取数据。
         * @param[out] Buffer 接收缓冲区，须保持有效至协程完成。
         * @return 实际读取字节数；空缓冲、终态、关闭、超时或取消时可能返回 0。
         * @details 非 EOF 终态由 PeerFailure() 保留。
         */
        auto ReadSome(std::span<std::uint8_t> Buffer)
            -> Net::awaitable<std::size_t>;

        /**
         * @brief 在当前执行线程上非阻塞排空已缓存的接收队列字节。
         * @param[out] Buffer 接收缓冲区。
         * @return 命中就绪字节时返回已读字节数；不在执行域或队列为空时返回空值。
         */
        [[nodiscard]] auto TryReadSomeSync(std::span<std::uint8_t> Buffer) noexcept
            -> std::optional<std::size_t>;

        /**
         * @brief 写入数据并交给会话封装。
         * @param Buffer 待写数据，须保持有效且不变至协程完成。
         * @return 协议错误码；失败前可能已有部分数据写出。
         */
        auto WriteAll(std::span<const std::uint8_t> Buffer)
            -> Net::awaitable<ProtocolEc>
        {
            co_await Net::dispatch(Ex_, Net::use_awaitable);
            if (Closed_ || FinSent_ || !Session_ || !Session_->IsOpen())
            {
                co_return make_error_code(Error::BrokenPipe);
            }
            co_return co_await Session_->PushData(Id_, Buffer);
        }

        /**
         * @brief 请求写方向半关闭并发送 FIN。
         * @return 等待发送结束并返回协议错误码；成功或已发送返回空错误。
         * @details 并发调用共享在途 FIN 结果，避免重复发帧。
         */
        auto Shutdown()
            -> Net::awaitable<ProtocolEc>;

        /**
         * @brief 关闭本地句柄并从流表移除。
         * @return 等待本地关闭状态更新，不发送终止帧。
         */
        auto Close()
            -> Net::awaitable<void>
        {
            co_await Net::dispatch(Ex_, Net::use_awaitable);
            CloseOnExecutor();
            co_return;
        }

        /** @brief 已在所属 executor 的最终关闭；无 wire I/O，取消唤醒读取并解除会话引用。 */
        auto CloseOnExecutor()
            -> void
        {
            Closed_ = true;
            DropRx();
            Notify_.try_send(boost::system::error_code{});
            auto Session = std::move(Session_);
            if (Session)
            {
                Session->RemoveStream(Id_);
            }
            NotifyClosed();
        }

        /**
         * @brief 获取所属会话的任务注册表。
         * @return 会话提供的共享注册表；会话缺失或未提供时为空。
         */
        [[nodiscard]] auto Tasks() const noexcept
            -> std::shared_ptr<Prism::Lifecycle::TaskRegistry>
        {
            if (Session_)
            {
                return Session_->Tasks();
            }
            return nullptr;
        }

        /**
         * @brief 获取 FIN/RST 任务上下文。
         * @return 按值返回完整父任务和流身份。
         */
        [[nodiscard]] auto RetirementContext() const noexcept
            -> Prism::Lifecycle::TaskContext
        {
            return RequestContext_;
        }

        /**
         * @brief 关闭本地句柄、尽力发送 RST 并从流表移除。
         * @return 等待发送尝试及本地移除完成；不保证对端收到 RST。
         */
        auto Reset()
            -> Net::awaitable<void>
        {
            co_await Net::dispatch(Ex_, Net::use_awaitable);
            Closed_ = true;
            DropRx();
            Notify_.try_send(boost::system::error_code{});
            NotifyClosed();
            auto Session = std::move(Session_);
            if (Session)
            {
                co_await Session->SendRst(Id_);
                Session->RemoveStream(Id_);
            }
            co_return;
        }

        /**
         * @brief 请求取消挂起读；没有挂起读时保留一次取消。
         * @details 取消状态在流执行域更新。
         */
        auto Cancel()
            -> void
        {
            auto Self = this->shared_from_this();
            Net::dispatch(Ex_, [Self] { Self->ApplyCancel(); });
        }

        /**
         * @brief 设置读超时
         * @param Timeout 超时时间；非正值禁用超时。
         */
        auto SetTimeout(std::chrono::milliseconds Timeout)
            -> void
        {
            Timeout_ = Timeout;
        }

        /**
         * @brief 流是否打开
         * @return true = 未关闭且会话可用
         */
        [[nodiscard]] auto IsOpen() const
            -> bool
        {
            return !Closed_ && Session_ && Session_->IsOpen();
        }

        /**
         * @brief 获取执行器
         * @return 流执行器
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor
        {
            return Ex_;
        }

        /**
         * @brief 查询读取方向是否已标记 EOF。
         * @return 已标记 EOF 时返回 true，否则返回 false；会话关闭也可能设置该标记。
         */
        [[nodiscard]] auto IsPeerEof() const
            -> bool
        {
            return PeerEof_;
        }

        /**
         * @brief 获取对端读取终态，不消费状态。
         * @return 保存的非 EOF 失败；没有失败时为空。
         */
        [[nodiscard]] auto PeerFailure() const noexcept
            -> std::optional<Prism::Fault::Failure>
        {
            return PeerFailure_;
        }

        /**
         * @brief 流是否已关闭
         * @return true = 本地关闭或对端 RST
         */
        [[nodiscard]] auto IsClosed() const
            -> bool
        {
            return Closed_;
        }

        /**
         * @brief 等待流的关闭状态转换。
         * @param Owner 按值持有流句柄，直到等待回执完成。
         * @details 对端 FIN 只代表半关闭。
         * @return 关闭时成功；空句柄、取消或通知失败时返回相应错误。
         * @note 这是状态转换回执，不替代 RST 写入、TaskRegistry drain 或根任务完成回执。
         */
        [[nodiscard]] static auto WaitUntilClosed(std::shared_ptr<StreamHandle<Memory>> Owner)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            if (!Owner)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            }
            co_await Net::this_coro::throw_if_cancelled(false);
            co_await Net::dispatch(Owner->Ex_, Net::use_awaitable);
            if (Owner->Closed_)
            {
                co_return std::expected<void, Prism::Fault::Failure>{};
            }
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            }
            if (!Owner->CloseNotify_)
            {
                Owner->CloseNotify_ = std::make_shared<Net::steady_timer>(Owner->Ex_);
                Owner->CloseNotify_->expires_at((Net::steady_timer::time_point::max)());
            }
            const auto Notification = Owner->CloseNotify_;
            boost::system::error_code Error;
            co_await Notification->async_wait(Net::redirect_error(Net::use_awaitable, Error));
            if (Owner->Closed_)
            {
                co_return std::expected<void, Prism::Fault::Failure>{};
            }
            const auto WaitCancellation = co_await Net::this_coro::cancellation_state;
            if (!!WaitCancellation.cancelled())
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            }
            if (Error)
            {
                co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
            }
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
        }

        /**
         * @brief 本端是否已请求 FIN。
         * @return true 表示 Shutdown 已置位，不保证 FIN 成功写出。
         */
        [[nodiscard]] auto IsFinSent() const
            -> bool
        {
            return FinSent_;
        }

        /**
         * @brief 复制数据到接收队列。
         * @param Data 调用期间借用的负载。
         * @return 终态后的数据或超出接收预算时返回 false；流已关闭时返回 true 且不入队。
         */
        [[nodiscard]] auto PushRx(std::span<const std::uint8_t> Data)
            -> bool
        {
            if (Closed_)
            {
                return true; // 本地已经移除流时由会话层决定如何处理未知帧
            }
            if (PeerEof_ || PeerFailure_)
            {
                return false; // 对端读取终态后的数据违反终止顺序
            }
            if (MaxRxBytes_ != 0 && Data.size() > MaxRxBytes_ - std::min(RxBytes_, MaxRxBytes_))
            {
                return false; // 超过每流接收预算
            }
            // 最多保留一个小帧供本流复用，其余已消费帧立即归还堆；不使用单调 Arena。
            if (SpareRx_.capacity() >= Data.size())
            {
                SpareRx_.assign(Data.begin(), Data.end());
                Rx_.push_back(std::move(SpareRx_));
            }
            else
                Rx_.emplace_back(Data.begin(), Data.end());
            RxBytes_ += Data.size();
            Notify_.try_send(boost::system::error_code{});
            return true;
        }

        /**
         * @brief 以所有权移交推送数据到接收队列，消除逐帧全量拷贝。
         * @param Data 待移交的负载；成功入队时移动其内容。
         * @return 校验语义与 PushRx 一致；流已关闭时返回 true 且不入队。
         */
        [[nodiscard]] auto PushRxOwned(std::vector<std::uint8_t>&& Data)
            -> bool
        {
            if (Closed_)
            {
                return true;
            }
            if (PeerEof_ || PeerFailure_)
            {
                return false;
            }
            if (MaxRxBytes_ != 0 && Data.size() > MaxRxBytes_ - std::min(RxBytes_, MaxRxBytes_))
            {
                return false;
            }
            RxBytes_ += Data.size();
            Rx_.push_back(std::move(Data));
            Notify_.try_send(boost::system::error_code{});
            return true;
        }

        /** @brief 标记读取方向 EOF 并唤醒挂起读。 */
        auto SetPeerEof()
            -> void
        {
            if (PeerFailure_)
                return;
            PeerEof_ = true;
            Notify_.try_send(boost::system::error_code{});
        }

        /**
         * @brief 设置会话读取终态，保留领域码和原生 cause。
         * @param Failure 按值接收的终态；EOF 标记读取结束，成功状态被忽略。
         */
        auto SetPeerFailure(const Prism::Fault::Failure Failure)
            -> void
        {
            if (PeerEof_ || PeerFailure_ || Failure.Succeeded())
                return;
            if (Failure.Code == Prism::Fault::Code::Eof)
            {
                SetPeerEof();
                return;
            }
            PeerFailure_ = Failure;
            Notify_.try_send(boost::system::error_code{});
        }

        /**
         * @brief 标记对端 RST 并唤醒挂起读
         */
        auto OnRst()
            -> void
        {
            Closed_ = true;
            DropRx();
            Notify_.try_send(boost::system::error_code{});
            Session_.reset();
            CancelPending_ = false;
            NotifyClosed();
        }

        /**
         * @brief 当前接收队列中尚未被消费的字节数。
         * @return 未消费的字节数。
         */
        [[nodiscard]] auto QueuedRxBytes() const noexcept
            -> std::size_t
        {
            return RxBytes_;
        }

        /** @brief 移除流或会话退休时解除反向 owner；由会话流表在所属 executor 调用。 */
        auto DetachSession() noexcept
            -> void
        {
            Session_.reset();
        }

    private:
        friend class StreamTx;

        /** @brief 读取作用域结束时更新待读和取消标志。 */
        struct PendingRead final
        {
            /** @brief 借用的挂起读标志，作用域退出时清除。 */
            bool& Pending;
            /** @brief 借用的取消标志，等待读取未正常结束时清除。 */
            bool& Canceled;
            /** @brief 等待是否正常结束。 */
            bool Completed{false};

            /** @brief 清除挂起标志；未正常结束时清除取消标志。 */
            ~PendingRead()
            {
                Pending = false;
                if (!Completed)
                {
                    Canceled = false;
                }
            }
        };

        /**
         * @brief 消费最近一次读取的本地取消标志。
         * @return 该次读取因本地取消结束时返回 true，否则返回 false。
         */
        auto ConsumeReadCancellation() noexcept
            -> bool
        {
            return std::exchange(ReadCanceled_, false);
        }

        /**
         * @brief 归还已消费字节给会话预算。
         * @param Bytes 请求归还的字节数；最多归还当前队列预算。
         */
        auto ReleaseRx(std::size_t Bytes)
            -> void;

        /** @brief 广播关闭状态给正在等待的接收者。 */
        auto NotifyClosed()
            -> void
        {
            if (CloseNotify_)
            {
                (void)CloseNotify_->cancel();
            }
        }

        /** @brief 丢弃全部接收队列并归还预算（关流/RST 路径）。 */
        auto DropRx()
            -> void;

        /** @brief 流标识符。 */
        std::uint32_t Id_;
        /** @brief FIN/RST 任务的完整上下文。 */
        Prism::Lifecycle::TaskContext RequestContext_;
        /** @brief 共享持有的所属会话。 */
        std::shared_ptr<SessionBridge> Session_;
        /** @brief 流状态使用的执行器。 */
        Net::any_io_executor Ex_;
        /** @brief 待消费的接收帧队列。 */
        std::deque<std::vector<std::uint8_t>> Rx_;
        /** @brief 最多 16 KiB 的可复用接收帧。 */
        std::vector<std::uint8_t> SpareRx_;
        /** @brief 唤醒等待读取数据的通道。 */
        Net::experimental::channel<void(boost::system::error_code)> Notify_;
        /** @brief 读取超时使用的定时器。 */
        Net::steady_timer Timer_;
        /** @brief 延迟创建的关闭状态广播定时器。 */
        std::shared_ptr<Net::steady_timer> CloseNotify_;
        /** @brief 读取超时时长。 */
        std::chrono::milliseconds Timeout_{0};
        /** @brief 读取方向是否观察到 EOF。 */
        bool PeerEof_{false};
        /** @brief 保存的对端非 EOF 读取终态。 */
        std::optional<Prism::Fault::Failure> PeerFailure_;
        /** @brief 是否已本地关闭或收到对端 RST。 */
        bool Closed_{false};
        /** @brief 协调并发 Shutdown() 等待同一在途 FIN 发送结果的状态。 */
        struct FinWaitState final
        {
            /** @brief 唤醒等待在途 FIN 完成的广播定时器。 */
            Net::steady_timer Signal;
            /** @brief 在途 FIN 发送是否已完成并写入结果。 */
            bool Done{false};
            /** @brief 在途 FIN 发送完成时的协议错误码。 */
            ProtocolEc Result{};

            explicit FinWaitState(const Net::any_io_executor& Executor)
                : Signal(Executor, Net::steady_timer::time_point::max())
            {
            }
        };

        /** @brief 本端是否已成功发送 FIN。 */
        bool FinSent_{false};
        /** @brief 当前在途 FIN 发送的等待广播状态。 */
        std::shared_ptr<FinWaitState> FinWait_;
        /** @brief 当前读取使用的一次性取消标志。 */
        bool Canceled_{false};
        /** @brief 无挂起读取时保留给下一次空读的取消标志。 */
        bool CancelPending_{false};
        /** @brief 最近一次读取是否因本地取消返回零字节。 */
        bool ReadCanceled_{false};
        /** @brief 唯一读取者是否正在等待数据、终态或超时。 */
        bool ReadPending_{false};
        /** @brief 流执行器上已观察的取消命令代数。 */
        std::uint64_t CancelGeneration_{0};
        /** @brief 每流接收预算，单位为字节；零表示不限。 */
        std::size_t MaxRxBytes_{0};
        /** @brief 接收队列当前占用的字节数。 */
        std::size_t RxBytes_{0};

        auto ApplyCancel() noexcept
            -> void
        {
            ++CancelGeneration_;
            if (!ReadPending_)
            {
                CancelPending_ = true;
                return;
            }
            Canceled_ = true;
            Notify_.try_send(boost::system::error_code{});
        }

        /** @brief 队首帧已消费的字节数。 */
        std::size_t RxOffset_{0};
    };

} // namespace Prism::Mux

#include <Prism/Protocols/Multiplex/Stream/Read.hpp>
