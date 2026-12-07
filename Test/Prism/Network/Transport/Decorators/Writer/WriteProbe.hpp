/** @file WriteProbe.hpp @brief writer 测试的可观察和延迟写入驱动。 */
#pragma once

#include <Prism/Network/Transport/Activity/WritePort.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/associated_cancellation_slot.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <cstddef>
#include <memory>
#include <optional>
#include <span>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;

    /** @brief 记录一次写入借用缓冲的地址和长度。 */
    struct WriteObservation final
    {
        /** @brief 写入时的缓冲地址；记录本身不延长缓冲寿命。 */
        const std::byte* Data{nullptr};
        /** @brief 写入时的缓冲长度，单位为字节。 */
        std::size_t Size{0};
    };

    /** @brief 将内存流适配为可观察的测试写入端。 */
    class MemoryDriver final : public Prism::Transport::WritePort
    {
    public:
        /**
         * @brief 创建记录写入的内存流驱动。
         * @param Value 供驱动持有和转交操作的非空内存流。
         * @param HoldFirst 为 true 时暂缓首次写入，直到调用 ReleaseFirst。
         */
        explicit MemoryDriver(std::shared_ptr<Prism::MemStream> Value, bool HoldFirst = false)
            : Stream_(std::move(Value)), HoldFirst_(HoldFirst)
        {
        }

        /**
         * @brief 获取底层内存流的执行器。
         * @return 底层内存流的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Stream_->Executor();
        }

        /**
         * @brief 获取底层内存流的活动对象。
         * @return 底层活动的共享句柄。
         */
        [[nodiscard]] auto Activity() const
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            return Stream_->Activity();
        }

        /**
         * @brief 记录写入，并将其转交内存流或暂缓首次写入。
         * @param Buffer 借用的输入缓冲，须保持有效且不变至 Handler 返回。
         * @param Handler 接收实际写入字节数及结果的回调。
         */
        auto WritePartial(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (Closed_)
                ++WritesAfterClose_;
            Writes_.push_back({Buffer.data(), Buffer.size()});
            if (HoldFirst_)
            {
                HoldFirst_ = false;
                Pending_.emplace(PendingWrite{Buffer, std::move(Handler)});
                return;
            }
            Stream_->WriteSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 将写半关闭请求转交底层内存流。
         * @param Handler 接收底层半关闭结果的回调。
         */
        auto WriteShutdown(Completion Handler)
            -> void override
        {
            Stream_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 向底层内存流请求取消。
         * @return 返回底层取消请求的受理结果或失败原因。
         */
        [[nodiscard]] auto Cancel()
            -> ControlResult override
        {
            return Stream_->Cancel();
        }

        /**
         * @brief 记录关闭请求并向底层内存流转交。
         * @return 返回底层关闭请求的受理结果或失败原因。
         */
        [[nodiscard]] auto Close()
            -> ControlResult override
        {
            Closed_ = true;
            return Stream_->Close();
        }

        /**
         * @brief 获取已记录的写入缓冲地址和长度。
         * @return 借用的记录列表；使用引用时须保持驱动存活。
         */
        [[nodiscard]] auto WriteObservations() const noexcept
            -> const std::vector<WriteObservation>&
        {
            return Writes_;
        }

        /**
         * @brief 查询首次写入是否仍被暂缓。
         * @return 有暂缓写入时为 true，否则为 false。
         */
        [[nodiscard]] auto HasPendingWrite() const noexcept
            -> bool
        {
            return Pending_.has_value();
        }

        /** @brief 将暂缓的首次写入转交内存流；没有暂缓操作时不处理。 */
        auto ReleaseFirst()
            -> void
        {
            if (!Pending_)
                return;
            auto Pending = std::move(*Pending_);
            Pending_.reset();
            Stream_->WriteSome(Pending.Buffer, std::move(Pending.Handler));
        }

        /**
         * @brief 查询关闭请求后发生的写入次数。
         * @return 调用 Close 后收到的写入次数。
         */
        [[nodiscard]] auto WritesAfterClose() const noexcept
            -> std::size_t
        {
            return WritesAfterClose_;
        }

    private:
        /** @brief 保存暂缓交付的写入缓冲和处理器。 */
        struct PendingWrite final
        {
            /** @brief 借用的写入缓冲，须保持有效且不变至回调返回。 */
            std::span<const std::byte> Buffer;
            /** @brief 接收底层写入结果的完成回调。 */
            Completion Handler;
        };

        /** @brief 驱动持有的底层内存流。 */
        std::shared_ptr<Prism::MemStream> Stream_;
        /** @brief 写入时记录的缓冲地址和长度。 */
        std::vector<WriteObservation> Writes_;
        /** @brief 尚未转交底层的首次写入。 */
        std::optional<PendingWrite> Pending_;
        /** @brief 是否还需暂缓下一次写入。 */
        bool HoldFirst_{false};
        /** @brief 是否已调用关闭请求。 */
        bool Closed_{false};
        /** @brief 关闭请求后收到的写入次数。 */
        std::size_t WritesAfterClose_{0};
    };

    /** @brief 延迟写入完成以测试取消与资源退栈。 */
    class DelayedWriteDriver final : public Prism::Transport::WritePort
    {
    public:
        /**
         * @brief 创建可延迟交付取消结果的写入驱动。
         * @param Value 供驱动持有和转交控制操作的非空内存流。
         */
        explicit DelayedWriteDriver(std::shared_ptr<Prism::MemStream> Value)
            : Stream_(std::move(Value)), NativeReturned_(Stream_->Executor(), 1)
        {
        }

        /**
         * @brief 获取底层内存流的执行器。
         * @return 底层内存流的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Stream_->Executor();
        }

        /**
         * @brief 获取底层内存流的活动对象。
         * @return 底层活动的共享句柄。
         */
        [[nodiscard]] auto Activity() const
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            return Stream_->Activity();
        }

        /**
         * @brief 暂存写入并监听关联取消信号。
         * @param Buffer 借用的输入缓冲，须保持有效且不变至 Handler 返回。
         * @param Handler 由 CompleteNativeCancellation 交付取消结果的回调。
         */
        auto WritePartial(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            PendingBuffer_ = Buffer;
            Pending_.emplace(PendingWrite{Buffer, std::move(Handler)});
            auto Cancellation = Net::get_associated_cancellation_slot(Pending_->Handler);
            if (Cancellation.is_connected())
            {
                Cancellation.assign(
                    [this](Net::cancellation_type Type)
                    {
                        if (Type != Net::cancellation_type::none)
                            CancellationObserved_ = true;
                    });
            }
        }

        /**
         * @brief 将写半关闭请求转交底层内存流。
         * @param Handler 接收底层半关闭结果的回调。
         */
        auto WriteShutdown(Completion Handler)
            -> void override
        {
            Stream_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 向底层内存流请求取消。
         * @return 返回底层取消请求的受理结果或失败原因。
         */
        [[nodiscard]] auto Cancel()
            -> ControlResult override
        {
            return Stream_->Cancel();
        }

        /**
         * @brief 向底层内存流请求关闭。
         * @return 返回底层关闭请求的受理结果或失败原因。
         */
        [[nodiscard]] auto Close()
            -> ControlResult override
        {
            return Stream_->Close();
        }

        /**
         * @brief 查询是否持有尚未排队交付的写入。
         * @return 存在暂存写入时为 true，否则为 false。
         */
        [[nodiscard]] auto HasPendingWrite() const noexcept
            -> bool
        {
            return Pending_.has_value();
        }

        /**
         * @brief 获取最近暂存的写入缓冲地址。
         * @return 借用的缓冲地址；未设置或已清除时为 nullptr，不延长缓冲寿命。
         */
        [[nodiscard]] auto PendingData() const noexcept
            -> const std::byte*
        {
            return PendingBuffer_.data();
        }

        /**
         * @brief 查询是否收到非 none 的关联取消信号。
         * @return 已收到时为 true，否则为 false。
         */
        [[nodiscard]] auto CancellationObserved() const noexcept
            -> bool
        {
            return CancellationObserved_;
        }

        /**
         * @brief 查询延迟交付的写入回调是否已返回。
         * @return 回调已返回时为 true，否则为 false。
         */
        [[nodiscard]] auto NativeHandlerReturned() const noexcept
            -> bool
        {
            return NativeHandlerReturned_;
        }

        /** @brief 排队交付暂存写入的取消结果；没有暂存写入时不处理。 */
        auto CompleteNativeCancellation()
            -> void
        {
            if (!Pending_)
                return;
            auto Pending = std::move(*Pending_);
            Pending_.reset();
            Net::post(Stream_->Executor(),
                [this, Pending = std::move(Pending)]() mutable
                {
                    auto Cancellation = Net::get_associated_cancellation_slot(Pending.Handler);
                    if (Cancellation.is_connected())
                        Cancellation.clear();
                    Pending.Handler({0, {Prism::Fault::Code::Canceled}});
                    NativeHandlerReturned_ = true;
                    PendingBuffer_ = {};
                    (void)NativeReturned_.try_send(boost::system::error_code{});
                });
        }

        /**
         * @brief 等待延迟的写入回调返回。
         * @return 等待回调返回后的通道通知。
         */
        [[nodiscard]] auto WaitForNativeReturn()
            -> Net::awaitable<void>
        {
            co_await NativeReturned_.async_receive(Net::use_awaitable);
        }

    private:
        /** @brief 保存等待底层回执的写入缓冲和处理器。 */
        struct PendingWrite final
        {
            /** @brief 借用的写入缓冲，须保持有效且不变至回调返回。 */
            std::span<const std::byte> Buffer;
            /** @brief 接收取消结果的完成回调。 */
            Completion Handler;
        };

        /** @brief 驱动持有的底层内存流。 */
        std::shared_ptr<Prism::MemStream> Stream_;
        /** @brief 写入回调返回后的等待通知通道。 */
        Net::experimental::channel<void(boost::system::error_code)> NativeReturned_;
        /** @brief 尚未排队交付取消结果的写入。 */
        std::optional<PendingWrite> Pending_;
        /** @brief 最近暂存的缓冲视图，交付回调后清除。 */
        std::span<const std::byte> PendingBuffer_;
        /** @brief 是否已观察到非空取消信号。 */
        bool CancellationObserved_{false};
        /** @brief 延迟的写入回调是否已经返回。 */
        bool NativeHandlerReturned_{false};
    };
} // namespace
