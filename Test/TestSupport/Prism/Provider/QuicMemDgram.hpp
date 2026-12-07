/** @file QuicMemDgram.hpp @brief QUIC 数据报测试用内存 provider。 */
#pragma once

#include <Prism/Infra/Error.hpp>
#include <Prism/Protocols/Transport/Quic/PacketLink.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <deque>
#include <memory>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Testing
{
    namespace net = boost::asio;

    /**
     * @brief 测试用内存数据报提供者。
     * @details 成对端点通过数据报队列互联。
     * @note 访问须串行；异步操作完成前调用方须保持提供者和借用参数有效。
     */
    class MemDgram final : public Prism::Quic::DatagramProvider
    {
    public:
        /**
         * @brief 创建一个内存数据报端点。
         * @param Ex 端点事件通道使用的执行器。
         */
        explicit MemDgram(net::any_io_executor Ex) : State_(std::make_shared<State>(std::move(Ex)))
        {
        }

        /**
         * @brief 创建互相连接的一对内存数据报端点。
         * @param Ex 两个端点使用的执行器。
         * @return 按值返回的两个端点共享所有权。
         */
        [[nodiscard]] static auto MakePair(net::any_io_executor Ex)
            -> std::pair<std::shared_ptr<MemDgram>, std::shared_ptr<MemDgram>>
        {
            auto First = std::make_shared<MemDgram>(Ex);
            auto Second = std::make_shared<MemDgram>(std::move(Ex));
            First->State_->Peer = Second->State_;
            Second->State_->Peer = First->State_;
            return {std::move(First), std::move(Second)};
        }

        /**
         * @brief 查询端点使用的执行器。
         * @return 执行器副本。
         */
        [[nodiscard]] auto Executor() const
            -> net::any_io_executor override
        {
            return State_->Ex;
        }

        /**
         * @brief 等待并读取一个入队数据报。
         * @param Buffer 借用到操作完成的输出缓冲区；不足时丢弃未复制的尾部。
         * @param[out] Ec 借用到操作完成的错误输出；关闭或取消时写入相应错误。
         * @return 等待数据报或错误后返回复制的字节数。
         */
        [[nodiscard]] auto Receive(std::span<std::byte> Buffer, std::error_code& Ec)
            -> net::awaitable<std::size_t> override
        {
            Ec.clear();
            while (true)
            {
                if (State_->Closed)
                {
                    Ec = make_error_code(Prism::Error::UnexpectedEof);
                    co_return 0;
                }
                if (State_->Canceled)
                {
                    State_->Canceled = false;
                    Ec = make_error_code(Prism::Error::Canceled);
                    co_return 0;
                }
                if (!State_->Queue.empty())
                {
                    auto Data = std::move(State_->Queue.front());
                    State_->Queue.pop_front();
                    const auto Count = std::min(Buffer.size(), Data.size());
                    if (Count > 0)
                    {
                        std::memcpy(Buffer.data(), Data.data(), Count);
                    }
                    co_return Count;
                }
                if (State_->PeerClosed)
                {
                    Ec = make_error_code(Prism::Error::UnexpectedEof);
                    co_return 0;
                }
                State_->Events.reset();
                (void)co_await State_->Events.async_receive(net::use_awaitable);
            }
        }

        /**
         * @brief 将一个数据报副本放入对端队列。
         * @param Buffer 借用到操作完成的输入缓冲区。
         * @param[out] Ec 借用到操作完成的错误输出；端点不可用时写入 BrokenPipe。
         * @return 等待发送尝试后返回入队字节数；MaxSend 可限制该数值。
         */
        [[nodiscard]] auto Send(std::span<const std::byte> Buffer, std::error_code& Ec)
            -> net::awaitable<std::size_t> override
        {
            Ec.clear();
            const auto Peer = State_->Peer.lock();
            if (State_->Closed || !Peer || Peer->Closed || Peer->PeerClosed)
            {
                Ec = make_error_code(Prism::Error::BrokenPipe);
                co_return 0;
            }
            auto Count = Buffer.size();
            if (MaxSend != 0)
            {
                Count = std::min(Buffer.size(), MaxSend);
            }
            Peer->Queue.emplace_back(Buffer.begin(), Buffer.begin() + static_cast<std::ptrdiff_t>(Count));
            Peer->Events.try_send(boost::system::error_code{});
            Sent.emplace_back(Buffer.begin(), Buffer.begin() + static_cast<std::ptrdiff_t>(Count));
            co_return Count;
        }

        /** @brief 标记端点关闭并通知本端及对端，不等待挂起操作退出。 */
        auto Close()
            -> void override
        {
            if (State_->Closed)
            {
                return;
            }
            State_->Closed = true;
            State_->Events.try_send(boost::system::error_code{});
            if (const auto Peer = State_->Peer.lock())
            {
                Peer->PeerClosed = true;
                Peer->Events.try_send(boost::system::error_code{});
            }
        }

        /** @brief 标记本端接收操作取消并通知等待者。 */
        auto Cancel()
            -> void override
        {
            State_->Canceled = true;
            State_->Events.try_send(boost::system::error_code{});
        }

        /**
         * @brief 查询本端是否已关闭。
         * @return 已关闭时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsClosed() const noexcept
            -> bool override
        {
            return State_->Closed;
        }

        /**
         * @brief 将一个数据报放入本端队列并通知等待者。
         * @param Data 按值接收的数据报。
         */
        auto Inject(std::vector<std::byte> Data)
            -> void
        {
            State_->Queue.push_back(std::move(Data));
            State_->Events.try_send(boost::system::error_code{});
        }

        /**
         * @brief 查询尚未被接收操作消费的取消标志。
         * @return 标志已设置时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsCanceled() const noexcept
            -> bool
        {
            return State_->Canceled;
        }

        /** @brief 每次发送的字节上限；零表示不限制。 */
        std::size_t MaxSend{0};
        /** @brief 已入队到对端的数据报副本。 */
        std::vector<std::vector<std::byte>> Sent;

    private:
        /** @brief 保存单个端点的队列、通知和关闭状态。 */
        struct State final
        {
            /**
             * @brief 创建端点状态和事件通道。
             * @param Executor 事件通道使用的执行器。
             */
            explicit State(net::any_io_executor Executor) : Ex(std::move(Executor)), Events(Ex, 1)
            {
            }

            /** @brief 事件通道使用的执行器。 */
            net::any_io_executor Ex;
            /** @brief 通知队列或状态变化的通道。 */
            net::experimental::channel<void(boost::system::error_code)> Events;
            /** @brief 等待接收的数据报。 */
            std::deque<std::vector<std::byte>> Queue;
            /** @brief 对端状态的弱引用。 */
            std::weak_ptr<State> Peer;
            /** @brief 本端是否已关闭。 */
            bool Closed{false};
            /** @brief 对端是否已关闭。 */
            bool PeerClosed{false};
            /** @brief 是否有尚未消费的取消标志。 */
            bool Canceled{false};
        };

        /** @brief 本端持有的状态。 */
        std::shared_ptr<State> State_;
    };
} // namespace Prism::Testing
