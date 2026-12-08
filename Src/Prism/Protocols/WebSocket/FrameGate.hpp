/**
 * @file FrameGate.hpp
 * @brief WebSocket 连接唯一帧写入门闩。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <atomic>
#include <expected>
#include <memory>
#include <optional>
#include <system_error>
#include <utility>

namespace Prism::Ws::Detail
{

    namespace Net = boost::asio;

    /** @brief 持有整帧发送权；析构时归还唯一写入令牌。 */
    class FramePermit final
    {
        /** @brief 用于传递唯一写入令牌的并发通道。 */
        using Signal = Net::experimental::concurrent_channel<void(boost::system::error_code)>;

        /** @brief 写入门闩与令牌共享的状态。 */
        struct State final
        {
            /**
             * @brief 创建令牌通道。
             * @param Executor 通道使用的执行器。
             */
            explicit State(Net::any_io_executor Executor);

            /** @brief 保存可用写入令牌的通道。 */
            std::shared_ptr<Signal> Available;
            /** @brief 写入门闩是否已关闭。 */
            std::atomic<bool> Closed{false};
        };

        /**
         * @brief 接管一次写入许可。
         * @param Owner 保存令牌状态的共享句柄。
         */
        explicit FramePermit(std::shared_ptr<State> Owner) noexcept;

        friend class FrameGate;

    public:
        /**
         * @brief 写入许可不可复制。
         * @param 1 不可复制的许可。
         */
        FramePermit(const FramePermit&) = delete;

        /**
         * @brief 写入许可不可复制赋值。
         * @param 1 不可复制的许可。
         * @return 此操作不可调用。
         */
        auto operator=(const FramePermit&) -> FramePermit& = delete;

        /**
         * @brief 移交写入许可。
         * @param Other 被移交的许可。
         */
        FramePermit(FramePermit&& Other) noexcept;

        /**
         * @brief 归还当前许可并接收另一个许可。
         * @param Other 被移交的许可。
         * @return 当前许可对象。
         */
        auto operator=(FramePermit&& Other) noexcept -> FramePermit&;

        /** @brief 销毁许可并尝试归还令牌。 */
        ~FramePermit() noexcept;

    private:
        /** @brief 向未关闭的门闩归还令牌并释放状态。 */
        auto Release() noexcept
            -> void;

        /** @brief 持有令牌所属的门闩状态。 */
        std::shared_ptr<State> Owner_;
    };

    /** @brief 以有界并发 channel 串行化完整 WebSocket 帧写入。 */
    class FrameGate final
    {
        /** @brief 传递写入令牌的通道类型。 */
        using Signal = Net::experimental::concurrent_channel<void(boost::system::error_code)>;
        /** @brief 门闩与许可共享的状态类型。 */
        using State = FramePermit::State;

    public:
        /**
         * @brief 创建带一个写入令牌的门闩。
         * @param Executor 通道使用的执行器。
         */
        explicit FrameGate(Net::any_io_executor Executor);

        /**
         * @brief 门闩不可复制。
         * @param 1 不可复制的门闩。
         */
        FrameGate(const FrameGate&) = delete;

        /**
         * @brief 门闩不可复制赋值。
         * @param 1 不可复制的门闩。
         * @return 此操作不可调用。
         */
        auto operator=(const FrameGate&) -> FrameGate& = delete;

        /**
         * @brief 非阻塞尝试立即获取完整帧写入许可，无竞争时免去协程挂起。
         * @return 立即取得时返回许可；门闩忙碌或已关闭时返回空。
         */
        [[nodiscard]] auto TryAcquire() noexcept
            -> std::optional<FramePermit>;

        /**
         * @brief 等待获取完整帧写入许可。
         * @return 等待获取结束；成功返回许可，关闭或等待失败时返回错误。
         */
        [[nodiscard]] auto Acquire()
            -> Net::awaitable<std::expected<FramePermit, Prism::Fault::Failure>>;

        /** @brief 关闭写入门闩并唤醒等待者。 */
        auto Close() noexcept
            -> void;

    private:
        /** @brief 令牌和关闭状态。 */
        std::shared_ptr<State> State_;
    };

} // namespace Prism::Ws::Detail
