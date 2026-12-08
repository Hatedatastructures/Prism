/**
 * @file ProtocolAction.hpp
 * @brief 协议数据面 Run 的准入预约和排空状态。
 */
#pragma once

#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Infra/Fault/Failure.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <expected>
#include <memory>

namespace Prism::Protocols
{
    namespace Net = boost::asio;

    /**
     * @brief 具体协议数据面的 Run 预约及其 TransportAction 实现。
     * @details 未完成的预约析构时标记 Blocked。
     * @note 本对象不关闭载体；协议 owner 须在全部子任务退出后归还预约。
     */
    class ProtocolAction final : public Prism::Contract::TransportAction
    {
        /** @brief 保存活动预约、封止和排空状态的共享实现。 */
        struct State;

    public:
        /** @brief 覆盖一次协议运行的活动预约。 */
        class Reservation final
        {
        public:
            /**
             * @brief 移交活动预约。
             * @param Other 移交预约的对象。
             */
            Reservation(Reservation&& Other) noexcept;

            /**
             * @brief 禁止复制活动预约。
             * @param 1 不可复制的预约。
             */
            Reservation(const Reservation&) = delete;

            /**
             * @brief 移交预约；非自赋值时已有未完成预约先标记为阻塞。
             * @param Other 移交预约的对象。
             * @return 接收预约的当前对象。
             */
            auto operator=(Reservation&& Other) noexcept -> Reservation&;

            /** @brief 持有未归还预约时记录阻塞并释放预约。 */
            ~Reservation();

            /** @brief 调用方确认真实 I/O 和子任务已退出后归还预约。 */
            auto Complete() noexcept
                -> void;

        private:
            friend class ProtocolAction;
            /**
             * @brief 接管一次活动预约的共享状态。
             * @param Value 已取得预约的状态。
             */
            explicit Reservation(std::shared_ptr<State> Value);

            /** @brief 将未完成预约标记为 Blocked 并归还。 */
            auto Abandon() noexcept
                -> void;
            /** @brief 共享持有的运行预约状态。 */
            std::shared_ptr<State> State_;
        };

        /**
         * @brief 创建指定执行域上的活动状态。
         * @param Executor 非空执行器。
         * @throws std::invalid_argument 执行器为空时抛出。
         */
        explicit ProtocolAction(Net::any_io_executor Executor);

        /**
         * @brief 申请一次活动预约。
         * @return 成功返回预约；已封止或阻塞时返回错误。
         */
        [[nodiscard]] auto TryBegin()
            -> std::expected<Reservation, Prism::Fault::Failure>;

        /** @brief 任意线程封止新的 Run；不关闭真实协议载体。 */
        auto Seal() noexcept
            -> void override;

        /**
         * @brief 获取活动状态的执行器。
         * @return 构造时提供的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override;

        /**
         * @brief 查询预约是否已封止并全部归还。
         * @return 已封止、无活动预约且未阻塞时为 true，否则为 false。
         * @details 该结果不表示载体已关闭。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override;

        /**
         * @brief 封止新预约并等待已有预约归还。
         * @return 等待排空；成功表示预约已归还，阻塞或等待失败时返回错误。
         * @note 本对象须存活至协程结束；此操作不关闭载体。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override;

        /** @brief 记录无法确认真实退栈的结构性失败，并阻止后续预约。 */
        auto Block() noexcept
            -> void;

    private:
        /** @brief 共享持有的运行预约状态。 */
        std::shared_ptr<State> State_;
    };
} // namespace Prism::Protocols
