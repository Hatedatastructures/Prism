/**
 * @file Action.hpp
 * @brief Gun gRPC stream 的 driver、H2 child 与外层 close 回执。
 */
#pragma once

#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Contracts/Io/CloseAck.hpp>
#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>

#include <atomic>
#include <exception>
#include <expected>
#include <memory>
#include <utility>

namespace Prism::Gun::Grpc::Detail
{
    /** @brief gRPC stream 三层活动和关闭回执的拥有型构造输入。 */
    struct GrpcStreamActivityLayers final
    {
        /** @brief 非空的外层载体活动。 */
        std::shared_ptr<Prism::Contract::TransportAction> Front;
        /** @brief 非空的下层载体活动。 */
        std::shared_ptr<Prism::Contract::TransportAction> Child;
        /** @brief 非空的外层关闭回执。 */
        std::shared_ptr<Prism::Contract::TransportCloseAck> Receipt;
    };

    /**
     * @brief 持有 gRPC 两个 driver 的真实完成预约并串接 H2 child 关闭回执。
     * @details 本活动不持有 GrpcPipe。
     * @note 写半关闭负责发送 END_STREAM；最终关闭由 HTTP/2 会话执行。
     */
    class GrpcAction final : public Prism::Contract::TransportAction,
                             public Prism::Executor::ClosingResource,
                             public std::enable_shared_from_this<GrpcAction>
    {
        /** @brief 保存 gRPC 流活动使用的执行器与关闭资源。 */
        struct State final
        {
            /**
             * @brief 接管各层活动及关闭回执，创建驱动屏障。
             * @param Executor 活动及回收使用的执行器。
             * @param Layers 按值接收的非空活动层和关闭回执。
             */
            State(boost::asio::any_io_executor Executor, GrpcStreamActivityLayers Layers);

            /** @brief 保存未退休活动以供重试的关闭存储。 */
            std::shared_ptr<Prism::Executor::CloseStore> Storage;
            /** @brief 在原执行域调度退休重试的回收器。 */
            std::shared_ptr<Prism::Executor::ExecutorReaper> Reclaimer;
            /** @brief 跟踪已预约驱动协程的活动屏障。 */
            Prism::Lifecycle::DrainFence Drivers;
            /** @brief 各层活动及回收操作使用的执行器。 */
            boost::asio::any_io_executor Executor;
            /** @brief 外层载体活动。 */
            std::shared_ptr<Prism::Contract::TransportAction> Front;
            /** @brief 下层载体活动。 */
            std::shared_ptr<Prism::Contract::TransportAction> Child;
            /** @brief 外层关闭请求的交付回执。 */
            std::shared_ptr<Prism::Contract::TransportCloseAck> Receipt;
            /** @brief 驱动或排空路径记录的首个失败。 */
            Prism::Fault::FailState Failure;
            /** @brief 本活动是否已封止。 */
            std::atomic<bool> Sealed{false};
            /** @brief 是否已有后台退休重试在途。 */
            std::atomic<bool> RetryScheduled{false};
        };

    public:
        /**
         * @brief 创建驱动活动并接管各层关闭资源。
         * @param Executor 活动及回收使用的执行器。
         * @param Layers 按值接收的非空活动层和关闭回执。
         */
        GrpcAction(boost::asio::any_io_executor Executor, GrpcStreamActivityLayers Layers);

        /**
         * @brief 为一个驱动协程预约活动计数。
         * @return 预约成功时返回 true，已封止或屏障阻塞时返回 false。
         */
        [[nodiscard]] auto StartDriver() noexcept
            -> bool;

        /**
         * @brief 保存首个驱动或关闭失败。
         * @param Failure 待记录的结果；成功值不写入失败状态。
         */
        auto RecordFailure(Prism::Fault::Failure Failure) noexcept
            -> void;

        /**
         * @brief 读取已经记录的首个失败。
         * @return 首个失败；尚无失败时返回成功值。
         */
        [[nodiscard]] auto Failure() const noexcept
            -> Prism::Fault::Failure
        {
            return State_->Failure.Load();
        }

        /**
         * @brief 保存驱动结果并归还一次成功的预约。
         * @param Failure 驱动退出时的成功或失败原因。
         */
        auto CompleteDriver(Prism::Fault::Failure Failure) noexcept
            -> void;

        /** @brief 封止驱动预约及内外层活动的新操作。 */
        auto Seal() noexcept
            -> void override;

        /**
         * @brief 查询活动与退休重试使用的执行域。
         * @return 执行器句柄。
         */
        [[nodiscard]] auto Executor() const
            -> boost::asio::any_io_executor override
        {
            return State_->Executor;
        }

        /**
         * @brief 查询驱动及内外层活动是否均已退休。
         * @return 本活动已封止、驱动退栈且两层均退休时返回 true，否则返回 false。
         * @note 屏障阻塞时返回 false，即使当前没有活动驱动。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return State_->Sealed.load(std::memory_order_acquire) && !State_->Drivers.IsBlocked() &&
                State_->Drivers.Active() == 0 && State_->Front->IsRetired() && State_->Child->IsRetired();
        }

        /**
         * @brief 等待驱动协程、底层活动和前门活动退休。
         * @return 已退休且无失败时成功；否则返回首个错误，未退休时请求重试。
         * @note 底层与驱动退休后才确认外部关闭，再等待前门活动。
         * @note 调用者须保持本活动存活，直到协程结束。
         */
        [[nodiscard]] auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> override;

        /** @brief 保留活动并请求在原执行域后台重试退休。 */
        auto RequestRetirement()
            -> void override;

        /**
         * @brief 查询回收执行域是否不能投递。
         * @return 回收器缺失或无法投递时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsDispatchUnavailable() const noexcept
            -> bool override
        {
            return !State_->Reclaimer || !State_->Reclaimer->CanDispatch();
        }

    private:
        /** @brief 持有 gRPC 流活动并发起重试。 */
        struct RetryCommand final
        {
            /** @brief 命令执行期间保活的活动。 */
            std::shared_ptr<GrpcAction> Owner;

            /** @brief 在回收执行域启动一次退休重试。 */
            auto operator()() noexcept
                -> void;
        };

        /** @brief 接收 gRPC 流活动重试的异常和结果。 */
        struct RetryCompletion final
        {
            /** @brief 完成回调期间保活的活动。 */
            std::shared_ptr<GrpcAction> Owner;

            /**
             * @brief 记录重试结果并收集或保留活动。
             * @param Exception 重试协程未捕获的异常。
             * @param Result 本次退休重试的结果。
             */
            auto operator()(std::exception_ptr Exception,
                std::expected<void, Prism::Fault::Failure> Result) const noexcept
                -> void;
        };

        /**
         * @brief 在回收执行域尝试排空活动。
         * @return 等待本轮结束；已退休时成功，否则返回排空错误或 Blocked。
         */
        [[nodiscard]] auto RetryOnExecutor()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 启动一次后台退休协程，启动失败时保留活动。 */
        auto StartRetry() noexcept
            -> void;

        /**
         * @brief 封止并依次排空驱动、下层和外层活动。
         * @param Value 排空期间保活的活动状态。
         * @return 等待本轮结束；无失败且各层完成时成功，否则返回首个失败或 Blocked。
         * @details 等待期间禁用调用方取消。
         */
        [[nodiscard]] static auto DrainState(std::shared_ptr<State> Value)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 供驱动、关闭和重试共享的活动状态。 */
        std::shared_ptr<State> State_;
    };
} // namespace Prism::Gun::Grpc::Detail
