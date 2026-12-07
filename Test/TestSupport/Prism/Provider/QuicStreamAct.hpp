/**
 * @file QuicStreamAct.hpp
 * @brief QUIC StreamProvider 测试替身的操作预约与同步关闭回执。
 * @details 未交付关闭回执时无法成功排空。
 * @note 调用方在本地同步收尾后交付关闭回执；关闭失败由 Drain 返回。
 */
#pragma once

#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/this_coro.hpp>

#include <atomic>
#include <expected>
#include <memory>
#include <utility>

namespace Prism::Testing::Quic
{
    /**
     * @brief 跟踪测试流提供者的操作和关闭回执。
     * @note 调用方须通过共享所有权持有此对象。
     */
    class StreamAction final : public Prism::Contract::TransportAction,
                               public std::enable_shared_from_this<StreamAction>
    {
    public:
        /** @brief 持有一次操作预约，在析构时归还。 */
        class Operation final
        {
        public:
            /** @brief 创建不含预约的对象。 */
            Operation() noexcept = default;

            /**
             * @brief 禁止复制操作预约。
             * @param 1 禁止复制的预约。
             */
            Operation(const Operation&) = delete;

            /**
             * @brief 禁止复制赋值操作预约。
             * @param 1 禁止赋值的预约。
             * @return 此操作已删除，不会返回。
             */
            auto operator=(const Operation&) -> Operation& = delete;

            /**
             * @brief 移动预约并清空源对象。
             * @param Other 要转移预约的对象。
             */
            Operation(Operation&& Other) noexcept
                : Owner_(std::move(Other.Owner_)), Entered_(std::exchange(Other.Entered_, false))
            {
            }

            /** @brief 归还仍由本对象持有的预约。 */
            ~Operation()
            {
                if (Entered_ && Owner_)
                {
                    Owner_->Operations_.Leave();
                }
            }

            /**
             * @brief 查询本对象是否持有预约。
             * @return 持有预约时返回 true，否则返回 false。
             */
            [[nodiscard]] explicit operator bool() const noexcept
            {
                return Entered_;
            }

        private:
            friend class StreamAction;

            /**
             * @brief 接管已进入活动计数的预约。
             * @param Owner 负责接收预约归还的活动对象。
             */
            explicit Operation(std::shared_ptr<StreamAction> Owner) : Owner_(std::move(Owner)), Entered_(true)
            {
            }

            /** @brief 保活到预约归还的活动对象。 */
            std::shared_ptr<StreamAction> Owner_;
            /** @brief 本对象是否需要归还预约。 */
            bool Entered_{false};
        };

        /**
         * @brief 创建没有委托活动的测试活动对象。
         * @param Executor 收束操作所用的执行器。
         */
        explicit StreamAction(boost::asio::any_io_executor Executor)
            : StreamAction(std::move(Executor), std::shared_ptr<Prism::Contract::TransportAction>{})
        {
        }

        /**
         * @brief 创建可同时收束委托活动的测试活动对象。
         * @param Executor 收束操作所用的执行器。
         * @param Delegate 可选的委托活动对象。
         */
        StreamAction(boost::asio::any_io_executor Executor,
            std::shared_ptr<Prism::Contract::TransportAction> Delegate)
            : Delegate_(std::move(Delegate)),
              Reclaimer_(Prism::Executor::ExecutorReaper::Create(std::move(Executor))),
              Operations_(Reclaimer_)
        {
        }

        /**
         * @brief 尝试预约一次本地操作。
         * @return 成功时返回预约；活动已封止或阻断时返回空预约。
         */
        [[nodiscard]] auto BeginOperation()
            -> Operation
        {
            if (!Operations_.Enter())
            {
                return {};
            }
            return Operation(shared_from_this());
        }

        /** @brief 封止操作及委托活动，并发布本地关闭回执。 */
        auto CompleteClose() noexcept
            -> void
        {
            Operations_.Seal();
            if (Delegate_)
            {
                Delegate_->Seal();
            }
            CloseDelivered_.store(true, std::memory_order_release);
        }

        /**
         * @brief 记录关闭失败并阻断本地排空。
         * @param Failure 待记录的关闭失败；成功值不会写入失败状态。
         */
        auto FailClose(Prism::Fault::Failure Failure) noexcept
            -> void
        {
            Failure_.Record(Failure);
            Operations_.Block();
        }

        /** @brief 封止新操作并封止委托活动，不发布关闭回执。 */
        auto Seal() noexcept
            -> void override
        {
            Operations_.Seal();
            if (Delegate_)
            {
                Delegate_->Seal();
            }
        }

        /**
         * @brief 查询收束操作使用的执行器。
         * @return 执行器副本。
         */
        [[nodiscard]] auto Executor() const
            -> boost::asio::any_io_executor override
        {
            return Reclaimer_->Executor();
        }

        /**
         * @brief 查询关闭回执及全部活动的退休状态。
         * @return 关闭已交付且本地与委托活动均退休时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return CloseDelivered_.load(std::memory_order_acquire) && Operations_.IsSealed() &&
                Operations_.Active() == 0 && !Operations_.IsBlocked() &&
                (!Delegate_ || Delegate_->IsRetired());
        }

        /**
         * @brief 等待本地预约和委托活动排空。
         * @return 成功表示关闭已交付且活动退休；有关闭失败时返回该错误，
         *         否则回执未交付时返回 Blocked，其他排空失败返回相应错误。
         */
        [[nodiscard]] auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            return DrainOwned(shared_from_this());
        }

    private:
        /**
         * @brief 保活活动对象并等待本地及委托排空。
         * @param Owner 按值接收的活动对象。
         * @return 等待结束后交付退休结果或失败。
         */
        [[nodiscard]] static auto DrainOwned(std::shared_ptr<StreamAction> Owner)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            co_await boost::asio::this_coro::throw_if_cancelled(false);
            const auto CloseFailure = Owner->Failure_.Load();
            if (CloseFailure.Failed())
            {
                co_return std::unexpected(CloseFailure);
            }
            if (!Owner->CloseDelivered_.load(std::memory_order_acquire))
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            const auto Drained = co_await Owner->Operations_.Drain();
            std::expected<void, Prism::Fault::Failure> DelegateDrained{};
            if (Owner->Delegate_)
            {
                DelegateDrained = co_await Owner->Delegate_->Drain();
            }
            if (!Drained)
            {
                co_return std::unexpected(Drained.error());
            }
            if (!DelegateDrained)
            {
                co_return std::unexpected(DelegateDrained.error());
            }
            if (!Owner->IsRetired())
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            const auto FailureValue = Owner->Failure_.Load();
            if (FailureValue.Failed())
            {
                co_return std::unexpected(FailureValue);
            }
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /** @brief 需要一并排空的可选委托活动。 */
        std::shared_ptr<Prism::Contract::TransportAction> Delegate_;
        /** @brief 本地收束使用的执行器交付对象。 */
        std::shared_ptr<Prism::Executor::ExecutorReaper> Reclaimer_;
        /** @brief 本地操作的封止和排空屏障。 */
        Prism::Lifecycle::DrainFence Operations_;
        /** @brief 保存关闭失败的状态。 */
        Prism::Fault::FailState Failure_;
        /** @brief 是否已发布本地关闭回执。 */
        std::atomic<bool> CloseDelivered_{false};
    };
} // namespace Prism::Testing::Quic
