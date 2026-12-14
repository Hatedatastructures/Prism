/**
 * @file TaskTrack.hpp
 * @brief 拥有 HTTP/3 会话后台任务的准入、完成与 drain 记账。
 * @details 任务先登记，完成回调再归还。
 * @note 启动失败按会话关闭路径处理。
 */

#pragma once

#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>

#include <exception>
#include <expected>
#include <memory>
#include <utility>

namespace Prism::Http3::Detail
{
    namespace Net = boost::asio;

    /**
     * @brief 跟踪 HTTP/3 会话任务及其排空屏障。
     * @tparam Owner 接收任务完成及启动失败通知的会话类型。
     */
    template <class Owner>
    class TaskTrack final
    {
    public:
        /**
         * @brief 创建任务跟踪状态。
         * @param Executor 排空屏障的回收执行器。
         */
        explicit TaskTrack(Net::any_io_executor Executor)
            : Barrier_(std::make_shared<Prism::Lifecycle::DrainFence>(
                  Prism::Executor::ExecutorReaper::Create(std::move(Executor))))
        {
        }

        /**
         * @brief 预约一次活动。
         * @return 预约成功返回 true，封止或阻塞时返回 false；成功时须配对 Leave。
         */
        [[nodiscard]] auto Enter() noexcept
            -> bool
        {
            return Barrier_->Enter();
        }

        /** @brief 归还一次成功的活动预约。 */
        auto Leave() noexcept
            -> void
        {
            Barrier_->Leave();
        }

        /** @brief 封止新的活动预约；不等待已有活动退出。 */
        auto Seal() noexcept
            -> void
        {
            Barrier_->Seal();
        }

        /**
         * @brief 查询预约是否已封止。
         * @return 已封止返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsSealed() const noexcept
            -> bool
        {
            return Barrier_->IsSealed();
        }

        /**
         * @brief 查询未归还的活动预约数。
         * @return 当前活动数量。
         */
        [[nodiscard]] auto Active() const noexcept
            -> std::size_t
        {
            return Barrier_->Active();
        }

        /**
         * @brief 查询屏障是否被标记为阻塞。
         * @return 已阻塞返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsBlocked() const noexcept
            -> bool
        {
            return Barrier_->IsBlocked();
        }

        /**
         * @brief 等待活动预约归还。
         * @return 活动为零且未阻塞时返回空结果；阻塞、调度或等待失败时返回错误。
         * @note 此操作不封止新预约。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            co_return co_await Barrier_->Drain();
        }

        /** @brief 在完成回调中通知会话并归还屏障预约。 */
        static auto FinishTrackedTask(const std::shared_ptr<Owner>& Session,
            const std::shared_ptr<Prism::Lifecycle::DrainFence>& Guard, std::exception_ptr Error) noexcept
            -> void
        {
            try
            {
                Session->OnTrackedTaskComplete(std::move(Error));
            }
            catch (...)
            {
            }
            Guard->Leave();
        }

        /**
         * @brief 预约并启动会话任务，在完成通知后归还预约。
         * @tparam Work 可由 co_spawn 启动的任务类型。
         * @param Executor 执行任务的执行器。
         * @param Session 非空会话；完成回调持有其共享所有权。
         * @param Task 按值移交的任务。
         * @return 成功提交返回 true；封止、阻塞或启动失败返回 false。
         */
        template <class Work>
        [[nodiscard]] auto Spawn(Net::any_io_executor Executor, const std::shared_ptr<Owner>& Session,
            Work Task)
            -> bool
        {
            if (!Barrier_->Enter())
            {
                return false;
            }
            auto CompletionOwner = Session;
            try
            {
                Net::co_spawn(std::move(Executor), std::move(Task),
                    [Self = std::move(CompletionOwner), Barrier = Barrier_](std::exception_ptr Error) noexcept
                    { FinishTrackedTask(Self, Barrier, std::move(Error)); });
            }
            catch (...)
            {
                Session->OnTrackedTaskStartFailure(std::current_exception());
                Barrier_->Leave();
                return false;
            }
            return true;
        }

    private:
        /** @brief 跟踪活动数量与排空状态的屏障。 */
        std::shared_ptr<Prism::Lifecycle::DrainFence> Barrier_;
    };
} // namespace Prism::Http3::Detail
