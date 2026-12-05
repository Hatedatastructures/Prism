/**
 * @file MaintOwner.hpp
 * @brief DNS Resolver 的后台维护协程与系统解析辅助。
 */

#pragma once

#include <Prism/Foundation/Executor/CloseStore.hpp>
#include <Prism/Foundation/Executor/IoCtxOwner.hpp>
#include <Prism/Foundation/Executor/ExecReaper.hpp>
#include <Prism/Foundation/Executor/FatalState.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Net/Dns/UpTypes.hpp>
#include <Prism/Net/Dns/Detail/ResFault.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/experimental/channel_error.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <string>
#include <utility>

namespace Prism::Network::Dns::Detail
{

    namespace Net = boost::asio;

    /**
     * @brief 系统 resolver 回退的输入。
     */
    struct OsResolveRequest final
    {
        /** @brief 驱动系统 resolver 的执行器。 */
        Net::any_io_executor Executor;
        /** @brief 拥有的规范化域名。 */
        std::string Name;
        /** @brief 需要保留的地址族查询类型。 */
        QType QueryType;
        /** @brief 本次查询借用的地址列表字节池，须保活至查询返回。 */
        Memory::BytePool& Pool;
    };

    /**
     * @brief 执行一次按值拥有输入的系统 resolver 查询。
     * @param Request 拥有 executor、规范化域名和查询类型，并借用调用方池至返回。
     * @return 过滤后的系统解析结果；地址进入唯一 AnswerSet 事实，错误写入 QueryResult。
     * @note named runner 不借用 Resolver 或其成员，调用者负责外层 timeout 组合。
     */
    [[nodiscard]] inline auto ResolveOsHost(OsResolveRequest Request)
        -> Net::awaitable<QueryResult>
    {
        Net::ip::tcp::resolver Resolver(Request.Executor);
        boost::system::error_code ErrorCode;
        auto Results = co_await Resolver.async_resolve(Request.Name, "0",
                                                       Net::redirect_error(Net::use_awaitable, ErrorCode));
        QueryResult Result;
        if (ErrorCode)
        {
            Result.Error = ResolverFailureFromBoost(ErrorCode);
            co_return Result;
        }
        for (const auto& Resolved : Results)
        {
            const auto& Address = Resolved.endpoint().address();
            const bool WantV4 = Request.QueryType == QType::A;
            if (Address.is_v4() != WantV4)
            {
                continue;
            }
            const auto Appended = Result.Response.Ips.TryAppend(Address, Request.Pool);
            if (!Appended)
            {
                Result.Error = Appended.error();
                co_return Result;
            }
        }
        if (Result.Response.Ips.Empty())
        {
            Result.Error = Prism::Fault::Failure{Prism::Fault::Code::DnsFailed, {}};
        }
        co_return Result;
    }

    /**
     * @brief 执行 Resolver 后台维护循环
     * @tparam State Resolver 共享状态类型
     * @param StateObject 由共享指针持有的维护状态。
     * @return 等待维护循环结束；每轮清理缓存、flight 和上游空闲连接。
     */
    template <typename State>
    [[nodiscard]] inline auto MaintenanceLoop(std::shared_ptr<State> StateObject)
        -> boost::asio::awaitable<void>
    {
        while (StateObject->Alive_->load(std::memory_order_acquire))
        {
            StateObject->MaintenanceTimer_.expires_after(std::chrono::seconds(30));
            boost::system::error_code ErrorCode;
            co_await StateObject->MaintenanceTimer_.async_wait(
                boost::asio::redirect_error(boost::asio::use_awaitable, ErrorCode));
            if (ErrorCode == boost::asio::error::operation_aborted ||
                !StateObject->Alive_->load(std::memory_order_acquire))
            {
                co_return;
            }
            (void)StateObject->Cache_.EvictExpired();
            StateObject->Coalescer_.FlushCleanup();
            StateObject->Upstream_->ClearIdleConns();
        }
    }

    /**
     * @brief Resolver 专属维护 owner，覆盖已登记 executor 的失败关闭实物。
     * @tparam State 缓存、flight、上游池及其 maintenance timer 的共享状态。
     * @details 定时器只在原 executor 上取消。
     * @note Control 预先持有 IoCtxOwner 和 CloseStore；投递被拒或完成回调被丢弃时，
     *       CloseStore 保留相应 owner。
     */
    template <typename State>
    class MaintOwner final
    {
        /**
         * @brief 持有停止请求的投递状态与维护 owner。
         * @tparam OwnerType 投递期间保活的维护 owner 类型。
         */
        template <typename OwnerType>
        struct StopDelivery final
        {
            /**
             * @brief 接管停止请求的维护 owner。
             * @param OwnerValue 投递期间保活的 owner。
             */
            explicit StopDelivery(std::shared_ptr<OwnerType> OwnerValue) : Owner_(std::move(OwnerValue))
            {
            }

            /**
             * @brief 移交停止请求投递状态。
             * @param Other 被移交的投递对象。
             */
            StopDelivery(StopDelivery&& Other) noexcept
                : Owner_(std::move(Other.Owner_)), Executed_(Other.Executed_)
            {
                Other.Executed_ = true;
            }

            /**
             * @brief 禁止复制停止请求投递。
             * @param 1 被禁止复制的对象。
             */
            StopDelivery(const StopDelivery&) = delete;

            /** @brief 未执行的投递被丢弃时标记执行域不可用。 */
            ~StopDelivery()
            {
                if (!Owner_ || Executed_)
                {
                    return;
                }
                Owner_->MarkUnavailable();
            }

            /** @brief 在原执行域请求停止并记录结果。 */
            auto operator()()
                -> void
            {
                const auto Result = Owner_->StopOnExecutor();
                Executed_ = true;
                Owner_->CompleteStopRequest(Result);
            }

            /** @brief 投递期间保活的维护 owner。 */
            std::shared_ptr<OwnerType> Owner_;
            /** @brief 停止请求处理函数是否已执行。 */
            bool Executed_{false};
        };

        /**
         * @brief 持有完成通知的投递状态与维护 owner。
         * @tparam OwnerType 通知期间保活的维护 owner 类型。
         */
        template <typename OwnerType>
        struct CompletionDelivery final
        {
            /**
             * @brief 接管维护完成通知的 owner。
             * @param OwnerValue 通知期间保活的 owner。
             */
            explicit CompletionDelivery(std::shared_ptr<OwnerType> OwnerValue) : Owner_(std::move(OwnerValue))
            {
            }

            /**
             * @brief 移交完成通知的投递状态。
             * @param Other 被移交的投递对象。
             */
            CompletionDelivery(CompletionDelivery&& Other) noexcept
                : Owner_(std::move(Other.Owner_)), Executed_(Other.Executed_)
            {
                Other.Executed_ = true;
            }

            /**
             * @brief 禁止复制完成通知。
             * @param 1 被禁止复制的对象。
             */
            CompletionDelivery(const CompletionDelivery&) = delete;

            /** @brief 未执行的完成通知被丢弃时标记执行域不可用。 */
            ~CompletionDelivery()
            {
                if (!Owner_ || Executed_)
                {
                    return;
                }
                Owner_->MarkUnavailable();
            }

            /**
             * @brief 交付维护协程的完成结果。
             * @param ExceptionValue 协程抛出的异常；正常完成时为空。
             */
            auto operator()(std::exception_ptr ExceptionValue)
                -> void
            {
                Owner_->CompleteMaintenance(std::move(ExceptionValue));
                Executed_ = true;
            }

            /** @brief 通知期间保活的维护 owner。 */
            std::shared_ptr<OwnerType> Owner_;
            /** @brief 完成通知处理函数是否已执行。 */
            bool Executed_{false};
        };

        /** @brief 管理维护任务的停止请求、完成信号和关闭状态。 */
        struct Control final : Prism::Executor::ClosingResource, std::enable_shared_from_this<Control>
        {
            /** @brief 维护完成通知使用的通道类型。 */
            using Signal = Net::experimental::channel<void(boost::system::error_code)>;
            /** @brief 停止请求的提交状态。 */
            enum class StopRequestState : std::uint8_t
            {
                /** @brief 尚未提交停止请求。 */
                Idle,
                /** @brief 正在准备提交停止请求。 */
                Posting,
                /** @brief 停止请求已安排投递。 */
                Posted,
                /** @brief 投递不可用或已受理的投递被丢弃。 */
                Unavailable
            };

            /**
             * @brief 绑定维护任务的执行域和共享状态。
             * @param ExecutorValue 原维护执行器。
             * @param StateValue 需要保活的解析状态。
             */
            Control(Net::any_io_executor ExecutorValue, std::shared_ptr<State> StateValue)
                : ContextPin(Prism::Executor::IoCtxOwner::Find(ExecutorValue)),
                  Fatal(Prism::Executor::FatalState::For(ExecutorValue)),
                  Storage(Prism::Executor::IoCtxOwner::Storage(ExecutorValue)),
                  Reclaimer(Prism::Executor::ExecReaper::Create(ExecutorValue)),
                  Executor(std::move(ExecutorValue)), StateObject(std::move(StateValue)), Completion(Executor)
            {
            }

            /**
             * @brief 请求在原执行域停止维护。
             * @return 请求已受理或无需重复投递时成功；无法投递时返回失败。
             */
            auto RequestStop()
                -> std::expected<void, Prism::Fault::Failure>
            {
                if (Retired.load(std::memory_order_acquire))
                {
                    return {};
                }
                auto Current = StopStatus.load(std::memory_order_acquire);
                for (;;)
                {
                    if (Current == StopRequestState::Posted || Current == StopRequestState::Posting)
                    {
                        return {};
                    }
                    if (Current == StopRequestState::Unavailable && !Reclaimer->CanDispatch())
                    {
                        return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                    }
                    if (StopStatus.compare_exchange_weak(Current, StopRequestState::Posting,
                                                         std::memory_order_acq_rel,
                                                         std::memory_order_acquire))
                        break;
                }
                Storage->Retain(this->shared_from_this());
                StopStatus.store(StopRequestState::Posted, std::memory_order_release);
                const auto Posted = Reclaimer->Post(StopDelivery<Control>(this->shared_from_this()));
                if (!Posted)
                {
                    MarkUnavailable();
                    return std::unexpected(Posted.error());
                }
                return {};
            }

            /** @brief 标记投递不可用，并保留尚未退休的 owner。 */
            auto MarkUnavailable() noexcept
                -> void
            {
                if (Retired.load(std::memory_order_acquire))
                    return;
                StopStatus.store(StopRequestState::Unavailable, std::memory_order_release);
                Storage->Retain(this->shared_from_this());
            }

            /**
             * @brief 在维护执行域停止循环并取消定时器。
             * @return 定时器取消成功时成功；发生错误时返回失败。
             */
            auto StopOnExecutor() noexcept
                -> std::expected<void, Prism::Fault::Failure>
            {
                StateObject->Alive_->store(false, std::memory_order_release);
                try
                {
                    StateObject->MaintenanceTimer_.cancel();
                    return {};
                }
                catch (const boost::system::system_error& Exception)
                {
                    return std::unexpected(
                        Prism::Fault::FromNative(static_cast<std::error_code>(Exception.code())));
                }
                catch (...)
                {
                    Exception = std::current_exception();
                    Fatal->Publish(Exception);
                    return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                }
            }

            /**
             * @brief 记录停止请求的失败。
             * @param Result 原执行域执行停止请求的结果。
             */
            auto CompleteStopRequest(const std::expected<void, Prism::Fault::Failure>& Result) noexcept
                -> void
            {
                if (!Result)
                {
                    if (FailureValue.Succeeded() && !Exception)
                    {
                        FailureValue = Result.error();
                    }
                    return;
                }
            }

            /**
             * @brief 发布维护协程的完成状态并处理异常。
             * @param ExceptionValue 协程异常；正常完成时为空。
             */
            auto CompleteMaintenance(std::exception_ptr ExceptionValue)
                -> void
            {
                Finished.store(true, std::memory_order_release);
                if (ExceptionValue)
                {
                    Storage->Retain(this->shared_from_this());
                    Exception = ExceptionValue;
                    Fatal->Publish(ExceptionValue);
                    CloseCompletion();
                    if (!ContextPin)
                    {
                        std::rethrow_exception(ExceptionValue);
                    }
                    return;
                }
                CloseCompletion();
                if (!Exception && FailureValue.Succeeded())
                {
                    Retired.store(true, std::memory_order_release);
                    Storage->Collect();
                }
            }

            /** @brief 关闭完成通知通道，并记录关闭时的异常。 */
            auto CloseCompletion() noexcept
                -> void
            {
                try
                {
                    Completion.close();
                }
                catch (...)
                {
                    const auto Error = std::current_exception();
                    MarkUnavailable();
                    if (!Exception)
                    {
                        Exception = Error;
                    }
                    Fatal->Publish(Error);
                }
            }

            /** @brief 请求停止维护以推进资源退休。 */
            auto RequestRetirement()
                -> void override
            {
                (void)RequestStop();
            }

            /**
             * @brief 查询维护资源是否已退休。
             * @return 已退休时返回 true，否则返回 false。
             */
            [[nodiscard]] auto IsRetired() const noexcept
                -> bool override
            {
                return Retired.load(std::memory_order_acquire);
            }

            /**
             * @brief 查询停止请求投递是否不可用。
             * @return 投递不可用时返回 true，否则返回 false。
             */
            [[nodiscard]] auto IsDispatchUnavailable() const noexcept
                -> bool override
            {
                return StopStatus.load(std::memory_order_acquire) == StopRequestState::Unavailable;
            }

            /** @brief context 在 Shutdown/Storage 收尾前必须由此强 owner 保活。 */
            std::shared_ptr<Prism::Executor::IoCtxOwner> ContextPin;
            /** @brief 用于发布维护异常的致命状态。 */
            std::shared_ptr<Prism::Executor::FatalState> Fatal;
            /** @brief 保留未退休维护资源的关闭存储。 */
            std::shared_ptr<Prism::Executor::CloseStore> Storage;
            /** @brief 向原执行域投递停止请求的执行器。 */
            std::shared_ptr<Prism::Executor::ExecReaper> Reclaimer;
            /** @brief 维护任务和完成通知使用的执行器。 */
            Net::any_io_executor Executor;
            /** @brief 维护协程共享持有的解析状态。 */
            std::shared_ptr<State> StateObject;
            /** @brief 维护完成时关闭的通知通道。 */
            Signal Completion;
            /** @brief 停止请求的原子提交状态。 */
            std::atomic<StopRequestState> StopStatus{StopRequestState::Idle};
            /** @brief 维护协程的完成回调是否已进入。 */
            std::atomic<bool> Finished{false};
            /** @brief 维护资源是否已记录退休。 */
            std::atomic<bool> Retired{false};
            /** @brief 停止请求记录的失败。 */
            Prism::Fault::Failure FailureValue;
            /** @brief 维护或通知过程记录的异常。 */
            std::exception_ptr Exception;
        };

        /**
         * @brief 在原执行域等待维护完成并核对退休状态。
         * @param Owner 按值保活的维护控制状态。
         * @return 等待结束并退休时成功，否则返回失败或传播未托管异常。
         */
        [[nodiscard]] static auto ShutdownOnExecutor(std::shared_ptr<Control> Owner)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            const auto Requested = Owner->RequestStop();
            if (!Requested)
            {
                co_return std::unexpected(Requested.error());
            }
            if (!Owner->Finished.load(std::memory_order_acquire))
            {
                boost::system::error_code ErrorCode;
                co_await Owner->Completion.async_receive(Net::redirect_error(Net::use_awaitable, ErrorCode));
                if (ErrorCode)
                {
                    if (ErrorCode != Net::experimental::error::channel_closed)
                    {
                        co_return std::unexpected(
                            Prism::Fault::FromNative(static_cast<std::error_code>(ErrorCode)));
                    }
                }
            }
            if (Owner->Exception && !Owner->ContextPin)
            {
                std::rethrow_exception(Owner->Exception);
            }
            if (Owner->FailureValue.Failed())
            {
                co_return std::unexpected(Owner->FailureValue);
            }
            if (!Owner->Finished.load(std::memory_order_acquire) ||
                !Owner->Retired.load(std::memory_order_acquire))
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

    public:
        /**
         * @brief 创建控制状态并启动维护协程。
         * @param Executor 维护协程使用的执行器。
         * @param StateValue 维护期间保活的解析状态。
         */
        MaintOwner(Net::any_io_executor Executor, std::shared_ptr<State> StateValue)
            : Control_(std::make_shared<Control>(std::move(Executor), std::move(StateValue)))
        {
            Net::co_spawn(Control_->Executor, MaintenanceLoop(Control_->StateObject),
                          CompletionDelivery<Control>(Control_));
        }

        /** @brief 请求停止维护；析构不等待维护协程退出。 */
        ~MaintOwner() noexcept
        {
            Control_->RequestRetirement();
        }

        /**
         * @brief 禁止复制维护 owner。
         * @param 1 被禁止复制的 owner。
         */
        MaintOwner(const MaintOwner&) = delete;

        /**
         * @brief 禁止复制赋值维护 owner。
         * @param 1 被禁止复制的 owner。
         * @return 操作已删除，无法调用。
         */
        auto operator=(const MaintOwner&)
            -> MaintOwner& = delete;

        /**
         * @brief 在原执行域请求停止并等待维护协程完成。
         * @return 维护已完成并退休时成功；关闭失败时返回原因。
         * @details 等待时禁用取消。
         */
        [[nodiscard]] auto Shutdown()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            const auto Requested = Control_->RequestStop();
            if (!Requested)
            {
                co_return std::unexpected(Requested.error());
            }
            co_return co_await Net::co_spawn(Control_->Executor, ShutdownOnExecutor(Control_),
                                             Net::use_awaitable);
        }

    private:
        /** @brief 保活维护任务及其关闭控制状态。 */
        std::shared_ptr<Control> Control_;
    };

} // namespace Prism::Network::Dns::Detail
