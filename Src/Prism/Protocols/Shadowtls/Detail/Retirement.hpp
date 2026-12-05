/**
 * @file Retirement.hpp
 * @brief ShadowTLS 传输链的控制结果、真实 Activity drain 与失败实物回收。
 * @details 按传输层等待活动排空并保留失败。
 */
#pragma once

#include <Prism/Foundation/Executor/CloseStore.hpp>
#include <Prism/Foundation/Executor/IoCtxOwner.hpp>
#include <Prism/Foundation/Executor/ExecReaper.hpp>
#include <Prism/Foundation/Fault/FailState.hpp>
#include <Prism/Protocols/Shadowtls/Types.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>

#include <atomic>
#include <cstddef>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Shadowtls::Detail
{
    namespace Net = boost::asio;

    /**
     * @brief 管理 ShadowTLS 传输链的关闭与各层活动排空。
     * @details 未退休的链由回收器继续处理。
     */
    class Retirement final : public Prism::Executor::ClosingResource,
                                      public std::enable_shared_from_this<Retirement>
    {
        /** @brief 保活退休所有者并投递关闭重试。 */
        struct Delivery final
        {
            /** @brief 保持本次重试所服务的退休 owner 存活。 */
            std::shared_ptr<Retirement> Owner;
            /** @brief 投递回调是否已实际执行。 */
            bool Invoked{false};

            /**
             * @brief 持有待投递重试的退休 owner。
             * @param Value 按值移交的退休 owner。
             */
            explicit Delivery(std::shared_ptr<Retirement> Value) : Owner(std::move(Value))
            {
            }

            /**
             * @brief 移交待投递重试的 owner 与执行标记。
             * @param[in,out] Other 被移动的重试投递对象。
             */
            Delivery(Delivery&& Other) noexcept : Owner(std::move(Other.Owner)), Invoked(Other.Invoked)
            {
            }

            /** @brief 未执行投递时记录 Blocked 并释放调度标记。 */
            ~Delivery()
            {
                if (Owner && !Invoked)
                {
                    Owner->Record({Prism::Fault::Code::Blocked});
                    Owner->Scheduled_.store(false, std::memory_order_release);
                }
            }

            /** @brief 标记投递已执行并在 owner 原执行域启动重试。 */
            auto operator()()
                -> void
            {
                Invoked = true;
                Owner->StartRetry();
            }
        };

        /** @brief 接收退休操作的完成结果并释放调度状态。 */
        struct Completion final
        {
            /** @brief 保持本次异步重试所服务的退休 owner 存活。 */
            std::shared_ptr<Retirement> Owner;
            /** @brief 完成回调是否已实际执行。 */
            bool Invoked{false};

            /**
             * @brief 持有异步重试完成通知所用的退休 owner。
             * @param Value 按值移交的退休 owner。
             */
            explicit Completion(std::shared_ptr<Retirement> Value) : Owner(std::move(Value))
            {
            }

            /**
             * @brief 移交完成通知的 owner 与执行标记。
             * @param[in,out] Other 被移动的完成通知对象。
             */
            Completion(Completion&& Other) noexcept : Owner(std::move(Other.Owner)), Invoked(Other.Invoked)
            {
            }

            /** @brief 未执行完成通知时记录 Blocked 并释放调度标记。 */
            ~Completion()
            {
                if (Owner && !Invoked)
                {
                    Owner->Record({Prism::Fault::Code::Blocked});
                    Owner->Scheduled_.store(false, std::memory_order_release);
                }
            }

            /**
             * @brief 记录重试完成结果并按需回收已退休 owner。
             * @param Exception 协程抛出的异常；为空时检查 RetireResult。
             * @param RetireResult 本轮重试的成功或失败结果。
             */
            auto operator()(std::exception_ptr Exception, Result<void> RetireResult)
                -> void
            {
                Invoked = true;
                if (Exception)
                    Owner->Record(FailureFromExecutorException(Owner->Reclaimer_->Executor(), Exception));
                else if (!RetireResult && !Owner->Retired_.load(std::memory_order_acquire))
                    Owner->Record(RetireResult.error());
                Owner->Scheduled_.store(false, std::memory_order_release);
                if (Owner->Retired_.load(std::memory_order_acquire))
                    Owner->Storage_->Collect();
            }
        };

    public:
        /**
         * @brief 在传输原执行器上关闭链并等待各层活动排空。
         * @param Transport 按值接收的根传输共享 owner。
         * @return 等待清理尝试结束；全部操作成功返回成功，失败保留首因。
         * @details owner 分配失败时单独尝试清理。
         * @note 若清理协程也无法投递，返回失败且不能确认传输链已退休。
         */
        [[nodiscard]] static auto RetireAndDrain(SharedIoCarrier Transport)
            -> Net::awaitable<Result<void>>
        {
            if (!Transport)
                co_return std::unexpected(Failure{Prism::Fault::Code::InvalidArgument, {}, 0});

            const auto Executor = Transport->Executor();
            co_await Net::this_coro::throw_if_cancelled(false);
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            std::shared_ptr<Retirement> Owner;
            std::optional<Failure> ConstructionFailure;
            std::exception_ptr ConstructionException;
            try
            {
                Owner = std::shared_ptr<Retirement>(new Retirement(Transport));
            }
            catch (...)
            {
                ConstructionException = std::current_exception();
                ConstructionFailure = FailureFromException(ConstructionException);
            }
            if (!Owner)
            {
                try
                {
                    auto Cleanup = RetirePinnedOnExecutor(PinnedRetirementRequest{
                        std::move(Transport), *ConstructionFailure, ConstructionException});
                    co_return co_await Net::co_spawn(Executor, std::move(Cleanup), Net::use_awaitable);
                }
                catch (...)
                {
                    const auto SpawnFailure =
                        FailureFromExecutorException(Executor, std::current_exception());
                    if (!ConstructionFailure->Native && SpawnFailure.Native)
                        ConstructionFailure->Native = SpawnFailure.Native;
                    co_return std::unexpected(*ConstructionFailure);
                }
            }

            Owner->Storage_->Retain(Owner);
            Result<void> RetireResult;
            try
            {
                RetireResult = co_await Net::co_spawn(Owner->Reclaimer_->Executor(),
                                                      Owner->RetireOnExecutor(), Net::use_awaitable);
            }
            catch (...)
            {
                const auto Failure = FailureFromExecutorException(Executor, std::current_exception());
                Owner->Record(Failure);
                Owner->Hold();
                co_return std::unexpected(Failure);
            }
            if (!Owner->Retired_.load(std::memory_order_acquire))
            {
                if (!RetireResult)
                    Owner->Record(RetireResult.error());
                Owner->Hold();
            }
            Owner->Storage_->Collect();
            co_return RetireResult;
        }

        /** @brief 进程级回收重试入口；只投递到本传输链原 executor。 */
        auto RequestRetirement()
            -> void override
        {
            if (Retired_.load(std::memory_order_acquire) ||
                Scheduled_.exchange(true, std::memory_order_acq_rel))
                return;

            try
            {
                auto Result = Reclaimer_->Post(Delivery(shared_from_this()));
                if (!Result)
                {
                    Scheduled_.store(false, std::memory_order_release);
                    Record(FailureFromFault(Result.error()));
                }
            }
            catch (...)
            {
                Scheduled_.store(false, std::memory_order_release);
                Record(FailureFromExecutorException(Reclaimer_->Executor(), std::current_exception()));
            }
        }

        /**
         * @brief 只在 Close 成功且全部真实 Activity 退栈后报告退休。
         * @return 已满足关闭与全部 Activity 退栈条件时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Retired_.load(std::memory_order_acquire);
        }

        /**
         * @brief 查询原 executor 是否无法投递回收命令。
         * @return 原 executor 当前无法投递时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsDispatchUnavailable() const noexcept
            -> bool override
        {
            return !Reclaimer_->CanDispatch();
        }

    private:
        /** @brief 分配失败时按值持有真实链及原始异常的临时 retirement 请求。 */
        struct PinnedRetirementRequest final
        {
            /** @brief 由清理请求按值保活的传输链根 owner。 */
            SharedIoCarrier Transport;
            /** @brief 清理前已存在的首个 ShadowTLS 失败。 */
            Failure Primary;
            /** @brief 清理过程中捕获的首个异常对象。 */
            std::exception_ptr FirstException;
        };

        /**
         * @brief 把异常映射为 ShadowTLS 失败并保留原生身份。
         * @param Exception 待分类的异常对象；空值映射为 I/O 失败。
         * @return 可识别的系统错误保留原生身份，其余异常映射为 I/O 失败。
         */
        [[nodiscard]] static auto FailureFromException(const std::exception_ptr Exception) noexcept
            -> Failure
        {
            try
            {
                if (Exception)
                    std::rethrow_exception(Exception);
            }
            catch (const boost::system::system_error& Error)
            {
                const auto Native = static_cast<std::error_code>(Error.code());
                return {Prism::Fault::ToCode(Native), Native, 0};
            }
            catch (const std::system_error& Error)
            {
                return {Prism::Fault::ToCode(Error.code()), Error.code(), 0};
            }
            catch (...)
            {
                return {Prism::Fault::Code::IoError, {}, 0};
            }
            return {Prism::Fault::Code::IoError, {}, 0};
        }

        /**
         * @brief 保留首个失败分类并补入首个原生原因。
         * @param[in,out] Primary 优先保留的当前首因。
         * @param Next 仅在本次调用期间借用的候选失败。
         */
        static auto PreserveFailure(Failure& Primary, const Failure& Next) noexcept
            -> void
        {
            if (!Primary.Failed())
                Primary = Next;
            else if (!Primary.Native && Next.Native)
                Primary.Native = Next.Native;
        }

        /**
         * @brief 尽力把异常发布到绑定执行器的 Fatal owner。
         * @param Executor 用于查找 Fatal owner 的执行器。
         * @param Exception 要发布的异常对象；仅本次调用期间借用。
         */
        static auto PublishFatal(const Net::any_io_executor& Executor,
                                 const std::exception_ptr Exception) noexcept
            -> void
        {
            try
            {
                if (const auto Context = Prism::Executor::IoCtxOwner::Find(Executor);
                    Context && Context->Fatal)
                    Context->Fatal->Publish(Exception);
            }
            catch (...)
            {
            }
        }

        /**
         * @brief 发布 executor 异常并返回 ShadowTLS 失败投影。
         * @param Executor 用于查找 Fatal owner 的执行器。
         * @param Exception 待发布并分类的异常对象。
         * @return 可识别的系统错误保留原生身份，其余异常映射为 I/O 失败。
         */
        [[nodiscard]] static auto FailureFromExecutorException(const Net::any_io_executor& Executor,
                                                               const std::exception_ptr Exception) noexcept
            -> Failure
        {
            PublishFatal(Executor, Exception);
            return FailureFromException(Exception);
        }

        /**
         * @brief 保存首个异常及其失败投影并继续清理。
         * @param[in,out] Request 接收异常原件的清理请求。
         * @param Exception 本次步骤捕获的异常对象。
         */
        static auto CaptureFailure(PinnedRetirementRequest& Request,
                                   const std::exception_ptr Exception) noexcept
            -> void
        {
            if (!Request.FirstException)
                Request.FirstException = Exception;
            PreserveFailure(Request.Primary, FailureFromException(Exception));
        }

        /**
         * @brief 在原执行器清理按值保活的传输链。
         * @param Request 按值持有的传输链、首因和首个异常。
         * @return 等待取消、关闭及逐层活动排空尝试；返回保留首因的失败。
         */
        [[nodiscard]] static auto RetirePinnedOnExecutor(PinnedRetirementRequest Request)
            -> Net::awaitable<Result<void>>
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            auto& Transport = Request.Transport;
            auto& Primary = Request.Primary;

            std::expected<void, Prism::Fault::Failure> Cancel;
            try
            {
                Cancel = Transport->Cancel();
            }
            catch (...)
            {
                CaptureFailure(Request, std::current_exception());
                Cancel = std::unexpected(Prism::Fault::Failure{Primary.Code, Primary.Native});
            }
            if (!Cancel)
                PreserveFailure(Primary, FailureFromFault(Cancel.error()));

            std::expected<void, Prism::Fault::Failure> Close;
            try
            {
                Close = Transport->Close();
            }
            catch (...)
            {
                CaptureFailure(Request, std::current_exception());
                Close = std::unexpected(Prism::Fault::Failure{Primary.Code, Primary.Native});
            }
            if (!Close)
                PreserveFailure(Primary, FailureFromFault(Close.error()));

            for (std::size_t Index = 0;; ++Index)
            {
                bool Found = false;
                const auto Activity = ActivityAt(Transport, Index, Found);
                if (!Found)
                    break;
                if (!Activity)
                {
                    PreserveFailure(Primary, Failure{Prism::Fault::Code::InvalidArgument, {}, 0});
                    break;
                }
                try
                {
                    const auto Drained = co_await Activity->Drain();
                    if (!Drained)
                        PreserveFailure(Primary, FailureFromFault(Drained.error()));
                }
                catch (...)
                {
                    CaptureFailure(Request, std::current_exception());
                }
            }
            if (Request.FirstException)
                PublishFatal(Transport->Executor(), Request.FirstException);
            co_return std::unexpected(Primary);
        }

        /**
         * @brief 重新遍历链并取得指定层的活动回执。
         * @param Transport 仅在本次调用期间借用的传输链根 owner。
         * @param Index 从根计数的传输层位置。
         * @param[out] Found 是否找到该索引处的传输层。
         * @return 找到时返回该层的共享活动回执，否则返回空指针。
         */
        [[nodiscard]] static auto ActivityAt(const SharedIoCarrier& Transport, std::size_t Index,
                                             bool& Found) noexcept
            -> std::shared_ptr<Prism::Contract::CarrAct>
        {
            auto* Layer = Transport.get();
            while (Layer && Index != 0)
            {
                Layer = Layer->NextLayer();
                --Index;
            }
            Found = Layer != nullptr;
            if (!Layer)
                return {};
            return Layer->Activity();
        }

        /**
         * @brief 接管传输链并捕获各层活动回执。
         * @param Transport 按值移入并持有的传输链根 owner。
         */
        explicit Retirement(SharedIoCarrier Transport);

        /**
         * @brief 串行执行取消、关闭和逐层活动排空。
         * @return 等待清理结束；全部成功返回成功，失败时保留首因。
         */
        [[nodiscard]] auto RetireOnExecutor()
            -> Net::awaitable<Result<void>>
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            Result<void> FirstFailure;
            std::exception_ptr FirstException;
            std::expected<void, Prism::Fault::Failure> Cancel;
            try
            {
                Cancel = Transport_->Cancel();
            }
            catch (...)
            {
                FirstException = std::current_exception();
                const auto Failure = FailureFromException(FirstException);
                Cancel = std::unexpected(Prism::Fault::Failure{Failure.Code, Failure.Native});
            }
            if (!Cancel)
                FirstFailure = std::unexpected(FailureFromFault(Cancel.error()));
            std::expected<void, Prism::Fault::Failure> Close;
            try
            {
                Close = Transport_->Close();
            }
            catch (...)
            {
                const auto Exception = std::current_exception();
                if (!FirstException)
                    FirstException = Exception;
                const auto Failure = FailureFromException(Exception);
                Close = std::unexpected(Prism::Fault::Failure{Failure.Code, Failure.Native});
            }
            if (!Close && FirstFailure)
                FirstFailure = std::unexpected(FailureFromFault(Close.error()));

            bool AllDrained = true;
            for (const auto& Activity : Activities_)
            {
                std::expected<void, Prism::Fault::Failure> Drained;
                try
                {
                    Drained = co_await Activity->Drain();
                }
                catch (...)
                {
                    const auto Exception = std::current_exception();
                    if (!FirstException)
                        FirstException = Exception;
                    const auto Failure = FailureFromException(Exception);
                    Drained = std::unexpected(Prism::Fault::Failure{Failure.Code, Failure.Native});
                }
                if (!Drained)
                {
                    AllDrained = false;
                    if (FirstFailure)
                        FirstFailure = std::unexpected(FailureFromFault(Drained.error()));
                }
            }

            if (Close && AllDrained)
            {
                Retired_.store(true, std::memory_order_release);
                Transport_.reset();
                Activities_.clear();
            }
            if (FirstException)
                PublishFatal(Reclaimer_->Executor(), FirstException);
            if (!FirstFailure)
                co_return std::unexpected(FirstFailure.error());
            co_return Result<void>{};
        }

        /** @brief 原 executor 上启动失败资源的异步重试，并让完成通知持有本 owner。 */
        auto StartRetry()
            -> void
        {
            auto Self = shared_from_this();
            try
            {
                Net::co_spawn(Reclaimer_->Executor(), RetireOnExecutor(), Completion(std::move(Self)));
            }
            catch (...)
            {
                Record(FailureFromExecutorException(Reclaimer_->Executor(), std::current_exception()));
                Scheduled_.store(false, std::memory_order_release);
            }
        }

        /**
         * @brief 保留首个关闭或排空失败并维持 owner 存活。
         * @param Failure 本次记录的候选 ShadowTLS 失败。
         */
        auto Record(const Shadowtls::Failure Failure) noexcept
            -> void
        {
            static_cast<void>(Failure_.TrySet(ToFaultFailure(Failure)));
            Storage_->Retain(shared_from_this());
        }

        /** @brief 把尚未确认退休的真实传输链交给既有进程级 owner。 */
        auto Hold() noexcept
            -> void
        {
            Storage_->Retain(shared_from_this());
            RequestRetirement();
        }

        /** @brief 尚未确认退休的根传输链 owner。 */
        SharedIoCarrier Transport_;
        /** @brief 保留失败 owner 供进程级回收重试的关闭存储。 */
        std::shared_ptr<Prism::Executor::CloseStore> Storage_;
        /** @brief 在原执行器投递重试的回收器。 */
        std::shared_ptr<Prism::Executor::ExecReaper> Reclaimer_;
        /** @brief 构造时捕获的逐层活动回执。 */
        std::vector<std::shared_ptr<Prism::Contract::CarrAct>> Activities_;
        /** @brief 首个关闭、取消或排空失败。 */
        Prism::Fault::FailState Failure_;
        /** @brief 是否已有一次回收重试正在调度。 */
        std::atomic<bool> Scheduled_{false};
        /** @brief 是否已完成关闭和全部真实活动排空。 */
        std::atomic<bool> Retired_{false};
    };
}
