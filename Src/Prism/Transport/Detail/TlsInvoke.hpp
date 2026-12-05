/** @file TlsInvoke.hpp @brief TLS 操作的私有发起和完成交付定义。 */
#pragma once

#include <Prism/Transport/Detail/TlsEngine.hpp>

#include <Prism/Transport/Activity/IoActivity.hpp>
#include <Prism/Transport/Activity/TrackedIo.hpp>
#include <Prism/Transport/Io/IoCallback.hpp>

#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/cancellation_type.hpp>
#include <boost/asio/dispatch.hpp>

#include <cstddef>
#include <memory>
#include <tuple>
#include <type_traits>
#include <utility>

namespace Prism::Transport::Detail
{
    /** @brief 保存 TLS 流和结果，供关联处理器交付。
     * @tparam Handler 结果处理器的类型。
     * @tparam Args 交付结果的参数类型。 */
    template <class Handler, class... Args>
    class TlsEngine::Delivery final : public AssociatedCompletion<Handler>
    {
    public:
        /**
         * @brief 接管 TLS 流、完成处理器和结果。
         * @param Carrier 交付期间保活的 TLS 流。
         * @param Callback 接收结果的处理器。
         * @param Result 待交付的结果参数。
         */
        Delivery(std::shared_ptr<TlsStream> Carrier, Handler Callback, std::tuple<Args...> Result)
            : AssociatedCompletion<Handler>(std::move(Callback)), Carrier_(std::move(Carrier)),
              Result_(std::move(Result))
        {
        }

        /** @brief 将保存的结果交给完成处理器。 */
        auto operator()()
            -> void
        {
            std::apply(std::move(this->Handler_), std::move(Result_));
        }

    private:
        /** @brief 完成交付期间保活的 TLS 流。 */
        std::shared_ptr<TlsStream> Carrier_;
        /** @brief 待交付的完成结果。 */
        std::tuple<Args...> Result_;
    };

    /** @brief 在 TLS 流存活期间适配底层完成回调。
     * @tparam Handler 完成处理器的类型。 */
    template <class Handler>
    class TlsEngine::StreamCompletion final : public AssociatedCompletion<Handler>
    {
    public:
        /** @brief 处理器使用的执行器类型。 */
        using executor_type = Net::any_io_executor;

        /**
         * @brief 创建底层操作完成处理器。
         * @param Owner 借用的 TLS 引擎。
         * @param Carrier 完成期间保活的 TLS 流。
         * @param Callback 接收结果的处理器。
         */
        StreamCompletion(TlsEngine* Owner, std::shared_ptr<TlsStream> Carrier, Handler Callback)
            : AssociatedCompletion<Handler>(std::move(Callback)), Owner_(Owner),
              Carrier_(std::move(Carrier))
        {
        }

        /**
         * @brief 获取 TLS 引擎的串行执行器。
         * @return 执行器句柄。
         */
        [[nodiscard]] auto get_executor() const noexcept
            -> executor_type
        {
            return Owner_->Executor_;
        }

        /**
         * @brief 转交底层操作的完成结果。
         * @tparam Args 结果参数类型。
         * @param Values 待交付的结果参数。
         */
        template <class... Args>
        auto operator()(Args... Values)
            -> void
        {
            Net::dispatch(Owner_->Executor_,
                          Delivery<Handler, Args...>(std::move(Carrier_), std::move(this->Handler_),
                                                     std::make_tuple(std::move(Values)...)));
        }

    private:
        /** @brief 借用的 TLS 引擎；由关联流保活。 */
        TlsEngine* Owner_;
        /** @brief 完成交付期间保活的 TLS 流。 */
        std::shared_ptr<TlsStream> Carrier_;
    };

    /** @brief 保存待发起的 TLS 操作和取消状态。
     * @tparam Start 操作发起器的类型。 */
    template <class Start>
    struct TlsEngine::Pending final
    {
        /** @brief 待发起的 TLS 操作。 */
        Start Work;
        /** @brief 已排队操作的取消状态。 */
        Net::cancellation_state Cancellation;
    };

    /**
     * @brief 已预约 TLS 操作的排队所有权，Carrier 在 launch 退栈前保活对应 engine。
     * @tparam Start 已预约操作的发起器类型。
     */
    template <class Start>
    struct TlsEngine::LaunchRequest final
    {
        /** @brief 借用的 TLS 引擎；由关联流保活。 */
        TlsEngine* Owner;
        /** @brief 操作或交付期间保活的 TLS 流。 */
        std::shared_ptr<TlsStream> Carrier;
        /** @brief 待发起的操作及其取消状态。 */
        Pending<Start> Action;
    };

    /** @brief 在 TLS 执行域发起已预约的操作。
     * @tparam Start 操作发起器的类型。 */
    template <class Start>
    struct TlsEngine::Launch final : AssociatedCompletion<IoCallback>
    {
        /** @brief 处理器使用的执行器类型。 */
        using executor_type = Net::any_io_executor;

        /**
         * @brief 接管待发起操作和完成处理器。
         * @param Request 操作及其保活资源。
         * @param Callback 接收操作结果的处理器。
         */
        Launch(LaunchRequest<Start> Request, IoCallback Callback)
            : AssociatedCompletion<IoCallback>(std::move(Callback)), Request_(std::move(Request))
        {
        }

        /**
         * @brief 获取 TLS 引擎的串行执行器。
         * @return 执行器句柄。
         */
        [[nodiscard]] auto get_executor() const noexcept
            -> executor_type
        {
            return Request_.Owner->Executor_;
        }

        /** @brief 在串行域发起预约操作或交付取消。 */
        auto operator()()
            -> void
        {
            if (Request_.Owner->DataPlaneActive_ ||
                Request_.Action.Cancellation.cancelled() != Net::cancellation_type::none)
            {
                const auto QueueExecutor = Request_.Owner->Executor_;
                PostTlsResult({QueueExecutor,
                               std::move(Request_.Carrier),
                               std::move(this->Handler_),
                               {0, {Fault::Code::Canceled}}});
                return;
            }
            auto Completion = StreamCompletion<NativeCompletion>(
                Request_.Owner, Request_.Carrier, NativeCompletion(std::move(this->Handler_)));
            std::move(Request_.Action.Work)(*Request_.Owner, std::move(Completion));
        }

    private:
        /** @brief 待发起的操作和保活资源。 */
        LaunchRequest<Start> Request_;
    };

    /** @brief 共同持有中继操作的预约、子资源和 TLS 流。 */
    struct TlsEngine::RelayOwnership
    {
        /** @brief 中继操作持有的活动预约。 */
        IoActivity::Operation Operation;
        /** @brief 底层租约关联的子资源。 */
        std::shared_ptr<void> Child;
        /** @brief 操作或交付期间保活的 TLS 流。 */
        std::shared_ptr<TlsStream> Carrier;
    };

    /** @brief 持有中继操作资源并转交完成结果。
     * @tparam Handler 完成处理器的类型。 */
    template <class Handler>
    class TlsEngine::RelayCompletion final : private RelayOwnership, public AssociatedCompletion<Handler>
    {
    public:
        /**
         * @brief 接管中继预约和完成处理器。
         * @param Callback 接收结果的处理器。
         * @param Ownership 待归还的中继资源。
         */
        RelayCompletion(Handler Callback, RelayOwnership Ownership)
            : RelayOwnership(std::move(Ownership)), AssociatedCompletion<Handler>(std::move(Callback))
        {
        }

        /**
         * @brief 转交底层操作的完成结果。
         * @tparam Args 结果参数类型。
         * @param Values 待交付的结果参数。
         */
        template <class... Args>
        auto operator()(Args... Values)
            -> void
        {
            std::move(this->Handler_)(std::move(Values)...);
            this->Operation.Returned();
        }
    };

    /** @brief 保存中继操作发起器及其预约资源。
     * @tparam Start 中继操作发起器的类型。 */
    template <class Start>
    struct TlsEngine::RelayRequest final
    {
        /** @brief 借用的 TLS 引擎；由关联流保活。 */
        TlsEngine* Owner;
        /** @brief 待发起的 TLS 操作。 */
        Start Work;
        /** @brief 中继操作的预约及保活资源。 */
        RelayOwnership Ownership;
    };

    /** @brief 在 TLS 执行域发起中继操作。
     * @tparam Start 中继操作发起器的类型。
     * @tparam Handler 完成处理器的类型。 */
    template <class Start, class Handler>
    class TlsEngine::RelayLaunch final : public AssociatedCompletion<Handler>
    {
    public:
        /**
         * @brief 接管待发起的中继操作。
         * @param Request 操作及其预约资源。
         * @param Callback 接收操作结果的处理器。
         */
        RelayLaunch(RelayRequest<Start> Request, Handler Callback)
            : AssociatedCompletion<Handler>(std::move(Callback)), Request_(std::move(Request))
        {
        }

        /** @brief 处理器使用的执行器类型。 */
        using executor_type = Net::any_io_executor;

        /**
         * @brief 获取 TLS 引擎的串行执行器。
         * @return 执行器句柄。
         */
        [[nodiscard]] auto get_executor() const noexcept
            -> executor_type
        {
            return Request_.Owner->Executor_;
        }

        /** @brief 在串行域发起中继操作或交付取消。 */
        auto operator()()
            -> void
        {
            auto Completion =
                RelayCompletion<Handler>(std::move(this->Handler_), std::move(Request_.Ownership));
            if (Request_.Owner->DataPlaneActive_)
            {
                if constexpr (std::is_same_v<Start, WriteShutdownStart>)
                    Completion(Net::error::operation_aborted);
                else
                    Completion(Net::error::operation_aborted, std::size_t{0});
                return;
            }
            std::move(Request_.Work)(*Request_.Owner, std::move(Completion));
        }

    private:
        /** @brief 待发起的中继操作及预约。 */
        RelayRequest<Start> Request_;
    };

} // namespace Prism::Transport::Detail
