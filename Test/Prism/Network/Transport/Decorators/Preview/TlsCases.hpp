/** @file TlsCases.hpp @brief TLS 装饰器测试的场景状态和回调替身。 */
#pragma once

#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Network/Transport/TlsStream.hpp>

#include <boost/asio/steady_timer.hpp>
#include <boost/system/error_code.hpp>

#include <cstddef>
#include <memory>

#include "../../Adapter/Decorate.hpp"

namespace
{
    /**
     * @brief 双端 TLS 场景借用的事件循环与上下文。
     * @details 各引用须保持至协程结束。
     */
    struct TlsRoundTripRequest final
    {
        /** @brief 驱动双端传输的事件循环。 */
        Net::io_context& Ioc;
        /** @brief 服务端 TLS 上下文。 */
        Ssl::context& ServerContext;
        /** @brief 客户端 TLS 上下文。 */
        Ssl::context& ClientContext;
    };

    /** @brief 记录仅可移动处理器的半关闭完成观察值。 */
    struct MoveOnlyShutdownResult final
    {
        /** @brief 写半关闭完成回调的调用次数。 */
        std::size_t CompletionCount{0};
        /** @brief 回调从仅可移动状态中取出的值。 */
        std::size_t CapturedValue{0};
        /** @brief 写半关闭是否没有报告错误。 */
        bool Succeeded{false};
        /** @brief 回调是否在关联的执行域运行。 */
        bool OnAssociatedExecutor{false};
        /** @brief 回调运行时客户端操作是否仍未空闲。 */
        bool OperationAliveDuringCallback{false};

        /**
         * @brief 记录完成回调观察到的状态。
         * @param Value 回调持有的测试值。
         * @param OnExecutor 回调是否在关联执行域运行。
         * @param OperationAlive 回调时客户端操作是否仍未空闲。
         */
        auto RecordCompletion(std::size_t Value, bool OnExecutor, bool OperationAlive)
            -> void
        {
            CapturedValue = Value;
            OnAssociatedExecutor = OnExecutor;
            OperationAliveDuringCallback = OperationAlive;
        }

        /**
         * @brief 记录写半关闭是否成功。
         * @param Error 回调交付的错误码；无错误表示成功。
         */
        auto RecordResult(boost::system::error_code Error)
            -> void
        {
            Succeeded = !Error;
        }
    };

    /** @brief 保存原生 TLS 读取错误及资源生命周期观察值。 */
    struct NativeTlsReadErrorResult final
    {
        /** @brief 读取完成回调的调用次数。 */
        std::size_t CompletionCount{0};
        /** @brief 回调交付的读取字节数。 */
        std::size_t Bytes{1};
        /** @brief 回调交付的读取错误码。 */
        boost::system::error_code Error;
        /** @brief 回调是否在关联的执行域运行。 */
        bool OnAssociatedExecutor{false};
        /** @brief 回调期间客户端活动是否尚未退休。 */
        bool OperationAliveDuringCallback{false};
        /** @brief 回调期间客户端 TLS 流是否仍存活。 */
        bool CarrierAliveDuringCallback{false};
        /** @brief 客户端活动排空后是否已退休。 */
        bool ClientActivityDrained{false};
        /** @brief 客户端排空后 TLS 流的弱引用是否已过期。 */
        bool CarrierRetiredAfterDrain{false};
        /** @brief 服务端活动排空后是否已退休。 */
        bool ServerActivityDrained{false};
        /** @brief 两端底层测试载体是否均已关闭并排空。 */
        bool RawEndpointsDrained{false};
    };

    /** @brief 借用 TLS 往返场景及读取错误结果。 */
    struct NativeTlsReadErrorRequest final
    {
        /** @brief 借用的事件循环和双端 TLS 上下文。 */
        TlsRoundTripRequest RoundTrip;
        /** @brief 接收读取及清理观察结果的借用槽。 */
        NativeTlsReadErrorResult& Result;
    };

    /** @brief 记录原生 TLS 读取错误的完成回调。
     * @tparam Strand 用于验证回调位置的执行域类型。 */
    template <class Strand>
    struct NativeTlsReadErrorCompletion final
    {
        /** @brief 借用的结果槽，须活到回调结束。 */
        NativeTlsReadErrorResult& Result;
        /** @brief 借用的执行域，须活到回调结束。 */
        Strand& UserStrand;
        /** @brief 保持客户端活动存活并观察其退休状态。 */
        std::shared_ptr<Prism::Contract::TransportAction> Activity;
        /** @brief 用于观察客户端 TLS 流是否仍存活。 */
        std::weak_ptr<Prism::Transport::TlsStream> Carrier;
        /** @brief 借用的回调完成通知计时器，须活到回调结束。 */
        Net::steady_timer& CompletionSignal;

        /**
         * @brief 记录读取结果和回调执行时的生命周期，再通知等待者。
         * @param Error 读取交付的错误码。
         * @param Bytes 读取交付的字节数。
         */
        auto operator()(boost::system::error_code Error, std::size_t Bytes)
            -> void
        {
            ++Result.CompletionCount;
            Result.Bytes = Bytes;
            Result.Error = Error;
            Result.OnAssociatedExecutor = UserStrand.running_in_this_thread();
            Result.OperationAliveDuringCallback = !Activity->IsRetired();
            Result.CarrierAliveDuringCallback = !Carrier.expired();
            static_cast<void>(CompletionSignal.cancel());
        }
    };

    /** @brief 提供仅可移动的测试完成处理器。 */
    struct MoveOnlyCompletion final
    {
        /** @brief 构造空的测试完成处理器。 */
        MoveOnlyCompletion() = default;

        /**
         * @brief 禁止复制完成处理器。
         * @param 1 不可复制的处理器。
         */
        MoveOnlyCompletion(const MoveOnlyCompletion&) = delete;

        /**
         * @brief 禁止复制赋值完成处理器。
         * @param 1 不可复制的处理器。
         * @return 此赋值操作不可用。
         */
        auto operator=(const MoveOnlyCompletion&) -> MoveOnlyCompletion& = delete;

        /**
         * @brief 移动构造完成处理器。
         * @param 1 要移交的处理器。
         */
        MoveOnlyCompletion(MoveOnlyCompletion&&) noexcept = default;

        /**
         * @brief 移动赋值完成处理器。
         * @param 1 要移交的处理器。
         * @return 当前处理器的引用。
         */
        auto operator=(MoveOnlyCompletion&&) noexcept -> MoveOnlyCompletion& = default;

        /**
         * @brief 接收并忽略任意完成参数。
         * @tparam Args 完成回调的参数类型。
         * @param 1 由调用方交付但不使用的参数包。
         */
        template <class... Args>
        auto operator()(Args&&...)
            -> void
        {
        }
    };

} // namespace
