/**
 * @file Completion.hpp
 * @brief 保活载体并转发 Boost.Asio 完成处理器关联属性的直连完成适配器。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/associated_allocator.hpp>
#include <boost/asio/associated_cancellation_slot.hpp>
#include <boost/asio/associated_executor.hpp>

#include <exception>
#include <memory>
#include <utility>

namespace Prism::Transport
{
    namespace Net = boost::asio;

    /** @brief 默认不对完成结果做额外调整的结果策略。 */
    struct IdentityIoResult final
    {
        /**
         * @brief 原样保留完成结果。
         * @param Result 待交付的 I/O 结果。
         */
        static auto Apply(Prism::IoResult& Result) noexcept
            -> void
        {
            (void)Result;
        }
    };

    /**
     * @brief 保活载体并转发原始完成回调的关联属性，免除额外协程封装。
     * @tparam Owner 操作完成前需要保活的载体类型；为 void 时不额外保活载体。
     * @tparam ResultPolicy 交付回调前对结果执行收尾调整的策略类型。
     */
    template <class Owner = void, class ResultPolicy = IdentityIoResult>
    struct IoCompletion final
    {
        /** @brief 完成处理器关联执行器类型。 */
        using executor_type = Net::associated_executor_t<Prism::IoTransport::Completion>;
        /** @brief 完成处理器关联分配器类型。 */
        using allocator_type = Net::associated_allocator_t<Prism::IoTransport::Completion>;
        /** @brief 完成处理器关联取消槽类型。 */
        using cancellation_slot_type = Net::associated_cancellation_slot_t<Prism::IoTransport::Completion>;

        /** @brief 操作完成前保活的协议或传输载体。 */
        std::shared_ptr<Owner> Carrier;
        /** @brief 最终接收结果的完成回调。 */
        Prism::IoTransport::Completion Handler;

        /**
         * @brief 转发关联执行器。
         * @return 底层完成回调的关联执行器。
         */
        [[nodiscard]] auto get_executor() const noexcept
            -> executor_type
        {
            return Net::get_associated_executor(Handler);
        }

        /**
         * @brief 转发关联分配器。
         * @return 底层完成回调的关联分配器。
         */
        [[nodiscard]] auto get_allocator() const noexcept
            -> allocator_type
        {
            return Net::get_associated_allocator(Handler);
        }

        /**
         * @brief 转发关联取消槽。
         * @return 底层完成回调的关联取消槽。
         */
        [[nodiscard]] auto get_cancellation_slot() const noexcept
            -> cancellation_slot_type
        {
            return Net::get_associated_cancellation_slot(Handler);
        }

        /**
         * @brief 释放载体保活并向调用方回调交付最终结果。
         * @param Failure 协程未捕获异常；为空表示正常完成。
         * @param Result 正常完成时的字节数与错误结果。
         */
        auto operator()(std::exception_ptr Failure, Prism::IoResult Result)
            -> void
        {
            Carrier.reset();
            if (Failure)
            {
                Result = Prism::IoResult{0,
                    Prism::Fault::FromException(std::move(Failure), Prism::Fault::Code::IoError)};
            }
            ResultPolicy::Apply(Result);
            if (Handler)
            {
                std::move(Handler)(Result);
            }
        }
    };

    /**
     * @brief 不额外保活载体、仅转发完成回调关联属性的特化版本。
     * @tparam ResultPolicy 交付回调前对结果执行收尾调整的策略类型。
     */
    template <class ResultPolicy>
    struct IoCompletion<void, ResultPolicy> final
    {
        /** @brief 完成处理器关联执行器类型。 */
        using executor_type = Net::associated_executor_t<Prism::IoTransport::Completion>;
        /** @brief 完成处理器关联分配器类型。 */
        using allocator_type = Net::associated_allocator_t<Prism::IoTransport::Completion>;
        /** @brief 完成处理器关联取消槽类型。 */
        using cancellation_slot_type = Net::associated_cancellation_slot_t<Prism::IoTransport::Completion>;

        /** @brief 最终接收结果的完成回调。 */
        Prism::IoTransport::Completion Handler;

        /**
         * @brief 转发关联执行器。
         * @return 底层完成回调的关联执行器。
         */
        [[nodiscard]] auto get_executor() const noexcept
            -> executor_type
        {
            return Net::get_associated_executor(Handler);
        }

        /**
         * @brief 转发关联分配器。
         * @return 底层完成回调的关联分配器。
         */
        [[nodiscard]] auto get_allocator() const noexcept
            -> allocator_type
        {
            return Net::get_associated_allocator(Handler);
        }

        /**
         * @brief 转发关联取消槽。
         * @return 底层完成回调的关联取消槽。
         */
        [[nodiscard]] auto get_cancellation_slot() const noexcept
            -> cancellation_slot_type
        {
            return Net::get_associated_cancellation_slot(Handler);
        }

        /**
         * @brief 向调用方回调交付协程完成结果或异常映射结果。
         * @param Failure 协程未捕获异常；为空表示正常完成。
         * @param Result 正常完成时的字节数与错误结果。
         */
        auto operator()(std::exception_ptr Failure, Prism::IoResult Result)
            -> void
        {
            if (Failure)
            {
                Result = Prism::IoResult{0,
                    Prism::Fault::FromException(std::move(Failure), Prism::Fault::Code::IoError)};
            }
            ResultPolicy::Apply(Result);
            if (Handler)
            {
                std::move(Handler)(Result);
            }
        }
    };
} // namespace Prism::Transport
