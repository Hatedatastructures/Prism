/**
 * @file IoBridge.hpp
 * @brief 将协议部分读写协程接入 typed I/O 前门。
 * @details 不复制缓冲，原样交付读写结果；直连 co_spawn 省去 co_composed 双层协程分配。
 * @note 本桥不主动发起关闭、取消或半关闭。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/associated_allocator.hpp>
#include <boost/asio/associated_cancellation_slot.hpp>
#include <boost/asio/associated_executor.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/system/system_error.hpp>

#include <cstddef>
#include <exception>
#include <memory>
#include <span>
#include <system_error>
#include <utility>

namespace Prism::Protocols
{
    namespace Net = boost::asio;

    /**
     * @brief 部分读的拥有型 owner 与借用缓冲。
     * @tparam Owner 提供 ReadPartial 的协议载体类型。
     */
    template <class Owner>
    struct PartialReadInput final
    {
        /** @brief 读操作期间持有的载体。 */
        std::shared_ptr<Owner> Carrier;
        /** @brief 借用至完成回调返回的接收缓冲。 */
        std::span<std::byte> Buffer;
        /** @brief 调用方指定的队列执行器。 */
        Net::any_io_executor QueueExecutor;
    };

    /**
     * @brief 部分写的拥有型 owner 与借用缓冲。
     * @tparam Owner 提供 WritePartial 的协议载体类型。
     */
    template <class Owner>
    struct PartialWriteInput final
    {
        /** @brief 写操作期间持有的载体。 */
        std::shared_ptr<Owner> Carrier;
        /** @brief 借用至完成回调返回的待写缓冲。 */
        std::span<const std::byte> Buffer;
        /** @brief 调用方指定的队列执行器。 */
        Net::any_io_executor QueueExecutor;
    };

    /**
     * @brief 保持载体存活并转发原始完成回调的关联属性，免除 co_composed 额外协程帧。
     * @tparam Owner 协议载体类型。
     */
    template <class Owner>
    struct PartialIoCompletion final
    {
        /** @brief 完成处理器关联执行器类型。 */
        using executor_type = Net::associated_executor_t<Prism::IoTransport::Completion>;
        /** @brief 完成处理器关联分配器类型。 */
        using allocator_type = Net::associated_allocator_t<Prism::IoTransport::Completion>;
        /** @brief 完成处理器关联取消槽类型。 */
        using cancellation_slot_type = Net::associated_cancellation_slot_t<Prism::IoTransport::Completion>;

        /** @brief 操作完成前保活的协议载体。 */
        std::shared_ptr<Owner> Carrier;
        /** @brief 最终接收结果的完成回调。 */
        Prism::IoTransport::Completion Handler;

        /** @brief 转发关联执行器。 */
        [[nodiscard]] auto get_executor() const noexcept
            -> executor_type
        {
            return Net::get_associated_executor(Handler);
        }

        /** @brief 转发关联分配器。 */
        [[nodiscard]] auto get_allocator() const noexcept
            -> allocator_type
        {
            return Net::get_associated_allocator(Handler);
        }

        /** @brief 转发关联取消槽。 */
        [[nodiscard]] auto get_cancellation_slot() const noexcept
            -> cancellation_slot_type
        {
            return Net::get_associated_cancellation_slot(Handler);
        }

        /**
         * @brief 接收协程完成结果并交付给调用方回调。
         * @param Failure 协程未捕获异常；为空表示正常完成。
         * @param Result 正常完成时的字节数与错误结果。
         */
        auto operator()(std::exception_ptr Failure, Prism::IoResult Result)
            -> void
        {
            Carrier.reset();
            if (Failure)
            {
                try
                {
                    std::rethrow_exception(Failure);
                }
                catch (const boost::system::system_error& Error)
                {
                    Result = Prism::IoResult{0,
                        Prism::Fault::FromNative(static_cast<std::error_code>(Error.code()))};
                }
                catch (...)
                {
                    Result = Prism::IoResult{0, {Prism::Fault::Code::IoError}};
                }
            }
            if (Handler)
            {
                std::move(Handler)(Result);
            }
        }
    };

    /**
     * @brief 在指定执行器上启动一次部分读取。
     * @tparam Owner 提供 ReadPartial 的协议载体类型。
     * @param Input 载体、执行器和借用至回调返回的缓冲。
     * @param Handler 接收字节数与失败事实的完成回调。
     * @details 空载体异步交付 InvalidArgument。
     */
    template <class Owner>
    auto StartPartialRead(PartialReadInput<Owner> Input, Prism::IoTransport::Completion Handler)
        -> void
    {
        const auto Executor = Input.QueueExecutor;
        if (!Input.Carrier)
        {
            Prism::IoTransport::PostResult(Executor, std::move(Handler),
                Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}});
            return;
        }
        auto Awaitable = Input.Carrier->ReadPartial(Input.Buffer);
        Net::co_spawn(Executor, std::move(Awaitable),
            PartialIoCompletion<Owner>{std::move(Input.Carrier), std::move(Handler)});
    }

    /**
     * @brief 在指定执行器上启动一次部分写入。
     * @tparam Owner 提供 WritePartial 的协议载体类型。
     * @param Input 载体、执行器和借用至回调返回的缓冲；写入期间须保持不变。
     * @param Handler 接收字节数与失败事实的完成回调。
     * @details 空载体异步交付 InvalidArgument。
     */
    template <class Owner>
    auto StartPartialWrite(PartialWriteInput<Owner> Input, Prism::IoTransport::Completion Handler)
        -> void
    {
        const auto Executor = Input.QueueExecutor;
        if (!Input.Carrier)
        {
            Prism::IoTransport::PostResult(Executor, std::move(Handler),
                Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}});
            return;
        }
        auto Awaitable = Input.Carrier->WritePartial(Input.Buffer);
        Net::co_spawn(Executor, std::move(Awaitable),
            PartialIoCompletion<Owner>{std::move(Input.Carrier), std::move(Handler)});
    }
} // namespace Prism::Protocols
