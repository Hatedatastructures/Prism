/**
 * @file IoBridge.hpp
 * @brief 将协议部分读写协程接入 typed I/O 前门。
 * @details 不复制缓冲，直连 co_spawn 交付读写结果。
 * @note 本桥不主动发起关闭、取消或半关闭。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/Io/Completion.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/co_spawn.hpp>

#include <cstddef>
#include <memory>
#include <span>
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
            Prism::Transport::IoCompletion<Owner>{std::move(Input.Carrier), std::move(Handler)});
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
            Prism::Transport::IoCompletion<Owner>{std::move(Input.Carrier), std::move(Handler)});
    }
} // namespace Prism::Protocols
