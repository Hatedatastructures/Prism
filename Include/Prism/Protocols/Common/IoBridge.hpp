/**
 * @file IoBridge.hpp
 * @brief 将协议部分读写协程接入 typed I/O 前门。
 * @details 不复制缓冲，原样交付读写结果。
 * @note 本桥不主动发起关闭、取消或半关闭。
 */
#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/async_result.hpp>
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/co_composed.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/post.hpp>

#include <cstddef>
#include <memory>
#include <span>
#include <system_error>
#include <tuple>
#include <utility>

namespace Prism::Protocols
{
    namespace Net = boost::asio;

    /**
     * @brief 部分读的拥有型 owner 与借用缓冲。
     * @tparam Owner 提供 ReadPartial 的协议载体类型。
     */
    template<class Owner>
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
    template<class Owner>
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
     * @brief 把 owner 的 awaitable 接到 co_composed 可识别的异步操作契约。
     * @tparam Awaitable 待启动的协程操作类型。
     */
    template<class Awaitable>
    struct SpawnAwaitable final
    {
        /** @brief 启动协程操作所使用的执行器。 */
        Net::any_io_executor Executor;
        /** @brief 按值持有并在启动时移交的协程操作。 */
        Awaitable Operation;

        /**
         * @brief 在指定执行器上启动已保存的协程。
         * @tparam CompletionToken Asio 完成令牌类型。
         * @param Token 转交给 co_spawn 的完成令牌。
         * @return co_spawn 按完成令牌产生的结果。
         */
        template<class CompletionToken>
        auto operator()(CompletionToken&& Token)
            -> decltype(Net::co_spawn(
            std::declval<Net::any_io_executor>(), std::declval<Awaitable>(),
            std::declval<CompletionToken>()))
        {
            return Net::co_spawn(Executor, std::move(Operation),
                                 std::forward<CompletionToken>(Token));
        }
    };

    /**
     * @brief 一次部分读的 owner 保活协程体；同次 IoResult 原样交付。
     * @tparam Owner 提供部分读取的载体类型。
     */
    template<class Owner>
    struct PartialRead final
    {
        /** @brief 部分读取的载体、缓冲和队列执行器。 */
        PartialReadInput<Owner> Input;
        /**
         * @brief 执行部分 I/O 并交付载体结果。
         * @tparam State 异步组合操作状态的类型。
         * @param OperationState 接收结果的组合操作状态。
         */
        template<class State>
        auto operator()(State OperationState) const
            -> void
        {
            Prism::IoCarrier::ConfigureIo(OperationState);
            if (!Input.Carrier)
            {
                co_await Net::post(Input.QueueExecutor, Net::deferred);
                co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
            }
            auto Awaitable = Input.Carrier->ReadPartial(Input.Buffer);
            const auto Result = co_await SpawnAwaitable<decltype(Awaitable)>{
                Input.QueueExecutor, std::move(Awaitable)};
            co_return std::tuple{Result};
        }
    };

    /**
     * @brief 一次部分写的 owner 保活协程体；同次 IoResult 原样交付。
     * @tparam Owner 提供部分写入的载体类型。
     */
    template<class Owner>
    struct PartialWrite final
    {
        /** @brief 部分写入的载体、缓冲和队列执行器。 */
        PartialWriteInput<Owner> Input;
        /**
         * @brief 执行部分 I/O 并交付载体结果。
         * @tparam State 异步组合操作状态的类型。
         * @param OperationState 接收结果的组合操作状态。
         */
        template<class State>
        auto operator()(State OperationState) const
            -> void
        {
            Prism::IoCarrier::ConfigureIo(OperationState);
            if (!Input.Carrier)
            {
                co_await Net::post(Input.QueueExecutor, Net::deferred);
                co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
            }
            auto Awaitable = Input.Carrier->WritePartial(Input.Buffer);
            const auto Result = co_await SpawnAwaitable<decltype(Awaitable)>{
                Input.QueueExecutor, std::move(Awaitable)};
            co_return std::tuple{Result};
        }
    };

    /**
     * @brief 在指定执行器上启动一次部分读取。
     * @tparam Owner 提供 ReadPartial 的协议载体类型。
     * @param Input 载体、执行器和借用至回调返回的缓冲。
     * @param Handler 接收字节数与失败事实的完成回调。
     * @details 空载体异步交付 InvalidArgument。
     */
    template<class Owner>
    auto StartPartialRead(PartialReadInput<Owner> Input,
                          Prism::IoCarrier::Completion Handler)
        -> void
    {
        const auto Executor = Input.QueueExecutor;
        if (!Input.Carrier)
        {
            Prism::IoCarrier::PostResult(
                Executor, std::move(Handler),
                Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}});
            return;
        }
        Net::async_initiate<Prism::IoCarrier::Completion, void(Prism::IoResult)>(
            Net::co_composed<void(Prism::IoResult)>(
                PartialRead<Owner>{std::move(Input)}, Executor),
            Handler);
    }

    /**
     * @brief 在指定执行器上启动一次部分写入。
     * @tparam Owner 提供 WritePartial 的协议载体类型。
     * @param Input 载体、执行器和借用至回调返回的缓冲；写入期间须保持不变。
     * @param Handler 接收字节数与失败事实的完成回调。
     * @details 空载体异步交付 InvalidArgument。
     */
    template<class Owner>
    auto StartPartialWrite(PartialWriteInput<Owner> Input,
                           Prism::IoCarrier::Completion Handler)
        -> void
    {
        const auto Executor = Input.QueueExecutor;
        if (!Input.Carrier)
        {
            Prism::IoCarrier::PostResult(
                Executor, std::move(Handler),
                Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}});
            return;
        }
        Net::async_initiate<Prism::IoCarrier::Completion, void(Prism::IoResult)>(
            Net::co_composed<void(Prism::IoResult)>(
                PartialWrite<Owner>{std::move(Input)}, Executor),
            Handler);
    }
}
