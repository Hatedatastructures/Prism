/**
 * @file SessTypes.hpp
 * @brief 定义多路复用会话的私有共享类型。
 */

#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/system/error_code.hpp>

#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <utility>
#include <vector>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Mux/Session/Session.hpp>

namespace Prism::Mux
{
    /**
     * @brief 唯一 writer 队列中的帧请求。
     * @tparam C 帧编解码策略。
     * @tparam Memory 会话内存策略。
     * @details 生产者和 writer 共享请求节点。
     */
    template <typename C, Prism::Memory::Restrict Memory>
    struct Session<C, Memory>::WriteRequest
    {
        /**
         * @brief 接管待写帧并创建完成通道。
         * @param Ex 通道执行器。
         * @param FrameValue 移交的帧字节。
         */
        explicit WriteRequest(Net::any_io_executor Ex, std::vector<std::uint8_t> FrameValue)
            : Frame(std::move(FrameValue)), Completion(Ex, 1)
        {
        }

        /** @brief 待写帧字节。 */
        std::vector<std::uint8_t> Frame;
        /** @brief 交付写入结果的通道。 */
        Net::experimental::channel<void(boost::system::error_code, ProtocolEc)> Completion;
        /** @brief 写请求是否已被生产者或会话取消。 */
        bool Canceled{false};
        /** @brief 此请求占用的写入预算是否已归还。 */
        bool BudgetReleased{false};
        /** @brief 是否已尝试交付本请求的完成结果。 */
        bool CompletionSent{false};
    };

    /**
     * @brief 持有会话并提交关闭操作。
     * @tparam C 帧编解码策略。
     * @tparam Memory 会话内存策略。
     */
    template <typename C, Prism::Memory::Restrict Memory>
    struct Session<C, Memory>::CloseCommand final
    {
        /**
         * @brief 持有待关闭的会话。
         * @param Value 共享会话。
         */
        explicit CloseCommand(std::shared_ptr<Session> Value) : Owner(std::move(Value))
        {
        }

        /**
         * @brief 移交关闭命令。
         * @param 1 移入的命令。
         */
        CloseCommand(CloseCommand&&) noexcept = default;

        /** @brief 命令未交付即销毁时保留关闭失败。 */
        ~CloseCommand() noexcept;

        /** @brief 在执行域启动会话退休。 */
        auto operator()() noexcept
            -> void;

        /** @brief 隔离未执行的命令并记录不可用。 */
        auto OnQuarantine() noexcept
            -> void;

        /** @brief 保活关闭过程的会话。 */
        std::shared_ptr<Session> Owner;
        /** @brief 本次回调或关闭命令是否已处理。 */
        bool Invoked{false};
    };

    /**
     * @brief 保活会话并处理关闭操作的完成状态。
     * @tparam C 帧编解码策略。
     * @tparam Memory 会话内存策略。
     */
    template <typename C, Prism::Memory::Restrict Memory>
    struct Session<C, Memory>::CloseCompletion final
    {
        /**
         * @brief 持有关闭协程的会话。
         * @param Value 共享会话。
         */
        explicit CloseCompletion(std::shared_ptr<Session> Value) : Owner(std::move(Value))
        {
        }

        /**
         * @brief 移交关闭完成回调。
         * @param 1 移入的回调。
         */
        CloseCompletion(CloseCompletion&&) noexcept = default;

        /** @brief 完成回调丢失时记录失败或交由提交方处理。 */
        ~CloseCompletion() noexcept;

        /** @brief 保活关闭过程的会话。 */
        std::shared_ptr<Session> Owner;

        /**
         * @brief 保存关闭结果并保留未退休会话。
         * @param Error 协程异常，可为空。
         * @param Result 关闭结果。
         */
        auto operator()(std::exception_ptr Error,
            std::expected<void, Prism::Fault::Failure> Result) noexcept
            -> void;

        /** @brief 本次回调或关闭命令是否已处理。 */
        bool Invoked{false};
    };
} // namespace Prism::Mux
