/**
 * @file GrpcRead.hpp
 * @brief Gun 合同测试中携带读取终态的载体。
 */
#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <algorithm>
#include <cstddef>
#include <span>
#include <utility>
#include <vector>

namespace
{
    /** @brief 按预设输入和失败完成读取的测试载体。 */
    class GrpcRead final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 创建带预设首轮读取结果的测试载体。
         * @param Executor 按值接收的读取完成投递执行器。
         * @param Input 按值接收的首轮输入字节。
         * @param ReadFailure 首轮读取随结果携带的失败。
         */
        GrpcRead(
            ExecutorType Executor,
            std::vector<std::byte> Input,
            Prism::Fault::Failure ReadFailure)
            : IoCarrier(std::move(Executor)), Input_(std::move(Input)),
              ReadFailure_(ReadFailure)
        {
        }

        /**
         * @brief 借用已经写入的累计字节。
         * @return 写入字节向量引用，有效期不超过本对象。
         */
        [[nodiscard]] auto Written() const noexcept
            -> const std::vector<std::byte> &
        {
            return Written_;
        }

        /**
         * @brief 查询读取启动次数。
         * @return 已调用 StartRead 的次数，包括 EOF 读取。
         */
        [[nodiscard]] auto ReadCount() const noexcept
            -> std::size_t
        {
            return ReadCount_;
        }

        /**
         * @brief 查询测试载体的逻辑开放状态。
         * @return 尚未调用 OnClose 时返回 true，关闭后返回 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return !Closed_;
        }

    protected:
        /**
         * @brief 同步填充首轮数据或交付后续 EOF。
         * @param Buffer 本次调用期间可写的调用方缓冲。
         * @param Handler 接收读取字节数和结果的完成处理器。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            ++ReadCount_;
            if (ReadDelivered_)
            {
                Prism::IoCarrier::PostResult(
                    Executor(), std::move(Handler),
                    {0, {Prism::Fault::Code::Eof}});
                return;
            }
            ReadDelivered_ = true;
            const auto Count = (std::min)(Buffer.size(), Input_.size());
            std::copy_n(Input_.begin(), Count, Buffer.begin());
            Prism::IoCarrier::PostResult(
                Executor(), std::move(Handler), {Count, ReadFailure_});
        }

        /**
         * @brief 立即累计输入并报告完整写入。
         * @param Buffer 本次调用期间借用的待写入字节。
         * @param Handler 接收完整写入结果的处理器。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Written_.insert(Written_.end(), Buffer.begin(), Buffer.end());
            Prism::IoCarrier::PostResult(
                Executor(), std::move(Handler), {Buffer.size(), {}});
        }

        /**
         * @brief 投递一次成功的写半关闭结果。
         * @param Handler 接收成功结果的完成处理器。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {});
        }

        /**
         * @brief 将测试载体标记为关闭。
         * @return 始终返回成功回执。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            Closed_ = true;
            return {};
        }

        /**
         * @brief 接受取消而不改变测试状态。
         * @return 始终返回成功回执。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        /** @brief 首轮读取返回的输入字节。 */
        std::vector<std::byte> Input_;
        /** @brief 按调用顺序累计的写入字节。 */
        std::vector<std::byte> Written_;
        /** @brief 首轮读取携带的失败结果。 */
        Prism::Fault::Failure ReadFailure_;
        /** @brief 是否已经交付过首轮非空读取。 */
        bool ReadDelivered_{false};
        /** @brief OnClose 是否已经调用。 */
        bool Closed_{false};
        /** @brief StartRead 的调用次数。 */
        std::size_t ReadCount_{0};
    };
} // namespace
