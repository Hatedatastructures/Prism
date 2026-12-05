/** @file PrefixMock.hpp @brief 预读终态测试的载体替身。 */
#pragma once

#include "../Core/Decorate.hpp"
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <cstddef>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <utility>

namespace
{
    /** @brief 记录预读终态测试中的载体操作和写入。 */
    class PrefixMock final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 创建绑定到指定执行器的载体替身。
         * @param Executor 用于投递操作结果的执行器。
         */
        explicit PrefixMock(Net::any_io_executor Executor)
            : Prism::IoCarrier(Executor), Executor_(std::move(Executor))
        {
        }

        /**
         * @brief 获取替身的执行器。
         * @return 构造时绑定的执行器副本。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Executor_;
        }

        /**
         * @brief 查询读取启动次数。
         * @return 已调用的读取次数。
         */
        [[nodiscard]] auto ReadCalls() const noexcept
            -> std::size_t
        {
            return ReadCalls_;
        }

        /**
         * @brief 查询写入启动次数。
         * @return 已调用的写入次数。
         */
        [[nodiscard]] auto WriteCalls() const noexcept
            -> std::size_t
        {
            return WriteCalls_;
        }

        /**
         * @brief 查询写半关闭启动次数。
         * @return 已调用的写半关闭次数。
         */
        [[nodiscard]] auto WriteShutdownCalls() const noexcept
            -> std::size_t
        {
            return WriteShutdownCalls_;
        }

        /**
         * @brief 查询关闭动作调用次数。
         * @return 已调用的关闭动作次数。
         */
        [[nodiscard]] auto CloseCalls() const noexcept
            -> std::size_t
        {
            return CloseCalls_;
        }

        /**
         * @brief 借用累计写入的字节。
         * @return 内部字符串引用；替身销毁后失效，后续写入会改变内容。
         */
        [[nodiscard]] auto Written() const noexcept
            -> const std::string&
        {
            return Written_;
        }

        /**
         * @brief 设置下次关闭动作返回的故障。
         * @param Failure 下次关闭动作要交付的故障。
         */
        auto RejectNextClose(Prism::Fault::Failure Failure)
            -> void
        {
            CloseFailure_.emplace(Failure);
        }

        /**
         * @brief 记录读取并投递零字节及 WouldBlock。
         * @param 1 读取缓冲，本替身不访问。
         * @param Handler 接收读取结果的完成回调。
         */
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            ++ReadCalls_;
            Prism::IoCarrier::PostResult(
                Executor_, std::move(Handler),
                {0, {Prism::Fault::Code::WouldBlock}});
        }

        /**
         * @brief 同步记录输入字节并投递成功结果。
         * @param Buffer 调用期间读取的写入缓冲。
         * @param Handler 接收写入字节数和结果的完成回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            ++WriteCalls_;
            if (!Buffer.empty())
            {
                Written_.append(
                    reinterpret_cast<const char*>(Buffer.data()), Buffer.size());
            }
            Prism::IoCarrier::PostResult(
                Executor_, std::move(Handler), {Buffer.size(), {}});
        }

        /**
         * @brief 记录写半关闭并投递成功结果。
         * @param Handler 接收半关闭结果的完成回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            ++WriteShutdownCalls_;
            Prism::IoCarrier::PostResult(Executor_, std::move(Handler), {});
        }
    protected:
        /**
         * @brief 记录关闭动作并消费一次预设故障。
         * @return 配置了故障时返回该故障，否则返回成功。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            ++CloseCalls_;
            if (CloseFailure_)
            {
                const auto Failure = *CloseFailure_;
                CloseFailure_.reset();
                return std::unexpected(Failure);
            }
            return {};
        }

        /**
         * @brief 接受取消动作。
         * @return 始终返回成功。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        /** @brief 投递操作结果的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 已启动的读取次数。 */
        std::size_t ReadCalls_{0};
        /** @brief 已启动的写入次数。 */
        std::size_t WriteCalls_{0};
        /** @brief 已启动的写半关闭次数。 */
        std::size_t WriteShutdownCalls_{0};
        /** @brief 已调用的关闭动作次数。 */
        std::size_t CloseCalls_{0};
        /** @brief 下次关闭动作要消费的可选故障。 */
        std::optional<Prism::Fault::Failure> CloseFailure_;
        /** @brief 按写入顺序累计的字节。 */
        std::string Written_;
    };
} // namespace
