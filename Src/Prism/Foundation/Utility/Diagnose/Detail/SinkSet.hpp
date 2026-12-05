/** @file SinkSet.hpp
 * @brief 单 epoch 的输出策略与共享物理路径 owner 视图。
 */
#pragma once

#include <Prism/Foundation/Utility/Diagnose/Detail/PathSink.hpp>

#include <atomic>
#include <cstdint>
#include <expected>
#include <iostream>
#include <ios>
#include <memory>
#include <string_view>
#include <utility>

namespace Prism::Diagnose::Detail
{
    /** @brief 只保存本 epoch 的 console policy，共享文件句柄由 PathSink 唯一拥有。 */
    class SinkSet final
    {
    public:
        /**
         * @brief 创建共享物理路径的输出策略。
         * @param Owner 按值持有的物理路径 owner。
         * @param Console 是否同时输出到标准输出。
         * @return 成功返回输出集合；空 owner 返回资源不可用错误。
         */
        [[nodiscard]] static auto Create(std::shared_ptr<PathSink> Owner, const bool Console)
            -> std::expected<std::shared_ptr<SinkSet>, BackendError>
        {
            if (!Owner)
            {
                return std::unexpected(BackendError{BackendErrorCode::ResourceUnavailable,
                                                    {},
                                                    "Diagnose path owner is unavailable"});
            }
            return std::shared_ptr<SinkSet>(new SinkSet(std::move(Owner), Console));
        }

        /**
         * @brief 写入文件并按配置写入控制台。
         * @param Level 决定是否立即 flush 的日志级别。
         * @param Payload 调用期间借用的已渲染文本。
         * @param Policy 文件格式和轮转策略。
         * @return 文件、启用的控制台及必要 flush 均成功时为 true，否则为 false。
         * @note Warn、Error 和 Critical 写入后会尝试 flush；成功不保证 fsync。
         */
        [[nodiscard]] auto Write(const LogLevel Level, const std::string_view Payload,
                                 const PathWritePolicy& Policy)
            -> bool
        {
            const auto Owner = Owner_.load(std::memory_order_acquire);
            if (!Owner)
            {
                return false;
            }
            bool Succeeded = Owner->Write(Payload, Policy);
            if (Console_)
            {
                std::cout.write(Payload.data(), static_cast<std::streamsize>(Payload.size()));
                std::cout.put('\n');
                if (!std::cout.good())
                {
                    ConsoleFailures_.fetch_add(1U, std::memory_order_relaxed);
                    Succeeded = false;
                }
            }
            if (Level == LogLevel::Warn || Level == LogLevel::Error || Level == LogLevel::Critical)
            {
                Succeeded = Flush() && Succeeded;
            }
            return Succeeded;
        }

        /**
         * @brief 刷新文件和启用的控制台输出。
         * @return 全部需要的 flush 成功时为 true；owner 缺失或输出失败时为 false。
         */
        [[nodiscard]] auto Flush()
            -> bool
        {
            const auto Owner = Owner_.load(std::memory_order_acquire);
            if (!Owner)
            {
                return false;
            }
            bool Succeeded = Owner->Flush();
            if (Console_)
            {
                const auto ConsoleSucceeded = FlushConsole();
                if (!ConsoleSucceeded)
                {
                    ConsoleFailures_.fetch_add(1U, std::memory_order_relaxed);
                }
                Succeeded = ConsoleSucceeded && Succeeded;
            }
            return Succeeded;
        }

        /**
         * @brief 刷新标准输出。
         * @return 输出流状态良好时为 true，否则为 false。
         */
        [[nodiscard]] static auto FlushConsole()
            -> bool
        {
            std::cout.flush();
            return std::cout.good();
        }

        /**
         * @brief 最终控制 owner 在 worker join 后释放引用，并关闭共享物理输出。
         * @return 物理输出关闭成功时返回 true，否则返回 false；顺序重复调用返回已保存结果。
         * @note 调用方须在 worker join 后串行最终关闭。
         */
        [[nodiscard]] auto Close() noexcept
            -> bool
        {
            const auto Owner = Owner_.exchange({}, std::memory_order_acq_rel);
            if (!Owner)
            {
                return CloseSucceeded_.load(std::memory_order_acquire);
            }
            const auto Succeeded = Owner->Close();
            OwnerErrors_.store(Owner->ErrorCount(), std::memory_order_relaxed);
            CloseSucceeded_.store(Succeeded, std::memory_order_release);
            return Succeeded;
        }

        /**
         * @brief 获取当前物理路径 owner。
         * @return 共享 owner；关闭后为空。
         */
        [[nodiscard]] auto Owner() const noexcept
            -> std::shared_ptr<PathSink>
        {
            return Owner_.load(std::memory_order_acquire);
        }

        /**
         * @brief 查询是否启用控制台输出。
         * @return 启用时为 true，否则为 false。
         */
        [[nodiscard]] auto ConsoleEnabled() const noexcept
            -> bool
        {
            return Console_;
        }

        /**
         * @brief 读取控制台写入和刷新失败次数。
         * @return 累计失败次数。
         */
        [[nodiscard]] auto ConsoleErrors() const noexcept
            -> std::uint64_t
        {
            return ConsoleFailures_.load(std::memory_order_relaxed);
        }

        /**
         * @brief 汇总物理输出和控制台失败次数。
         * @return 当前或关闭时保存的物理输出失败次数与控制台失败次数之和。
         */
        [[nodiscard]] auto ErrorCount() const noexcept
            -> std::uint64_t
        {
            const auto Owner = Owner_.load(std::memory_order_acquire);
            std::uint64_t OwnerCount;
            if (Owner)
            {
                OwnerCount = Owner->ErrorCount();
            }
            else
            {
                OwnerCount = OwnerErrors_.load(std::memory_order_relaxed);
            }
            return OwnerCount + ConsoleErrors();
        }

    private:
        /**
         * @brief 保存物理路径 owner 和控制台策略。
         * @param Owner 按值持有的非空物理路径 owner。
         * @param Console 是否启用控制台输出。
         */
        SinkSet(std::shared_ptr<PathSink> Owner, const bool Console)
            : Owner_(std::move(Owner)), Console_(Console)
        {
        }

        /** @brief 关闭前共享持有的物理路径 owner。 */
        std::atomic<std::shared_ptr<PathSink>> Owner_;
        /** @brief 是否同时写控制台。 */
        const bool Console_{false};
        /** @brief 控制台写入或刷新失败次数。 */
        std::atomic<std::uint64_t> ConsoleFailures_{0U};
        /** @brief 关闭时保存的物理路径错误次数。 */
        std::atomic<std::uint64_t> OwnerErrors_{0U};
        /** @brief 上次物理路径关闭结果。 */
        std::atomic<bool> CloseSucceeded_{true};
    };
}
