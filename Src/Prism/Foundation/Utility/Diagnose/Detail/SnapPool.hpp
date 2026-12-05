/**
 * @file SnapPool.hpp
 * @brief Diagnose 有界队列使用的工作命令、提交快照和快照池。
 */
#pragma once

#include <Prism/Foundation/Utility/Diagnose/Context/Epoch.hpp>
#include <Prism/Foundation/Utility/Diagnose/Detail/CtxSnap.hpp>
#include <Prism/Foundation/Utility/Diagnose/LogOptions.hpp>
#include <Prism/Foundation/Utility/Diagnose/Submission/Message.hpp>
#include <Prism/Foundation/Utility/Diagnose/SubmitAck.hpp>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <new>
#include <utility>

namespace Prism::Diagnose::Detail
{
    /** @brief 诊断队列项的处理命令。 */
    enum class QueueCommand : std::uint8_t
    {
        /** @brief 消费一条已捕获的消息。 */
        Message,
        /** @brief 刷新当前输出但不发布屏障结果。 */
        Flush,
        /** @brief 刷新队列前序输出并完成指定屏障。 */
        Barrier
    };

    /** @brief 记录槽直接 pin 所属 epoch，控制槽不绑定 record epoch。 */
    struct SubmissionSnapshot final
    {
        /** @brief 消息快照的日志级别；控制槽不使用。 */
        LogLevel Level{LogLevel::Info};
        /** @brief 消息是普通观测还是审计记录；控制槽不使用。 */
        SubmissionKind Kind{SubmissionKind::Ordinary};
        /** @brief 当前槽要求 worker 执行的处理命令。 */
        QueueCommand Command{QueueCommand::Message};
        /** @brief 普通消息的提交序号；控制槽不读取。 */
        std::uint64_t Sequence{0U};
        /** @brief 普通消息的系统毫秒时间；控制槽不读取。 */
        std::uint64_t TimestampMilliseconds{0U};
        /** @brief 控制屏障的标识；其他命令不读取。 */
        std::uint64_t BarrierId{0U};
        /** @brief 拥有型消息快照；回收时重置。 */
        DelayMsg Message{};
        /** @brief 拥有型上下文快照；消息捕获时刷新，控制槽不读取。 */
        CtxSnap Context{};
        /** @brief 消息槽持有的渲染代次 pin；控制槽为空。 */
        Prism::Diagnose::RenderEpochPin Epoch{};
    };

    /** @brief 区分缓存容量竞争与申请失败。 */
    enum class SnapshotAcquireFailure : std::uint8_t
    {
        /** @brief 已分配槽达到上限或竞争后仍无可用容量。 */
        Capacity,
        /** @brief 工厂返回空值或抛出异常。 */
        Allocation
    };

    /** @brief 按实际在途记录申请槽，空闲时保留少量槽供下一次提交复用。 */
    class SnapPool final
    {
        /**
         * @brief 以不抛异常的分配方式创建默认快照。
         * @return 新快照所有权；分配失败时为空。
         */
        [[nodiscard]] static auto CreateSnapshot()
            -> std::unique_ptr<SubmissionSnapshot>
        {
            return std::unique_ptr<SubmissionSnapshot>(new (std::nothrow) SubmissionSnapshot{});
        }

    public:
        /** @brief 创建提交快照的非捕获工厂类型。 */
        using Factory = std::unique_ptr<SubmissionSnapshot> (*)();

        /**
         * @brief 创建有分配上限的快照池。
         * @param Limit 在途加缓存的快照总上限。
         * @param Create 快照工厂；空返回或异常按 Allocation 报告。
         */
        explicit SnapPool(const std::size_t Limit, const Factory Create = &CreateSnapshot) noexcept
            : Limit_(Limit), Create_(Create)
        {
        }

        /** @brief 销毁全部缓存快照；不处理池外未归还的快照。 */
        ~SnapPool() noexcept
        {
            Trim(0U);
        }

        /**
         * @brief 禁止复制快照池。
         * @param 1 不允许复制的快照池。
         */
        SnapPool(const SnapPool&) = delete;

        /**
         * @brief 禁止复制赋值快照池。
         * @param 1 不允许复制的快照池。
         * @return 不提供复制赋值结果。
         */
        auto operator=(const SnapPool&)
            -> SnapPool& = delete;

        /**
         * @brief 取得一个缓存或新分配的快照。
         * @return 成功时返回唯一快照；容量满或竞争未取得额度时返回 Capacity，工厂失败返回 Allocation。
         * @details 并发申请不会交付同一活动快照。
         */
        [[nodiscard]] auto Acquire() noexcept
            -> std::expected<std::unique_ptr<SubmissionSnapshot>, SnapshotAcquireFailure>
        {
            for (auto& Slot : Free_)
            {
                if (!Slot.load(std::memory_order_acquire))
                    continue;
                if (auto* Value = Slot.exchange(nullptr, std::memory_order_acq_rel))
                    return std::unique_ptr<SubmissionSnapshot>(Value);
            }
            auto Count = Allocated_.load(std::memory_order_relaxed);
            for (std::size_t Attempt = 0U; Attempt < 2U && Count < Limit_; ++Attempt)
            {
                if (Allocated_.compare_exchange_strong(Count, Count + 1U, std::memory_order_acq_rel,
                                                       std::memory_order_relaxed))
                {
                    try
                    {
                        std::unique_ptr<SubmissionSnapshot> Value;
                        if (Create_)
                        {
                            Value = Create_();
                        }
                        if (Value)
                            return std::move(Value);
                    }
                    catch (...)
                    {
                    }
                    Allocated_.fetch_sub(1U, std::memory_order_acq_rel);
                    return std::unexpected(SnapshotAcquireFailure::Allocation);
                }
            }
            return std::unexpected(SnapshotAcquireFailure::Capacity);
        }

        /**
         * @brief 归还快照并清理消息与代次 pin。
         * @param Value 要归还的唯一所有权；空值直接忽略。
         * @details 有缓存位时保留，否则析构并释放额度。
         */
        auto Recycle(std::unique_ptr<SubmissionSnapshot> Value) noexcept
            -> void
        {
            if (!Value)
                return;
            Value->Message.Reset();
            Value->Epoch.reset();
            for (auto& Slot : Free_)
            {
                SubmissionSnapshot* Empty = nullptr;
                if (Slot.compare_exchange_strong(Empty, Value.get(), std::memory_order_release,
                                                 std::memory_order_relaxed))
                {
                    (void)Value.release();
                    return;
                }
            }
            Value.reset();
            Allocated_.fetch_sub(1U, std::memory_order_acq_rel);
        }

        /**
         * @brief 尝试保留指定数量的缓存快照并销毁其余快照。
         * @param Retain 要保留的缓存快照数；在途快照不受影响。
         * @details 其余缓存被销毁并释放分配额度。
         */
        auto Trim(const std::size_t Retain) noexcept
            -> void
        {
            std::size_t Kept = 0;
            for (auto& Slot : Free_)
            {
                if (!Slot.load(std::memory_order_acquire))
                    continue;
                if (Kept < Retain)
                {
                    ++Kept;
                    continue;
                }
                if (auto* Value = Slot.exchange(nullptr, std::memory_order_acq_rel))
                {
                    delete Value;
                    Allocated_.fetch_sub(1U, std::memory_order_acq_rel);
                }
            }
        }

        /**
         * @brief 读取已预留的快照总数。
         * @return 当前预留的额度数，包含缓存与在途快照。
         */
        [[nodiscard]] auto Allocated() const noexcept
            -> std::size_t
        {
            return Allocated_.load(std::memory_order_acquire);
        }

    private:
        /** @brief 空闲快照缓存槽数量。 */
        static constexpr std::size_t CacheCapacity = 32U;
        /** @brief 缓存加在途快照的总分配上限。 */
        const std::size_t Limit_;
        /** @brief 新快照使用的工厂函数。 */
        const Factory Create_;
        /** @brief 原子缓存槽，空值表示可复用位置。 */
        std::array<std::atomic<SubmissionSnapshot*>, CacheCapacity> Free_{};
        /** @brief 已预留的快照总数。 */
        std::atomic<std::size_t> Allocated_{0U};
    };
} // namespace Prism::Diagnose::Detail
