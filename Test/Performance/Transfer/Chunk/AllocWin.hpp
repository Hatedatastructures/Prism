/**
 * @file AllocWin.hpp
 * @brief 传输轮次的全局分配观察作用域。
 */
#pragma once

#include "../Tls/XferPerf.hpp"

namespace TransferPerf
{
    /**
     * @brief 在测量窗口内统计全局分配，并在结束时停止统计。
     * @note 使用进程级计数器；窗口不得并发或嵌套以免互相清零和停止。
     */
    class AllocWin final
    {
    public:
        /** @brief 清零全局计数并启动采样。 */
        AllocWin()
        {
            TransferPerfAllocation::Start();
        }

        /** @brief 若尚未结束，则停止采样并保存快照。 */
        ~AllocWin()
        {
            End();
        }

        /** @brief 停止采样并保存快照；重复调用不再操作。 */
        auto End() noexcept
            -> void
        {
            if (!Active_)
            {
                return;
            }
            TransferPerfAllocation::Stop();
            Snapshot_ = TransferPerfAllocation::ReadSnapshot();
            Active_ = false;
        }

        /**
         * @brief 获取窗口保存的分配与释放快照。
         * @return End 后保存的统计副本；此前为默认零值。
         */
        [[nodiscard]] auto Stats() const noexcept
            -> TransferPerfAllocation::Snapshot
        {
            return Snapshot_;
        }

    private:
        /** @brief 当前窗口是否尚未结束。 */
        bool Active_{true};
        /** @brief 结束窗口时保存的统计快照。 */
        TransferPerfAllocation::Snapshot Snapshot_{};
    };
} // namespace TransferPerf
