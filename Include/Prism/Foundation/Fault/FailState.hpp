/** @file FailState.hpp @brief 一次发布、跨 executor 读取的唯一失败事实。 */
#pragma once
#include <Prism/Foundation/Fault/Failure.hpp>
#include <atomic>

namespace Prism::Fault
{
    /** @brief owner 保活期间保存首个真实失败；发布后不可修改，不保存动态错误文本。 */
    class FailState final
    {
    public:
        /**
         * @brief 尝试发布首个失败，不分配。
         * @param Value 要发布的结果；成功值不占用状态。
         * @return 本次成功发布时返回 true；值为成功或已有发布者时返回 false。
         */
        [[nodiscard]] auto TrySet(Failure Value) noexcept
            -> bool;

        /**
         * @brief 尽力记录首个失败；已有首因或输入为成功时保留当前状态。
         * @param Value 要记录的结果。
         */
        auto Record(Failure Value) noexcept
            -> void;

        /**
         * @brief 获取完整不可变失败快照。
         * @return 已发布的失败；尚未发布完成时为 Success，不代表资源已经退休。
         */
        [[nodiscard]] auto Load() const noexcept
            -> Failure
        {
            if (!Ready_.load(std::memory_order_acquire))
                return {};
            return Value_;
        }

    private:
        /** @brief 是否已有发布者取得首因写入权。 */
        std::atomic<bool> Claimed_{false};
        /** @brief 首因写入是否已完成并向读取者发布。 */
        std::atomic<bool> Ready_{false};
        /** @brief 成功发布后保持不变的首个失败值。 */
        Failure Value_{};
    };
}
