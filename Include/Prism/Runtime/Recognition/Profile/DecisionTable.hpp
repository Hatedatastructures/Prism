/**
 * @file DecisionTable.hpp
 * @brief 固定首字节候选索引。
 * @note 编译阶段构造位图和字节边界；Seal 后用于只读查询。
 */

#pragma once

#include <Prism/Runtime/Recognition/Types.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace Prism::Recognition
{

    /**
     * @struct DecisionResult
     * @brief 首字节索引查询结果
     */
    struct DecisionResult
    {
        /** @brief 索引阶段的 NeedMore、Rejected 或 Structural 状态。 */
        MatchState State{MatchState::Rejected};
        /** @brief 当前输入对应的候选位图。 */
        CandidateBitmap Candidates{};
        /** @brief 本次索引决策所需的总字节数。 */
        std::size_t RequiredBytes{1};
        /** @brief 达到结构边界且仅有一个候选时为 true。 */
        bool Deterministic{false};
    };

    /**
     * @class DecisionTable
     * @brief 256 路首字节索引与 fallback 位图。
     * @details Lookup 合并对应索引与 fallback。
     */
    class DecisionTable
    {
    public:
        /** @brief 可索引的首字节取值数量。 */
        static constexpr std::size_t FirstByteCount = 256;

        /** @brief 创建尚未发布的空决策表。 */
        DecisionTable() = default;

        /**
         * @brief 复制决策表及其发布状态。
         * @param 1 待复制的决策表。
         */
        DecisionTable(const DecisionTable&) = default;

        /**
         * @brief 移动构造决策表。
         * @param 1 待移动的决策表。
         */
        DecisionTable(DecisionTable&&) noexcept = default;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的决策表。
         * @return 此操作已禁用。
         */
        auto operator=(const DecisionTable&) -> DecisionTable& = delete;

        /**
         * @brief 禁止移动赋值。
         * @param 1 被禁止移动的决策表。
         * @return 此操作已禁用。
         */
        auto operator=(DecisionTable&&) noexcept -> DecisionTable& = delete;

        /**
         * @brief 添加首字节候选
         * @param FirstByte 首字节
         * @param Id 候选编号
         * @return 尚未发布且候选编号有效时为 true，否则为 false。
         */
        [[nodiscard]] auto AddFirstByte(std::uint8_t FirstByte, CandidateId Id) noexcept
            -> bool;

        /**
         * @brief 添加任意首字节候选
         * @param Id 候选编号
         * @return 尚未发布且候选编号有效时为 true，否则为 false。
         */
        [[nodiscard]] auto AddFallback(CandidateId Id) noexcept
            -> bool;

        /**
         * @brief 设置首字节位图
         * @param FirstByte 首字节
         * @param Candidates 调用期间借用的候选位图。
         * @return 尚未发布时返回 true；已发布时返回 false。
         */
        [[nodiscard]] auto SetFirstByte(std::uint8_t FirstByte, const CandidateBitmap& Candidates) noexcept
            -> bool;

        /**
         * @brief 设置 fallback 位图
         * @param Candidates 调用期间借用的候选位图。
         * @return 尚未发布时返回 true；已发布时返回 false。
         */
        [[nodiscard]] auto SetFallback(const CandidateBitmap& Candidates) noexcept
            -> bool;

        /**
         * @brief 设置候选所需最小字节数
         * @param Id 候选编号
         * @param MinimumBytes 最小边界（至少为 1）
         * @return 尚未发布、候选编号有效且边界非零时为 true，否则为 false。
         */
        [[nodiscard]] auto SetMinimumBytes(CandidateId Id, std::size_t MinimumBytes) noexcept
            -> bool;

        /**
         * @brief 发布决策表并禁止后续构造修改
         * @return 首次发布返回 true，重复调用返回 false
         */
        [[nodiscard]] auto Seal() noexcept
            -> bool;

        /**
         * @brief 查询决策表是否已发布
         * @return 已发布时为 true，否则为 false。
         */
        [[nodiscard]] auto IsSealed() const noexcept
            -> bool
        {
            return Sealed_;
        }

        /**
         * @brief 查询指定首字节候选
         * @param FirstByte 首字节
         * @return 首字节索引与 fallback 的并集
         */
        [[nodiscard]] auto Lookup(std::uint8_t FirstByte) const noexcept
            -> CandidateBitmap;

        /**
         * @brief 按输入数据查询候选
         * @param Data 调用期间借用的已捕获数据。
         * @return 没有候选时为 Rejected；有候选但输入为空或未到边界时为 NeedMore；达到边界时为 Structural。
         *         同时返回候选位图和所需总字节数。
         * @note 空输入时合并所有索引与 fallback；有 fallback 时取候选最大边界，否则取索引最小边界。
         *       Structural 只表示索引边界已满足，不代表候选已认证。
         */
        [[nodiscard]] auto Lookup(std::span<const std::byte> Data) const noexcept
            -> DecisionResult;

        /**
         * @brief 查询首字节的候选位图。
         * @param FirstByte 输入首字节。
         * @return 与 Lookup 一致，包含索引和 fallback 的并集。
         */
        [[nodiscard]] auto CandidatesFor(std::uint8_t FirstByte) const noexcept
            -> CandidateBitmap
        {
            return Lookup(FirstByte);
        }

        /**
         * @brief 查询 fallback 位图。
         * @return fallback 位图的副本。
         */
        [[nodiscard]] auto Fallback() const noexcept
            -> CandidateBitmap
        {
            return Fallback_;
        }

    private:
        /**
         * @brief 合并所有首字节索引。
         * @return 所有索引位图的并集，不额外合并 fallback。
         */
        [[nodiscard]] auto IndexedCandidates() const noexcept
            -> CandidateBitmap;

        /**
         * @brief 查询候选集合中的最小字节边界。
         * @param Candidates 调用期间借用的候选位图。
         * @return 未设置边界按一计算后的最小值；空集合时为一。
         */
        [[nodiscard]] auto MinimumRequiredBytesFor(const CandidateBitmap& Candidates) const noexcept
            -> std::size_t;

        /**
         * @brief 查询候选集合中最大的字节边界。
         * @param Candidates 调用期间借用的候选位图。
         * @return 最大边界且至少为一；空集合时为一。
         */
        [[nodiscard]] auto RequiredBytesFor(const CandidateBitmap& Candidates) const noexcept
            -> std::size_t;

        /** @brief 按首字节存储的候选位图。 */
        std::array<CandidateBitmap, FirstByteCount> FirstByte_{};
        /** @brief 适用于任意首字节的候选位图。 */
        CandidateBitmap Fallback_{};
        /** @brief 按候选编号存储的最小字节边界。 */
        std::array<std::size_t, CandidateBitmap::Capacity> MinimumBytes_{};
        /** @brief 是否已禁止构造阶段修改。 */
        bool Sealed_{false};
    };

} // namespace Prism::Recognition
