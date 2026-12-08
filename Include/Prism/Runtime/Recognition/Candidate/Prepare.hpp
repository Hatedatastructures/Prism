/**
 * @file Prepare.hpp
 * @brief 一次性提交的已准备候选接受状态。
 */

#pragma once

#include <Prism/Runtime/Recognition/Config.hpp>

#include <boost/asio/awaitable.hpp>

#include <system_error>
#include <utility>

namespace Prism::Recognition
{
    /**
     * @class CandidatePrep
     * @brief 可移动的已准备候选，带一次性提交屏障。
     */
    class CandidatePrep
    {
    public:
        /** @brief 创建没有有效候选的准备结果。 */
        CandidatePrep() = default;

        /**
         * @brief 接管候选句柄和准备结果。
         * @param Handle 按值接收的候选句柄。
         * @param Result 按值接收的准备结果。
         */
        CandidatePrep(CandidateHandle Handle, PrepareResult Result);

        /**
         * @brief 禁止复制准备结果。
         * @param 1 被禁止复制的准备结果。
         */
        CandidatePrep(const CandidatePrep&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的准备结果。
         * @return 此操作已禁用。
         */
        auto operator=(const CandidatePrep&) -> CandidatePrep& = delete;

        /**
         * @brief 移动准备结果及其提交状态。
         * @param 1 待移动的准备结果。
         * @note 不得在提交操作等待期间移动。
         */
        CandidatePrep(CandidatePrep&&) noexcept = default;

        /**
         * @brief 移动赋值准备结果及其提交状态。
         * @param 1 待移动的准备结果。
         * @return 当前对象的引用。
         * @note 不得在任一对象的提交操作等待期间移动赋值。
         */
        auto operator=(CandidatePrep&&) noexcept -> CandidatePrep& = default;

        /**
         * @brief 查询候选和准备结果是否满足有效性条件。
         * @return 句柄有效、结果已接受、未污染且错误不是取消时为 true，否则为 false。
         * @note 此查询不检查提交机会是否已消耗。
         */
        [[nodiscard]] auto IsValid() const noexcept
            -> bool;

        /**
         * @brief 查询保存的候选编号。
         * @return 候选句柄中的编号；默认句柄为 InvalidCandidate。
         */
        [[nodiscard]] auto Id() const noexcept
            -> CandidateId;

        /**
         * @brief 获取候选访问句柄。
         * @return 持有候选存储的句柄副本。
         */
        [[nodiscard]] auto Handle() const
            -> CandidateHandle;

        /**
         * @brief 借用准备结果。
         * @return 结果的只读引用；使用期间须保活本对象，并避免移动或赋值。
         */
        [[nodiscard]] auto Result() const noexcept
            -> const PrepareResult&;

        /**
         * @brief 创建一次性提交的等待操作。
         * @param Context 按值接收的提交输入，包含回放用的 transport。
         * @return 等待提交结果；重复提交、准备结果无效或输入已污染时返回 Polluted。
         * @note 调用方须串行操作并保活本对象至等待结束；协程开始处理后即消耗提交机会。
         */
        [[nodiscard]] auto Commit(CommitContext Context)
            -> Net::awaitable<CommitResult>;

    private:
        /** @brief 持有候选存储的访问句柄。 */
        CandidateHandle Handle_;
        /** @brief 保存的准备结果和准备状态。 */
        PrepareResult Result_;
        /** @brief 是否已有提交协程开始处理。 */
        bool Committed_{false};
    };
} // namespace Prism::Recognition
