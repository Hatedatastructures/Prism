/**
 * @file RequestBudget.hpp
 * @brief 管理 HTTP 请求的输入字节预算及拥有型租约。
 * @details 每个请求在读取头部或正文前预留完整的有界输入额度。
 */

#pragma once

#include <Prism/Application/Admin/Http/Limits.hpp>

#include <atomic>
#include <cstddef>
#include <memory>

namespace Prism::Operations::HttpConnection
{

    /** @brief 固定总额度的请求字节预算。 */
    class RequestBudget final
    {
    public:
        /**
         * @brief 尝试预约请求输入额度。
         * @param Bytes 要预约的字节数。
         * @return 预约成功返回 true；超出总预算时返回 false。
         */
        [[nodiscard]] auto TryReserve(const std::size_t Bytes) noexcept
            -> bool;

        /**
         * @brief 归还已成功预约的输入额度。
         * @param Bytes 要归还的字节数，不得超过尚未归还的额度。
         */
        auto Release(const std::size_t Bytes) noexcept
            -> void;

    private:
        /** @brief 当前已预约的字节数。 */
        std::atomic<std::size_t> Used_{0U};
    };

    /** @brief 单个请求拥有的额度租约，离开作用域时归还预留字节。 */
    class RequestLease final
    {
    public:
        /** @brief 创建不持有额度的空租约。 */
        RequestLease() = default;

        /**
         * @brief 接管已经取得的请求输入额度。
         * @param BudgetValue 额度所属的共享预算；BytesValue 非零时不得为空。
         * @param BytesValue 已由 BudgetValue 成功预约的字节数；构造本身不执行预约。
         */
        RequestLease(std::shared_ptr<RequestBudget> BudgetValue, const std::size_t BytesValue);

        /**
         * @brief 禁止复制额度租约。
         * @param 1 被禁止复制的租约。
         */
        RequestLease(const RequestLease&) = delete;

        /**
         * @brief 禁止复制赋值额度租约。
         * @param 1 被禁止复制的租约。
         * @return 此操作已禁用。
         */
        auto operator=(const RequestLease&) -> RequestLease& = delete;

        /**
         * @brief 接管另一租约的归还责任。
         * @param Other 转移后不再持有字节额度的租约。
         */
        RequestLease(RequestLease&& Other) noexcept;

        /**
         * @brief 归还当前额度并接管另一租约。
         * @param Other 待转移的租约；自赋值时保持不变。
         * @return 当前租约的引用。
         */
        auto operator=(RequestLease&& Other) noexcept -> RequestLease&;

        /** @brief 归还仍持有的额度。 */
        ~RequestLease() noexcept;

    private:
        /** @brief 归还仍持有的非零额度。 */
        auto Reset() noexcept
            -> void;

        /** @brief 持有已预约额度所属的预算。 */
        std::shared_ptr<RequestBudget> Budget_;
        /** @brief 尚未归还的字节数。 */
        std::size_t Bytes_{0U};
    };

} // namespace Prism::Operations::HttpConnection
