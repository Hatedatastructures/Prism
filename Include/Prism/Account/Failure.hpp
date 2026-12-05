/** @file Failure.hpp
 * @brief 账户失败的唯一Fault原因，保留额度种类而不从文字猜错误。
 */
#pragma once
#include <Prism/Foundation/Fault/Failure.hpp>
#include <system_error>
#include <string>

namespace Prism::Account
{
    /** @brief 标识账户操作失败的具体原因。 */
    enum class FailureReason : int
    {
        /** @brief 账户已撤销。 */
        Revoked = 1,
        /** @brief 并发连接额度已满。 */
        ConnectionQuota,
        /** @brief 并发子流额度已满。 */
        StreamQuota,
        /** @brief 字节额度不足。 */
        ByteQuota,
        /** @brief 达到速率限制。 */
        RateLimited,
        /** @brief 账户操作正在被占用。 */
        Busy,
        /** @brief 账户根租约槽已满。 */
        RootSlots,
        /** @brief 保留策略视图的容量已满。 */
        PolicyViews,
        /** @brief 账户运行账本的登记容量已满。 */
        Accounts,
        /** @brief 凭据域登记容量已满。 */
        Scopes,
        /** @brief 凭据输入无效。 */
        InvalidCredential,
        /** @brief 凭据或账户不存在。 */
        NotFound,
        /** @brief 账户策略版本不匹配。 */
        PolicyMismatch,
        /** @brief 账户策略版本已耗尽。 */
        VersionExhausted,
    };

    namespace Detail
    {
        /** @brief category寿命覆盖全部Failure；message只用于冷诊断，热路径保存category/value。 */
        class AccountCategory final : public std::error_category
        {
        public:
            /**
             * @brief 获取账户错误类别名。
             * @return 指向静态类别名称的指针。
             */
            auto name() const noexcept
                -> const char* override
            {
                return "Prism.Account";
            }

            /**
             * @brief 获取账户错误的诊断文本。
             * @param Value 账户错误原因的整数值。
             * @return 对应的诊断文本；未知值返回通用文本。
             */
            auto message(int Value) const
                -> std::string override;
        };

        /** @brief 生命周期覆盖账户失败值的错误类别。 */
        inline const AccountCategory AccountErrorCategory;
    } // namespace Detail

    /**
     * @brief 将账户原因映射为领域失败。
     * @param Reason 要保留的账户错误原因。
     * @return 对应领域码及携带账户类别和原因的原生错误。
     */
    [[nodiscard]] auto MakeFailure(FailureReason Reason) noexcept
        -> Fault::Failure;
} // namespace Prism::Account
