/** @file BudgetKey.hpp
 * @brief 为持久流量预约无歧义构建预算owner与进程账本身份。
 */
#pragma once

#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>

namespace Prism::Account::Detail
{
    /** @brief 一次持久流量预约请求的命名空间、稳定身份与递增序号。 */
    struct BudgetKey final
    {
        /** @brief 区分预算 owner 的命名空间值。 */
        std::uint64_t Namespace{0};
        /** @brief 借用的进程账本身份；使用期间须保持底层字符有效。 */
        std::string_view Incarnation;
        /** @brief 借用的账户键；使用期间须保持底层字符有效。 */
        std::string_view AccountKey;
        /** @brief 此命名空间内本次预约使用的序号。 */
        std::uint64_t Sequence{0};
    };

    /**
     * @brief 将无符号数格式化并追加到字符串。
     * @param Output 接收十进制文本的字符串。
     * @param Value 要格式化的数值。
     * @return 格式化成功并追加时为 true；转换失败时为 false。
     * @note 字符串追加的分配异常沿调用路径传播。
     */
    [[nodiscard]] inline auto AppendRequestKeyNumber(std::string& Output, const std::uint64_t Value)
        -> bool
    {
        std::array<char, 20> Buffer{};
        const auto Converted = std::to_chars(Buffer.data(), Buffer.data() + Buffer.size(), Value);
        if (Converted.ec != std::errc{})
            return false;
        Output.append(Buffer.data(), static_cast<std::size_t>(Converted.ptr - Buffer.data()));
        return true;
    }

    /**
     * @brief 以长度前缀构建身份和序号，区分不同字符串组合。
     * @param Identity 调用期间借用的预算身份及其字符串视图。
     * @return 成功返回自有请求键；数字格式转换失败时返回空值。
     * @note 字符串分配异常沿调用路径传播。
     */
    [[nodiscard]] inline auto MakeTransferRequestKey(const BudgetKey& Identity)
        -> std::optional<std::string>
    {
        std::string Result{"budget:"};
        if (!AppendRequestKeyNumber(Result, Identity.Namespace))
            return std::nullopt;
        Result.push_back(':');
        if (!AppendRequestKeyNumber(Result, static_cast<std::uint64_t>(Identity.Incarnation.size())))
            return std::nullopt;
        Result.push_back(':');
        if (!Identity.Incarnation.empty())
            Result.append(Identity.Incarnation.data(), Identity.Incarnation.size());
        Result.push_back(':');
        if (!AppendRequestKeyNumber(Result, static_cast<std::uint64_t>(Identity.AccountKey.size())))
            return std::nullopt;
        Result.push_back(':');
        if (!Identity.AccountKey.empty())
            Result.append(Identity.AccountKey.data(), Identity.AccountKey.size());
        Result.push_back(':');
        if (!AppendRequestKeyNumber(Result, Identity.Sequence))
            return std::nullopt;
        return Result;
    }
} // namespace Prism::Account::Detail
