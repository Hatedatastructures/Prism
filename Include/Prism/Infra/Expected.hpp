/**
 * @file Expected.hpp
 * @brief 描述符操作的值错误及 std::expected 结果别名。
 */

#pragma once

#include <cstdint>
#include <expected>

namespace Prism::Foundation
{

    /** @brief 描述符操作的纯值错误；不拥有资源或执行取消、关闭。 */
    enum class Error : std::uint8_t
    {
        /** @brief 操作成功。 */
        None = 0,
        /** @brief 输入参数无效。 */
        InvalidArgument,
        /** @brief 描述符无效。 */
        InvalidDescriptor,
        /** @brief 登记的标识重复。 */
        Duplicate,
        /** @brief 缺少所需能力。 */
        MissingCapability,
        /** @brief 已冻结，不能继续修改。 */
        Frozen,
        /** @brief 已经完成冻结。 */
        AlreadyFrozen,
        /** @brief 未找到目标。 */
        NotFound,
        /** @brief 回调抛出异常。 */
        CallbackException,
    };

    /**
     * @brief 检查描述符错误是否表示成功。
     * @param Value 待检查的错误值。
     * @return 值为 None 时返回 true，否则返回 false。
     */
    [[nodiscard]] constexpr auto IsSuccess(const Error Value) noexcept
        -> bool
    {
        return Value == Error::None;
    }

    /**
     * @brief 以描述符错误为失败值的结果。
     * @tparam Value 成功时持有的值类型。
     */
    template <typename Value>
    using Expected = std::expected<Value, Error>;

    /** @brief 不携带成功值的描述符操作结果。 */
    using Status = Expected<void>;

} // namespace Prism::Foundation

namespace Prism
{

    /**
     * @brief 导出以 Foundation 描述符错误为失败值的结果。
     * @tparam Value 成功时持有的值类型。
     */
    template <typename Value>
    using Expected = Foundation::Expected<Value>;

    /** @brief Foundation 描述符错误的公开别名。 */
    using BuiltinError = Foundation::Error;

} // namespace Prism
