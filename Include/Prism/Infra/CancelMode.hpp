/** @file CancelMode.hpp
 * @brief 取消操作的协作策略。
 */
#pragma once

#include <cstdint>

namespace Prism::Cancellation
{

    /**
     * @brief 回调声明的取消协作要求。
     * @details 此枚举本身不执行取消。
     */
    enum class Mode : std::uint8_t
    {
        /** @brief 未声明取消协作要求。 */
        None,
        /** @brief 声明协作式取消。 */
        Cooperative,
        /** @brief 声明必须支持取消。 */
        Required,
    };

} // namespace Prism::Cancellation
