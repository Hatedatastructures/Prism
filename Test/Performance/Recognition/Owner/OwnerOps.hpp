/**
 * @file OwnerOps.hpp
 * @brief 识别 owner 对照中使用的操作枚举。
 */
#pragma once

#include <cstdint>

namespace
{
    /** @brief 指定 CID 注册、分类和移除对照中的操作。 */
    enum class CidOperation : std::uint8_t
    {
        /** @brief 登记目标 CID。 */
        Register,
        /** @brief 再次登记同一 CID。 */
        Duplicate,
        /** @brief 分类已登记 CID 的长头包。 */
        RegisteredLong,
        /** @brief 分类未知 CID 包。 */
        Unknown,
        /** @brief 登记与目标重叠的 CID。 */
        RegisterOverlap,
        /** @brief 分类重叠 CID 场景下的短头包。 */
        RegisteredShortOverlap,
        /** @brief 移除目标 CID。 */
        RemoveRegistered,
        /** @brief 分类目标 CID 移除后的长头包。 */
        RemovedLong,
        /** @brief 移除重叠 CID。 */
        RemoveOverlap,
        /** @brief 登记别名 CID。 */
        RegisterAlias,
        /** @brief 分类已登记别名 CID 的包。 */
        RegisteredAlias,
        /** @brief 登记另一 CID。 */
        RegisterOther,
        /** @brief 分类已登记另一 CID 的包。 */
        RegisteredOther,
        /** @brief 移除另一 CID。 */
        RemoveOther,
        /** @brief 分类另一 CID 移除后的包。 */
        OtherRemoved,
        /** @brief 分类格式无效的包。 */
        Malformed,
        /** @brief 移除别名 CID。 */
        RemoveAlias,
        /** @brief 分类别名 CID 移除后的包。 */
        AliasRemoved,
    };
    /** @brief 指定账户认证、配额占用和释放对照中的操作。 */
    enum class AccountOperation : std::uint8_t
    {
        /** @brief 检查有效凭据。 */
        InspectGood,
        /** @brief 检查无效凭据。 */
        InspectBad,
        /** @brief 认证并持有额度。 */
        AuthenticateHold,
        /** @brief 检查额度已占用时的认证。 */
        AuthenticateQuota,
        /** @brief 释放已持有额度。 */
        Release,
        /** @brief 释放后再次认证。 */
        AuthenticateAfterRelease,
    };
} // namespace
