/** @file TraceFlags.hpp
 * @brief 中立观察字段选择；不依赖统计或日志后端。
 */
#pragma once

namespace Prism::Text
{
    /**
     * @brief 控制观察字段的显示选择，不改变业务身份与权限。
     * @note 结构化渲染不按这些开关过滤字段。
     */
    struct TraceFlags final
    {
        /** @brief 是否选择输出关联身份。 */
        bool IncludeCorrelation{true};
        /** @brief 是否选择输出 worker 身份。 */
        bool IncludeWorker{true};
        /** @brief 是否选择输出 session 身份。 */
        bool IncludeSession{true};
        /** @brief 是否选择输出 stream 身份。 */
        bool IncludeStream{false};
    };
}
