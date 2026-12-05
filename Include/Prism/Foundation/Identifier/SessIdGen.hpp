/**
 * @file SessIdGen.hpp
 * @brief 应用进程内共享的 SessionId 单调分配器。
 */

#pragma once

#include <Prism/Foundation/Identifier/Id.hpp>

namespace Prism::Foundation::Identifier
{

    /**
     * @brief 为 TCP 和 QUIC 入口预留不复用的进程级 SessionId。
     * @return 未耗尽时返回非零 ID；序列耗尽后返回空 ID。
     */
    [[nodiscard]] auto ReserveSessionId() noexcept
        -> Prism::SessionId;

} // namespace Prism::Foundation::Identifier
