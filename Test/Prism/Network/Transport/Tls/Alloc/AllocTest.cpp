/** @file AllocTest.cpp @brief TLS facade 关联分配器的完成与退休验证。 */
#include "AllocCase.hpp"

TEST(TlsFacadeAllocatorLifetime, QueuedReadCancellation)
{
    RunCase(ScenarioKind::QueuedCancellation);
}

TEST(TlsFacadeAllocatorLifetime, SuccessfulReadAfterVerifiedHandshake)
{
    RunCase(ScenarioKind::SuccessfulRead);
}
