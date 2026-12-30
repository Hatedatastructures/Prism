/**
 * @file Affinity.hpp
 * @brief TLS 中继基准的线程亲和掩码作用域。
 */
#pragma once

#include <stdexcept>

#include <windows.h>

namespace
{
    /**
     * @brief 设置当前线程亲和掩码。
     * @param Mask 要应用的线程亲和掩码。
     * @return 返回修改前的掩码；设置失败时抛出异常。
     */
    auto SetAffinity(const DWORD_PTR Mask)
        -> DWORD_PTR
    {
        const auto Previous = SetThreadAffinityMask(GetCurrentThread(), Mask);
        if (!Previous)
            throw std::runtime_error("thread affinity failed");
        return Previous;
    }

    /** @brief 在作用域内设置当前线程亲和性并在退出时恢复。 */
    class AffinityScope final
    {
    public:
        /**
         * @brief 设置当前线程的亲和掩码并保存原值。
         * @param Mask 要应用的线程亲和掩码；设置失败时抛出异常。
         */
        explicit AffinityScope(const DWORD_PTR Mask) : Previous_(SetAffinity(Mask))
        {
        }

        /** @brief 尝试恢复构造时保存的线程亲和掩码。 */
        ~AffinityScope()
        {
            (void)SetThreadAffinityMask(GetCurrentThread(), Previous_);
        }

    private:
        /** @brief 进入作用域前的线程亲和掩码。 */
        DWORD_PTR Previous_;
    };
} // namespace
