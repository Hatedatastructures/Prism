/**
 * @file AcctRetire.hpp
 * @brief AccountRuntime 下会话的拒绝准入、取消与真实退栈协调。
 */
#pragma once

#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Runtime/Session/SessCtrl.hpp>
#include <Prism/Runtime/Session/Registry/SessInfo.hpp>
#include <Prism/Runtime/Session/Registry/Retirement.hpp>
#include <Prism/Runtime/Session/Registry/Storage.hpp>

#include <boost/asio/awaitable.hpp>

#include <atomic>
#include <cstdint>
#include <expected>
#include <memory>

namespace Prism::Runtime::Detail
{

    /** @brief 拥有 AccountRuntime 退休顺序：封止、取消，仅等待已移除或 Drain 成功 owner 的 receipt。 */
    class AcctRetire final
    {
    public:
        /**
         * @brief 拒绝指定账户实例的新准入，并处理快照中符合条件的会话。
         * @param State 按值保活的非空注册表状态。
         * @param Account 待退休的账户标识。
         * @param Runtime 待退休的账户运行实例身份。
         * @return 等待选中会话的排空及适用退休回执；成功无值，失败返回首个记录的错误。
         * @note 跳过无活动控制对象且尚未发布、未移除的条目；仅等待已移除或排空成功的会话回执。
         * @note 分配异常可能传播。
         */
        [[nodiscard]] static auto CancelAndDrain(std::shared_ptr<SessionRegistryState> State,
                                                 const Prism::AccountId Account,
                                                 const Prism::Account::AccountRuntimeIdentity Runtime)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 移除账户运行实例的准入拒绝标记。
         * @param State 同步借用的非空注册表状态。
         * @param Account 待解除拒绝的账户标识。
         * @param Runtime 待解除拒绝的账户运行实例身份。
         * @return 已移除或原本不存在时成功；身份无效或发布失败时返回错误。
         * @note 此操作不等待会话退休。
         */
        [[nodiscard]] static auto ReleaseGate(const std::shared_ptr<SessionRegistryState>& State,
                                              const Prism::AccountId Account,
                                              const Prism::Account::AccountRuntimeIdentity Runtime)
            -> std::expected<void, Prism::Fault::Failure>;
    };

} // namespace Prism::Runtime::Detail
