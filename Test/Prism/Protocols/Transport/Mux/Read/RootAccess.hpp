/** @file RootAccess.hpp @brief Mux RootSession 生命周期 fixture。 */
#pragma once

#include <Prism/Protocols/Transport/Mux/Root/Session.hpp>

#include <memory>

namespace Prism::Mux::Testing
{
    /** @brief 为测试访问根会话内部状态。 */
    class RootAccess final
    {
    public:
        /**
         * @brief 读取根会话共享的内部状态。
         * @param Root 调用时须非空并提供内部状态的根会话。
         * @return 与 Root 共享所有权的根状态。
         */
        [[nodiscard]] static auto State(const std::shared_ptr<Detail::RootSession>& Root)
            -> std::shared_ptr<Detail::RootState>
        {
            return Root->State_;
        }

        /**
         * @brief 创建供测试使用的根引擎关闭持有者。
         * @tparam Server 被持有的服务端引擎类型。
         * @param Owner 共享持有的服务端引擎。
         * @param State 根会话的共享状态。
         * @return 新建关闭持有者的共享接口。
         */
        template <class Server>
        [[nodiscard]] static auto CreateEngine(const std::shared_ptr<Server>& Owner,
            const std::shared_ptr<Detail::RootState>& State)
            -> std::shared_ptr<Detail::RootEngineControl>
        {
            return std::make_shared<Detail::RootSession::EngineCloseOwner<Server>>(Owner, State);
        }

        /**
         * @brief 记录 H2 Run 结果到根状态。
         * @param State 接收失败分类的根状态。
         * @param Failure 用于区分关闭取消与显式取消的失败。
         */
        static auto RecordHttp2RunFailure(const std::shared_ptr<Detail::RootState>& State,
            const Prism::Fault::Failure Failure) noexcept
            -> void
        {
            Detail::RecordHttp2RunFailure(State, Failure);
        }

        /**
         * @brief 使用指定状态和空登记节点创建根会话。
         * @param State 新根会话共享持有的根状态。
         * @return 可独立持有的新建根会话。
         */
        [[nodiscard]] static auto CreateSession(const std::shared_ptr<Detail::RootState>& State)
            -> std::shared_ptr<Detail::RootSession>
        {
            return std::shared_ptr<Detail::RootSession>(
                new Detail::RootSession(State, std::make_shared<Detail::RootRegistryNode>()));
        }
    };
} // namespace Prism::Mux::Testing
