/**
 * @file Server.hpp
 * @brief 多路复用服务端会话容器。
 * @details 通过 AcceptStream 接收对端新流。
 * @note 服务端主动分配偶数流 ID；帧格式由构建与解析策略提供。
 */

#pragma once

#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Memory/Container.hpp>
#include <Prism/Infra/Memory/Pointer.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Multiplex/Session/Endpoint.hpp>

#include <boost/asio/awaitable.hpp>

#include <expected>
#include <memory>
#include <utility>

namespace Prism::Mux
{

    /**
     * @class Server
     * @brief 持有服务端角色的多路复用会话。
     * @tparam C 帧构建与解析策略。
     * @tparam Memory 会话内存策略。
     * @details 服务端主动分配偶数流 ID。
     */
    template <typename C, Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<>>
    class Server : public Detail::EndpointBase<C, Memory>
    {
    public:
        /** @brief 使用当前构建与解析和内存策略的会话类型。 */
        using SessionType = typename Detail::EndpointBase<C, Memory>::SessionType;
        /** @brief 会话使用的内存策略类型。 */
        using MemoryType = typename Detail::EndpointBase<C, Memory>::MemoryType;

        /**
         * @brief 绑定新传输并请求关闭旧会话。
         * @details 先请求关闭旧会话，再创建新会话。
         * @param Raw 按值转移的独立底层传输；空输入或复用相同对象保持原会话不变。
         * @param Options 会话选项，角色强制为服务端；替换时不可重用旧任务 scope。
         * @return 成功表示已安装新会话；失败时不安装，旧会话可能仍在关闭。
         *         创建过程的异常沿调用栈传播。
         * @note 关闭投递失败时保留旧会话，CloseStore 负责重试。
         * @note 双方不可共享底层载体；不同包装对象共享载体由调用方避免。
         *       创建时的可用状态不保证后续不会发生异步断连；提交回执不表示旧 I/O 已退栈。
         */
        [[nodiscard]] auto Accept(SharedIoTransport Raw, const SessionOptions& Options = {})
            -> std::expected<void, Prism::Fault::Failure>
        {
            return this->InstallSession(std::move(Raw), Options, Prism::Mux::Role::Server);
        }

        /**
         * @brief 等待并接收对端新流。
         * @return 等待结束后返回流载体；会话不可用或接收失败时返回空指针。
         * @note 调用方须保活本容器至操作结束；等待期间不要替换当前会话。
         */
        auto AcceptStream()
            -> Net::awaitable<SharedIoTransport>
        {
            if (!this->Session_)
            {
                co_return nullptr;
            }
            auto Handle = co_await this->Session_->AcceptStream();
            if (!Handle)
            {
                co_return nullptr;
            }
            co_return std::make_shared<StreamTx>(std::move(Handle));
        }
    };

    /**
     * @brief 共享持有的多路复用服务端。
     * @tparam C 帧构建与解析策略。
     * @tparam Memory 会话内存策略。
     */
    template <typename C, Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<>>
    using SharedServer = std::shared_ptr<Server<C, Memory>>;

    /**
     * @brief 创建服务端会话并绑定底层传输。
     * @tparam C 帧构建与解析策略。
     * @tparam Memory 会话内存策略。
     * @param Upstream 按值接收的底层传输共享句柄。
     * @param Options 会话选项。
     * @return 新会话容器或绑定失败的首因。
     */
    template <typename C, Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<>>
    [[nodiscard]] inline auto Accept(SharedIoTransport Upstream, const SessionOptions& Options = {})
        -> std::expected<Server<C, Memory>, Prism::Fault::Failure>
    {
        Server<C, Memory> ServerValue;
        const auto Bound = ServerValue.Accept(std::move(Upstream), Options);
        if (!Bound)
            return std::unexpected(Bound.error());
        return ServerValue;
    }

} // namespace Prism::Mux
