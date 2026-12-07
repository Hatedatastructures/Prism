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
#include <Prism/Protocols/Transport/Mux/Session/FlowControl.hpp>
#include <Prism/Protocols/Transport/Mux/Session/Frames.hpp>
#include <Prism/Protocols/Transport/Mux/Session/Session.hpp>
#include <Prism/Protocols/Transport/Mux/Session/State.hpp>
#include <Prism/Protocols/Transport/Mux/Session/Teardown.hpp>
#include <Prism/Protocols/Transport/Mux/Session/Writer.hpp>
#include <Prism/Protocols/Transport/Mux/StreamTransfer.hpp>
#include <Prism/Protocols/Transport/Mux/Types.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>

#include <cstddef>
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
    class Server
    {
    public:
        /** @brief 使用当前构建与解析和内存策略的会话类型。 */
        using SessionType = Session<C, Memory>;

        /** @brief 会话使用的内存策略类型。 */
        using MemoryType = Memory;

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
            if (!Raw)
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            if (Session_ && Raw == Raw_.lock())
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            if (Session_ && Options.Registry && Session_->Tasks() == Options.Registry)
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            if (Session_)
            {
                const auto Requested = Session_->RequestClose();
                if (!Requested)
                    return std::unexpected(Requested.error());
            }
            auto OptionsValue = Options;
            OptionsValue.Role = Prism::Mux::Role::Server;
            const auto Input = Raw;
            auto Next = SessionType::Create(std::move(Raw), OptionsValue);
            if (!Next)
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            if (!Next->IsOpen())
            {
                const auto Requested = Next->RequestClose();
                if (!Requested)
                    return std::unexpected(Requested.error());
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            Session_ = std::move(Next);
            Raw_ = Input;
            return {};
        }

        /**
         * @brief 等待并接收对端新流。
         * @return 等待结束后返回流载体；会话不可用或接收失败时返回空指针。
         * @note 调用方须保活本容器至操作结束；等待期间不要替换当前会话。
         */
        auto AcceptStream()
            -> Net::awaitable<SharedIoTransport>
        {
            if (!Session_)
            {
                co_return nullptr;
            }
            auto Handle = co_await Session_->AcceptStream();
            if (!Handle)
            {
                co_return nullptr;
            }
            co_return std::make_shared<StreamTx>(std::move(Handle));
        }

        /**
         * @brief 请求当前会话最终关闭；空容器视为已关闭。
         * @return 关闭命令接管结果；失败时保留会话以供在原执行域重试。
         * @note 本调用不执行半关闭、不等待实际退栈；可经 Session()->Close() 等待回执。
         */
        [[nodiscard]] auto Close() noexcept
            -> std::expected<void, Prism::Fault::Failure>
        {
            if (!Session_)
                return {};
            return Session_->RequestClose();
        }

        /**
         * @brief 查询会话是否打开。
         * @return 会话可用返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool
        {
            return Session_ && Session_->IsOpen();
        }

        /**
         * @brief 获取当前会话。
         * @return 共享会话；尚未绑定时返回空指针。
         */
        [[nodiscard]] auto Session() const noexcept
            -> std::shared_ptr<SessionType>
        {
            return Session_;
        }

    private:
        /** @brief 当前持有的会话。 */
        std::shared_ptr<SessionType> Session_;
        /** @brief 用于识别重复绑定的底层载体弱引用。 */
        std::weak_ptr<Prism::IoTransport> Raw_;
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
