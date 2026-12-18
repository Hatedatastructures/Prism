/**
 * @file Endpoint.hpp
 * @brief 多路复用客户端与服务端共享的会话绑定与生命周期基类。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Memory/Pointer.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Multiplex/Session/FlowControl.hpp>
#include <Prism/Protocols/Multiplex/Session/Frames.hpp>
#include <Prism/Protocols/Multiplex/Session/Session.hpp>
#include <Prism/Protocols/Multiplex/Session/State.hpp>
#include <Prism/Protocols/Multiplex/Session/Teardown.hpp>
#include <Prism/Protocols/Multiplex/Session/Writer.hpp>
#include <Prism/Protocols/Multiplex/StreamTransfer.hpp>
#include <Prism/Protocols/Multiplex/Types.hpp>

#include <expected>
#include <memory>
#include <utility>

namespace Prism::Mux::Detail
{
    /**
     * @brief 客户端与服务端共用的多路复用会话容器基类。
     * @tparam C 帧构建与解析策略。
     * @tparam Memory 会话内存策略。
     */
    template <typename C, Prism::Memory::Restrict Memory>
    class EndpointBase
    {
    public:
        /** @brief 使用当前构建与解析和内存策略的会话类型。 */
        using SessionType = Prism::Mux::Session<C, Memory>;
        /** @brief 会话使用的内存策略类型。 */
        using MemoryType = Memory;

        /**
         * @brief 请求当前会话最终关闭；空容器视为已关闭。
         * @return 关闭命令接管结果；失败时保留会话以供在原执行域重试。
         * @note 本调用不执行半关闭、不等待实际退栈；可经 Session()->Close() 等待回执。
         */
        [[nodiscard]] auto Close() noexcept
            -> std::expected<void, Prism::Fault::Failure>
        {
            if (!Session_)
            {
                return {};
            }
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

    protected:
        /**
         * @brief 校验新传输、请求关闭旧会话并按指定角色安装新会话。
         * @param Raw 按值转移的独立底层传输；空输入或复用相同对象时保持原会话不变。
         * @param Options 会话选项；替换时不可重用旧任务 scope。
         * @param EndpointRole 强制应用的会话角色（客户端或服务端）。
         * @return 成功表示已安装新会话；失败时不安装，旧会话可能仍在关闭。
         */
        [[nodiscard]] auto InstallSession(SharedIoTransport Raw, const SessionOptions& Options,
            const Prism::Mux::Role EndpointRole)
            -> std::expected<void, Prism::Fault::Failure>
        {
            if (!Raw)
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            }
            if (Session_ && Raw == Raw_.lock())
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            }
            if (Session_ && Options.Registry && Session_->Tasks() == Options.Registry)
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            }
            if (Session_)
            {
                const auto Requested = Session_->RequestClose();
                if (!Requested)
                {
                    return std::unexpected(Requested.error());
                }
            }
            auto OptionsValue = Options;
            OptionsValue.Role = EndpointRole;
            const auto Input = Raw;
            auto Next = SessionType::Create(std::move(Raw), OptionsValue);
            if (!Next)
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            if (!Next->IsOpen())
            {
                const auto Requested = Next->RequestClose();
                if (!Requested)
                {
                    return std::unexpected(Requested.error());
                }
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            Session_ = std::move(Next);
            Raw_ = Input;
            return {};
        }

        /** @brief 当前持有的会话。 */
        std::shared_ptr<SessionType> Session_;
        /** @brief 用于识别重复绑定的底层载体弱引用。 */
        std::weak_ptr<Prism::IoTransport> Raw_;
    };
} // namespace Prism::Mux::Detail
