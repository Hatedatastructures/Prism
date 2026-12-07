/**
 * @file Close.hpp
 * @brief WebSocket 连接关闭、取消与上游移交。
 * @note 实例非线程安全，应在同一协程或线程内使用。
 */
#pragma once

#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Transport/WebSocket/Session/Session.hpp>
#include <Prism/Protocols/Transport/WebSocket/Session/Transport.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>

#include <utility>

namespace Prism::Ws::Detail
{

    /**
     * @class ConnClose
     * @brief WebSocket 连接关闭 owner。
     * @tparam Memory 会话内存策略。
     */
    template <Prism::Memory::Restrict Memory>
    class ConnClose final
    {
    public:
        /**
         * @brief 借用会话和本连接 owner 建立关闭控制状态。
         * @param Session 会话状态，须比本对象存活更久。
         * @param Owner 本连接 owner，须比本对象存活更久。
         */
        explicit ConnClose(Session<Memory>& Session, Prism::IoTransport& Owner)
            : Session_(Session), Owner_(Owner)
        {
        }

        /**
         * @brief 禁止复制关闭控制及其借用状态。
         * @param 1 不可复制的关闭控制。
         */
        ConnClose(const ConnClose&) = delete;

        /**
         * @brief 禁止复制赋值关闭控制及其借用状态。
         * @param 1 不可复制的关闭控制。
         * @return 此赋值操作被禁用，不产生结果。
         */
        auto operator=(const ConnClose&) -> ConnClose& = delete;

        /**
         * @brief 清除关闭帧发送、启动和失败记录。
         */
        auto Reset() noexcept
            -> void
        {
            CloseSent_ = false;
            CloseStarted_ = false;
            CloseFailure_ = {};
        }

        /**
         * @brief 查询关闭帧发送是否成功完成。
         * @return 最近一次关闭帧发送成功时为 true，否则为 false。
         */
        [[nodiscard]] auto CloseSent() const noexcept
            -> bool
        {
            return CloseSent_;
        }

        /**
         * @brief 查询关闭帧发送是否已经启动。
         * @return BeginClose 已调用且尚未 Reset 时为 true，否则为 false。
         */
        [[nodiscard]] auto CloseStarted() const noexcept
            -> bool
        {
            return CloseStarted_;
        }

        /**
         * @brief 返回最近一次关闭帧发送的结果。
         * @return 最近记录失败；尚未记录或发送成功时返回成功值。
         */
        [[nodiscard]] auto CloseFailure() const noexcept
            -> Prism::Fault::Failure
        {
            return CloseFailure_;
        }

        /**
         * @brief 标记关闭帧发送已经启动。
         */
        auto BeginClose() noexcept
            -> void
        {
            CloseStarted_ = true;
        }

        /**
         * @brief 记录关闭帧发送完成结果。
         * @param Failure 关闭帧发送的最终失败；成功时传成功值。
         */
        auto CompleteClose(Prism::Fault::Failure Failure) noexcept
            -> void
        {
            CloseFailure_ = Failure;
            CloseSent_ = !Failure.Failed();
        }

        /**
         * @brief 标记读取结束，不请求上游关闭或封止写方向。
         */
        auto MarkClosed() noexcept
            -> void
        {
            Session_.MarkClosed(false);
        }

        /**
         * @brief 终止连接、清除握手状态并请求关闭 owner。
         * @return 成功只表示关闭命令已受理；失败时返回控制错误。
         * @details 成功不代表实际退休完成。
         */
        [[nodiscard]] auto Terminate()
            -> Prism::IoTransport::ControlResult
        {
            Session_.CloseFrameWriter();
            Session_.MarkClosed(true);
            return Owner_.Close();
        }

        /**
         * @brief 关闭连接并清除握手状态。
         * @return 上游关闭命令的结果；没有上游时成功。
         * @details 成功只表示上游关闭命令已受理。
         */
        [[nodiscard]] auto Close()
            -> Prism::IoTransport::ControlResult
        {
            Session_.CloseFrameWriter();
            Session_.MarkClosed(true);
            if (auto Upstream = Session_.Underlying())
                return Upstream->Close();
            return {};
        }

        /**
         * @brief 只取消底层挂起操作，保留连接状态。
         * @return 上游取消命令的结果；没有上游时成功。
         */
        [[nodiscard]] auto Cancel()
            -> Prism::IoTransport::ControlResult
        {
            if (auto Upstream = Session_.Underlying())
            {
                return Upstream->Cancel();
            }
            return {};
        }

        /**
         * @brief 借用下一层载体用于导航。
         * @return 非拥有指针；未持有上游时为空。Release 移出共享 owner 后，
         *         此指针是否继续有效取决于其他 owner。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoTransport*
        {
            return Session_.NextLayer();
        }

        /**
         * @brief 只读借用下一层载体用于导航。
         * @return 非拥有指针；未持有上游时为空。Release 移出共享 owner 后，
         *         此指针是否继续有效取决于其他 owner。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoTransport*
        {
            return Session_.NextLayer();
        }

        /**
         * @brief 在关闭握手状态后移出上游 owner。
         * @return 被移出的上游共享 owner；没有上游时为空。
         * @details 清除握手并封止写方向，但不等待活动退休。
         */
        [[nodiscard]] auto Release()
            -> SharedIoTransport
        {
            return Session_.Release();
        }

        /**
         * @brief 查询连接是否具备已握手的上游。
         * @return 同时持有上游且握手完成时为 true，否则为 false。
         */
        [[nodiscard]] auto IsValid() const noexcept
            -> bool
        {
            return Session_.HasUpstream() && Session_.IsHandshaken();
        }

    private:
        /** @brief 借用且不拥有的 WebSocket 会话状态。 */
        Session<Memory>& Session_;
        /** @brief 借用且不拥有的本连接 owner。 */
        Prism::IoTransport& Owner_;
        /** @brief 最近一次关闭帧发送是否成功完成。 */
        bool CloseSent_{false};
        /** @brief 关闭帧发送是否已经开始。 */
        bool CloseStarted_{false};
        /** @brief 最近一次关闭帧发送的失败记录。 */
        Prism::Fault::Failure CloseFailure_{};
    };

} // namespace Prism::Ws::Detail
