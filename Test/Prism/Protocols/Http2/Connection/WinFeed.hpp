/** @file WinFeed.hpp @brief HTTP/2 窗口测试的帧注入与阻塞客户端。 */
#pragma once

#include <Prism/Protocols/Http2/Detail/Frame.hpp>

#include <Prism/Protocols/Http2/Detail/ConnState.hpp>

#include <Prism/Protocols/Http2/Session.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>

#include <boost/asio/cancellation_signal.hpp>

#include <boost/asio/co_spawn.hpp>

#include <boost/asio/io_context.hpp>

#include <boost/asio/post.hpp>

#include <boost/asio/steady_timer.hpp>

#include <boost/asio/use_awaitable.hpp>

#include <gtest/gtest.h>

#include <algorithm>

#include <array>

#include <chrono>

#include <exception>

#include <expected>

#include <memory>

#include <optional>

#include <span>

#include <string_view>

#include <utility>

#include <vector>


namespace
{
    namespace H2 = Prism::Http2;
    namespace Net = boost::asio;

    /**
     * @brief 向测试会话输入对端初始窗口设置。
     * @param Session 接收设置帧的会话。
     * @param InitialWindow 对端声明的初始窗口大小。
     * @return 会话接受帧且未报告错误时返回 true，否则返回 false。
     */
    [[nodiscard]] auto FeedPeerInitialWindow(
        H2::Session &Session,
        const std::uint32_t InitialWindow)
        -> bool
    {
        const std::array<H2::SettingsEntry, 1> Entries{{
            {H2::SettingsInitialWindowSize, InitialWindow}}};
        const auto Payload = H2::Detail::EncodeSettings(Entries);
        const auto Frame = H2::Detail::BuildFrame({
            H2::Detail::FrameType::Settings, H2::Detail::FlagNone, 0, Payload});
        std::error_code Error;
        return Session.Feed(Frame, Error) && !Error;
    }

    /**
     * @brief 向测试会话输入窗口更新帧。
     * @param Session 接收帧的会话。
     * @param StreamId 流标识；零表示连接窗口。
     * @param Increment 交给编码器的窗口增量。
     * @return 会话接受帧且未报告错误时返回 true，否则返回 false。
     */
    [[nodiscard]] auto FeedWindowUpdate(
        H2::Session &Session,
        const std::uint32_t StreamId,
        const std::uint32_t Increment)
        -> bool
    {
        const auto Payload = H2::Detail::EncodeWindowUpdate(Increment);
        const auto Frame = H2::Detail::BuildFrame({
            H2::Detail::FrameType::WindowUpdate, H2::Detail::FlagNone, StreamId, Payload});
        std::error_code Error;
        return Session.Feed(Frame, Error) && !Error;
    }

    /**
     * @brief 为背压用例创建带零初始窗口的客户端 stream。
     * @param IoContext 提供 Session executor 的测试上下文。
     * @return 成功返回由测试持有的 Session 和 stream ID；失败保留 stream-open Failure，
     *         或在构造测试窗口帧失败时返回 ProtocolError。
     * @details 测试负责驱动并销毁会话。
     * @note 该装配同步执行，不含取消点。
     */
    [[nodiscard]] auto MakeBlockedClient(
        Net::io_context &IoContext)
        -> std::expected<std::pair<std::shared_ptr<H2::Session>, std::int32_t>,
                         Prism::Fault::Failure>
    {
        auto Session = std::make_shared<H2::Session>(IoContext.get_executor(), false);
        const auto Opened = Session->OpenStream({{":method", "POST"}}, false);
        if (!Opened)
        {
            return std::unexpected(Opened.error());
        }
        if (!FeedPeerInitialWindow(*Session, 0))
        {
            return std::unexpected(
                Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
        }
        return std::pair{std::move(Session), *Opened};
    }
} // namespace
