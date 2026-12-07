/** @file PumpKit.hpp @brief HTTP/2 写泵测试的记录载体与流控状态。 */
#pragma once

#include <Prism/Network/Transport/IoAdapter.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Http/V2/Detail/WirePump.hpp>
#include <Prism/Protocols/Http/V2/Wire/Frame.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace H2 = Prism::Http2;
    using Net::experimental::awaitable_operators::operator||;
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 记录已提交字节并通知测试协程的传输。 */
    class RecordingCarrier final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 创建记录载体及写入通知通道。
         * @param Executor 操作和通知使用的执行器。
         */
        explicit RecordingCarrier(Net::any_io_executor Executor)
            : Prism::IoTransport(Executor), Written(Executor, 1), Executor_(std::move(Executor))
        {
        }

        /**
         * @brief 获取记录载体的执行器。
         * @return 构造时接收的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Executor_;
        }

        /** @brief 写入发生时发出的通知。 */
        Signal Written;
        /** @brief 所有写入按提交顺序拼接的字节。 */
        std::vector<std::byte> Bytes;

    private:
        /**
         * @brief 异步报告测试载体不支持读取。
         * @param 1 未使用的读取缓冲。
         * @param Handler 接收零字节及 NotSupported 的完成回调。
         */
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            PostResult(Executor_, std::move(Handler), {0, {Prism::Fault::Code::NotSupported}});
        }

        /**
         * @brief 复制写入字节并尝试通知等待者。
         * @param Data 同步复制的输入字节。
         * @param Handler 接收写入字节数和成功状态的完成回调。
         */
        auto StartWrite(std::span<const std::byte> Data, Completion Handler)
            -> void override
        {
            Bytes.insert(Bytes.end(), Data.begin(), Data.end());
            (void)Written.try_send(boost::system::error_code{});
            PostResult(Executor_, std::move(Handler), {Data.size(), {}});
        }

        /**
         * @brief 异步报告测试写半关闭成功。
         * @param Handler 接收成功状态的完成回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            PostResult(Executor_, std::move(Handler), {});
        }

        /**
         * @brief 处理测试载体关闭请求。
         * @return 返回成功状态。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        /**
         * @brief 处理测试载体取消请求。
         * @return 返回成功状态。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

        /** @brief 测试载体使用的执行器。 */
        Net::any_io_executor Executor_;
    };

    /** @brief 零窗口写入场景共享的对象和结果。 */
    struct FlowState final
    {
        /** @brief 产生 HTTP/2 帧的会话。 */
        std::shared_ptr<H2::Session> Session;
        /** @brief 记录写入的底层传输。 */
        std::shared_ptr<RecordingCarrier> Carrier;
        /** @brief 待测写泵。 */
        std::shared_ptr<H2::Detail::WirePump> Wire;
        /** @brief 写入协程完成时发出的通知。 */
        std::shared_ptr<Signal> Done;
        /** @brief 写入协程完成时交付的异常。 */
        std::exception_ptr Exception;
        /** @brief 写入协程交付的字节数和结果。 */
        Prism::IoResult Write;
        /** @brief 本场景写入的流编号。 */
        std::int32_t StreamId{0};
    };

    inline auto SubmitBlockedData(std::shared_ptr<FlowState> State)
        -> Net::awaitable<void>
    {
        const std::array<std::byte, 1> Data{std::byte{1}};
        State->Write = co_await State->Wire->WriteData(State->StreamId, Data);
    }

    inline auto MakeFlow(Net::io_context& Io)
        -> std::shared_ptr<FlowState>
    {
        auto State = std::make_shared<FlowState>();
        State->Session = std::make_shared<H2::Session>(Io.get_executor(), false);
        const auto Stream = State->Session->OpenStream({{":method", "POST"}, {":path", "/"}}, false);
        EXPECT_TRUE(Stream);
        if (!Stream)
            return State;
        State->StreamId = *Stream;
        const std::array<std::byte, 6> Setting{std::byte{0}, std::byte{4}, std::byte{0}, std::byte{0},
            std::byte{0}, std::byte{0}};
        const auto Frame = H2::Detail::BuildFrame({H2::Detail::FrameType::Settings, 0, 0, Setting});
        std::error_code Error;
        EXPECT_TRUE(State->Session->Feed(Frame, Error));
        EXPECT_FALSE(Error);
        std::vector<std::byte> Discard;
        (void)State->Session->Collect(Discard);
        State->Carrier = std::make_shared<RecordingCarrier>(Io.get_executor());
        State->Wire = std::make_shared<H2::Detail::WirePump>(
            std::make_shared<Prism::Transport::IoAdapter>(State->Carrier), State->Session,
            H2::Detail::WirePump::FailureCallback{});
        State->Done = std::make_shared<Signal>(Io.get_executor(), 1);
        return State;
    }

    inline auto StartBlocked(std::shared_ptr<FlowState> State)
        -> Net::awaitable<void>
    {
        Net::co_spawn(State->Session->Executor(), SubmitBlockedData(State),
            [State](std::exception_ptr Error)
            {
                State->Exception = std::move(Error);
                (void)State->Done->try_send(boost::system::error_code{});
            });
        co_await Net::post(State->Session->Executor(), Net::use_awaitable);
        co_await Net::post(State->Session->Executor(), Net::use_awaitable);
        EXPECT_EQ(State->Session->WritableBytes(State->StreamId), 0U);
    }

    inline auto WaitForSignal(Signal& Channel)
        -> Net::awaitable<bool>
    {
        Net::steady_timer Deadline(co_await Net::this_coro::executor);
        Deadline.expires_after(std::chrono::seconds(1));
        boost::system::error_code Error;
        auto Wait = Channel.async_receive(Net::redirect_error(Net::use_awaitable, Error));
        auto Timeout = Deadline.async_wait(Net::use_awaitable);
        const auto Completed = co_await (std::move(Wait) || std::move(Timeout));
        co_return Completed.index() == 0 && !Error;
    }
} // namespace
