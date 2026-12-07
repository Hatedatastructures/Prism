/**
 * @file ReadFeed.hpp
 * @brief Mux 终态读取测试的脚本载体。
 */
#pragma once

#include <Prism/Infra/ByteSpan.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Network/Relay.hpp>
#include <Prism/Network/Target.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Http/V2/Session.hpp>
#include <Prism/Protocols/Transport/Mux/H2Mux/Server.hpp>
#include <Prism/Protocols/Transport/Mux/Session/FlowControl.hpp>
#include <Prism/Protocols/Transport/Mux/Session/Frames.hpp>
#include <Prism/Protocols/Transport/Mux/Session/Session.hpp>
#include <Prism/Protocols/Transport/Mux/Session/State.hpp>
#include <Prism/Protocols/Transport/Mux/Session/Teardown.hpp>
#include <Prism/Protocols/Transport/Mux/Session/Writer.hpp>
#include <Prism/Protocols/Transport/Mux/SingMux/ServerStream.hpp>
#include <Prism/Protocols/Transport/Mux/Smux/Smux.hpp>
#include <Prism/Protocols/Transport/Mux/Smux/Wire.hpp>
#include <Prism/Protocols/Transport/Mux/StreamTransfer.hpp>
#include <Prism/Protocols/Transport/Mux/Types.hpp>
#include <Prism/Protocols/Transport/Mux/Wire/Sing.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/system/error_code.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <utility>
#include <vector>

namespace
{
    /** @brief 简化 Mux 读取测试中的 Asio 类型引用。 */
    namespace Net = boost::asio;

    /** @brief 简化 Mux 公共类型引用。 */
    namespace Mux = Prism::Mux;

    /** @brief 简化 SMUX 公共类型引用。 */
    namespace Smux = Prism::Mux::Smux;

    /** @brief 简化 SMUX wire 类型引用。 */
    namespace SmuxWire = Prism::Mux::Smux::Detail;

    /** @brief 在输入末尾随读取结果报告一次终态的测试传输。 */
    class ReadFeed final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 按值保存输入和末尾状态。
         * @param Executor 用于投递完成结果的执行器。
         * @param Input 待交付的输入字节。
         * @param Terminal 首次到达输入末尾时附带的状态。
         */
        ReadFeed(Net::any_io_executor Executor, std::vector<std::uint8_t> Input,
            Prism::Fault::Failure Terminal)
            : Prism::IoTransport(std::move(Executor)), Input_(std::move(Input)), Terminal_(Terminal),
              TerminalOffset_(Input_.size())
        {
        }

        /**
         * @brief 查询测试传输是否尚未关闭。
         * @return 尚未调用关闭时为 true，否则返回 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return !Closed_;
        }

        /**
         * @brief 借用测试传输捕获的全部写入。
         * @return 写入批次视图；对象销毁或后续写入修改容器后可能失效。
         */
        [[nodiscard]] auto Writes() const
            -> const std::vector<std::vector<std::byte>>&
        {
            return Writes_;
        }

        /**
         * @brief 查询已启动的读取次数。
         * @return StartRead 被调用的累计次数。
         */
        [[nodiscard]] auto ReadCalls() const noexcept
            -> std::size_t
        {
            return ReadCalls_;
        }

    protected:
        /**
         * @brief 交付下一次脚本字节，并在输入末尾附带一次终态。
         * @param[out] Buffer 借用的输出缓冲，须保持有效至 Handler 返回。
         * @param Handler 接收字节数和读取结果的完成回调。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            ++ReadCalls_;
            const auto Remaining = Input_.size() - ReadOffset_;
            const auto Count = (std::min)(Buffer.size(), Remaining);
            if (Count != 0U)
            {
                std::memcpy(Buffer.data(), Input_.data() + ReadOffset_, Count);
                ReadOffset_ += Count;
            }
            auto Failure = Prism::Fault::Failure{};
            if (ReadOffset_ == TerminalOffset_)
            {
                if (!TerminalReported_)
                {
                    Failure = Terminal_;
                    TerminalReported_ = true;
                }
            }
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {Count, Failure});
        }

        /**
         * @brief 复制一次写入并异步报告完整成功。
         * @param Buffer 在本函数返回前读取的输入缓冲。
         * @param Handler 接收写入字节数和成功结果的完成回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Writes_.emplace_back(Buffer.begin(), Buffer.end());
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {Buffer.size(), {}});
        }

        /**
         * @brief 异步报告写方向半关闭成功。
         * @param Handler 接收零字节和成功结果的完成回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0U, {}});
        }

        /**
         * @brief 标记测试传输已经关闭。
         * @return 固定表示关闭请求接受的空值。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            Closed_ = true;
            return {};
        }

        /**
         * @brief 接受取消请求而不改变脚本数据。
         * @return 固定表示取消请求接受的空值。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        /** @brief 按顺序供读取交付的脚本字节。 */
        std::vector<std::uint8_t> Input_;

        /** @brief 按批次保存的已接受写入。 */
        std::vector<std::vector<std::byte>> Writes_;

        /** @brief 输入末尾首次到达时交付的终态。 */
        Prism::Fault::Failure Terminal_;

        /** @brief 触发终态交付的输入位置。 */
        std::size_t TerminalOffset_{0U};

        /** @brief Input_ 中下一个待读取字节位置。 */
        std::size_t ReadOffset_{0U};

        /** @brief StartRead 被调用的累计次数。 */
        std::size_t ReadCalls_{0U};

        /** @brief 是否已经交付过输入末尾终态。 */
        bool TerminalReported_{false};

        /** @brief 是否已经收到关闭请求。 */
        bool Closed_{false};
    };
} // namespace
