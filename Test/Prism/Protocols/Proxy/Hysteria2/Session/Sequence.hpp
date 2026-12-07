/**
 * @file Sequence.hpp
 * @brief Hysteria2 数据报容量测试的序列提供者。
 */
#pragma once

#include <Prism/Infra/Error.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Packet/Fragments.hpp>
#include <Prism/Protocols/Transport/Quic/PacketLink.hpp>

#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

namespace
{
    /** @brief Boost.Asio 命名空间别名。 */
    namespace Net = boost::asio;
    /** @brief Hysteria2 协议命名空间别名。 */
    namespace Hysteria = Prism::Hysteria2;
    /** @brief 控制首包后等待与恢复的布尔通道类型。 */
    using Gate = Net::experimental::channel<void(boost::system::error_code, bool)>;

    /** @brief 配置测试数据报序列的数量、会话和门控。 */
    struct SequenceOptions final
    {
        /** @brief 成功交付的数据报数量上限。 */
        std::size_t Limit{65U};
        /** @brief 是否让全部数据报使用固定会话标识 1。 */
        bool SameSession{false};
        /** @brief 首个数据报后可选等待的共享门控。 */
        std::shared_ptr<Gate> AfterFirst;
    };

    /** @brief 按序生成测试数据报，并可在末包读取时同时报告终态。 */
    class SequenceProvider final : public Prism::Quic::DatagramProvider
    {
    public:
        /**
         * @brief 创建按序数据报测试提供者。
         * @param Executor 按值保存的数据报执行器。
         * @param Options 按值保存的序列、会话和门控选项。
         */
        explicit SequenceProvider(Net::any_io_executor Executor, SequenceOptions Options = {})
            : Executor_(std::move(Executor)), Options_(std::move(Options))
        {
        }

        /**
         * @brief 获取数据报操作执行器。
         * @return 构造时保存的执行器副本。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

        /**
         * @brief 生成下一段 Hysteria2 UDP fragment。
         * @param Buffer 接收 wire 的可写缓冲，须活到等待结束且容得下本包。
         * @param Error 写入终态或失败的输出错误码，须活到等待结束。
         * @return 等待后返回 wire 字节数；最后一个成功包同时写入 UnexpectedEof，
         *         后续耗尽、门控或容量失败时返回零并写入错误。
         */
        [[nodiscard]] auto Receive(std::span<std::byte> Buffer, std::error_code& Error)
            -> Net::awaitable<std::size_t> override
        {
            if (Next_ == 1U && Options_.AfterFirst)
            {
                boost::system::error_code WaitError;
                (void)co_await Options_.AfterFirst->async_receive(
                    Net::redirect_error(Net::use_awaitable, WaitError));
                Options_.AfterFirst.reset();
                if (WaitError)
                {
                    Error = static_cast<std::error_code>(WaitError);
                    co_return 0;
                }
            }
            if (Next_ >= Options_.Limit)
            {
                Error = Prism::make_error_code(Prism::Error::UnexpectedEof);
                co_return 0;
            }
            const std::array<std::uint8_t, 1> Payload{0x01U};
            std::uint32_t SessionId = 0U;
            if (Options_.SameSession)
            {
                SessionId = 1U;
            }
            else
            {
                SessionId = static_cast<std::uint32_t>(Next_);
            }
            ++Next_;
            const Hysteria::Detail::ReferenceUdpBuildInput Input{SessionId, 1U, 0U, 1U, "127.0.0.1:53",
                Payload};
            std::vector<std::uint8_t> Wire;
            if (!Hysteria::Detail::BuildReferenceUdpFragment(Input, Wire) || Wire.size() > Buffer.size())
            {
                Error = Prism::make_error_code(Prism::Error::BadLength);
                co_return 0;
            }
            std::transform(Wire.begin(), Wire.end(), Buffer.begin(),
                [](std::uint8_t Byte) { return static_cast<std::byte>(Byte); });
            if (Next_ == Options_.Limit)
                Error = Prism::make_error_code(Prism::Error::UnexpectedEof);
            else
                Error.clear();
            co_return Wire.size();
        }

        /**
         * @brief 固定报告数据报发送失败。
         * @param 1 本次调用期间借用但未读取的待发送字节。
         * @param Error 写入 IoError 的输出错误码。
         * @return 等待协程执行后返回零。
         */
        [[nodiscard]] auto Send(std::span<const std::byte>, std::error_code& Error)
            -> Net::awaitable<std::size_t> override
        {
            Error = Prism::make_error_code(Prism::Error::IoError);
            co_return 0;
        }

        /** @brief 将测试提供者标记为关闭。 */
        auto Close()
            -> void override
        {
            Closed_ = true;
        }

        /** @brief 忽略取消请求。 */
        auto Cancel()
            -> void override
        {
        }

        /**
         * @brief 查询测试提供者是否已关闭。
         * @return Close 已调用时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsClosed() const noexcept
            -> bool override
        {
            return Closed_;
        }

    private:
        /** @brief 数据报操作使用的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 控制包数、会话和首包门控的选项。 */
        SequenceOptions Options_;
        /** @brief 下一个待生成数据报的序号。 */
        std::size_t Next_{0};
        /** @brief Close 是否已经调用。 */
        bool Closed_{false};
    };

} // namespace
