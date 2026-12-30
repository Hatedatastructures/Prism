/**
 * @file Frames.hpp
 * @brief VLESS 普通 UDP 的长度帧流读写 owner。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Proxy/Vless/Packet/LengthFrame.hpp>
#include <Prism/Protocols/Proxy/Vless/Session.hpp>
#include <Prism/Protocols/Proxy/Vless/Types.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/steady_timer.hpp>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <vector>

namespace Prism::Vless
{
    namespace Net = boost::asio;

    /** @brief 只读写普通 VLESS UDP `[uint16BE length][payload]` 的流帧 owner。 */
    class UdpFrames final
    {
    public:
        /** @brief 下一帧读取前每个会话最多保留的普通 UDP 帧缓存容量（2 KiB）。 */
        static inline constexpr std::size_t MaxRetainedFrameCapacity = 2048U;

        /**
         * @brief 创建普通 UDP 帧读写器。
         * @param Stream 非空连接的共享句柄。
         * @param Timeout 读取期限；非正值表示不设置期限。
         * @param Executor 读取计时器使用的执行器。
         */
        UdpFrames(std::shared_ptr<Conn<>> Stream, std::chrono::milliseconds Timeout,
            Net::any_io_executor Executor);

        /**
         * @brief 读取且校验完整帧至调用方复用缓冲；空载荷合法。
         * @param Frame 调用方拥有的输出缓冲；读取替换内容并保留可复用容量。
         * @return 等待完整帧读取；失败时返回原因和进度，输出为空。
         * @note 本对象和 Frame 须保持到 awaitable 完成；下一次读取会覆盖其内容。
         * @note 读取须串行；超时会请求取消底层载体，取消失败时请求关闭。
         * @details 超过缓存容量阈值时先释放存储。
         */
        [[nodiscard]] auto Read(std::vector<std::uint8_t>& Frame)
            -> Net::awaitable<UdpResult>;

        /**
         * @brief 按序写出调用方提供的帧字节。
         * @param Frame 借用的帧字节，须保持有效且不变至操作完成。
         * @return 等待写入结束；成功无值，失败返回传输错误。
         * @note 调用方须串行提交写入并保持本对象存活至操作完成。
         */
        [[nodiscard]] auto Write(std::span<const std::uint8_t> Frame)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

    private:
        /**
         * @brief 读取完整字段并保留随附终态。
         * @param Buffer 借用的目标缓冲，须保持有效至操作完成。
         * @return 等待字段读取；成功无值，失败返回原因及已读字节数。
         */
        [[nodiscard]] auto ReadExact(std::span<std::byte> Buffer)
            -> Net::awaitable<UdpResult>;

        /**
         * @brief 通过 IoTransport 读取完整字段。
         * @param Buffer 借用的目标缓冲，须保持有效至操作完成。
         * @return 等待读取结束，返回实际字节数和传输结果。
         */
        [[nodiscard]] auto ReadCarrierExact(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 将精确读取结果转换为帧操作结果。
         * @param Result 实际读取字节数和传输结果。
         * @param Expected 期望读取的字节数。
         * @return 字节数符合预期时成功；不足时返回失败及进度，超出时返回参数错误。
         */
        [[nodiscard]] static auto Project(const Prism::IoResult Result, const std::size_t Expected)
            -> UdpResult;

        /** @brief 帧读写使用的连接共享句柄。 */
        std::shared_ptr<Conn<>> Stream_;
        /** @brief 单次字段读取期限。 */
        std::chrono::milliseconds Timeout_;
        /** @brief 字段读取期限计时器。 */
        Net::steady_timer Timer_;
        /** @brief 计时器和读取协程共享的超时标志。 */
        std::shared_ptr<std::atomic<bool>> TimeoutExpired_;
        /** @brief 完整字段交付后留给下一次读取的终态。 */
        std::optional<Prism::Fault::Failure> PendingTerminal_;
    };
} // namespace Prism::Vless
