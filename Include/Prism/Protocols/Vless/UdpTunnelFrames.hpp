/** @file UdpTunnelFrames.hpp @brief VLESS 普通 UDP 的长度帧流读写 owner。 */
#pragma once

#include <Prism/Protocols/Vless/Types.hpp>
#include <Prism/Protocols/Vless/UdpCodec.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Transport/Transmission.hpp>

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
    class UdpTunnelFrames final
    {
    public:
        /** @brief 下一帧读取前每个会话最多保留的普通 UDP 帧缓存容量（2 KiB）。 */
        static inline constexpr std::size_t MaxRetainedFrameCapacity = 2048U;

        /** @brief 在 owner executor 上串行驱动帧 I/O 和读取期限。 */
        UdpTunnelFrames(std::shared_ptr<Conn<>> Stream,
                        std::chrono::milliseconds Timeout,
                        Net::any_io_executor Executor);

        /**
         * @brief 读取且校验完整帧至调用方复用缓冲；空载荷合法。
         * @param Frame 调用方拥有的输出缓冲；读取替换内容并保留可复用容量。
         * @return 帧读取结果；失败时输出为空。
         * @note Frame 必须保持到 awaitable 完成；下一次读取会覆盖其内容。
         * @details 缓冲容量超过 MaxRetainedFrameCapacity 时，在等待下一帧头之前释放。
         */
        [[nodiscard]] auto Read(std::vector<std::uint8_t>& Frame)
            -> Net::awaitable<UdpResult>;

        /** @brief 完整写出单条长度帧；保留传输 Failure 的 native cause。 */
        [[nodiscard]] auto Write(std::span<const std::uint8_t> Frame)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

    private:
        /** @brief 读取完整字段；结束时先保留进度，终态留给后续字段。 */
        [[nodiscard]] auto ReadExact(std::span<std::byte> Buffer)
            -> Net::awaitable<UdpResult>;

        /** @brief 显式选择 Transmission byte-span 前门，保留完整 IoResult。 */
        [[nodiscard]] auto ReadCarrierExact(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>;

        [[nodiscard]] static auto Project(const Prism::IoResult Result,
                                          const std::size_t Expected) -> UdpResult;

        std::shared_ptr<Conn<>> Stream_;
        std::chrono::milliseconds Timeout_;
        Net::steady_timer Timer_;
        std::shared_ptr<std::atomic<bool>> TimeoutExpired_;
        std::optional<Prism::Fault::Failure> PendingTerminal_; ///< 当前完整字段交付后的 sticky 终态。
    };
} // namespace Prism::Vless
