/**
 * @file DgramPacketReceiver.hpp
 * @brief 读取并解析 TUIC 数据报中的 packet 或 heartbeat。
 * @details 同一接收 owner 支持底层 datagram 边界与 stream 帧边界；分片重组仍由 Dgram 持有。
 */
#pragma once

#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Common/Address.hpp>
#include <Prism/Protocols/Tuic/Codec.hpp>
#include <Prism/Protocols/Tuic/Types.hpp>
#include <Prism/Transport/Transmission.hpp>

#include <boost/asio/awaitable.hpp>

#include <cstdint>
#include <expected>
#include <optional>
#include <span>

namespace Prism::Tuic::Detail
{
    namespace Net = boost::asio;

    /** @brief 将协议错误编码为带原始协议 category/value 的正式失败值。 */
    [[nodiscard]] inline auto DatagramProtocolFailure(const Error Value) noexcept
        -> Prism::Fault::Failure
    {
        return Prism::Fault::FromNative(Prism::make_error_code(Value));
    }

    /**
     * @class DgramPacketReceiver
     * @brief 将一个底层 datagram 或 stream frame 解析为 TUIC packet；数据报也接受 heartbeat。
     * @details 只持有接收所需的底层传输引用；分片状态、输出和最终关闭由 Dgram owner 管理。
     */
    class DgramPacketReceiver final
    {
    public:
        using Packet = std::expected<Message, Prism::Fault::Failure>;

        struct ReceiveResult final
        {
            Packet Value;
            std::optional<Prism::Fault::Failure> TerminalAfter{}; ///< 同读终态；由关联 owner 按载体语义锁存。
        };

        /**
         * @brief 绑定底层传输与由上层 owner 持久复用的数据报接收缓冲。
         * @param Upstream 借用本对象存续期间保活的底层传输。
         * @param DatagramBuffer 至少容纳一个完整 wire datagram 的持久缓冲。
         */
        explicit DgramPacketReceiver(SharedTransmission Upstream,
            std::span<std::uint8_t> DatagramBuffer);

        /** @brief 按底层传输边界读取并解析一个 packet。
         * @note 调用者须在串行 executor/strand 上驱动接收，并持有本对象至操作完成。
         */
        [[nodiscard]] auto Receive() -> Net::awaitable<ReceiveResult>;

    private:
        [[nodiscard]] auto ReceiveDatagram() -> Net::awaitable<ReceiveResult>;

        [[nodiscard]] auto ReceiveStreamFrame() -> Net::awaitable<ReceiveResult>;

        [[nodiscard]] auto ReadAddress(
            Message &Parsed,
            std::optional<Prism::Fault::Failure> &Terminal)
            -> Net::awaitable<Prism::Fault::Failure>;

        [[nodiscard]] auto ReadExact(std::span<std::uint8_t> Dst)
            -> Net::awaitable<Prism::IoResult>;

        [[nodiscard]] auto ReadAddressBody(
            Address &AddressValue,
            std::optional<Prism::Fault::Failure> &ReadFailure) -> Net::awaitable<Error>;

        [[nodiscard]] static auto ReadFailure(
            const Prism::IoResult &ReadResult) noexcept -> Prism::Fault::Failure;

        SharedTransmission Upstream_;
        std::span<std::uint8_t> DatagramBuffer_;
        std::optional<Prism::Fault::Failure> PendingTerminal_{}; ///< 当前 stream frame 的 sticky 读取终态。
    };
} // namespace Prism::Tuic::Detail
