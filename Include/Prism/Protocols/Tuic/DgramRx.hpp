/**
 * @file DgramRx.hpp
 * @brief 读取并解析 TUIC 数据报中的 packet 或 heartbeat。
 * @details 支持数据报边界和流帧边界。
 */
#pragma once

#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Common/Address.hpp>
#include <Prism/Protocols/Tuic/Codec.hpp>
#include <Prism/Protocols/Tuic/Types.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/awaitable.hpp>

#include <cstdint>
#include <expected>
#include <optional>
#include <span>

namespace Prism::Tuic::Detail
{
    namespace Net = boost::asio;

    /**
     * @brief 将协议错误转换为正式失败值。
     * @param Value TUIC 协议错误。
     * @return 保留原始协议类别和数值的失败值。
     */
    [[nodiscard]] inline auto DatagramProtocolFailure(const Error Value) noexcept
        -> Prism::Fault::Failure
    {
        return Prism::Fault::FromNative(Prism::make_error_code(Value));
    }

    /**
     * @class DgramRx
     * @brief 将底层数据报或流帧解析为 TUIC packet；数据报也接受 heartbeat。
     * @details 持有载体句柄并借用数据报缓冲。
     */
    class DgramRx final
    {
    public:
        /** @brief 一个解析后的消息或协议、传输错误。 */
        using Packet = std::expected<Message, Prism::Fault::Failure>;

        /** @brief 单次接收的消息结果及同次读取终态。 */
        struct ReceiveResult final
        {
            /** @brief 解析结果或失败原因。 */
            Packet Value;
            /** @brief 同次读取的终态，由关联对象按载体语义处理。 */
            std::optional<Prism::Fault::Failure> TerminalAfter{};
        };

        /**
         * @brief 绑定底层传输与由上层 owner 持久复用的数据报接收缓冲。
         * @param Upstream 按值持有的底层传输共享句柄。
         * @param DatagramBuffer 借用的接收缓冲；须在对象使用期间保持有效并容纳预期的数据报。
         */
        explicit DgramRx(SharedIoCarrier Upstream,
            std::span<std::uint8_t> DatagramBuffer);

        /**
         * @brief 读取 packet 帧，数据报载体也接受 heartbeat。
         * @return 等待单次接收结束，返回解析结果和可能随附的读取终态。
         * @note 调用者须在串行 executor/strand 上驱动接收，并持有本对象至操作完成。
         */
        [[nodiscard]] auto Receive()
            -> Net::awaitable<ReceiveResult>;

    private:
        /**
         * @brief 接收并解析一个底层数据报。
         * @return 等待接收结束，返回消息或错误及可能随附的终态。
         */
        [[nodiscard]] auto ReceiveDatagram()
            -> Net::awaitable<ReceiveResult>;

        /**
         * @brief 从流中接收并解析一个 packet 帧。
         * @return 等待帧读取结束，返回消息或错误及可能随附的终态。
         */
        [[nodiscard]] auto ReceiveStreamFrame()
            -> Net::awaitable<ReceiveResult>;

        /**
         * @brief 读取流帧中的目标地址和端口。
         * @param[in,out] Parsed 接收地址字段的消息，须保持至操作完成。
         * @param[in,out] Terminal 接收读取时观察到的终态，须保持至操作完成。
         * @return 等待地址读取；成功返回成功值，失败返回协议或传输错误。
         */
        [[nodiscard]] auto ReadAddress(
            Message& Parsed,
            std::optional<Prism::Fault::Failure>& Terminal)
            -> Net::awaitable<Prism::Fault::Failure>;

        /**
         * @brief 从流中读取完整字段并保留随附终态。
         * @param Dst 借用的目标缓冲，须保持有效至操作完成。
         * @return 等待读取结束，返回实际字节数和传输结果。
         * @note 字段完整时，同次读取终态会暂存供后续读取观察。
         */
        [[nodiscard]] auto ReadExact(std::span<std::uint8_t> Dst)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 读取已确定类型的地址体。
         * @param[in,out] AddressValue 接收地址内容，须保持至操作完成。
         * @param[in,out] ReadFailure 接收观察到的读取失败，须保持至操作完成。
         * @return 等待读取结束，返回地址解析错误码。
         */
        [[nodiscard]] auto ReadAddressBody(
            Address& AddressValue,
            std::optional<Prism::Fault::Failure>& ReadFailure)
            -> Net::awaitable<Error>;

        /**
         * @brief 从读取结果提取失败原因。
         * @param ReadResult 实际字节数和传输结果。
         * @return 原传输失败；无传输失败时返回 UnexpectedEof。
         */
        [[nodiscard]] static auto ReadFailure(
            const Prism::IoResult& ReadResult) noexcept
            -> Prism::Fault::Failure;

        /** @brief 接收使用的底层传输共享句柄。 */
        SharedIoCarrier Upstream_;
        /** @brief 由外部保活的数据报接收缓冲。 */
        std::span<std::uint8_t> DatagramBuffer_;
        /** @brief 流帧读取时保存的粘滞终态。 */
        std::optional<Prism::Fault::Failure> PendingTerminal_{};
    };
} // namespace Prism::Tuic::Detail
