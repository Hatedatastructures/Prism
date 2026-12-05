/**
 * @file ReqSource.hpp
 * @brief 首请求 framing 使用的有界预读与上游字节源 owner。
 */

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

#include <boost/asio/awaitable.hpp>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Http1/Forward/Request/Detail/Framing.hpp>
#include <Prism/Transport/IoCarrier.hpp>

namespace Prism::Http11::Detail
{
    /**
     * @brief 拥有预读与单次上游读取缓冲，按请求 framing 顺序交付字节。
     * @details 本对象持有预读和内部缓冲。
     * @note 调用者须保持本对象存活，直到发起的读取协程结束。
     */
    class ReqSource final
    {
    public:
        /**
         * @brief 接收内层传输、已预读字节及其同次终态。
         * @param Inner 按值接收的内层传输共享句柄。
         * @param Preread 按值接收的预读字节。
         * @param PrereadFailure 预读同时观察到的读取终态。
         */
        ReqSource(
            SharedIoCarrier Inner,
            std::vector<std::byte> Preread,
            Fault::Failure PrereadFailure)
            : Inner_(std::move(Inner)), Preread_(std::move(Preread)),
              SourceFailure_(std::move(PrereadFailure))
        {
        }

        /**
         * @brief 借用内层传输句柄。
         * @return 本对象持有的句柄引用；对象销毁时失效。
         */
        [[nodiscard]] auto Inner() const noexcept
            -> const SharedIoCarrier &
        {
            return Inner_;
        }

        /** @brief 清除关闭后不再可读的预读与上游缓冲。 */
        auto Clear() noexcept
            -> void
        {
            Preread_.clear();
            PrereadOffset_ = 0;
            SourceOffset_ = 0;
            SourceSize_ = 0;
            SourceFailure_ = {};
        }

        /**
         * @brief 将未消费的预读和上游缓冲按顺序拷入目标缓冲。
         * @param[out] Buffer 调用期间借用的输出缓冲。
         * @return 实际拷入的字节数。
         */
        auto CopyBuffered(std::span<std::byte> Buffer)
            -> std::size_t;

        /**
         * @brief 取出已消费缓冲对应的读取终态。
         * @return 缓冲耗尽时返回并清除保存的终态；尚有字节时返回成功值。
         */
        [[nodiscard]] auto TakeTerminalFailure() noexcept
            -> Fault::Failure;

        /**
         * @brief 获取一个 framing 字节，并保留关联的终态读取失败。
         * @param[out] Byte 接收字节，须保持有效至协程结束。
         * @param[out] Failure 接收读取失败，须保持有效至协程结束。
         * @return 等待读取结束；得到字节时返回 true，否则返回 false。
         */
        [[nodiscard]] auto ReadRawByte(std::byte &Byte, Fault::Failure &Failure)
            -> boost::asio::awaitable<bool>;

        /**
         * @brief 按 Content-Length 读取字节并更新剩余长度。
         * @param[out] Buffer 接收字节的缓冲，须保持有效至协程完成。
         * @param[in,out] Remaining 剩余正文字节数，须保持有效至协程结束。
         * @param[out] Failure 接收读取或正文结束错误，须保持有效至协程结束。
         * @return 等待读取结束；返回写入缓冲的字节数，可能少于缓冲大小。
         * @note 未发生错误时不清除 Failure 原值。
         */
        [[nodiscard]] auto ReadContentLength(
            std::span<std::byte> Buffer,
            std::uint64_t &Remaining,
            Fault::Failure &Failure)
            -> boost::asio::awaitable<std::size_t>;

        /**
         * @brief 按当前 chunk 剩余长度读取负载。
         * @param[out] Buffer 接收字节的缓冲，须保持有效至协程完成。
         * @param[in,out] Remaining 当前 chunk 剩余的载荷字节数，须保持有效至协程结束。
         * @param[out] Failure 接收读取或正文结束错误，须保持有效至协程结束。
         * @return 等待读取结束；返回写入缓冲的字节数，可能少于缓冲大小。
         * @details 缓冲字节耗尽后交付其终态。
         * @note 未发生错误时不清除 Failure 原值。
         */
        [[nodiscard]] auto ReadChunkData(
            std::span<std::byte> Buffer,
            std::uint64_t &Remaining,
            Fault::Failure &Failure)
            -> boost::asio::awaitable<std::size_t>;

    private:
        /**
         * @brief 将协议错误转换为项目故障。
         * @param Value 要转换的协议错误码。
         * @return 保留对应原生错误的故障。
         */
        [[nodiscard]] static auto ProtocolFailure(Error Value)
            -> Fault::Failure;

        /**
         * @brief 从内层传输补充一次上游缓冲。
         * @param[out] Failure 接收读取失败，须保持有效至协程结束。
         * @return 等待读取结束；有字节时返回 true，否则返回 false 并写入失败。
         * @note 同次字节和终态会分别保存在缓冲和终态槽中。
         */
        [[nodiscard]] auto FillSource(Fault::Failure &Failure)
            -> boost::asio::awaitable<bool>;

        /** @brief 共享持有的内层传输。 */
        SharedIoCarrier Inner_;
        /** @brief 请求头读取时已经取得的后续字节。 */
        std::vector<std::byte> Preread_;
        /** @brief 最近一次上游读取使用的缓冲。 */
        std::array<std::byte, 4096> SourceBuffer_{};
        /** @brief 预读字节中下一次消费的位置。 */
        std::size_t PrereadOffset_{0};
        /** @brief 上游缓冲中下一次消费的位置。 */
        std::size_t SourceOffset_{0};
        /** @brief 上游缓冲中当前有效的字节数。 */
        std::size_t SourceSize_{0};
        /** @brief 与预读或最近一次上游读取关联的终态。 */
        Fault::Failure SourceFailure_;
    };
} // namespace Prism::Http11::Detail
