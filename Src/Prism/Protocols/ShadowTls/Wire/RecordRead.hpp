/**
 * @file RecordRead.hpp
 * @brief ShadowTLS 记录读取状态的唯一 owner。
 * @details 仅在承载执行器上独占使用。
 */
#pragma once

#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Protocols/ShadowTls.hpp>
#include <Prism/Protocols/ShadowTls/Wire/RecordProtect.hpp>

#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace Prism::Shadowtls::Detail
{
    /** @brief 一次读操作持有载体引用，借用输出与 relay 数据面至协程结束。 */
    struct RecordReadRequest final
    {
        /** @brief 被读取承载的共享 owner。 */
        Prism::SharedIoTransport Carrier;
        /** @brief 借用的输出缓冲，须保持有效至协程结束。 */
        std::span<std::byte> Buffer;
        /** @brief 可选的直通流，非空时须保持有效至协程结束。 */
        Prism::Transport::ByteStream* Fast{nullptr};
    };

    /** @brief 保存 ShadowTLS 保护器、待读数据和读取终态。 */
    class RecordRx final
    {
    public:
        /**
         * @brief 查询是否已安装记录保护器。
         * @return 已安装时返回 true，否则返回 false。
         */
        [[nodiscard]] auto HasProtection() const noexcept
            -> bool;

        /** @brief 按既有握手语义清除保护器与待交付明文，保留载体终态。 */
        auto ResetProtection() noexcept
            -> void;

        /**
         * @brief 安装保护器并清除待交付明文。
         * @param Protector 要移入的记录保护器。
         */
        auto SetProtection(RecProtect&& Protector)
            -> void;

        /**
         * @brief 接收握手阶段的保护器、明文和终态。
         * @param Protector 要移入的记录保护器。
         * @param Payload 要移入的待交付明文。
         * @param Terminal 要移入的终态；已有终态时保留原值。
         */
        auto Adopt(RecProtect&& Protector, std::vector<std::uint8_t>&& Payload,
            std::optional<Failure>&& Terminal)
            -> void;

        /**
         * @brief 借用握手与数据面共用的终态。
         * @return 内部终态引用，对象销毁时失效。
         * @details 仅在所属执行器上访问。
         */
        [[nodiscard]] auto Terminal() noexcept
            -> std::optional<Failure>&;

        /**
         * @brief 读取部分明文或透传未保护的载体数据。
         * @param Request 按值持有载体并借用输出缓冲与可选直通流。
         * @return 等待读取结束，交付字节数和失败信息。
         * @details 调用方须串行发起读取。
         */
        [[nodiscard]] auto Read(RecordReadRequest Request)
            -> boost::asio::awaitable<Prism::IoResult>;

    private:
        /**
         * @brief 查询尚未消费的记录字节数。
         * @return 缓冲中从当前偏移起剩余的字节数。
         */
        [[nodiscard]] auto Available() const noexcept
            -> std::size_t;

        /**
         * @brief 借用尚未消费的记录字节起点。
         * @return 指向内部缓冲当前偏移的指针；缓冲被清空、调整或对象销毁后失效。
         */
        [[nodiscard]] auto Data() const noexcept
            -> const std::uint8_t*;

        /**
         * @brief 消费指定数量的记录字节；全部消费后清空缓冲。
         * @param Count 消费字节数，不得超过 Available()。
         */
        auto Consume(std::size_t Count) noexcept
            -> void;

        /**
         * @brief 将待交付明文复制到输出缓冲并推进偏移。
         * @param[out] Buffer 同步借用的输出缓冲。
         * @return 已复制的字节数和成功状态；缓冲不足时保留剩余明文。
         */
        [[nodiscard]] auto TakePending(std::span<std::byte> Buffer)
            -> Prism::IoResult;

        /**
         * @brief 解析缓冲中可放入输出的完整记录。
         * @param[out] Buffer 同步借用的明文输出缓冲，须容纳首条记录的明文。
         * @return 返回已解析字节数；后续记录失败时同时返回失败信息。
         * @note 调用前须安装保护器并准备好首条完整记录。
         */
        [[nodiscard]] auto DecodeBatch(std::span<std::byte> Buffer)
            -> Prism::IoResult;

        /**
         * @brief 优先交付缓存明文，再解析已缓存记录或终态。
         * @param[out] Buffer 同步借用的明文输出缓冲。
         * @return 有可交付结果时返回字节数及状态；需要继续读取时返回空。
         */
        [[nodiscard]] auto ReadBuffered(std::span<std::byte> Buffer)
            -> std::optional<Prism::IoResult>;

        /**
         * @brief 向记录缓冲补充底层字节并保存读取终态。
         * @param Carrier 借用 Read 协程持有的载体，等待期间父协程保持存活。
         * @param Fast 可选的借用直通流，非空时须保持有效至等待结束。
         * @return 等待底层读取；可直接交付失败或零进度时返回结果，否则返回空以继续处理缓冲。
         */
        [[nodiscard]] auto FillCarry(const Prism::SharedIoTransport& Carrier,
            Prism::Transport::ByteStream* Fast)
            -> boost::asio::awaitable<std::optional<Prism::IoResult>>;

        /** @brief 当前记录保护器；未安装时读取透传载体。 */
        std::optional<RecProtect> Protector_;
        /** @brief 尚待交付的解析明文。 */
        std::vector<std::uint8_t> PendingPayload_;
        /** @brief 尚未消费的底层记录字节缓冲。 */
        std::vector<std::uint8_t> Carry_;
        /** @brief 大于调用方窗口的记录所用的解析暂存。 */
        std::vector<std::uint8_t> ScratchPayload_;
        /** @brief 待交付明文的当前偏移。 */
        std::size_t PendingOffset_{0};
        /** @brief 已消费的记录字节偏移。 */
        std::size_t CarryOffset_{0};
        /** @brief Carry_ 中有效字节的结束偏移，避免每次 FillCarry 清零 65 KiB。 */
        std::size_t CarryEnd_{0};
        /** @brief 待交付的载体读取终态。 */
        std::optional<Failure> Terminal_;
    };
} // namespace Prism::Shadowtls::Detail
