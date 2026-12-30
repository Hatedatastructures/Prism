/**
 * @file Types.hpp
 * @brief 多路复用协议族共享的根 wire 选择。
 */
#pragma once

#include <Prism/Infra/Lifecycle/TaskRegistry.hpp>
#include <Prism/Telemetry/Diagnostic/Logger.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <utility>
#include <vector>

namespace Prism::Mux
{
    /** @brief 根 binding 的 wire 选择；Auto 仅用于配置与监听前装配。 */
    enum class Mode : std::uint8_t
    {
        /** @brief 由首个根握手选择协议。 */
        Auto,
        /** @brief 使用 smux 协议。 */
        Smux,
        /** @brief 使用 yamux 协议。 */
        Yamux,
        /** @brief 使用 h2mux 协议。 */
        H2Mux,
    };
} // namespace Prism::Mux

namespace Prism::Mux
{
    /** @brief 多路复用连接角色；决定流 ID 奇偶。 */
    enum class Role
    {
        /** @brief 服务端接收对端握手并分配偶数流 ID。 */
        Server,
        /** @brief 客户端主动发起握手并分配奇数流 ID。 */
        Client,
    };

    /**
     * @struct SessionOptions
     * @brief 多路复用会话选项。
     * @details 构造后只读，经 Session::Create 传入。
     */
    struct SessionOptions
    {
        /** @brief 协议任务注册表；为空时建立独立注册表。 */
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Registry{};
        /** @brief 子任务继承的父任务身份。 */
        Prism::Lifecycle::TaskIdentity Identity{};
        /** @brief 决定流 ID 奇偶的连接角色。 */
        Prism::Mux::Role Role{Prism::Mux::Role::Client};
        /** @brief 最大并发流数；流状态按实际开流分配。 */
        std::size_t MaxStreams{1024};
        /** @brief 底层载体超时；仅正值在构造时设置，非正值保留载体现有配置。 */
        std::chrono::milliseconds timeout{0};
        /** @brief 每流接收队列的字节预算；零表示不限，超限关闭会话。 */
        std::size_t MaxStreamRxBytes{4 * 1024 * 1024};
        /** @brief 会话接收队列的总字节预算；零表示不限，超限关闭会话。 */
        std::size_t MaxSessionRxBytes{16 * 1024 * 1024};
        /** @brief 待发送帧的总字节预算；零表示不限，超限拒绝本次写入。 */
        std::size_t MaxPendingWriteBytes{32 * 1024 * 1024};
        /** @brief 会话固定使用的诊断上下文。 */
        Prism::Diagnose::LogContext Trace{Prism::Diagnose::CaptureCurrentContext()};
    };

    namespace Detail
    {
        /** @brief 唯一 writer 入队选项。 */
        struct WriteOptions final
        {
            /** @brief 为 true 时为控制/终止帧保留有界附加预算。 */
            bool AllowControlSlack{false};
            /** @brief 为 true 时表示调用方将等待完成通道。 */
            bool HasWaiter{false};
        };

        /** @brief 有界复用会话热路径的发送与接收帧缓冲，避免逐帧堆分配。 */
        struct FrameBufferPool final
        {
            /** @brief 单方向最多缓存的帧缓冲个数。 */
            static constexpr std::size_t MaxEntries{4U};
            /** @brief 纳入复用的最小缓冲容量，避免小控制帧挤占数据帧池。 */
            static constexpr std::size_t MinRetainedBytes{4U * 1024U};
            /** @brief 发送帧缓冲保留容量上限（含帧头余量）。 */
            static constexpr std::size_t MaxTxBytes{64U * 1024U + 64U};
            /** @brief 接收载荷缓冲保留容量上限。 */
            static constexpr std::size_t MaxRxBytes{64U * 1024U};

            /** @brief 取出可复用发送缓冲；池空时返回空向量。 */
            [[nodiscard]] auto AcquireTx() noexcept
                -> std::vector<std::uint8_t>
            {
                if (Tx.empty())
                {
                    return {};
                }
                auto Buffer = std::move(Tx.back());
                Tx.pop_back();
                Buffer.clear();
                return Buffer;
            }

            /** @brief 按容量上下限回收发送缓冲。 */
            auto RecycleTx(std::vector<std::uint8_t>&& Buffer) noexcept
                -> void
            {
                if (Tx.size() < MaxEntries && Buffer.capacity() >= MinRetainedBytes &&
                    Buffer.capacity() <= MaxTxBytes)
                {
                    Buffer.clear();
                    Tx.push_back(std::move(Buffer));
                }
            }

            /** @brief 取出可复用接收缓冲；池空时返回空向量。 */
            [[nodiscard]] auto AcquireRx() noexcept
                -> std::vector<std::uint8_t>
            {
                if (Rx.empty())
                {
                    return {};
                }
                auto Buffer = std::move(Rx.back());
                Rx.pop_back();
                Buffer.clear();
                return Buffer;
            }

            /** @brief 按容量上下限回收接收缓冲。 */
            auto RecycleRx(std::vector<std::uint8_t>&& Buffer) noexcept
                -> void
            {
                if (Rx.size() < MaxEntries && Buffer.capacity() >= MinRetainedBytes &&
                    Buffer.capacity() <= MaxRxBytes)
                {
                    Buffer.clear();
                    Rx.push_back(std::move(Buffer));
                }
            }

            /** @brief 释放全部缓存帧缓冲。 */
            auto Clear() noexcept
                -> void
            {
                Tx.clear();
                Rx.clear();
            }

            /** @brief 可复用的发送帧缓冲列表。 */
            std::vector<std::vector<std::uint8_t>> Tx;
            /** @brief 可复用的接收载荷缓冲列表。 */
            std::vector<std::vector<std::uint8_t>> Rx;
        };
    } // namespace Detail
} // namespace Prism::Mux
