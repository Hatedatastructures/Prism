/**
 * @file FragIo.hpp
 * @brief 限制 Mux 基准的内存流分片并统计部分 I/O。
 */
#pragma once

#include <Prism/Network/Transport/Io/Callback.hpp>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <span>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <utility>

namespace TransferPerfMux
{
    /** @brief 在内存流原有的 I/O 预约内限制每次读写的长度。 */
    class FragIo final : public Prism::MemStream
    {
    public:
        /**
         * @brief 接管已配对的内存端点并设置分片上限。
         * @param Endpoint 移入本对象的端点，两端共用原有 strand。
         * @param Fragment 每次传给内存流的最大字节数。
         */
        FragIo(Prism::MemStream Endpoint, std::size_t Fragment)
            : MemStream(std::move(Endpoint)), Fragment_(Fragment)
        {
        }

        /**
         * @brief 查询已交付的短读和短写总数。
         * @return 交付了正字节数且少于原始请求长度的次数。
         * @note 在各操作交付后读取最终总数。
         */
        [[nodiscard]] auto Partials() const noexcept
            -> std::size_t
        {
            return Partials_.load(std::memory_order_relaxed);
        }

    private:
        /** @brief 保留原处理器的执行器、分配器与取消槽。 */
        class CountPart final : public Prism::Transport::Detail::AssociatedCompletion<Completion>
        {
        public:
            /**
             * @brief 在一次完成交付前记录原始请求长度。
             * @param Counter 由此次 I/O 的端点预约保活的计数器。
             * @param Requested 调用者原始缓冲长度。
             * @param Handler 接管本次 I/O 的完成处理器。
             */
            CountPart(std::atomic_size_t& Counter, std::size_t Requested, Completion Handler)
                : AssociatedCompletion(std::move(Handler)), Counter_(Counter), Requested_(Requested)
            {
            }

            /**
             * @brief 在关联执行器上更新计数并原样交付结果。
             * @param Result 内存流交付的字节数与失败原因。
             */
            auto operator()(Prism::IoResult Result)
                -> void
            {
                if (Result.Bytes > 0 && Result.Bytes < Requested_)
                {
                    Counter_.fetch_add(1, std::memory_order_relaxed);
                }
                std::move(Handler_)(Result);
            }

        private:
            /** @brief 本端点的读写共用计数器。 */
            std::atomic_size_t& Counter_;
            /** @brief 限制分片前的请求长度。 */
            std::size_t Requested_;
        };

        /**
         * @brief 读取至多一个分片。
         * @param[out] Buffer 接收缓冲，须保持有效至完成处理返回。
         * @param Handler 接收内存流的读取结果。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            MemStream::StartRead(Buffer.first((std::min)(Fragment_, Buffer.size())),
                CountPart(Partials_, Buffer.size(), std::move(Handler)));
        }

        /**
         * @brief 写入至多一个分片。
         * @param Buffer 输入缓冲，须保持有效且不变至完成处理返回。
         * @param Handler 接收内存流的写入结果。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            MemStream::StartWrite(Buffer.first((std::min)(Fragment_, Buffer.size())),
                CountPart(Partials_, Buffer.size(), std::move(Handler)));
        }

        /** @brief 单次读写的字节上限。 */
        std::size_t Fragment_;
        /** @brief 各关联执行器累计的短读写次数。 */
        std::atomic_size_t Partials_{0};
    };
} // namespace TransferPerfMux
