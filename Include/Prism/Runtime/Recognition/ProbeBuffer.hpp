/**
 * @file ProbeBuffer.hpp
 * @brief 单连接增量预读缓冲。
 */

#pragma once

#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Fault/Handling.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Stream/PreviewIo.hpp>
#include <Prism/Runtime/Recognition/Types.hpp>

#include <boost/asio/awaitable.hpp>

#include <array>
#include <cstddef>
#include <expected>
#include <memory>
#include <span>
#include <vector>

namespace Prism::Recognition
{

    namespace Net = boost::asio;

    /**
     * @class ProbeBuf
     * @brief 保存预读字节、快照和读取终态。
     * @details 只在连接 executor 上访问，不提供并发接口。
     */
    class ProbeBuf
    {
    public:
        /** @brief 单连接预读预算上限，单位为字节。 */
        static constexpr std::size_t MaxSupportedBytes = 64 * 1024;
        /** @brief 栈内联探测缓冲容量，覆盖绝大多数首包且免去堆分配与清零。 */
        static constexpr std::size_t InlineCapacity = 2048U;

        /**
         * @brief 构造预读缓冲。
         * @param MaxBytes 本连接的字节预算，大于上限时截取至上限。
         * @param Bytes 回放层使用的共享字节块池；为空时仍可预读，但需要创建回放层时会失败。
         */
        explicit ProbeBuf(std::size_t MaxBytes, std::shared_ptr<Prism::Memory::BytePool> Bytes);

        /**
         * @brief 查询已捕获的字节数。
         * @return 缓冲中的字节数。
         */
        [[nodiscard]] auto Size() const noexcept
            -> std::size_t
        {
            if (UsingHeap_)
            {
                return Storage_->size();
            }
            return InlineSize_;
        }

        /**
         * @brief 借用已捕获的字节。
         * @return 只读视图；修改缓冲或销毁对象后须重新取得。
         */
        [[nodiscard]] auto Data() const noexcept
            -> std::span<const std::byte>
        {
            if (UsingHeap_)
            {
                return std::span<const std::byte>(*Storage_);
            }
            return std::span<const std::byte>(Inline_.data(), InlineSize_);
        }

        /**
         * @brief 检查缓冲是否为空。
         * @return 没有捕获字节时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Empty() const noexcept
            -> bool
        {
            return Size() == 0U;
        }

        /**
         * @brief 读取已捕获的读取终态。
         * @return 终态副本；尚无终态时为成功值。
         */
        [[nodiscard]] auto Terminal() const noexcept
            -> Prism::Fault::Failure
        {
            return Terminal_;
        }

        /**
         * @brief 读取回放层使用的字节块池。
         * @return 共享指针的只读引用，有效期不超过此对象。
         */
        [[nodiscard]] auto Bytes() const noexcept
            -> const std::shared_ptr<Prism::Memory::BytePool>&
        {
            return Bytes_;
        }

        /**
         * @brief 将调用方已消费的前缀追加到缓冲。
         * @param Data 调用期间借用的前缀。
         * @return 未超出预算且追加成功时返回 true，超出预算时返回 false。
         * @details 追加不会修改已有快照。
         * @note 存储分配异常会向调用方传播。
         */
        [[nodiscard]] auto Seed(std::span<const std::byte> Data)
            -> bool;

        /**
         * @brief 增量读取至指定的最小字节数。
         * @param Transport 借用的底层传输，须保持有效直至等待结束。
         * @param Minimum 期望的最小捕获字节数。
         * @return 等待读取结束，返回新增字节数、状态和原生错误；超预算或终态可在未读取时返回。
         * @details 同次读取的字节和终态都会保留。
         * @note 调用方须保活本对象至等待结束；已有足够字节时不读取，即使已保存终态。
         */
        [[nodiscard]] auto Ensure(Prism::IoTransport& Transport, std::size_t Minimum)
            -> Net::awaitable<ProbeFillResult>;

        /**
         * @brief 最多从底层读取一次可用探测窗口。
         * @param Transport 借用的底层传输，须保持有效直至等待结束。
         * @param Maximum 本次最多读取的字节数。
         * @return 等待读取结束，返回新增字节数、状态和原生错误。
         * @details 零长度或已有终态时不发起读取。
         * @note 调用方须保活本对象至等待结束。
         */
        [[nodiscard]] auto ReadSome(Prism::IoTransport& Transport, std::size_t Maximum)
            -> Net::awaitable<ProbeFillResult>;

        /**
         * @brief 单次读取一个窗口并按值保留原始终止失败。
         * @param Transport 借用的底层传输，须保持有效直至等待结束。
         * @param Maximum 本次读取的最大字节数；零值不会读取或交付已有终态。
         * @return 等待读取结束，返回新增字节数、状态及失败值。
         * @details 已有终态会保留用于回放。
         * @note 调用方须保活本对象至等待结束。
         *       零字节且底层无失败时，返回的 Failure 为成功值，EOF 保存在 Terminal 中。
         */
        [[nodiscard]] auto ReadSomeWithTerminal(Prism::IoTransport& Transport, std::size_t Maximum)
            -> Net::awaitable<ProbeReadResult>;

        /**
         * @brief 获取稳定快照。
         * @return 共享持有当前字节存储的只读快照。
         */
        [[nodiscard]] auto Snapshot() const
            -> ProbeSnapshot;

        /**
         * @brief 回放缓冲字节，并在末段字节的同一次读取中交付原始终止失败。
         * @param Transport 非空原始传输；回放层按值共享持有。
         * @param Terminal 与缓冲前缀同时完成的领域失败及原生错误；缓冲已有终态时优先使用缓冲终态。
         * @return 无前缀和终态时返回原载体；否则返回回放载体。输入载体或所需字节池为空时返回 InvalidArgument，池不足时返回对应失败。
         * @note 创建回放层可抛出分配异常；调用方仍负责返回载体的最终关闭和排空。
         */
        [[nodiscard]] auto Replay(Prism::SharedIoTransport Transport,
            Prism::Fault::Failure Terminal = {}) const
            -> std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>;

    private:
        /** @brief 将内联缓冲提升到堆存储，供超大首包继续追加。 */
        auto PromoteToHeap(std::size_t ReserveHint)
            -> void;

        /** @brief 快照共享存储时复制字节数组，再执行写入。 */
        auto EnsureWritable()
            -> void;

        /** @brief 本连接可保存的最大字节数。 */
        std::size_t MaxBytes_{0};
        /** @brief 内联缓冲当前有效字节数。 */
        std::size_t InlineSize_{0};
        /** @brief 是否已提升至堆存储。 */
        bool UsingHeap_{false};
        /** @brief 超出内联容量后使用的共享堆存储。 */
        std::shared_ptr<std::vector<std::byte>> Storage_;
        /** @brief 回放层使用的共享字节池。 */
        std::shared_ptr<Prism::Memory::BytePool> Bytes_;
        /** @brief 最近保存的读取终态。 */
        Prism::Fault::Failure Terminal_{};
        /** @brief 2 KiB 内联探测缓冲，未初始化以消除每次构造清零开销。 */
        alignas(16) std::array<std::byte, InlineCapacity> Inline_;
    };

} // namespace Prism::Recognition
