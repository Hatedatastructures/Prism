/** @file AddrList.hpp @brief DNS 地址摘要的独占存储与只读范围接口。 */
#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>

#include <boost/asio/ip/address.hpp>

#include <array>
#include <cstddef>
#include <expected>
#include <iterator>
#include <span>

namespace Prism::Network::Dns
{
    /**
     * @brief 独占地址列表；八个地址内联，溢出按需预约真实池块。
     * @details 池块由 OwnedBytes 保活。
     * @note 只允许串行访问；移动和析构归还均不分配，不涉及网络关闭。
     */
    class AddrList final
    {
    public:
        /** @brief 构造不持有地址或池块的空列表。 */
        AddrList() noexcept = default;

        /**
         * @brief 禁止复制独占地址列表。
         * @param 1 被禁止复制的列表。
         */
        AddrList(const AddrList&) = delete;

        /**
         * @brief 禁止复制赋值独占地址列表。
         * @param 1 被禁止复制的列表。
         * @return 此操作已禁用。
         */
        auto operator=(const AddrList&)
            -> AddrList& = delete;

        /**
         * @brief 移交地址和溢出池块。
         * @param Other 被移走地址的列表；移动后地址数量为零。
         */
        AddrList(AddrList&& Other) noexcept;

        /**
         * @brief 移交地址和溢出池块；自赋值不改变列表。
         * @param Other 被移走地址的列表；非自赋值后其地址数量为零。
         * @return 本列表的引用。
         */
        auto operator=(AddrList&& Other) noexcept
            -> AddrList&;

        /**
         * @brief 读取地址数量。
         * @return 当前地址数。
         */
        [[nodiscard]] auto Size() const noexcept
            -> std::size_t;

        /**
         * @brief 检查地址列表是否为空。
         * @return 没有地址时为 true，否则为 false。
         */
        [[nodiscard]] auto Empty() const noexcept
            -> bool;

        /**
         * @brief 按位置读取地址。
         * @param Index 从零开始的位置，须小于 Size()。
         * @return 该位置的地址副本。
         */
        [[nodiscard]] auto operator[](std::size_t Index) const noexcept
            -> boost::asio::ip::address;

        /**
         * @brief 先预约溢出容量再写入地址。
         * @param Address 待追加的地址；不支持带 scope ID 的 IPv6 地址。
         * @param Pool 按需提供溢出池块的字节池。
         * @return 成功表示地址已追加；容量不足或地址不受支持时返回错误，列表内容不变。
         */
        [[nodiscard]] auto TryAppend(const boost::asio::ip::address& Address, Memory::BytePool& Pool) noexcept
            -> std::expected<void, Fault::Failure>;

        /** @brief 标准只读输入迭代器；标准要求的 traits 名称保留原拼写。 */
        class Iterator final
        {
        public:
            /** @brief 迭代器按值交付的地址类型。 */
            using value_type = boost::asio::ip::address;
            /** @brief 迭代器距离类型。 */
            using difference_type = std::ptrdiff_t;
            /** @brief 标准输入迭代器类别。 */
            using iterator_category = std::input_iterator_tag;
            /** @brief 标准输入迭代器概念。 */
            using iterator_concept = std::input_iterator_tag;
            /** @brief 解引用按值交付地址。 */
            using reference = value_type;
            /** @brief 不提供指向地址存储的指针。 */
            using pointer = void;

            /** @brief 构造不指向列表的迭代器。 */
            Iterator() noexcept = default;

            /**
             * @brief 借用列表及指定位置构造迭代器。
             * @param Owner 借用的列表；使用迭代器期间须保持有效且未移动。
             * @param Index 从零开始的位置；尾后位置等于列表大小。
             */
            Iterator(const AddrList* Owner, std::size_t Index) noexcept;

            /**
             * @brief 读取迭代器当前位置的地址。
             * @return 地址副本；须指向有效列表且位置小于列表大小。
             */
            [[nodiscard]] auto operator*() const noexcept
                -> value_type;

            /**
             * @brief 将迭代器前移到下一位置。
             * @return 前移后的本迭代器引用。
             */
            auto operator++() noexcept
                -> Iterator&;

            /**
             * @brief 将迭代器前移并保留原位置。
             * @param 1 区分后置自增的语言约定参数。
             * @return 前移前的迭代器副本。
             */
            auto operator++(int) noexcept
                -> Iterator;

            /**
             * @brief 比较所借用的列表和位置。
             * @param 1 要比较的迭代器。
             * @return 列表指针和位置均相同时为 true，否则为 false。
             */
            [[nodiscard]] auto operator==(const Iterator&) const noexcept
                -> bool = default;

        private:
            /** @brief 借用的地址列表；空指针表示未指向列表。 */
            const AddrList* Owner_{nullptr};
            /** @brief 迭代器在列表中的零基位置。 */
            std::size_t Index_{0};
        };

        /**
         * @brief 获取范围起点。
         * @return 借用本列表的迭代器；列表移动或析构后失效。
         */
        [[nodiscard]] auto begin() const& noexcept
            -> Iterator;

        /**
         * @brief 获取范围终点。
         * @return 借用本列表的尾后迭代器；列表移动或析构后失效。
         */
        [[nodiscard]] auto end() const& noexcept
            -> Iterator;

        /**
         * @brief 禁止从临时列表取得起点，避免迭代器悬垂。
         * @return 此操作已禁用。
         */
        auto begin() const&&
            -> Iterator = delete;

        /**
         * @brief 禁止从临时列表取得尾后位置，避免迭代器悬垂。
         * @return 此操作已禁用。
         */
        auto end() const&&
            -> Iterator = delete;

    private:
        /** @brief 每个溢出地址在池块中占用的字节数。 */
        static constexpr std::size_t RecordSize = 17;

        /**
         * @brief 解码池块中的地址记录。
         * @param Bytes 借用的完整地址记录，须至少包含 RecordSize 字节。
         * @return 解码出的 IPv4 或 IPv6 地址。
         */
        [[nodiscard]] static auto Decode(std::span<const std::byte> Bytes) noexcept
            -> boost::asio::ip::address;

        /**
         * @brief 将地址族和地址字节写入池块记录。
         * @param Address 要编码的地址。
         * @param[out] Bytes 供写入的记录，须至少包含 RecordSize 字节。
         */
        static auto Encode(const boost::asio::ip::address& Address, std::span<std::byte> Bytes) noexcept
            -> void;

        /** @brief 存储前八个地址的内联空间。 */
        std::array<boost::asio::ip::address, 8> Inline_{};
        /** @brief 按需持有溢出地址的两个池块。 */
        std::array<Memory::OwnedBytes, 2> Chunks_{};
        /** @brief 列表中已追加的地址数量。 */
        std::size_t Size_{0};
    };
} // namespace Prism::Network::Dns
