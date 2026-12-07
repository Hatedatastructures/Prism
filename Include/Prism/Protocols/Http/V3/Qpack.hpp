/**
 * @file Qpack.hpp
 * @brief HTTP/3 QPACK 静态表构建与解析与头字段资源限额契约。
 */
#pragma once

#include <Prism/Infra/Memory/Container.hpp>
#include <Prism/Infra/Memory/Pointer.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace Prism::Http3::HeaderLimits
{
    /** @brief 单个头块允许的最大字节数。 */
    inline constexpr std::size_t MaxHeaderSectionBytes = 64U * 1024U;
    /** @brief 单个头块允许的最大字段数。 */
    inline constexpr std::size_t MaxHeaderFields = 128U;
    /** @brief 单个字段名称或值允许的最大字节数。 */
    inline constexpr std::size_t MaxFieldBytes = 16U * 1024U;
    /** @brief 允许同时接收的未完成头块数。 */
    inline constexpr std::size_t MaxConcurrentSections = 64U;
    /** @brief 待处理事件的数量上限。 */
    inline constexpr std::size_t MaxPendingEvents = 256U;
    /** @brief 待处理事件持有的数据字节数上限。 */
    inline constexpr std::size_t MaxPendingEventBytes = 4U * 1024U * 1024U;
} // namespace Prism::Http3::HeaderLimits

namespace Prism::Http3::Qpack
{
    /** @brief 一个已解析的 QPACK 头字段。 */
    struct HeaderField final
    {
        /** @brief 字段名称。 */
        std::string Name;
        /** @brief 字段值。 */
        std::string value;
    };

    /**
     * @brief 解析使用静态表的 QPACK 头块。
     * @param Data 待解析的头块，调用期间保持有效。
     * @param MemoryResource 返回列表使用的非空内存资源，须保持有效至列表析构。
     * @return 已解析的字段；没有字段或解析失败时返回空集合。
     * @note 头块或字段超限、使用动态表或基数非零时返回空集合。
     * @note 容器或字符串的分配异常向调用者传播。
     */
    [[nodiscard]] auto DecodeHeaderBlock(std::span<const std::uint8_t> Data,
        Prism::Memory::ResourcePointer MemoryResource)
        -> Prism::Memory::Vector<HeaderField>;

    /**
     * @brief 写入静态 QPACK 头块前缀。
     * @param[out] Output 接收构建结果的缓冲。
     * @return 成功时返回写入的字节数，缓冲不足时返回零。
     * @note 缓冲不足时不写入任何字节。
     */
    [[nodiscard]] auto EncodePrefix(std::span<std::uint8_t> Output)
        -> std::size_t;

    /**
     * @brief 构建一个 QPACK 头字段。
     * @param Name 字段名称，调用期间保持有效。
     * @param Value 字段值，调用期间保持有效。
     * @param[out] Output 接收构建结果；失败时可能保留本次部分写入。
     * @return 成功时返回写入的字节数，构建失败或缓冲不足时返回零。
     * @note 构建较长的字段时可能分配，分配异常向调用者传播。
     */
    [[nodiscard]] auto EncodeLiteral(std::string_view Name, std::string_view Value,
        std::span<std::uint8_t> Output)
        -> std::size_t;

    /** @brief 当前配置下禁用的动态表能力。 */
    class DynamicTable final
    {
    public:
        /** @brief 当前未启用动态表。 */
        static constexpr bool Enabled = false;

        /**
         * @brief 查询动态表插入计数。
         * @return 动态表未启用，始终返回零。
         */
        [[nodiscard]] constexpr auto InsertCount() const noexcept
            -> std::size_t
        {
            return 0;
        }

        /** @brief 清空动态表；当前未启用动态表，不执行操作。 */
        constexpr auto Clear() noexcept
            -> void
        {
        }
    };
} // namespace Prism::Http3::Qpack
