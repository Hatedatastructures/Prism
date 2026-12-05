/**
 * @file Decoder.hpp
 * @brief QPACK 头块解码结果与接口。
 */
#pragma once

#include <Prism/Foundation/Memory/Container.hpp>
#include <Prism/Foundation/Memory/Pointer.hpp>

#include <cstdint>
#include <span>
#include <string>

namespace Prism::Http3::Qpack
{
    /** @brief 一个已解码的 QPACK 头字段。 */
    struct HeaderField final
    {
        /** @brief 字段名称。 */
        std::string Name;
        /** @brief 字段值。 */
        std::string value;
    };

    /**
     * @brief 解码使用静态表的 QPACK 头块。
     * @param Data 待解码的头块，调用期间保持有效。
     * @param MemoryResource 返回列表使用的非空内存资源，须保持有效至列表析构。
     * @return 已解码的字段；没有字段或解码失败时返回空集合。
     * @note 头块或字段超限、使用动态表或基数非零时返回空集合。
     * @note 容器或字符串的分配异常向调用者传播。
     */
    [[nodiscard]] auto DecodeHeaderBlock(std::span<const std::uint8_t> Data,
        Prism::Memory::ResourcePointer MemoryResource)
        -> Prism::Memory::Vector<HeaderField>;
}
