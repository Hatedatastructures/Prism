/**
 * @file ByteSpan.hpp
 * @brief 单字节元素之间的不复制视图转换。
 * @details 返回视图借用原存储。
 * @note 存储失效或重新分配后不得使用视图；持有数据的临时容器销毁后视图会悬空。
 *       转换只重解释地址；访问元素仍须符合 C++ 的对象类型和别名规则。
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <type_traits>
#include <utility>

namespace Prism
{

    namespace Detail
    {
        /**
         * @brief 单字节平凡元素（std::byte / uint8_t / char 等）
         * @tparam T 候选元素类型
         */
        template <typename T>
        concept ByteElement = sizeof(T) == 1 && std::is_trivially_copyable_v<T>;

        /**
         * @brief 单字节元素指针（byte / uint8_t / char 指针）
         * @tparam T 候选指针类型
         */
        template <typename T>
        concept BytePointer = std::is_pointer_v<T> && ByteElement<std::remove_pointer_t<T>>;

        /**
         * @brief 非 const 单字节元素指针（可写）
         * @tparam T 候选指针类型
         */
        template <typename T>
        concept MutableBytePointer = BytePointer<T> && (!std::is_const_v<std::remove_pointer_t<T>>);

        /**
         * @brief 只读字节源（data() 返回单字节指针，提供 size()）。
         * @tparam C 源类型
         */
        template <typename C>
        concept ByteSource = requires(const C& Source) {
            { Source.data() } -> BytePointer;
            Source.size();
        };

        /**
         * @brief 可变字节源（data() 返回非 const 单字节指针，提供 size()）。
         * @tparam C 源类型
         */
        template <typename C>
        concept MutableByteSource = requires(C& Source) {
            { Source.data() } -> MutableBytePointer;
            Source.size();
        };
    } // namespace Detail

    // ── 统一转换 As<To>：目标元素类型由模板参数控制 ──

    /**
     * @brief 将可变 span 重解释为另一单字节元素视图。
     * @tparam To 目标元素类型。
     * @tparam From 非 const 的源元素类型。
     * @tparam E 源 span 的静态长度或动态长度标记。
     * @param Span 借用的源视图。
     * @return 元素数不变的可变视图，有效期由源存储决定。
     */
    template <Detail::ByteElement To, Detail::ByteElement From, std::size_t E>
        requires(!std::is_const_v<From>)
    [[nodiscard]] inline auto As(std::span<From, E> Span) noexcept
        -> std::span<To>
    {
        return {reinterpret_cast<To*>(Span.data()), Span.size()};
    }

    /**
     * @brief 将只读 span 重解释为另一单字节元素视图。
     * @tparam To 目标元素类型。
     * @tparam From 源元素类型。
     * @tparam E 源 span 的静态长度或动态长度标记。
     * @param Span 借用的只读源视图。
     * @return 元素数不变的只读视图，有效期由源存储决定。
     */
    template <Detail::ByteElement To, Detail::ByteElement From, std::size_t E>
    [[nodiscard]] inline auto As(std::span<const From, E> Span) noexcept
        -> std::span<const To>
    {
        return {reinterpret_cast<const To*>(Span.data()), Span.size()};
    }

    /**
     * @brief 将可变单字节容器重解释为可变视图。
     * @tparam To 目标元素类型。
     * @tparam C 提供可写 data() 和 size() 的源类型。
     * @param Container 借用的源容器。
     * @return 可变视图，有效期由源存储决定。
     */
    template <Detail::ByteElement To, Detail::MutableByteSource C>
    [[nodiscard]] inline auto As(C& Container) noexcept
        -> std::span<To>
    {
        return {reinterpret_cast<To*>(Container.data()), Container.size()};
    }

    /**
     * @brief 只读容器/字符串 → 只读视图
     * @tparam To 目标元素类型（byte/uint8_t/char）
     * @tparam C 源容器类型
     * @param Container 借用的只读源容器。
     * @return 只读视图，有效期由源存储决定。
     */
    template <Detail::ByteElement To, Detail::ByteSource C>
    [[nodiscard]] inline auto As(const C& Container) noexcept
        -> std::span<const To>
    {
        return {reinterpret_cast<const To*>(Container.data()), Container.size()};
    }

    /**
     * @brief 裸指针 + 长度 → 只读视图
     * @tparam To 目标元素类型（byte/uint8_t/char）
     * @param Data 字节指针；Length 非零时须指向足够长的有效范围。
     * @param Length 输入范围的字节数。
     * @return 只读视图，有效期由 Data 指向的存储决定。
     */
    template <Detail::ByteElement To>
    [[nodiscard]] inline auto As(const char* Data, std::size_t Length) noexcept
        -> std::span<const To>
    {
        return {reinterpret_cast<const To*>(Data), Length};
    }

    // ── 按目标类型提供的字节视图名称 ──

    /**
     * @brief 将可变 uint8_t 视图转换为 byte 视图。
     * @param Span 借用的源视图。
     * @return 元素数不变的可变视图，有效期由源存储决定。
     */
    [[nodiscard]] inline auto AsBytes(std::span<std::uint8_t> Span) noexcept
        -> std::span<std::byte>
    {
        return {reinterpret_cast<std::byte*>(Span.data()), Span.size()};
    }

    /**
     * @brief uint8_t 只读视图 → byte 只读视图（As<std::byte> 便捷名）
     * @param Span 借用的只读源视图。
     * @return 元素数不变的只读视图，有效期由源存储决定。
     */
    [[nodiscard]] inline auto AsBytes(std::span<const std::uint8_t> Span) noexcept
        -> std::span<const std::byte>
    {
        return {reinterpret_cast<const std::byte*>(Span.data()), Span.size()};
    }

    /**
     * @brief 将受支持的字节源转换为 byte 视图。
     * @tparam C 源类型。
     * @param Source 借用的源；持有数据的临时容器销毁后不能再使用返回值。
     * @return 与源对应的可变或只读视图，有效期由源存储决定。
     */
    template <typename C>
    [[nodiscard]] inline auto AsBytes(C&& Source) noexcept
        -> decltype(As<std::byte>(std::forward<C>(Source)))
    {
        return As<std::byte>(std::forward<C>(Source));
    }

    /**
     * @brief uint8_t 目标便捷名（等价 As<std::uint8_t>）
     * @tparam C 源类型（span/string/string_view/容器）
     * @param Source 借用的源。
     * @return 与源对应的可变或只读视图，有效期由源存储决定。
     */
    template <typename C>
    [[nodiscard]] inline auto AsU8(C&& Source) noexcept
        -> decltype(As<std::uint8_t>(std::forward<C>(Source)))
    {
        return As<std::uint8_t>(std::forward<C>(Source));
    }

} // namespace Prism
