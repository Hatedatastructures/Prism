/**
 * @file Container.hpp
 * @brief 线程内 PMR 资源作用域和内存容器别名。
 */
#pragma once

#include <list>
#include <map>
#include <functional>
#include <memory_resource>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace Prism::Memory
{

    /** @brief 多态内存资源类型。 */
    using Resource = std::pmr::memory_resource;

    /** @brief 非拥有的多态内存资源指针。 */
    using ResourcePointer = std::add_pointer_t<Resource>;

    namespace Detail
    {
        /** @brief 仅覆盖当前线程、由 ResourceScope 临时设置的 PMR 资源。 */
        inline thread_local ResourcePointer ThreadResource{nullptr};
    }

    /**
     * @brief 在同步调用栈内临时选择线程当前 PMR 资源。
     * @details 析构时恢复先前资源。
     */
    class ResourceScope final
    {
    public:
        /**
         * @brief 临时设置当前线程的内存资源。
         * @param Value 借用的资源；空指针使当前资源回退到进程默认值。
         * @note 作用域不能跨协程挂起或线程迁移，资源须保持有效。
         */
        explicit ResourceScope(ResourcePointer Value) noexcept;

        /** @brief 恢复进入作用域前的线程资源。 */
        ~ResourceScope() noexcept;

        /** @brief 禁止复制作用域。 @param 1 被禁止复制的作用域。 */
        ResourceScope(const ResourceScope&) = delete;

        /** @brief 禁止复制赋值。 @param 1 被禁止复制的作用域。 @return 此操作已禁用。 */
        auto operator=(const ResourceScope&)
            -> ResourceScope& = delete;

        /** @brief 禁止移动作用域。 @param 1 被禁止移动的作用域。 */
        ResourceScope(ResourceScope&&) = delete;

        /** @brief 禁止移动赋值。 @param 1 被禁止移动的作用域。 @return 此操作已禁用。 */
        auto operator=(ResourceScope&&)
            -> ResourceScope& = delete;

    private:
        /** @brief 进入作用域前借用的线程资源，可为空。 */
        ResourcePointer Previous_;
    };

    /**
     * @brief 获取当前线程作用域资源或进程默认 PMR 资源。
     * @return 当前线程的非空资源；未设置时返回进程默认资源，调用方不取得所有权。
     */
    [[nodiscard]] auto CurrentResource()
        -> ResourcePointer;

    /**
     * @brief 获取有效的内存资源指针。
     * @param Value 可选的借用资源指针。
     * @return Value 非空时返回它，否则返回当前资源；不转移所有权。
     */
    [[nodiscard]] auto EffectiveMr(ResourcePointer Value) noexcept
        -> ResourcePointer;

    /**
     * @brief 多态内存分配器。
     * @tparam Type 分配的元素类型。
     */
    template <typename Type>
    using Allocator = std::pmr::polymorphic_allocator<Type>;

    /** @brief 支持并发访问的池资源。 */
    using SynchronizedPool = std::pmr::synchronized_pool_resource;

    /** @brief 需要调用方同步访问的池资源。 */
    using UnsynchronizedPool = std::pmr::unsynchronized_pool_resource;

    /** @brief 批量释放分配的单调内存资源。 */
    using MonotonicBuffer = std::pmr::monotonic_buffer_resource;

    /** @brief 使用多态内存资源的字符串。 */
    using String = std::pmr::string;

    /**
     * @brief 使用多态内存资源的动态数组。
     * @tparam Value 元素类型。
     */
    template <typename Value>
    using Vector = std::pmr::vector<Value>;

    /**
     * @brief 使用多态内存资源的双向链表。
     * @tparam Value 元素类型。
     */
    template <typename Value>
    using List = std::pmr::list<Value>;

    /**
     * @brief 使用多态内存资源的有序映射。
     * @tparam Key 键类型。
     * @tparam Value 值类型。
     * @tparam Compare 键比较类型。
     */
    template <typename Key, typename Value, typename Compare = std::less<Key>>
    using Map = std::pmr::map<Key, Value, Compare>;

    /**
     * @brief 使用多态内存资源的哈希映射。
     * @tparam Key 键类型。
     * @tparam Value 值类型。
     * @tparam Hash 哈希函数类型。
     * @tparam KeyEqual 键相等比较类型。
     */
    template <typename Key, typename Value, typename Hash = std::hash<Key>,
              typename KeyEqual = std::equal_to<Key>>
    using UnorderedMap = std::pmr::unordered_map<Key, Value, Hash, KeyEqual>;

    /**
     * @brief 使用多态内存资源的哈希集合。
     * @tparam Key 元素类型。
     * @tparam Hash 哈希函数类型。
     * @tparam KeyEqual 元素相等比较类型。
     */
    template <typename Key, typename Hash = std::hash<Key>, typename KeyEqual = std::equal_to<Key>>
    using UnorderedSet = std::pmr::unordered_set<Key, Hash, KeyEqual>;

} // namespace Prism::Memory
