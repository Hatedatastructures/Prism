/**
 * @file Pointer.hpp
 * @brief 会话级单调内存资源与分配策略。
 * @details 资源指针不拥有资源。
 * @note Arena 分配的对象须在 Arena 重置或销毁前销毁。
 *       跨协程使用时须由实际所有者保活对应资源。
 */

#pragma once

#include <cstddef>
#include <concepts>
#include <cstdint>
#include <memory>
#include <string_view>
#include <system_error>
#include <memory_resource>

#include <Prism/Foundation/Memory/Container.hpp>

namespace Prism::Memory
{

    /**
     * @concept Restrict
     * @brief 会话内存策略的类型和分配接口约束。
     * @tparam Memory 提供 Buffer、DynamicString、Arena、MakeBuffer、MakeVector 和 MakeString 的类型。
     */
    template <typename Memory>
    concept Restrict = requires(Memory Instance) {
        // 容器类型别名
        typename Memory::template Buffer<std::uint8_t>;
        typename Memory::DynamicString;

        // 分配接口（返回类型精确匹配）
        { Instance.Arena() } -> std::same_as<ResourcePointer>;
        {
            Instance.template MakeBuffer<std::uint8_t>(std::size_t{0})
        } -> std::same_as<typename Memory::template Buffer<std::uint8_t>>;
        {
            Instance.template MakeVector<std::uint8_t>()
        } -> std::same_as<typename Memory::template Buffer<std::uint8_t>>;
        { Instance.MakeString(std::string_view{}) } -> std::same_as<typename Memory::DynamicString>;
    };

    /**
     * @class FrameArena
     * @brief 使用内联缓冲和上游资源的单调内存竞技场。
     * @tparam ArenaSize 内联缓冲的字节数，默认 8192。
     * @details 缓冲耗尽时向上游资源分配。
     */
    template <std::size_t ArenaSize = 8192>
    class FrameArena
    {
    public:
        /**
         * @brief 使用内联缓冲和 new_delete_resource 构造竞技场。
         * @details Reset 或析构时归还上游分配。
         * @note 归还上游不保证立即降低进程内存占用。
         */
        FrameArena() : Resource_(Buffer_, ArenaSize, std::pmr::new_delete_resource())
        {
        }

        /** @brief 禁止复制竞技场。 @param 1 被禁止复制的竞技场。 */
        FrameArena(const FrameArena&) = delete;

        /** @brief 禁止复制赋值。 @param 1 被禁止复制的竞技场。 @return 此操作已禁用。 */
        auto operator=(const FrameArena&)
            -> FrameArena& = delete;

        /**
         * @brief 获取资源指针（供 PMR 容器/字符串使用）
         * @return 非拥有资源指针，有效期不超过本对象。
         */
        [[nodiscard]] auto Get() noexcept
            -> ResourcePointer
        {
            return &Resource_;
        }

        /**
         * @brief 获取资源指针（const 版本）
         * @return 非拥有资源指针，有效期不超过本对象。
         * @note 资源成员可变，const 对象仍返回可分配的资源。
         */
        [[nodiscard]] auto Get() const noexcept
            -> ResourcePointer
        {
            return &Resource_;
        }

        /**
         * @brief 归还上游分配并重置内联缓冲。
         * @details 此前的分配随之失效。
         * @note 调用前须结束这些分配的使用并销毁依赖它们的对象。
         */
        auto Reset() noexcept
            -> void
        {
            Resource_.release();
        }

        /**
         * @brief 获取内联缓冲大小
         * @return 字节数
         */
        [[nodiscard]] static constexpr auto Size() noexcept
            -> std::size_t
        {
            return ArenaSize;
        }

    private:
        /** @brief 内联缓冲，覆盖典型协议帧解析与地址序列化。 */
        alignas(std::max_align_t) std::byte Buffer_[ArenaSize];
        /** @brief 单调资源不单独释放分配；Reset 或析构时回收，const 对象也可分配。 */
        mutable MonotonicBuffer Resource_;
    };

    /**
     * @class SessionResource
     * @brief 会话级竞技场与 PMR 容器构造入口。
     * @tparam ArenaSize 竞技场内联缓冲字节数，默认 8192。
     * @details 短期缓冲使用当前线程资源。
     */
    template <std::size_t ArenaSize = 8192>
    class SessionResource
    {
    public:
        /**
         * @brief 容器类型别名（策略契约：供 Conn 模板使用）
         * @tparam Type 元素类型
         */
        template <typename Type>
        using Buffer = std::pmr::vector<Type>;

        /** @brief 字符串类型别名；具体资源在构造时指定。 */
        using DynamicString = std::pmr::string;

        /**
         * @brief 构造内存上下文（持有 Arena）
         */
        SessionResource() = default;

        /** @brief 禁止复制会话资源。 @param 1 被禁止复制的会话资源。 */
        SessionResource(const SessionResource&) = delete;

        /** @brief 禁止复制赋值。 @param 1 被禁止复制的会话资源。 @return 此操作已禁用。 */
        auto operator=(const SessionResource&)
            -> SessionResource& = delete;

        /**
         * @brief 获取竞技场资源指针
         * @return 非拥有资源指针，有效期不超过本对象。
         */
        [[nodiscard]] auto Arena() noexcept
            -> ResourcePointer
        {
            return Arena_.Get();
        }

        /**
         * @brief 获取竞技场资源指针（const 版本）
         * @return 非拥有资源指针，有效期不超过本对象。
         */
        [[nodiscard]] auto Arena() const noexcept
            -> ResourcePointer
        {
            return Arena_.Get();
        }

        /**
         * @brief 获取内联缓冲大小
         * @return 字节数
         */
        [[nodiscard]] static constexpr auto GetArenaSize() noexcept
            -> std::size_t
        {
            return ArenaSize;
        }

        /**
         * @brief 重置竞技场并归还其上游分配。
         * @note 调用前须结束竞技场分配的使用并销毁依赖它们的对象。
         */
        auto Reset() noexcept
            -> void
        {
            Arena_.Reset();
        }

        /**
         * @brief 在竞技场上构造字符串
         * @param Source 调用期间借用的源字符串。
         * @return 使用竞技场资源的字符串；须在竞技场重置或销毁前销毁。
         */
        [[nodiscard]] auto MakeString(std::string_view Source)
            -> DynamicString
        {
            return DynamicString(Source, Arena_.Get());
        }

        /**
         * @brief 在竞技场上构造动态数组
         * @tparam Type 元素类型
         * @return 使用竞技场资源的 vector；须在竞技场重置或销毁前销毁。
         */
        template <typename Type>
        [[nodiscard]] auto MakeVector()
            -> std::pmr::vector<Type>
        {
            return std::pmr::vector<Type>(Arena_.Get());
        }

        /**
         * @brief 分配可在析构时归还、供后续操作复用的短期缓冲。
         * @tparam Type 元素类型（byte/uint8_t 等）
         * @param Count 元素数
         * @return 绑定当前线程资源的缓冲；未设置时使用默认资源。
         * @note 调用方须保证资源活到缓冲析构，并遵守其执行器约束。
         * @note 逐帧临时缓冲不得进入单调 Arena，否则释放 vector 后仍累积到会话结束。
         */
        template <typename Type>
        [[nodiscard]] auto MakeBuffer(const std::size_t Count)
            -> std::pmr::vector<Type>
        {
            std::pmr::vector<Type> Buffer(CurrentResource());
            Buffer.resize(Count);
            return Buffer;
        }

    private:
        /** @brief 会话持有的帧竞技场。 */
        FrameArena<ArenaSize> Arena_;
    };

    /**
     * @brief 默认 8 KiB 内联缓冲的会话内存共享指针。
     */
    using SharedSessionResource = std::shared_ptr<SessionResource<>>;

} // namespace Prism::Memory
