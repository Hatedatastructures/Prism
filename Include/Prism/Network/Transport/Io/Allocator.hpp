/** @file Allocator.hpp @brief 完成处理器关联分配器及其材料。 */
#pragma once

#include <boost/asio/any_completion_handler.hpp>
#include <boost/asio/detail/config.hpp>
#include <boost/asio/recycling_allocator.hpp>

#include <algorithm>
#include <cstddef>
#include <exception>
#include <limits>
#include <memory>
#include <new>
#include <type_traits>
#include <utility>

namespace Prism::Transport::Detail
{
    /** @brief 真实关联 allocator 值的共享所有者；不暴露 any_completion_handler 的 impl 代理。 */
    class CompletionAllocatorMaterial
    {
    public:
        /** @brief 销毁关联分配器材料。 */
        virtual ~CompletionAllocatorMaterial() = default;

        /**
         * @brief 分配指定大小和对齐的存储。
         * @param Size 所需字节数。
         * @param Alignment 所需对齐值。
         * @return 已分配存储的地址。
         */
        virtual auto Allocate(std::size_t Size, std::size_t Alignment)
            -> void* = 0;

        /**
         * @brief 归还该材料分配的存储。
         * @param Pointer 先前取得的有效地址。
         */
        virtual auto Deallocate(void* Pointer) noexcept
            -> void = 0;

        /**
         * @brief 查询材料中的分配器类型标识。
         * @return 表示分配器类型的地址。
         */
        [[nodiscard]] virtual auto Type() const noexcept
            -> const void* = 0;

        /**
         * @brief 比较两份分配器材料。
         * @param Other 待比较的材料。
         * @return 类型和值相等时返回 true，否则返回 false。
         */
        [[nodiscard]] virtual auto IsEqual(const CompletionAllocatorMaterial& Other) const noexcept
            -> bool = 0;

        /**
         * @brief 比较已确认类型的分配器值。
         * @param Allocator 指向相同类型分配器的有效地址。
         * @return 值相等时返回 true，否则返回 false。
         */
        [[nodiscard]] virtual auto Compare(const void* Allocator) const noexcept
            -> bool = 0;
    };

    /**
     * @brief 取得分配器类型的标识地址。
     * @tparam Allocator 待标识的分配器类型。
     * @return 该类型对应的静态对象地址。
     */
    template <class Allocator>
    [[nodiscard]] inline auto CompletionAllocatorTypeToken() noexcept
        -> const void*
    {
        static const std::byte Token{};
        return &Token;
    }

    /** @brief 材料模型持有关联 byte-rebind allocator；分配头保存原分配实例与 fancy pointer。
     * @tparam Allocator 关联分配器的类型。 */
    template <class Allocator>
    class CompletionAllocatorMaterialModel final : public CompletionAllocatorMaterial
    {
        /** @brief 将关联分配器重绑定到字节类型。 */
        using ByteAllocator = typename std::allocator_traits<Allocator>::template rebind_alloc<std::byte>;
        /** @brief 字节分配器的 traits 类型。 */
        using ByteTraits = std::allocator_traits<ByteAllocator>;
        /** @brief 字节分配器返回的指针类型。 */
        using BytePointer = typename ByteTraits::pointer;
        /** @brief 字节分配器的数量类型。 */
        using ByteSize = typename ByteTraits::size_type;

        /** @brief 保存分配时的原分配器、指针和数量。 */
        struct AllocationHeader final
        {
            /** @brief 取得该块存储的分配器实例。 */
            ByteAllocator OwnerAllocator;
            /** @brief 底层分配返回的原始指针。 */
            BytePointer Original;
            /** @brief 底层分配时的字节元素数量。 */
            ByteSize Count;

            /**
             * @brief 保存归还存储所需的分配记录。
             * @param AllocatorValue 取得存储的分配器。
             * @param OriginalValue 底层返回的指针。
             * @param AllocationCount 底层分配的元素数。
             */
            AllocationHeader(ByteAllocator&& AllocatorValue, BytePointer&& OriginalValue,
                ByteSize AllocationCount) noexcept
                : OwnerAllocator(std::move(AllocatorValue)), Original(std::move(OriginalValue)),
                  Count(AllocationCount)
            {
            }
        };

    public:
        /**
         * @brief 接管关联分配器并重绑定为字节分配器。
         * @param Value 关联分配器。
         */
        explicit CompletionAllocatorMaterialModel(Allocator Value)
            : Allocator_(ByteAllocator(std::move(Value)))
        {
        }

        /**
         * @brief 分配带头部记录的对齐存储。
         * @param Size 所需字节数。
         * @param Alignment 所需对齐值。
         * @return 对齐后的存储地址；分配或大小无效时抛出异常。
         */
        auto Allocate(std::size_t Size, std::size_t Alignment)
            -> void* override
        {
            const auto ActualSize = std::max(Size, std::size_t{1});
            const auto ActualAlignment = std::max(Alignment, alignof(AllocationHeader));
            constexpr auto HeaderSize = sizeof(AllocationHeader);
            const auto Maximum = std::numeric_limits<std::size_t>::max();
            if (ActualAlignment - 1 > Maximum - HeaderSize ||
                ActualSize > Maximum - HeaderSize - (ActualAlignment - 1))
                throw std::bad_array_new_length();
            const auto Count = ActualSize + HeaderSize + ActualAlignment - 1;
            const auto AllocationCount = static_cast<ByteSize>(Count);
            if (static_cast<std::size_t>(AllocationCount) != Count)
                throw std::bad_array_new_length();
            ByteAllocator AllocatorValue(Allocator_);
            auto Original = ByteTraits::allocate(AllocatorValue, AllocationCount);
            std::byte* Aligned = nullptr;
            try
            {
                void* Candidate = std::addressof(*Original) + HeaderSize;
                auto Space = Count - HeaderSize;
                Aligned = static_cast<std::byte*>(std::align(ActualAlignment, ActualSize, Candidate, Space));
            }
            catch (...)
            {
                ByteTraits::deallocate(AllocatorValue, std::move(Original), AllocationCount);
                throw;
            }
            if (!Aligned)
            {
                ByteTraits::deallocate(AllocatorValue, std::move(Original), AllocationCount);
                throw std::bad_alloc();
            }
            auto* Header = reinterpret_cast<AllocationHeader*>(Aligned) - 1;
            std::construct_at(Header, std::move(AllocatorValue), std::move(Original), AllocationCount);
            return Aligned;
        }

        /**
         * @brief 使用分配时记录的分配器归还存储。
         * @param Pointer 本材料分配的有效地址。
         */
        auto Deallocate(void* Pointer) noexcept
            -> void override
        {
            auto* Header = static_cast<AllocationHeader*>(Pointer) - 1;
            ByteAllocator AllocatorValue(std::move(Header->OwnerAllocator));
            BytePointer Original(std::move(Header->Original));
            const auto Count = Header->Count;
            std::destroy_at(Header);
            ByteTraits::deallocate(AllocatorValue, std::move(Original), Count);
        }

        /**
         * @brief 取得字节分配器类型标识。
         * @return 该类型对应的静态对象地址。
         */
        [[nodiscard]] auto Type() const noexcept
            -> const void* override
        {
            return CompletionAllocatorTypeToken<ByteAllocator>();
        }

        /**
         * @brief 比较另一材料的类型和值。
         * @param Other 待比较的材料。
         * @return 类型和值相等时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsEqual(const CompletionAllocatorMaterial& Other) const noexcept
            -> bool override
        {
            if (Type() != Other.Type())
                return false;
            return Other.Compare(&Allocator_);
        }

        /**
         * @brief 比较已确认类型的字节分配器。
         * @param AllocatorValue 指向字节分配器的有效地址。
         * @return 分配器相等时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Compare(const void* AllocatorValue) const noexcept
            -> bool override
        {
            return Allocator_ == *static_cast<const ByteAllocator*>(AllocatorValue);
        }

    private:
        /** @brief 用于分配字节存储的关联分配器。 */
        ByteAllocator Allocator_;
    };

    /** @brief 默认判断类型不是 Asio 回收分配器。
     * @tparam Type 待判断的分配器类型。 */
    template <class Type>
    struct IsAsioRecyclingAllocator : std::false_type
    {
    };

    /** @brief 识别 Asio 回收分配器的特化。
     * @tparam Type 分配器的元素类型。 */
    template <class Type>
    struct IsAsioRecyclingAllocator<boost::asio::recycling_allocator<Type>> : std::true_type
    {
    };

    /** @brief 默认判断类型不是标准无状态分配器。
     * @tparam Type 待判断的分配器类型。 */
    template <class Type>
    struct IsStdAllocator : std::false_type
    {
    };

    /** @brief 识别无状态 std::allocator 的特化。
     * @tparam Type 分配器的元素类型。 */
    template <class Type>
    struct IsStdAllocator<std::allocator<Type>> : std::true_type
    {
    };
    /** @brief 区分完成处理器分配器的存储方式。 */
    enum class CompletionAllocatorMode : unsigned char
    {
        /** @brief 没有可用于分配的材料。 */
        Invalid,
        /** @brief 直接使用 Asio 回收分配器。 */
        Recycling,
        /** @brief 使用共享持有的分配器材料。 */
        Material
    };

    /** @brief 默认模式直接持 Asio recycling allocator；自定义模式共享真实 allocator 材料 owner。
     * @tparam Type 分配器的元素类型。 */
    template <class Type>
    class CompletionAllocator final
    {
    public:
        /** @brief 标准分配器要求的元素类型。 */
        using value_type = Type;
        /** @brief 不同分配器实例不保证始终相等。 */
        using is_always_equal = std::false_type;

        /** @brief 将完成处理器分配器重绑定到另一元素类型。
         * @tparam Other 重绑定后的元素类型。 */
        template <class Other>
        struct rebind
        {
            /** @brief 重绑定后的完成处理器分配器类型。 */
            using other = CompletionAllocator<Other>;
        };

        /** @brief 创建尚无有效分配材料的分配器。 */
        CompletionAllocator() noexcept = default;

        /**
         * @brief 接管可共享的分配器材料。
         * @param Material 分配材料；为空时分配器保持无效。
         */
        explicit CompletionAllocator(std::shared_ptr<CompletionAllocatorMaterial> Material) noexcept
            : Material_(std::move(Material))
        {
            if (Material_)
            {
                Mode_ = CompletionAllocatorMode::Material;
            }
        }

        /**
         * @brief 接管 Asio 回收分配器。
         * @tparam Allocator Asio 回收分配器类型。
         * @param Value 待接管的分配器。
         */
        template <class Allocator>
            requires IsAsioRecyclingAllocator<std::remove_cvref_t<Allocator>>::value
        explicit CompletionAllocator(Allocator&& Value) noexcept
            : Mode_(CompletionAllocatorMode::Recycling), RecyclingAllocator_(std::forward<Allocator>(Value))
        {
        }

        /**
         * @brief 复制分配器状态和材料所有权。
         * @param 1 被复制的分配器。
         */
        CompletionAllocator(const CompletionAllocator&) noexcept = default;

        /**
         * @brief 复制赋值分配器状态。
         * @param 1 被复制的分配器。
         * @return 当前分配器的引用。
         */
        auto operator=(const CompletionAllocator&) noexcept -> CompletionAllocator& = default;

        /**
         * @brief 移交分配器状态和材料。
         * @param Value 被移交的分配器；移交后其状态无效。
         */
        CompletionAllocator(CompletionAllocator&& Value) noexcept
            : Mode_(Value.Mode_), RecyclingAllocator_(Value.RecyclingAllocator_),
              Material_(std::move(Value.Material_))
        {
            Value.Mode_ = CompletionAllocatorMode::Invalid;
        }

        /**
         * @brief 移交分配器状态和材料。
         * @param Value 被移交的分配器；自赋值时保持原状。
         * @return 当前分配器的引用。
         */
        auto operator=(CompletionAllocator&& Value) noexcept -> CompletionAllocator&
        {
            if (this != &Value)
            {
                Material_.reset();
                Mode_ = Value.Mode_;
                RecyclingAllocator_ = Value.RecyclingAllocator_;
                Material_ = std::move(Value.Material_);
                Value.Mode_ = CompletionAllocatorMode::Invalid;
            }
            return *this;
        }

        /**
         * @brief 从另一元素类型复制分配器状态。
         * @tparam Other 来源分配器的元素类型。
         * @param Value 来源分配器。
         */
        template <class Other>
        CompletionAllocator(const CompletionAllocator<Other>& Value) noexcept
            : Mode_(Value.Mode_), RecyclingAllocator_(Value.RecyclingAllocator_), Material_(Value.Material_)
        {
        }

        /**
         * @brief 分配尚未构造的元素存储。
         * @param Count 所需元素数；大小溢出或分配器无效时抛出异常。
         * @return 可容纳指定元素数的存储地址。
         */
        [[nodiscard]] auto allocate(std::size_t Count)
            -> Type*
        {
            if (Count > std::numeric_limits<std::size_t>::max() / sizeof(Type))
                throw std::bad_array_new_length();
            if (Mode_ == CompletionAllocatorMode::Recycling)
            {
                constexpr auto Maximum = static_cast<std::size_t>(std::numeric_limits<std::ptrdiff_t>::max());
                constexpr auto AsioOverhead = std::size_t{8};
                constexpr auto Alignment = std::max(static_cast<std::size_t>(alignof(Type)),
                    static_cast<std::size_t>(BOOST_ASIO_DEFAULT_ALIGN));
                const auto Size = Count * sizeof(Type);
                if (Alignment - 1 > Maximum - AsioOverhead || Size > Maximum - AsioOverhead - (Alignment - 1))
                    throw std::bad_array_new_length();
                return RecyclingAllocator_.allocate(Count);
            }
            if (Mode_ != CompletionAllocatorMode::Material || !Material_)
                throw std::bad_array_new_length();
            auto Material = Material_;
            return static_cast<Type*>(Material->Allocate(Count * sizeof(Type), alignof(Type)));
        }

        /**
         * @brief 归还先前取得的元素存储。
         * @param Pointer 待归还地址；为空时不执行操作。
         * @param Count 分配时的元素数，供回收分配器使用。
         */
        auto deallocate(Type* Pointer, std::size_t Count) noexcept
            -> void
        {
            if (!Pointer)
                return;
            if (Mode_ == CompletionAllocatorMode::Recycling)
            {
                RecyclingAllocator_.deallocate(Pointer, Count);
                return;
            }
            if (Mode_ != CompletionAllocatorMode::Material || !Material_)
                std::terminate();
            auto Material = Material_;
            Material->Deallocate(Pointer);
        }

        /**
         * @brief 比较另一元素类型的分配器。
         * @tparam Other 另一分配器的元素类型。
         * @param Value 待比较的分配器。
         * @return 模式及相应材料相等时返回 true，否则返回 false。
         */
        template <class Other>
        [[nodiscard]] auto operator==(const CompletionAllocator<Other>& Value) const noexcept -> bool
        {
            if (Mode_ != Value.Mode_)
                return false;
            if (Mode_ != CompletionAllocatorMode::Material)
                return true;
            if (Material_ == Value.Material_)
                return true;
            return Material_ && Value.Material_ && Material_->IsEqual(*Value.Material_);
        }

        /**
         * @brief 判断两个分配器是否不相等。
         * @tparam Other 另一分配器的元素类型。
         * @param Value 待比较的分配器。
         * @return 不相等时返回 true，否则返回 false。
         */
        template <class Other>
        [[nodiscard]] auto operator!=(const CompletionAllocator<Other>& Value) const noexcept -> bool
        {
            return !(*this == Value);
        }

        /**
         * @brief 交换两个分配器的状态。
         * @param[in,out] Other 与当前对象交换的分配器。
         */
        auto Swap(CompletionAllocator& Other) noexcept
            -> void
        {
            using std::swap;
            swap(Mode_, Other.Mode_);
            swap(RecyclingAllocator_, Other.RecyclingAllocator_);
            Material_.swap(Other.Material_);
        }

    private:
        template <class>
        friend class CompletionAllocator;
        /** @brief 当前分配器模式。 */
        CompletionAllocatorMode Mode_ = CompletionAllocatorMode::Invalid;
        /** @brief 回收模式下使用的 Asio 分配器。 */
        [[no_unique_address]] boost::asio::recycling_allocator<Type> RecyclingAllocator_;
        /** @brief 自定义模式下共享保活的分配器材料。 */
        std::shared_ptr<CompletionAllocatorMaterial> Material_;
    };

    /** @brief 默认判断类型不是完成处理器分配器。
     * @tparam Type 待判断的分配器类型。 */
    template <class Type>
    struct IsCompletionAllocator : std::false_type
    {
    };

    /** @brief 识别完成处理器分配器的特化。
     * @tparam Type 分配器的元素类型。 */
    template <class Type>
    struct IsCompletionAllocator<CompletionAllocator<Type>> : std::true_type
    {
    };

    /** @brief 默认判断类型不是 Asio 类型擦除完成处理器分配器。
     * @tparam Allocator 待判断的分配器类型。 */
    template <class Allocator>
    struct IsAnyCompletionHandlerAllocator : std::false_type
    {
    };

    /** @brief 识别 Asio 类型擦除完成处理器分配器的特化。
     * @tparam Type 分配器的元素类型。
     * @tparam Signatures 完成处理器的签名集合。 */
    template <class Type, class... Signatures>
    struct IsAnyCompletionHandlerAllocator<boost::asio::any_completion_handler_allocator<Type, Signatures...>>
        : std::true_type
    {
    };

    /**
     * @brief 在类型化处理器仍有效时取得关联分配器。
     * @tparam Allocator 关联分配器类型。
     * @param Value 按值接收的关联分配器。
     * @return 直接保留回收分配器，或共享持有其他分配器材料。
     */
    template <class Allocator>
    [[nodiscard]] auto CaptureCompletionAllocator(Allocator Value)
        -> CompletionAllocator<std::byte>
    {
        using ValueType = std::remove_cvref_t<Allocator>;
        if constexpr (IsCompletionAllocator<ValueType>::value)
        {
            return CompletionAllocator<std::byte>(Value);
        }
        else if constexpr (IsAsioRecyclingAllocator<ValueType>::value)
        {
            return CompletionAllocator<std::byte>(std::move(Value));
        }
        else if constexpr (IsStdAllocator<ValueType>::value)
        {
            return CompletionAllocator<std::byte>(boost::asio::recycling_allocator<std::byte>{});
        }
        else
        {
            static_assert(!IsAnyCompletionHandlerAllocator<ValueType>::value,
                "typed handler is required; any_completion_handler allocator is a non-owning proxy");
            ValueType Stored(std::move(Value));
            return CompletionAllocator<std::byte>(
                std::allocate_shared<CompletionAllocatorMaterialModel<ValueType>>(Stored, Stored));
        }
    }

} // namespace Prism::Transport::Detail
