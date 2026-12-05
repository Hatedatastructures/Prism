/**
 * @file AdmitHelp.hpp
 * @brief Runtime listener admission 用的最小已发布 generation fixture。
 */
#pragma once

#include <Prism/Foundation/Generation/Lifetime.hpp>
#include <Prism/Foundation/Identifier/Id.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Runtime/GenPublish.hpp>

#include <memory>
#include <stdexcept>
#include <utility>
#include <vector>

namespace Prism::Testing::Runtime
{

    /**
     * @brief 创建 listener 测试使用的字节池。
     * @return 块大小 64 KiB、最多 64 块的共享字节池。
     */
    [[nodiscard]] inline auto MakeListenerTestBytePool()
        -> std::shared_ptr<Prism::Memory::BytePool>
    {
        return std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{64U * 1024U, 64U});
    }

    /** @brief 仅持有代次标识的 listener 测试代次。 */
    class ListenGen final : public Prism::Foundation::GenerationLifetime
    {
    public:
        /**
         * @brief 保存测试代次标识。
         * @param Value 要保存的代次标识。
         */
        explicit ListenGen(const Prism::GenerationId Value) noexcept : Value_(Value)
        {
        }

        /**
         * @brief 查询保存的测试代次标识。
         * @return 构造时保存的标识。
         */
        [[nodiscard]] auto Id() const noexcept
            -> Prism::GenerationId override
        {
            return Value_;
        }

    private:
        /** @brief 创建时保存的代次标识。 */
        Prism::GenerationId Value_{};
    };

    /**
     * @brief 创建并发布无账户的 listener 测试代次。
     * @param Id 测试代次标识。
     * @return 已发布测试代次的共享发布对象；准备或发布失败时抛出异常。
     */
    [[nodiscard]] inline auto MakeListenerTestPublication(const Prism::GenerationId Id)
        -> std::shared_ptr<Prism::Runtime::GenPublish>
    {
        auto Publication = std::make_shared<Prism::Runtime::GenPublish>();
        auto Generation = std::make_shared<const ListenGen>(Id);
        auto Prepared = Publication->Prepare(std::shared_ptr<const Prism::Foundation::GenerationLifetime>{},
                                             std::move(Generation), std::vector<Prism::AccountId>{});
        if (!Prepared || !Publication->Publish(*Prepared))
        {
            throw std::logic_error("listener test generation publication failed");
        }
        return Publication;
    }

} // namespace Prism::Testing::Runtime
