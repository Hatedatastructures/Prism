/**
 * @file MemoryTest.cpp
 * @brief 测试内存容器和会话资源。
 * @details 覆盖分配、重置和资源选择。
 */

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <Prism/Foundation/Memory/Container.hpp>
#include <Prism/Foundation/Memory/Pointer.hpp>

namespace
{

    // ── 1. 容器别名 ──

    TEST(PrismMemory, ContainerAliases)
    {
        Prism::Memory::String s;
        s.assign("hello");
        EXPECT_EQ(s, "hello");

        Prism::Memory::Vector<std::uint8_t> v;
        v.push_back(1);
        v.push_back(2);
        EXPECT_EQ(v.size(), 2U);
        EXPECT_EQ(v[0], 1U);
    }

    // ── 2. FrameArena ──

    TEST(PrismMemory, FrameArenaAllocateReset)
    {
        Prism::Memory::FrameArena Arena;
        auto mr = Arena.Get();
        ASSERT_NE(mr, nullptr);

        Prism::Memory::String s(mr);
        s.assign("Frame");
        EXPECT_EQ(s, "Frame");

        Prism::Memory::Vector<std::uint8_t> v(mr);
        v.push_back(0xAB);
        EXPECT_EQ(v.size(), 1U);

        // Reset 后旧对象失效但可重新分配
        Arena.Reset();
        Prism::Memory::String s2(mr);
        s2.assign("after-Reset");
        EXPECT_EQ(s2, "after-Reset");
    }

    TEST(PrismMemory, FrameArenaExhaustionFallback)
    {
        // 8KB 栈缓冲耗尽后回退线程局部池，不崩溃
        Prism::Memory::FrameArena Arena;
        auto mr = Arena.Get();
        std::vector<Prism::Memory::String> objs;
        for (int i = 0; i < 200; ++i)
        {
            Prism::Memory::String s(mr);
            s.assign(64, static_cast<char>('a' + (i % 26)));
            objs.push_back(std::move(s));
        }
        EXPECT_EQ(objs.size(), 200U);
        EXPECT_EQ(objs[199].size(), 64U);
    }

    TEST(PrismMemory, FrameArenaSize)
    {
        EXPECT_EQ(Prism::Memory::FrameArena<>::Size(), 8192U);
        EXPECT_EQ(Prism::Memory::FrameArena<4096>::Size(), 4096U);
    }

    // ── 3. SessionResource ──

    TEST(PrismMemory, SessionResource)
    {
        Prism::Memory::SessionResource mem;
        auto s = mem.MakeString("Context");
        EXPECT_EQ(s, "Context");

        auto v = mem.MakeVector<std::byte>();
        v.push_back(std::byte{0x01});
        EXPECT_EQ(v.size(), 1U);

        mem.Reset();
        EXPECT_EQ(mem.MakeString("after-Reset"), "after-Reset");
        EXPECT_EQ(Prism::Memory::SessionResource<>::GetArenaSize(), 8192U);
    }

    // ── 4. 资源选择 ──

    TEST(PrismMemory, ResourceSelection)
    {
        EXPECT_NE(Prism::Memory::CurrentResource(), nullptr);
        EXPECT_EQ(Prism::Memory::EffectiveMr(nullptr), Prism::Memory::CurrentResource());

        Prism::Memory::FrameArena Arena;
        EXPECT_EQ(Prism::Memory::EffectiveMr(Arena.Get()), Arena.Get());
    }

} // namespace
