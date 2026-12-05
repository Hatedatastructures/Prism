/** @file QpackOut.cpp @brief 输出供 Go 互操作检查的 QPACK 编码结果。 */
#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <span>
#include <string>

#include <Prism/Protocols/Http3/Qpack.hpp>
#include <Prism/Foundation/Memory/Container.hpp>

namespace
{
    TEST(QpackInterop, EncodeOutputForGo)
    {
        // 输出 C++ 编码的十六进制数据，供 Go 解码工具核对。
        auto MemoryResource = Prism::Memory::CurrentResource();
        std::array<std::uint8_t, 512> Buffer{};
        auto Offset = Prism::Http3::Qpack::EncodePrefix(Buffer);
        Offset += Prism::Http3::Qpack::EncodeLiteral(
            ":method", "POST", std::span<std::uint8_t>(Buffer.data() + Offset, Buffer.size() - Offset));
        Offset += Prism::Http3::Qpack::EncodeLiteral(
            ":path", "/auth", std::span<std::uint8_t>(Buffer.data() + Offset, Buffer.size() - Offset));
        Offset += Prism::Http3::Qpack::EncodeLiteral(
            "hysteria-auth", "password123",
            std::span<std::uint8_t>(Buffer.data() + Offset, Buffer.size() - Offset));

        std::string Hex;
        for (std::size_t Index = 0; Index < Offset; ++Index)
        {
            char EncodedByte[4];
            std::snprintf(EncodedByte, sizeof(EncodedByte), "%02x", Buffer[Index]);
            Hex += EncodedByte;
        }
        std::printf("CXX_QPACK_HEX=%s\n", Hex.c_str());
        ASSERT_FALSE(Hex.empty());
    }
} // namespace
