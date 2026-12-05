/**
 * @file OwnQuic.hpp
 * @brief 识别性能对照的 QUIC 分类结果构造与比较。
 */
#pragma once

#include <Prism/Boundary/Datagram/Classifier.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>

namespace
{
    /**
     * @brief 按分类器约定计算 CID 前八字节的哈希。
     * @param Bytes 借用至调用返回的 CID 字节。
     * @return 哈希结果；计算结果为零时返回一。
     */
    [[nodiscard]] auto OwnerCidHash(const std::span<const std::byte> Bytes) noexcept
        -> std::uint64_t
    {
        constexpr std::uint64_t Offset = 14695981039346656037ULL;
        constexpr std::uint64_t Prime = 1099511628211ULL;
        std::uint64_t Hash = Offset;
        const auto Count = (std::min)(Bytes.size(), std::size_t{8});
        for (std::size_t Index = 0; Index < Count; ++Index)
        {
            Hash ^= std::to_integer<std::uint8_t>(Bytes[Index]);
            Hash *= Prime;
        }
        if (Hash == 0U)
        {
            return 1U;
        }
        return Hash;
    }

    /** @brief 保存 QUIC 分类期望；CID 字节须在比较期间有效。 */
    struct OwnerQuicExpectation final
    {
        /** @brief 期望的数据报路由。 */
        Prism::Boundary::DatagramRoute Route;
        /** @brief 期望的 QUIC 版本。 */
        std::uint32_t Version;
        /** @brief 借用的预期连接标识字节。 */
        std::span<const std::byte> Cid;
    };

    /**
     * @brief 比较 QUIC 分类结果与预期路由、版本和 CID。
     * @param Actual 借用至调用返回的分类结果。
     * @param Expected 借用至调用返回的期望值及 CID 字节。
     * @return 全部字段匹配时返回 true，否则返回 false。
     */
    [[nodiscard]] auto MatchesOwnerQuic(
        const Prism::Boundary::DatagramClassification &Actual,
        const OwnerQuicExpectation &Expected)
        -> bool
    {
        const auto BytesMatch = Actual.ConnectionIdBytes.size() == Expected.Cid.size() &&
            std::equal(Actual.ConnectionIdBytes.begin(), Actual.ConnectionIdBytes.end(),
                       Expected.Cid.begin());
        if (Actual.Kind != Prism::Boundary::DatagramKind::Quic ||
            Actual.Route != Expected.Route ||
            Actual.Error != Prism::Boundary::QuicHeaderError::None ||
            Actual.Version != Expected.Version)
        {
            return false;
        }
        std::uint64_t ExpectedCid = 0U;
        if (!Expected.Cid.empty())
        {
            ExpectedCid = OwnerCidHash(Expected.Cid);
        }
        return Actual.ConnectionId == ExpectedCid && BytesMatch;
    }

    /**
     * @brief 检查结果是否为截断数据报的预期分类。
     * @param Actual 借用至调用返回的分类结果。
     * @return 所有字段匹配时返回 true，否则返回 false。
     */
    [[nodiscard]] auto MatchesOwnerMalformed(
        const Prism::Boundary::DatagramClassification &Actual)
        -> bool
    {
        return Actual.Kind == Prism::Boundary::DatagramKind::Ordinary &&
            Actual.Route == Prism::Boundary::DatagramRoute::Malformed &&
            Actual.Error == Prism::Boundary::QuicHeaderError::Truncated &&
            Actual.Version == 0U && Actual.ConnectionId == 0U &&
            Actual.ConnectionIdBytes.empty();
    }

    /**
     * @brief 构造预期的 QUIC 数据报分类结果。
     * @param Route 期望路由。
     * @param Version QUIC 版本。
     * @param Cid 借用至调用返回的连接标识字节。
     * @return 包含 CID 副本及其哈希的分类结果。
     */
    [[nodiscard]] auto MakeOwnerQuic(
        const Prism::Boundary::DatagramRoute Route,
        const std::uint32_t Version,
        const std::span<const std::byte> Cid)
        -> Prism::Boundary::DatagramClassification
    {
        Prism::Boundary::DatagramClassification Result;
        Result.Kind = Prism::Boundary::DatagramKind::Quic;
        Result.Route = Route;
        Result.Version = Version;
        Result.ConnectionIdBytes.assign(Cid.begin(), Cid.end());
        Result.ConnectionId = 0U;
        if (!Cid.empty())
        {
            Result.ConnectionId = OwnerCidHash(Cid);
        }
        return Result;
    }

    /**
     * @brief 构造截断数据报的预期分类结果。
     * @return 带截断错误和空 CID 的分类结果。
     */
    [[nodiscard]] auto MakeOwnerMalformed()
        -> Prism::Boundary::DatagramClassification
    {
        return {Prism::Boundary::DatagramKind::Ordinary,
                0,
                Prism::Boundary::DatagramRoute::Malformed,
                Prism::Boundary::QuicHeaderError::Truncated,
                0,
                {}};
    }
}
