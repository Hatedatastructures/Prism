/**
 * @file PathState.hpp
 * @brief 原生 QUIC 路径地址与验证状态。
 */

#pragma once

#include <boost/asio/ip/udp.hpp>

#include <array>
#include <cstddef>
#include <cstring>
#include <ngtcp2/ngtcp2.h>
#include <optional>

namespace Prism::Quic::Detail
{
    /** @brief ngtcp2 已开始验证、但尚未提交给 authoritative path 的拥有型端点。 */
    struct PathCandidate final
    {
        /** @brief 本地端点。 */
        boost::asio::ip::udp::endpoint Local;
        /** @brief 对端端点。 */
        boost::asio::ip::udp::endpoint Peer;
    };

    /**
     * @brief 将 ngtcp2 地址复制为拥有型 UDP endpoint。
     * @param Address 同步借用的 native 地址。
     * @return 转换后的端点；地址缺失、过长或转换失败时返回空值。
     */
    [[nodiscard]] inline auto QuicEndpoint(const ngtcp2_addr& Address) noexcept
        -> std::optional<boost::asio::ip::udp::endpoint>
    {
        if (!Address.addr || Address.addrlen == 0U)
            return std::nullopt;
        boost::asio::ip::udp::endpoint Result;
        if (Address.addrlen > Result.capacity())
            return std::nullopt;
        try
        {
            std::memcpy(Result.data(), Address.addr, Address.addrlen);
            Result.resize(Address.addrlen);
        }
        catch (...)
        {
            return std::nullopt;
        }
        return Result;
    }

    /**
     * @brief 将本地与对端 UDP 端点写入 ngtcp2 路径存储。
     * @param Storage 调用方持有并在返回路径使用期间保持不变的路径存储。
     * @param Local 调用期间借用的本地端点。
     * @param Remote 调用期间借用的对端端点。
     * @return 指向 Storage 内部路径的指针，Storage 变化或销毁后失效。
     */
    [[nodiscard]] inline auto MakePath(ngtcp2_path_storage& Storage,
        const boost::asio::ip::udp::endpoint& Local, const boost::asio::ip::udp::endpoint& Remote)
        -> ngtcp2_path*
    {
        ngtcp2_path_storage_init(&Storage, reinterpret_cast<const ngtcp2_sockaddr*>(Local.data()),
            Local.size(), reinterpret_cast<const ngtcp2_sockaddr*>(Remote.data()), Remote.size(), nullptr);
        return &Storage.path;
    }

    /** @brief 同步回调使用的借用路径；只在 ngtcp2 调用栈内有效。 */
    struct PathValidationEvent final
    {
        /** @brief 借用的待验证路径。 */
        const ngtcp2_path* Path;
        /** @brief 借用的回退路径，可为空。 */
        const ngtcp2_path* Fallback;
        /** @brief ngtcp2 提供的验证结果。 */
        ngtcp2_path_validation_result Result;
    };

    /** @brief 连接 executor 上的固定容量已确认路径和正在验证的候选。 */
    struct PathState final
    {
        /**
         * @brief 比较两条路径的本地与对端地址。
         * @param Left 第一条路径。
         * @param Right 第二条路径。
         * @return 两端地址均相同时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto Matches(const PathCandidate& Left, const PathCandidate& Right)
            -> bool
        {
            return Left.Local == Right.Local && Left.Peer == Right.Peer;
        }

        /**
         * @brief 查询路径是否已确认。
         * @param Path 待查询的路径。
         * @return 存在于确认集合时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsConfirmed(const PathCandidate& Path) const
            -> bool
        {
            for (const auto& Item : Confirmed)
                if (Item && Matches(*Item, Path))
                    return true;
            return false;
        }

        /**
         * @brief 将路径放到确认集合首位。
         * @param Path 已确认的路径；容量不足时淘汰最旧项。
         */
        auto Confirm(const PathCandidate& Path)
            -> void
        {
            auto Index = Confirmed.size() - 1U;
            for (std::size_t Current = 0; Current < Confirmed.size(); ++Current)
            {
                if (Confirmed[Current] && Matches(*Confirmed[Current], Path))
                {
                    Index = Current;
                    break;
                }
            }
            for (; Index > 0U; --Index)
                Confirmed[Index] = Confirmed[Index - 1U];
            Confirmed[0] = Path;
        }

        /**
         * @brief 开始记录候选路径，忽略预期的回退探测。
         * @param Path 正在验证的路径。
         * @param HasFallback 本次验证是否携带回退路径。
         */
        auto Begin(const PathCandidate& Path, const bool HasFallback)
            -> void
        {
            // ngtcp2 1.25 成功验证后紧接着对已确认回退路径做 DONT_CARE 探测。
            const auto IsFallbackProbe = ExpectedFallback && !HasFallback && Matches(*ExpectedFallback, Path);
            ExpectedFallback.reset();
            if (IsFallbackProbe)
                return;
            for (auto& Item : Confirmed)
                if (Item && Matches(*Item, Path))
                    Item.reset();
            Candidate = Path;
        }

        /**
         * @brief 在读包期间记录已确认的预期回退路径。
         * @param Path 同步借用的路径；为空或转换失败时不记录。
         */
        auto ExpectFallback(const ngtcp2_path* Path)
            -> void
        {
            if (!Reading || !Path)
                return;
            const auto Local = QuicEndpoint(Path->local);
            const auto Peer = QuicEndpoint(Path->remote);
            if (!Local || !Peer)
                return;
            const PathCandidate Fallback{*Local, *Peer};
            if (IsConfirmed(Fallback))
                ExpectedFallback = Fallback;
        }

        /** @brief 结束读包并清除预期回退路径。 */
        auto EndRead() noexcept
            -> void
        {
            Reading = false;
            ExpectedFallback.reset();
        }

        /**
         * @brief 判断收到的路径是否可恢复为已确认活动路径。
         * @param Active 同步借用的当前活动路径。
         * @param Received 收包的本地及对端地址。
         * @return 无候选且活动路径与已确认的收包路径一致时返回 true，否则返回 false。
         */
        [[nodiscard]] auto CanRestore(const ngtcp2_path* Active, const PathCandidate& Received) const
            -> bool
        {
            if (Candidate || !Active)
                return false;
            const auto Local = QuicEndpoint(Active->local);
            const auto Peer = QuicEndpoint(Active->remote);
            if (!Local || !Peer)
                return false;
            return Matches({*Local, *Peer}, Received) && IsConfirmed(Received);
        }

        /** @brief 正在验证的候选路径。 */
        std::optional<PathCandidate> Candidate;
        /** @brief 本次读包预期的回退探测路径。 */
        std::optional<PathCandidate> ExpectedFallback;
        /** @brief 最近确认的路径，最新路径位于首位。 */
        std::array<std::optional<PathCandidate>, 5> Confirmed{};
        /** @brief 是否正在处理读包回调。 */
        bool Reading{false};
    };

} // namespace Prism::Quic::Detail
