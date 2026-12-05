/**
 * @file TuicLife.hpp
 * @brief 等待 TUIC stream chain 中协议连接与 QUIC provider 的关闭完成。
 */
#pragma once

#include <boost/asio/awaitable.hpp>

#include <array>
#include <cstddef>
#include <expected>
#include <memory>

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Transport/IoCarrier.hpp>

namespace Prism::Testing::TuicInterop::Detail
{
    namespace Net = boost::asio;

    using DrainResult = std::expected<void, Prism::Fault::Failure>;

    /**
     * @brief 保留关闭链上最先出现的错误。
     * @param[in,out] FirstFailure 已保存的结果；仍成功时可被首次失败替换。
     * @param Candidate 本次关闭或排空结果。
     */
    inline auto PreserveDrainFailure(DrainResult &FirstFailure, DrainResult Candidate)
        -> void
    {
        if (!Candidate && FirstFailure)
        {
            FirstFailure = std::unexpected(Candidate.error());
        }
    }

    /**
     * @brief 关闭最外层传输并等待链上活动排空。
     * @param Owner 最外层传输指针的引用，须保持有效直至协程完成。
     * @param Lower 底层传输指针的引用，须保持有效直至协程完成；只排空，不单独关闭。
     * @return 等待所有可用活动排空；成功返回成功结果，否则返回首个错误。
     * @details 关闭失败时仍等待可用活动。
     */
    [[nodiscard]] inline auto CloseAndDrainStreamChain(
        const std::shared_ptr<Prism::IoCarrier> &Owner,
        const std::shared_ptr<Prism::IoCarrier> &Lower)
        -> Net::awaitable<DrainResult>
    {
        if (!Owner)
        {
            co_return std::unexpected(
                Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }

        DrainResult FirstFailure{};
        PreserveDrainFailure(FirstFailure, Owner->Close());

        const std::array<std::shared_ptr<Prism::IoCarrier>, 2> Chain{Owner, Lower};
        for (std::size_t Index = 0; Index < Chain.size(); ++Index)
        {
            const auto &Carrier = Chain[Index];
            if (!Carrier || (Index == 1U && Carrier == Owner))
            {
                continue;
            }
            const auto Activity = Carrier->Activity();
            if (!Activity)
            {
                PreserveDrainFailure(FirstFailure, std::unexpected(
                    Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument}));
                continue;
            }
            PreserveDrainFailure(FirstFailure, co_await Activity->Drain());
        }
        co_return FirstFailure;
    }

    /**
     * @brief 关闭 TUIC 连接并等待连接和底层传输活动排空。
     * @tparam Connection 提供 Underlying 的连接类型。
     * @param Owner 连接指针的引用，须保持有效直至协程完成。
     * @return 等待排空后返回结果；空连接或关闭、排空失败时返回错误。
     */
    template <class Connection>
    [[nodiscard]] inline auto CloseAndDrainTuicConnection(
        const std::shared_ptr<Connection> &Owner)
        -> Net::awaitable<DrainResult>
    {
        if (!Owner)
        {
            co_return std::unexpected(
                Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        const auto Lower = Owner->Underlying();
        const auto ConnectionOwner = std::static_pointer_cast<Prism::IoCarrier>(Owner);
        co_return co_await CloseAndDrainStreamChain(ConnectionOwner, Lower);
    }
} // namespace Prism::Testing::TuicInterop::Detail
