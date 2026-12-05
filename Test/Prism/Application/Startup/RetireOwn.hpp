/** @file RetireOwn.hpp @brief 停机退休测试的代次租约和重试 owner。 */
#pragma once

#include <Prism/Contract/Ingress/CarrCatOwn.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Generation/Lifetime.hpp>

#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <expected>
#include <optional>
#include <utility>

namespace
{
    /** @brief 排空后释放代次租约的提供者测试 owner。 */
    class LeaseReleasingProviderOwner final : public Prism::Contract::CarrCatOwn
    {
    public:
        using Result = std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 接管用于测试退休顺序的代次租约。
         * @param Lease 按值转入的代次使用租约。
         */
        explicit LeaseReleasingProviderOwner(Prism::Foundation::GenerationUseLease Lease)
            : Lease_(std::move(Lease))
        {
        }

        /** @brief 标记已收到关闭请求，不释放租约。 */
        auto Close() noexcept
            -> void override
        {
            Closed_ = true;
        }

        /**
         * @brief 已关闭时释放代次租约并标记退休。
         * @return 等待后已关闭时返回成功；未关闭返回 Blocked 且保留租约。
         */
        [[nodiscard]] auto Drain()
            -> boost::asio::awaitable<Result> override
        {
            DrainCalled_ = true;
            if (!Closed_)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            Lease_.reset();
            Retired_ = true;
            co_return Result{};
        }

        /**
         * @brief 查询本夹具是否已标记退休。
         * @return 退休标志已设置时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Retired_;
        }

        /**
         * @brief 查询是否已调用 Close。
         * @return 已调用时为 true，否则为 false。
         */
        [[nodiscard]] auto CloseCalled() const noexcept
            -> bool
        {
            return Closed_;
        }

        /**
         * @brief 查询是否已执行 Drain。
         * @return 已执行时为 true，否则为 false。
         */
        [[nodiscard]] auto DrainCalled() const noexcept
            -> bool
        {
            return DrainCalled_;
        }

    private:
        /** @brief 关闭后排空时释放的代次租约。 */
        std::optional<Prism::Foundation::GenerationUseLease> Lease_;
        /** @brief 是否已收到关闭请求。 */
        bool Closed_{false};
        /** @brief 是否已执行排空。 */
        bool DrainCalled_{false};
        /** @brief 是否已完成夹具的租约释放。 */
        bool Retired_{false};
    };

    /** @brief 按排空总次数注入失败并在成功时退休的测试 owner。 */
    class RetryableProviderOwner final : public Prism::Contract::CarrCatOwn
    {
    public:
        using Result = std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 设置第一次排空且已关闭时返回的失败码。
         * @param FirstFailure 预设失败码，默认 Canceled。
         */
        explicit RetryableProviderOwner(const Prism::Fault::Code FirstFailure = Prism::Fault::Code::Canceled)
            : FirstFailure_(FirstFailure)
        {
        }

        /** @brief 标记已收到关闭请求。 */
        auto Close() noexcept
            -> void override
        {
            Closed_ = true;
        }

        /**
         * @brief 记录排空并按调用次数模拟失败或退休。
         * @return 等待后未关闭返回 Blocked；首次调用已关闭时返回预设失败，之后返回成功并标记退休。
         * @note 未关闭时的调用也计入次数，可能影响后续返回值。
         */
        [[nodiscard]] auto Drain()
            -> boost::asio::awaitable<Result> override
        {
            ++DrainCalls_;
            if (!Closed_)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            if (DrainCalls_ == 1U)
            {
                co_return std::unexpected(Prism::Fault::Failure{FirstFailure_});
            }
            Retired_ = true;
            co_return Result{};
        }

        /**
         * @brief 查询本夹具是否已标记退休。
         * @return 退休标志已设置时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Retired_;
        }

        /**
         * @brief 查询已执行的排空次数。
         * @return 包含未关闭失败的全部 Drain 调用次数。
         */
        [[nodiscard]] auto DrainCalls() const noexcept
            -> std::size_t
        {
            return DrainCalls_;
        }

    private:
        /** @brief 第一次排空且已关闭时使用的失败码。 */
        Prism::Fault::Code FirstFailure_;
        /** @brief 已执行的排空调用次数。 */
        std::size_t DrainCalls_{0U};
        /** @brief 是否已收到关闭请求。 */
        bool Closed_{false};
        /** @brief 是否已标记退休。 */
        bool Retired_{false};
    };
} // namespace
