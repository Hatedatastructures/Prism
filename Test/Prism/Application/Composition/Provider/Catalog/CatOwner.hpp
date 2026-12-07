/** @file CatOwner.hpp @brief catalog 退休测试的脚本化 carrier owner。 */
#pragma once

#include <Prism/Contracts/Services/Stream.hpp>
#include <Prism/Contracts/Transport/Catalog.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <expected>
#include <optional>
#include <utility>

namespace
{
    /** @brief 按测试脚本返回 Drain 结果并独立报告物理退休的 carrier owner。 */
    class CatOwner final : public Prism::Contract::TransportCatalog
    {
    public:
        /** @brief 记录一次关闭调用；此夹具不执行实际关闭。 */
        auto Close() noexcept
            -> void override
        {
            ++CloseCalls_;
        }

        /**
         * @brief 读取脚本设置的退休状态。
         * @return 已标记退休时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Retired_;
        }

        /**
         * @brief 设置下一次 Drain 的失败与退休状态变化。
         * @param Failure 下次返回的失败值。
         * @param Retire 为 true 时在返回失败前标记已退休。
         */
        auto FailNext(Prism::Fault::Failure Failure, const bool Retire)
            -> void
        {
            NextFailure_ = std::move(Failure);
            RetireAfterFailure_ = Retire;
        }

        /** @brief 在下次 Drain 前独立发布已退休状态。 */
        auto RetireBeforeDrain() noexcept
            -> void
        {
            Retired_ = true;
        }

        /**
         * @brief 查询排空调用次数。
         * @return 已开始执行的 Drain 次数。
         */
        [[nodiscard]] auto DrainCalls() const noexcept
            -> std::size_t
        {
            return DrainCalls_;
        }

        /**
         * @brief 查询关闭调用次数。
         * @return 已执行的 Close 次数。
         */
        [[nodiscard]] auto CloseCalls() const noexcept
            -> std::size_t
        {
            return CloseCalls_;
        }

        /**
         * @brief 消费一次脚本失败或标记退休并返回成功。
         * @return 等待后返回预设失败；无预设失败时返回成功并标记退休。
         */
        auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            ++DrainCalls_;
            if (NextFailure_)
            {
                auto Failure = std::move(*NextFailure_);
                NextFailure_.reset();
                if (RetireAfterFailure_)
                {
                    Retired_ = true;
                }
                RetireAfterFailure_ = false;
                co_return std::unexpected(std::move(Failure));
            }
            Retired_ = true;
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

    private:
        /** @brief 下次排空应返回的可选失败。 */
        std::optional<Prism::Fault::Failure> NextFailure_;
        /** @brief 失败时是否同时标记退休。 */
        bool RetireAfterFailure_{false};
        /** @brief 已观察的脚本退休状态。 */
        bool Retired_{false};
        /** @brief 排空调用次数。 */
        std::size_t DrainCalls_{0};
        /** @brief 关闭调用次数。 */
        std::size_t CloseCalls_{0};
    };

    /** @brief 构造携带有界字节池的真实流接入输入。 */
    [[nodiscard]] inline auto MakeStreamAcceptInput(Prism::SharedIoTransport Inbound,
        Prism::Contract::RequestMetadata Metadata = {})
        -> Prism::Contract::StreamAcceptInput
    {
        return {std::move(Inbound), std::move(Metadata),
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 8})};
    }
} // namespace
