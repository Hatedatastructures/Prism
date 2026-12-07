/** @file MuxProbe.hpp @brief provider 退休场景的 mux 取消与关闭观察。 */
#pragma once

#include <Prism/Contracts/Transport/MuxSession.hpp>
#include <Prism/Infra/Fault/Failure.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <expected>
#include <memory>
#include <TestSupport/Prism/Ingress/MockTrans.hpp>
#include <utility>

namespace Prism::Testing
{
    namespace Net = boost::asio;

    /** @brief 记录 provider 正常退休时是否把关闭误发成显式取消。 */
    class MuxProbe final : public Prism::Contract::MuxSession
    {
    public:
        /**
         * @brief 创建记录正常退休调用的 Mux 会话夹具。
         * @param Transport 按值共享持有的模拟传输。
         */
        explicit MuxProbe(std::shared_ptr<Prism::MockTrans> Transport)
            : Transport_(std::move(Transport)), Activity_(Transport_->Activity())
        {
        }

        /**
         * @brief 获取模拟传输的活动 owner。
         * @return 共享持有的模拟传输活动。
         */
        [[nodiscard]] auto Activity() const
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            return Activity_;
        }

        /**
         * @brief 立即完成接口要求但不运行根会话。
         * @param 1 未使用的根请求。
         * @return 等待结束并返回成功空结果。
         */
        [[nodiscard]] auto Run(Prism::Contract::MuxRootRequest)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /**
         * @brief 查询共享活动是否已物理退休。
         * @return 活动存在且已退休时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Activity_ && Activity_->IsRetired();
        }

        /** @brief 记录一次显式取消调用。 */
        auto Cancel() noexcept
            -> void override
        {
            ++CancelCalls_;
        }

        /** @brief 记录一次关闭调用并请求模拟传输关闭。 */
        auto Close() noexcept
            -> void override
        {
            ++CloseCalls_;
            (void)Transport_->Close();
        }

        /**
         * @brief 查询显式取消调用次数。
         * @return 已记录的 Cancel 调用次数。
         */
        [[nodiscard]] auto CancelCalls() const noexcept
            -> std::size_t
        {
            return CancelCalls_;
        }

        /**
         * @brief 查询正常关闭调用次数。
         * @return 已记录的 Close 调用次数。
         */
        [[nodiscard]] auto CloseCalls() const noexcept
            -> std::size_t
        {
            return CloseCalls_;
        }

    private:
        /** @brief 夹具共享持有的模拟传输。 */
        std::shared_ptr<Prism::MockTrans> Transport_;
        /** @brief 模拟传输暴露的活动 owner。 */
        std::shared_ptr<Prism::Contract::TransportAction> Activity_;
        /** @brief 已观察到的显式取消次数。 */
        std::size_t CancelCalls_{0U};
        /** @brief 已观察到的正常关闭次数。 */
        std::size_t CloseCalls_{0U};
    };
} // namespace Prism::Testing
