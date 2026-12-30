/**
 * @file SessionResult.hpp
 * @brief 管理 provider ticket 拥有的 carriers 与协议 root。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Common/Provider/Attempt.hpp>
#include <Prism/Protocols/Common/Provider/Root.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <array>
#include <atomic>
#include <cstddef>
#include <expected>
#include <memory>

namespace Prism::Protocols
{
    namespace Asio = boost::asio;

    /**
     * @brief 一个 provider ticket 的固定容量 transport 与 root resource owner。
     * @details 负责载体关闭、排空与物理退休核验。
     * @note 接入和重试由持有本对象的票据负责。
     */
    class SessionResult final
    {
        /** @brief 多路复用根资源的共享所有者。 */
        using Root = std::shared_ptr<ProviderRoot::RootOwner>;
        /** @brief 一次会话资源排空的结果。 */
        using DrainResult = Detail::ProviderSessionDrainResult;

    public:
        /**
         * @brief 保存入站载体到第一个登记槽。
         * @param Inbound 入站载体的共享句柄。
         */
        explicit SessionResult(Prism::SharedIoTransport Inbound) noexcept;

        /**
         * @brief 登记需要关闭和排空的载体。
         * @param Transport 非空载体的共享句柄；重复登记直接成功。
         * @return 成功表示已登记；空句柄或固定槽已满时返回错误。
         * @note 调用方须串行登记载体。
         */
        [[nodiscard]] auto Track(const Prism::SharedIoTransport& Transport)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 请求关闭协议根，不等待排空。
         * @param RootValue 可为空的协议根。
         */
        auto CloseRootOnly(const Root& RootValue) noexcept
            -> void
        {
            CloseRoot(RootValue);
        }

        /**
         * @brief 请求协议根和已登记载体关闭，不等待排空。
         * @param RootValue 可为空的协议根。
         * @return 保留的载体关闭错误；没有错误时为成功值。
         * @note 可重试错误可被后续错误替换。
         */
        auto Close(const Root& RootValue) noexcept
            -> Prism::Fault::Failure;

        /**
         * @brief 请求载体关闭，按需先取消在途操作。
         * @param Transport 要关闭的载体；为空或已退休时无需操作。
         * @param CancelInFlight 是否先请求取消。
         * @return 保留的取消或关闭错误；没有错误时为成功值。
         * @note 可重试错误可被后续错误替换。
         */
        auto CloseTransport(const Prism::SharedIoTransport& Transport, bool CancelInFlight) noexcept
            -> Prism::Fault::Failure;

        /**
         * @brief 在指定执行器上排空协议根和已登记载体。
         * @param RootValue 协议根的共享句柄；须保持有效至协程完成。
         * @param Executor 执行器；须保持有效至协程完成。
         * @return 等待排空尝试；分别返回物理完成状态和保留的错误。
         */
        [[nodiscard]] auto Drain(const Root& RootValue, const Asio::any_io_executor& Executor)
            -> Asio::awaitable<DrainResult>;

        /**
         * @brief 核验协议根与所有已登记载体的物理退休回执。
         * @param RootValue 可为空的协议根。
         * @return 所有相关活动均已退休时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired(const Root& RootValue) const noexcept
            -> bool;

        /** @brief 清空登记槽；调用方须先确认资源已退休。 */
        auto Release() noexcept
            -> void;

    private:
        /**
         * @brief 按 provider 排空规则保留或替换已有错误。
         * @param[in,out] Primary 当前保留的失败。
         * @param Next 新观察到的失败。
         */
        static auto PreserveFailure(Prism::Fault::Failure& Primary,
            const Prism::Fault::Failure& Next) noexcept
            -> void;

        /**
         * @brief 检查非空协议根的资源是否已物理退休。
         * @param RootValue 非空的协议根。
         * @return 根的活动及所需多路复用退休条件均满足时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto RootRetired(const Root& RootValue) noexcept
            -> bool;

        /**
         * @brief 请求关闭协议根拥有的包和多路复用会话。
         * @param RootValue 协议根；为空时不操作。
         */
        static auto CloseRoot(const Root& RootValue) noexcept
            -> void;

        /**
         * @brief 封止并排空一个载体活动。
         * @param Activity 活动句柄；为空时报告未完成和 Blocked。
         * @return 等待排空尝试，交付物理退休状态和错误。
         */
        [[nodiscard]] static auto DrainActivity(
            const std::shared_ptr<Prism::Contract::TransportAction>& Activity)
            -> Asio::awaitable<DrainResult>;

        /**
         * @brief 排空协议根中拥有的会话活动。
         * @param RootValue 借用至协程完成的协议根；可为空。
         * @return 等待排空尝试，交付物理退休状态和错误。
         */
        [[nodiscard]] static auto DrainRoot(const Root& RootValue)
            -> Asio::awaitable<DrainResult>;

        /**
         * @brief 排空载体的活动并核对退休状态。
         * @param Transport 借用至协程完成的载体句柄；为空时报告 Blocked。
         * @return 等待排空尝试，交付物理退休状态和错误。
         */
        [[nodiscard]] static auto DrainTransport(const Prism::SharedIoTransport& Transport)
            -> Asio::awaitable<DrainResult>;

        /** @brief 按登记顺序持有待关闭和排空的固定载体槽。 */
        std::array<std::atomic<Prism::SharedIoTransport>, 4> Tracked_{};
        /** @brief 已发布载体槽的数量。 */
        std::atomic<std::size_t> TrackedCount_{0U};
    };
} // namespace Prism::Protocols
