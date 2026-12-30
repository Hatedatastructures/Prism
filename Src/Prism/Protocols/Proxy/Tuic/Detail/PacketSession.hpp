/**
 * @file PacketSession.hpp
 * @brief 单个 TUIC 连接的 UDP association 生命周期。
 */
#pragma once
#include <Prism/Contracts/Services/PayloadBudget.hpp>

#include <Prism/Protocols/Proxy/Tuic/Admission.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <expected>
#include <functional>
#include <memory>
#include <vector>

namespace Prism::Tuic
{
    /** @brief 单条 TUIC 连接的包任务和 association 生命周期。 */
    class DatagramSession final
    {
    public:
        /** @brief 包会话使用的载体、服务和报告上下文。 */
        struct Options final
        {
            /** @brief 会话任务和关闭操作使用的执行器。 */
            Net::any_io_executor Executor;
            /** @brief 包会话使用的共享载体。 */
            Prism::SharedIoTransport Transport;
            /** @brief 关联的原生包 provider 共享句柄。 */
            Prism::Quic::SharedDatagramProvider Provider{};
            /** @brief 创建 UDP association 的共享工厂。 */
            std::shared_ptr<Prism::Contract::DatagramAssociationFactory> Associations;
            /** @brief 接收流量和会话完成报告的回调。 */
            std::function<void(DatagramSessionReport)> Report;
            /** @brief 当前连接的账户标识。 */
            Prism::AccountId AccountId{};
            /** @brief 在已认证账户下共享的传输额度。 */
            Prism::Contract::PayloadAccess Budget{};
            /** @brief 当前连接的请求元数据。 */
            Prism::Contract::RequestMetadata Metadata{};
            /** @brief 可用于承载 association 的执行器池。 */
            Prism::Contract::SharedQuicExecutorPool AssociationExecutors{};
            /** @brief 选择 association 执行器时使用的初始偏移。 */
            std::size_t AssociationExecutorOffset{0};
        };

        /**
         * @brief 接管包会话配置。
         * @param Value 按值传入的载体、服务和报告配置。
         */
        explicit DatagramSession(Options Value);

        /** @brief 释放会话对象持有的共享状态。 */
        ~DatagramSession();

        /**
         * @brief 包会话不可复制。
         * @param 1 不可复制的会话。
         */
        DatagramSession(const DatagramSession&) = delete;

        /**
         * @brief 包会话不可复制赋值。
         * @param 1 不可复制的会话。
         * @return 此操作不可调用。
         */
        auto operator=(const DatagramSession&) -> DatagramSession& = delete;

        /**
         * @brief 投递会话关闭请求。
         * @return 投递成功或会话已退休时成功；投递失败时返回错误。
         * @details 成功不表示子任务已排空。
         */
        [[nodiscard]] auto Close() noexcept
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 投递单个 association 的关闭请求。
         * @param Id 待关闭的 association 标识。
         * @return 投递成功或会话已退休时成功；投递失败时返回错误。
         * @details 成功不表示 association 已排空。
         */
        [[nodiscard]] auto Dissociate(std::uint16_t Id) noexcept
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 驱动包入口及其 association 任务。
         * @return 等待任务结束和清理尝试；成功无值，失败返回原因。
         */
        [[nodiscard]] auto Run()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 关闭会话并等待任务和 association 排空。
         * @return 等待本次排空尝试；成功无值，失败或需要重试时返回错误。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 查询会话是否标记为退休。
         * @return 已退休时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool;

    private:
        /** @brief 会话任务共享的内部状态。 */
        struct State;

        /**
         * @brief 保活状态并执行一次关闭和排空尝试。
         * @note 本轮子关联关闭失败时通知调用方重试，已退休关联不再等待。
         * @param Value 会话共享状态。
         * @return 等待尝试结束；成功无值，失败或需要重试时返回错误。
         */
        [[nodiscard]] static auto DrainOwned(std::shared_ptr<State> Value)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 会话任务共享的内部状态。 */
        std::shared_ptr<State> State_;
    };
} // namespace Prism::Tuic
