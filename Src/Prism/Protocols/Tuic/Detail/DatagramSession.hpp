/** @file DatagramSession.hpp @brief 单个 TUIC 连接的 UDP association 生命周期。 */
#pragma once

#include <Prism/Protocols/Tuic/Admission.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <expected>
#include <functional>
#include <memory>
#include <vector>

namespace Prism::Tuic
{
    /** @brief admission 拥有的独立数据报任务；全部方法在 admission strand 调用。 */
    class DatagramSession final
    {
    public:
        struct Options final
        {
            Net::any_io_executor Executor;
            Prism::SharedTransmission Transport;
            Prism::Quic::SharedDatagramProvider Provider{};
            std::shared_ptr<Prism::Contract::DatagramAssociationFactory> Associations;
            std::function<void(DatagramSessionReport)> Report;
            Prism::AccountId AccountId{};
            Prism::Contract::RequestMetadata Metadata{};
            Prism::Contract::SharedQuicExecutorPool AssociationExecutors{};
            std::size_t AssociationExecutorOffset{0};
        };

        explicit DatagramSession(Options Value);
        ~DatagramSession();
        DatagramSession(const DatagramSession&) = delete;
        auto operator=(const DatagramSession&) -> DatagramSession& = delete;

        /** @brief 请求停止全部子任务和载体；失败时 owner 必须保留以重试。 */
        [[nodiscard]] auto Close() noexcept -> std::expected<void, Prism::Fault::Failure>;
        /** @brief 封止一个 association；真实关闭与任务 join 仍由会话持有。 */
        [[nodiscard]] auto Dissociate(std::uint16_t Id) noexcept
            -> std::expected<void, Prism::Fault::Failure>;
        /** @brief 驱动入口、association 和回复任务；完成前 join 全部子任务。 */
        [[nodiscard]] auto Run() -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;
        /** @brief Run 完成后重试关闭并等待所有 association 真正 drain。 */
        [[nodiscard]] auto Drain() -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;
        [[nodiscard]] auto IsRetired() const noexcept -> bool;

    private:
        struct State;
        [[nodiscard]] static auto DrainOwned(std::shared_ptr<State> Value)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

        std::shared_ptr<State> State_;
    };
} // namespace Prism::Tuic
