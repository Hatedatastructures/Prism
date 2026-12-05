/**
 * @file RunGenSnap.hpp
 * @brief Prism 一代完整运行时绑定及其服务图 owner。
 */
#pragma once

#include <Prism/Application/AcctCat.hpp>
#include <Prism/Application/Configuration/ConfigGen.hpp>
#include <Prism/Composition/Provider/ProvCat.hpp>
#include <Prism/Contract/Ingress/Datagram/DgramSel.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Fault/FailState.hpp>
#include <Prism/Foundation/Generation/Lifetime.hpp>
#include <Prism/Net/Dns/Resolver.hpp>
#include <Prism/Net/Services/WorkerDial.hpp>
#include <Prism/Runtime/Session/Services.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <atomic>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Application
{

    /** @brief 持有一代完整运行服务图，并负责该图的最终 Drain。 */
    class RuntimeGenerationServices final
    {
        /** @brief 一次代次服务排空的结果。 */
        using DrainResult = std::expected<void, Prism::Fault::Failure>;

        /** @brief 一次代次排空的共享回执，允许多个调用方等待同一结果。 */
        class DrainAttempt final : public std::enable_shared_from_this<DrainAttempt>
        {
            /** @brief 通知等待方读取排空结果的通道。 */
            using Signal = boost::asio::experimental::concurrent_channel<void(boost::system::error_code)>;

            /** @brief 持有一个等待方的通知通道。 */
            struct Waiter final
            {
                /**
                 * @brief 在指定执行器上创建等待方。
                 * @param Executor 等待通知所用的执行器。
                 */
                explicit Waiter(boost::asio::any_io_executor Executor) : Events(std::move(Executor), 1U)
                {
                }

                /** @brief 唤醒此等待方的通知通道。 */
                Signal Events;
            };

            /** @brief 登记在回执等待链上的节点。 */
            struct WaiterNode final
            {
                /** @brief 对等待方的弱引用，等待方退出后不延长其寿命。 */
                std::weak_ptr<Waiter> Value;
                /** @brief 等待链中的下一个节点。 */
                std::shared_ptr<WaiterNode> Next;
            };

        public:
            /** @brief 创建未发布的排空回执。 */
            DrainAttempt();

            /**
             * @brief 查询回执是否已经发布。
             * @return 已发布时返回 true，否则返回 false。
             */
            [[nodiscard]] auto IsPublished() const noexcept
                -> bool
            {
                return Waiters_.load(std::memory_order_acquire) == ClosedSentinel_;
            }

            /**
             * @brief 等待本次排空结果。
             * @return 已发布的结果；等待初始化或通知失败时返回相应错误。
             * @note 等待期间持有回执，等待方取消不会取消排空操作。
             */
            [[nodiscard]] auto Wait()
                -> boost::asio::awaitable<DrainResult>
            {
                return WaitPinned(shared_from_this());
            }

            /**
             * @brief 发布首次结果并唤醒已登记的等待方。
             * @param Value 本次排空的结果。
             */
            auto Publish(DrainResult Value) noexcept
                -> void;

        private:
            /**
             * @brief 将等待方登记到尚未发布的回执。
             * @param Value 要登记的等待方。
             * @return 登记成功返回 true；结果已发布返回 false。
             */
            auto RegisterWaiter(const std::shared_ptr<Waiter>& Value)
                -> bool;

            /**
             * @brief 持有回执并等待发布或等待失败。
             * @param Self 等待期间保活的回执。
             * @return 已发布的结果或等待过程中的错误。
             */
            [[nodiscard]] static auto WaitPinned(std::shared_ptr<DrainAttempt> Self)
                -> boost::asio::awaitable<DrainResult>;

            /**
             * @brief 通知一个已登记的等待方。
             * @param Value 要唤醒的等待方。
             */
            static auto Notify(const std::shared_ptr<Waiter>& Value) noexcept
                -> void;

            /** @brief 标记等待链已经关闭的哨兵。 */
            std::shared_ptr<WaiterNode> ClosedSentinel_;
            /** @brief 待通知链表头；发布后指向关闭哨兵。 */
            std::atomic<std::shared_ptr<WaiterNode>> Waiters_;
            /** @brief 发布给等待方的排空结果。 */
            DrainResult Result_{std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked})};
            /** @brief 标记是否已有调用方开始发布结果。 */
            std::atomic<bool> Publishing_{false};
        };

    public:
        /** @brief 创建待填充的空服务图。 */
        RuntimeGenerationServices() = default;

        /**
         * @brief 禁止复制服务图。
         * @param 1 被禁止复制的服务图。
         */
        RuntimeGenerationServices(const RuntimeGenerationServices&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的服务图。
         * @return 此操作已禁用。
         */
        auto operator=(const RuntimeGenerationServices&)
            -> RuntimeGenerationServices& = delete;

        /**
         * @brief 转移服务图及其当前退休状态。
         * @param Other 要转移的服务图。
         */
        RuntimeGenerationServices(RuntimeGenerationServices&& Other) noexcept
            : Session(std::move(Other.Session)), Providers(std::move(Other.Providers)),
              Resolver(std::move(Other.Resolver)), WorkerDials(std::move(Other.WorkerDials)),
              WorkerSessions(std::move(Other.WorkerSessions)), UseState(std::move(Other.UseState)),
              DatagramSelection(std::move(Other.DatagramSelection)), OwnResolver(Other.OwnResolver),
              OwnWorkerDials(Other.OwnWorkerDials), FirstFailure_(std::move(Other.FirstFailure_)),
              ProvidersRetired_(Other.ProvidersRetired_.load(std::memory_order_acquire)),
              ResolverRetired_(Other.ResolverRetired_.load(std::memory_order_acquire)),
              WorkerDialsRetired_(Other.WorkerDialsRetired_.load(std::memory_order_acquire)),
              DrainAttempt_(Other.DrainAttempt_.exchange({}, std::memory_order_acq_rel))
        {
        }

        /**
         * @brief 禁止移动赋值。
         * @param 1 被禁止移动赋值的服务图。
         * @return 此操作已禁用。
         */
        auto operator=(RuntimeGenerationServices&&)
            -> RuntimeGenerationServices& = delete;

        /**
         * @brief 查询当前代次尚未释放的使用租约数量。
         * @return 未完成的租约数；没有使用状态时返回零。
         */
        [[nodiscard]] auto OutstandingUses() const noexcept
            -> std::uint64_t
        {
            if (!UseState)
            {
                return 0U;
            }
            return UseState->Outstanding();
        }

        /**
         * @brief 排空代次服务，并保留需要记录的首个失败。
         * @return 等待本次排空结束；成功无值，失败时返回原因。
         * @note 调用方须保活服务图至操作结束；物理退休需另行查询。
         */
        [[nodiscard]] auto DrainOwnedServices() const
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 查询本服务图是否已完成物理退休。
         * @return 准入已关闭、租约归零且负责的服务已退休时返回 true，否则返回 false。
         */
        [[nodiscard]] auto PhysicalRetirementComplete() const noexcept
            -> bool;

        /**
         * @brief 读取该代排空过程记录的首个失败。
         * @return 已记录的失败；没有记录时为空。
         */
        [[nodiscard]] auto FirstDrainFailure() const
            -> std::optional<Prism::Fault::Failure>
        {
            if (!FirstFailure_)
            {
                return {};
            }
            const auto Failure = FirstFailure_->Load();
            if (Failure.Failed())
            {
                return Failure;
            }
            return {};
        }

        /** @brief 该代会话共享的服务。 */
        Prism::Runtime::SharedSessionServices Session;
        /** @brief 该代绑定的协议提供者目录。 */
        std::shared_ptr<Prism::Composition::Provider::BoundCat> Providers;
        /** @brief 该代使用的 DNS 解析器。 */
        std::shared_ptr<Prism::Network::Dns::Resolver> Resolver;
        /** @brief 各 worker 使用的拨号服务。 */
        std::vector<std::shared_ptr<Prism::Network::Services::WorkerDial>> WorkerDials;
        /** @brief 各 worker 的会话服务配置。 */
        std::vector<Prism::Runtime::SessionServices> WorkerSessions;
        /** @brief 该代准入和使用租约的共享状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState;
        /** @brief 该代数据报入口的选择快照。 */
        std::shared_ptr<const Prism::Contract::DgramSel> DatagramSelection;
        /** @brief 本服务图是否负责关闭解析器。 */
        bool OwnResolver{false};
        /** @brief 本服务图是否负责关闭各 worker 的拨号服务。 */
        bool OwnWorkerDials{false};

    private:
        /**
         * @brief 保留首个需要持久记录的排空失败。
         * @param Cause 待检查的失败原因。
         */
        auto PreserveFirstFailure(const Prism::Fault::Failure Cause) const
            -> void;

        /**
         * @brief 关闭并排空协议提供者，记录退休状态与失败。
         * @return 等待该次关闭和排空尝试结束；退休状态和持久失败保存在服务图。
         */
        auto DrainProviderOwner() const
            -> boost::asio::awaitable<void>;

        /**
         * @brief 在本图负责时关闭解析器并记录结果。
         * @return 等待本次解析器停机尝试结束；非本图所有时直接结束。
         */
        auto DrainResolverOwner() const
            -> boost::asio::awaitable<void>;

        /**
         * @brief 在本图负责时关闭各 worker 拨号服务并记录结果。
         * @return 等待本次各拨号服务停机尝试结束；非本图所有时直接结束。
         */
        auto DrainWorkerDialOwners() const
            -> boost::asio::awaitable<void>;

        /**
         * @brief 执行一次服务图排空尝试。
         * @return 等待本次尝试结束；成功无值，失败时返回原因。
         */
        [[nodiscard]] auto DrainAttemptOnce() const
            -> boost::asio::awaitable<DrainResult>;

        /** @brief 保存首次需要持久记录的排空失败。 */
        std::shared_ptr<Prism::Fault::FailState> FirstFailure_{
            std::make_shared<Prism::Fault::FailState>()};
        /** @brief 协议提供者是否已完成物理退休。 */
        mutable std::atomic<bool> ProvidersRetired_{false};
        /** @brief 本图负责的解析器是否已退休。 */
        mutable std::atomic<bool> ResolverRetired_{false};
        /** @brief 本图负责的 worker 拨号服务是否均已退休。 */
        mutable std::atomic<bool> WorkerDialsRetired_{false};
        /** @brief 正在执行或最近完成的共享排空回执。 */
        mutable std::atomic<std::shared_ptr<DrainAttempt>> DrainAttempt_;
    };

    /** @brief 在发布前准备服务图，并通过 Freeze 转移完整图。 */
    class PreparedRuntimeGenerationServices final
    {
    public:
        /** @brief 创建待填充的服务图。 */
        PreparedRuntimeGenerationServices() = default;

        /**
         * @brief 禁止复制待发布服务图。
         * @param 1 被禁止复制的准备对象。
         */
        PreparedRuntimeGenerationServices(const PreparedRuntimeGenerationServices&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的准备对象。
         * @return 此操作已禁用。
         */
        auto operator=(const PreparedRuntimeGenerationServices&)
            -> PreparedRuntimeGenerationServices& = delete;

        /**
         * @brief 移动待发布服务图及冻结状态。
         * @param 1 要移动的准备对象。
         */
        PreparedRuntimeGenerationServices(PreparedRuntimeGenerationServices&&) noexcept = default;

        /**
         * @brief 声明默认移动赋值；当前服务图不支持移动赋值。
         * @param 1 要移动的准备对象。
         * @return 此操作当前不可用。
         */
        auto operator=(PreparedRuntimeGenerationServices&&) noexcept
            -> PreparedRuntimeGenerationServices& = default;

        /**
         * @brief 获取待填充的服务图。
         * @return 服务图的可写引用，有效期不超过本对象；冻结成功后图已移出。
         */
        [[nodiscard]] auto Graph() noexcept
            -> RuntimeGenerationServices&
        {
            return Graph_;
        }

        /**
         * @brief 排空准备中的服务图。
         * @return 等待排空结束；成功无值，失败时返回原因。
         * @note 调用方须保活本对象至操作结束。
         */
        [[nodiscard]] auto DrainOwnedServices() const
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            co_return co_await Graph_.DrainOwnedServices();
        }

        /**
         * @brief 查询准备中的服务图是否已完成物理退休。
         * @return 已完成退休时返回 true，否则返回 false。
         */
        [[nodiscard]] auto PhysicalRetirementComplete() const noexcept
            -> bool
        {
            return Graph_.PhysicalRetirementComplete();
        }

        /**
         * @brief 校验并移出待发布服务图。
         * @return 成功返回服务图；重复冻结或图不完整时返回错误。
         */
        [[nodiscard]] auto Freeze() &&
            -> std::expected<RuntimeGenerationServices, Prism::Fault::Failure>;

    private:
        /** @brief 正在准备的服务图。 */
        RuntimeGenerationServices Graph_;
        /** @brief 是否已成功移出服务图。 */
        bool Frozen_{false};
    };

    /** @brief GenPublish 原子发布的配置、账户及冻结服务图。 */
    class RunGenSnap final : public Prism::Foundation::GenerationLifetime
    {
    public:
        /**
         * @brief 创建包含配置、账户和服务图的代次快照。
         * @param ConfigurationValue 配置代次。
         * @param AccountsValue 账户目录。
         * @param ServicesValue 已准备的服务图。
         */
        RunGenSnap(Configuration::SharedConfigurationGeneration ConfigurationValue,
                                  AcctCat AccountsValue, RuntimeGenerationServices ServicesValue)
            : Generation(std::move(ConfigurationValue)), Accounts(std::move(AccountsValue)),
              Services(std::move(ServicesValue))
        {
        }

        /**
         * @brief 查询快照的配置代次标识。
         * @return 配置代次标识；没有配置代次时返回空标识。
         */
        [[nodiscard]] auto Id() const noexcept
            -> Prism::GenerationId override
        {
            if (!Generation)
            {
                return {};
            }
            return Generation->Id();
        }

        /**
         * @brief 查询该代尚未释放的使用租约数量。
         * @return 未完成的租约数；没有使用状态时返回零。
         */
        [[nodiscard]] auto OutstandingUses() const noexcept
            -> std::uint64_t
        {
            return Services.OutstandingUses();
        }

        /**
         * @brief 查询该代是否存在使用状态且租约已归零。
         * @return 满足条件返回 true，否则返回 false。
         * @note 物理退休状态需另行查询。
         */
        [[nodiscard]] auto CanRetire() const noexcept
            -> bool
        {
            if (!Services.UseState)
            {
                return false;
            }
            return OutstandingUses() == 0U;
        }

        /**
         * @brief 排空快照持有的服务图。
         * @return 等待排空结束；成功无值，失败时返回原因。
         * @note 调用方须保活本对象至操作结束；失败时可重试。
         */
        [[nodiscard]] auto DrainOwnedServices() const
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            co_return co_await Services.DrainOwnedServices();
        }

        /**
         * @brief 查询服务图是否已完成物理退休。
         * @return 已完成退休时返回 true，否则返回 false。
         */
        [[nodiscard]] auto PhysicalRetirementComplete() const noexcept
            -> bool
        {
            return Services.PhysicalRetirementComplete();
        }

        /**
         * @brief 查询该代排空过程记录的首个失败。
         * @return 已记录的失败；没有记录时为空。
         */
        [[nodiscard]] auto FirstDrainFailure() const
            -> std::optional<Prism::Fault::Failure>
        {
            return Services.FirstDrainFailure();
        }

        /** @brief 该快照使用的配置代次。 */
        const Configuration::SharedConfigurationGeneration Generation;
        /** @brief 该快照使用的账户目录。 */
        const AcctCat Accounts;
        /** @brief 该快照持有的服务图。 */
        const RuntimeGenerationServices Services;
    };

    /** @brief 对不可变代次快照的共享所有权。 */
    using SharedRuntimeGenerationSnapshot = std::shared_ptr<const RunGenSnap>;

} // namespace Prism::Application
