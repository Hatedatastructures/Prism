/** @file RootReg.hpp @brief 以预创建节点强持有未退休 mux root。 */
#pragma once
#include <Prism/Protocols/Mux/Root/RootSess.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Fault/FailState.hpp>
#include <boost/system/system_error.hpp>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <system_error>
#include <utility>

namespace Prism::Mux::Detail
{
    /** @brief 持有已登记的 mux 根会话并协调其关闭。 */
    class RootReg final
    {
        /** @brief 登记门控中表示已封止的最高位。 */
        static constexpr std::uint64_t ClosedMask = std::uint64_t{1} << 63U;
        /** @brief 登记门控中记录在途票据数量的位掩码。 */
        static constexpr std::uint64_t RegistrationMask = ~ClosedMask;

    public:
        /** @brief 保持冷创建登记未完成，直到 RootBind 已转交完整 Plane。 */
        class Registration final
        {
        public:
            /**
             * @brief 尝试在门控中预约一张登记票据。
             * @param[in,out] Value 借用的登记门控，须活至票据销毁。
             */
            explicit Registration(std::atomic_uint64_t &Value) noexcept;

            /**
             * @brief 禁止复制登记票据。
             * @param 1 不可复制的票据。
             */
            Registration(const Registration &) = delete;

            /**
             * @brief 禁止复制赋值登记票据。
             * @param 1 不可复制的票据。
             * @return 此赋值操作被禁用，不返回结果。
             */
            auto operator=(const Registration &)
                -> Registration & = delete;

            /**
             * @brief 移交登记票据及其预约状态。
             * @param[in,out] Other 移出预约状态的票据。
             */
            Registration(Registration &&Other) noexcept;

            /**
             * @brief 禁止移动赋值登记票据。
             * @param 1 不可赋值的票据。
             * @return 此赋值操作被禁用，不返回结果。
             */
            auto operator=(Registration &&)
                -> Registration & = delete;

            /** @brief 持有预约时归还登记门控计数。 */
            ~Registration();
            /**
             * @brief 查询票据是否持有登记预约。
             * @return 持有预约返回 true，否则返回 false。
             */
            explicit operator bool() const noexcept;

        private:
            friend class RootReg;
            /** @brief 借用的登记计数及封止门控。 */
            std::atomic_uint64_t &Gate;
            /** @brief 本票据是否持有尚未归还的预约。 */
            bool Active{false};
        };

    private:
        /** @brief 保存根会话登记门控、节点和排空失败状态。 */
        struct State final : RootRetirementOwner
        {
            /**
             * @brief 保存退休失败并收集已退休节点。
             * @param Failure 退休过程报告的失败。
             */
            auto Retire(Prism::Fault::Failure Failure) noexcept
                -> void override;

            /** @brief 从目录链表移除已退休的根会话节点。 */
            auto CollectRetired() noexcept
                -> void;

            /** @brief 原子保存封止标志和在途登记票据数。 */
            std::atomic_uint64_t RegistrationGate{0};
            /** @brief 已发布根会话节点链表的原子头指针。 */
            std::atomic<std::shared_ptr<RootRegistryNode>> Head;
            /** @brief 保存根会话退休过程的持久失败首因。 */
            Prism::Fault::FailState HistoricalFailure;
            /** @brief 本轮 Drain 已观察到的显式取消；与不可重试的持久失败分开保存。 */
            Prism::Fault::FailState AttemptCancellation;
        };

        /** @brief 持有尚待发布的根会话登记节点。 */
        struct PendingRootOwner final
        {
            /**
             * @brief 持有尚待发布的根会话节点。
             * @param Value 按值持有的登记节点。
             */
            explicit PendingRootOwner(std::shared_ptr<RootRegistryNode> Value) noexcept;

            /** @brief 未发布时释放节点中持有的根所有者。 */
            ~PendingRootOwner();
            /** @brief 等待发布的根会话登记节点。 */
            std::shared_ptr<RootRegistryNode> Node;
            /** @brief 节点是否已发布到目录。 */
            bool Published{false};
        };

        /**
         * @brief 将异常转换为退休过程使用的失败事实。
         * @param Failure 待转换的异常指针，可为空。
         * @return 系统异常保留原生错误，其他异常或空指针返回 IoError。
         */
        [[nodiscard]] static auto FailureFromException(std::exception_ptr Failure) noexcept
            -> Prism::Fault::Failure;

    public:
        /** @brief 创建空的根会话目录。 */
        RootReg();

        /**
         * @brief 在构造根会话前取得登记票据。
         * @return 成功返回票据；目录已封止或票据容量耗尽时返回空值。
         */
        [[nodiscard]] auto BeginRegistration()
            -> std::optional<Registration>;

        /**
         * @brief 使用本目录的登记票据发布根会话节点。
         * @param Ticket 本目录尚未结束的登记票据。
         * @param Root 带预留登记节点的根会话。
         * @return 发布成功返回 true；票据、会话或登记节点无效时返回 false。
         */
        [[nodiscard]] auto Register(
            const Registration &Ticket,
            const std::shared_ptr<RootSess> &Root)
            -> bool;

        /** @brief 封止新注册；取消活动 root，并正常关闭尚未运行的 root。 */
        auto Close() noexcept
            -> void;

        /** @brief 封止新注册并对全部活动 root 发出正常关闭请求。 */
        auto CloseForDrain() noexcept
            -> void;

        /**
         * @brief 查询是否已封止登记。
         * @return 已封止返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsClosed() const noexcept
            -> bool;

        /**
         * @brief 查询目录是否已经退休。
         * @return 已封止、无登记中请求且目录为空时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool;

        /**
         * @brief 查询根会话已发布的持久终态首因。
         * @return 首个持久失败；无失败时返回成功值，不包含本轮取消。
         */
        [[nodiscard]] auto DrainFailure() const noexcept
            -> Prism::Fault::Failure;

        /**
         * @brief 封止登记并尝试排空目录中的根会话。
         * @return 成功返回空结果；登记仍在进行、尚未退休或排空失败时返回错误。
         * @note 调用方须保活目录至等待结束；显式关闭导致的取消结果可在资源退休后交付。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

    private:
        /** @brief 共享持有的根会话目录状态。 */
        std::shared_ptr<State> State_;
    };
}
