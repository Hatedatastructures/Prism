/**
 * @file ConnectionGate.hpp
 * @brief 管理 TCP listener 的连接配额、拒绝和排空。
 */

#pragma once

#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>
#include <Prism/Infra/Support/IngressGuard.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Runtime/Worker.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <utility>

namespace Prism::Runtime::Detail
{

    namespace Net = boost::asio;

    /** @brief 管理监听器连接配额及预约的归还。 */
    class ConnectionGate final
    {
    public:
        /** @brief 共享 listener quota；reservation 通过此 owner 延长 Active 的生命周期。 */
        class Quota final
        {
        public:
            /**
             * @brief 创建连接配额及其排空屏障。
             * @param LimitValue 连接数上限；零表示不限额。
             * @param Executor 排空屏障使用的执行器。
             */
            Quota(const std::size_t LimitValue, Net::any_io_executor Executor);

            /** @brief 连接数上限；零表示不限额。 */
            const std::size_t Limit;
            /** @brief 有限配额当前持有的连接数。 */
            std::atomic<std::size_t> Active{0};
            /** @brief 覆盖全部已接收连接，包括无限额与尚未进入 SessionRegistry 的 owner。 */
            Prism::Lifecycle::DrainFence Drain;
        };

        /** @brief 共享持有的监听器配额。 */
        using SharedQuota = std::shared_ptr<Quota>;

        /**
         * @brief 尝试预约连接配额并进入排空屏障。
         * @param Value 共享配额；空句柄不能预约。
         * @return 成功预约时为 true；句柄为空、配额不足或屏障拒绝进入时为 false。
         */
        [[nodiscard]] static auto TryAcquire(const SharedQuota& Value) noexcept
            -> bool;

        /**
         * @brief 归还一次已取得的配额并离开排空屏障。
         * @param Value 配额句柄；空句柄不执行操作。
         * @note 调用方须保证每次成功预约只归还一次。
         */
        static auto ReturnQuota(const SharedQuota& Value) noexcept
            -> void;

        /**
         * @brief 持有一次 listener 配额和 worker 准入回执。
         * @details 移交后须在真实排空时显式归还。
         */
        class Reservation final : public Prism::Executor::ClosingResource,
                                  public std::enable_shared_from_this<Reservation>
        {
        public:
            /**
             * @brief 接管已取得的连接配额及可选的工作线程准入回执。
             * @param Value 已取得的监听器配额。
             * @param Storage 退休失败时保留资源的关闭存储。
             * @param WorkerReceipt 可选的工作线程准入回执。
             */
            explicit Reservation(SharedQuota Value, std::shared_ptr<Prism::Executor::CloseStore> Storage,
                std::shared_ptr<Prism::Runtime::Worker::AdmissionReceipt> WorkerReceipt = {}) noexcept;

            /** @brief 未设置显式保留时归还预约。 */
            ~Reservation() noexcept;

            /**
             * @brief 禁止复制预约。
             * @param 1 被禁止复制的预约。
             */
            Reservation(const Reservation&) = delete;

            /**
             * @brief 禁止复制赋值。
             * @param 1 被禁止复制的预约。
             * @return 此操作已禁用。
             */
            auto operator=(const Reservation&) -> Reservation& = delete;

            /**
             * @brief 移交尚未启动退休的预约状态。
             * @param Other 被移交的预约。
             */
            Reservation(Reservation&& Other) noexcept;

            /**
             * @brief 禁止移动赋值。
             * @param Other 被禁止移交的预约。
             * @return 此操作已禁用。
             */
            auto operator=(Reservation&& Other) noexcept -> Reservation& = delete;

            /** @brief 进入跨 Request/Task/Run 的正式 owner；只能显式 Release 归还。 */
            auto RetainOnDrop() noexcept
                -> void;

            /** @brief 真实 drain owner 完成后释放传输载体。 */
            auto ReleaseTransport() noexcept
                -> void;

            /**
             * @brief 将尚未建立排空所有者的传输交给预约。
             * @param Value 待接管的共享载体；已有载体时不替换。
             */
            auto AdoptTransport(Prism::SharedIoTransport Value) noexcept
                -> void;

            /**
             * @brief 保留已接受连接的配置代次预约。
             * @param Value 按值移交的代次使用租约。
             * @note 预约在载体真实排空后归还。
             */
            auto AdoptGenerationUse(Prism::Foundation::GenerationUseLease Value) noexcept
                -> void;

            /**
             * @brief 保留源 IP 准入守卫并发租约，在预约释放时同步归还。
             * @param Value 按值移交的准入并发租约。
             */
            auto AdoptIngressLease(Prism::Foundation::IngressLease Value) noexcept
                -> void;

            /**
             * @brief 查询该连接是否已取得代次预约。
             * @return 持有租约时为 true，否则为 false。
             */
            [[nodiscard]] auto HasGenerationUse() const noexcept
                -> bool
            {
                return static_cast<bool>(GenerationUse_);
            }

            /** @brief 竞争安全的一次归还门；已接管载体时调用方须先确认真实排空。 */
            auto Release() noexcept
                -> void;

            /** @brief 在载体 Activity 执行器请求退休；失败时保留传输和 quota 供重试。 */
            auto RequestRetirement() noexcept
                -> void override;

            /**
             * @brief 查询关闭和排空是否已经退休。
             * @return 完成退休时为 true，否则为 false。
             */
            [[nodiscard]] auto IsRetired() const noexcept
                -> bool override;

            /**
             * @brief 查询本轮退休是否处于阻塞状态。
             * @return 需要重试时为 true，否则为 false。
             */
            [[nodiscard]] auto IsDispatchUnavailable() const noexcept
                -> bool override;

        private:
            /** @brief 接收配额预约退休协程的完成结果并检测投递丢失。 */
            struct DispatchCompletion final
            {
                /** @brief 保活被派发的连接预约。 */
                std::shared_ptr<Reservation> Owner;
                /** @brief 本次派发的序号。 */
                std::uint64_t Generation{0};
                /** @brief 完成回调报告的异常。 */
                std::exception_ptr Error;
                /** @brief 完成回调是否已调用。 */
                bool Invoked{false};

                /**
                 * @brief 创建一轮退休派发的完成记录。
                 * @param Value 需要保活的连接预约。
                 * @param ValueGeneration 本轮派发序号。
                 */
                DispatchCompletion(std::shared_ptr<Reservation> Value,
                    const std::uint64_t ValueGeneration) noexcept;

                /**
                 * @brief 移交完成记录。
                 * @param Other 被移交的记录。
                 */
                DispatchCompletion(DispatchCompletion&& Other) noexcept;

                /** @brief 根据回调是否执行通知 owner 完成或派发丢失。 */
                ~DispatchCompletion() noexcept;

                /**
                 * @brief 保存协程完成时报告的异常。
                 * @param Error 完成异常；正常完成时为空。
                 */
                auto operator()(std::exception_ptr Error) noexcept
                    -> void;
            };

            /**
             * @brief 取消、关闭并尝试排空预约持有的载体。
             * @param Owner 在尝试结束前保活的连接预约。
             * @return 等待本次退休尝试结束；失败状态保存在预约中。
             * @note 等待期间屏蔽取消；成功排空后的资源归还由完成回调处理。
             */
            static auto Run(std::shared_ptr<Reservation> Owner)
                -> Net::awaitable<void>;

            /**
             * @brief 保存退休失败并允许后续重试。
             * @param Error 本次失败。
             */
            auto Block(Prism::Fault::Failure Error) noexcept
                -> void;

            /**
             * @brief 处理尚未完成的当前派发丢失。
             * @param Generation 丢失派发的序号。
             */
            auto OnDispatchDropped(const std::uint64_t Generation) noexcept
                -> void;

            /**
             * @brief 处理派发完成结果，成功时释放载体和预约。
             * @param Generation 完成派发的序号。
             * @param Error 完成异常；正常完成时为空。
             */
            auto OnDispatchCompleted(const std::uint64_t Generation, const std::exception_ptr& Error) noexcept
                -> void;

            /** @brief 本连接持有的监听器配额。 */
            SharedQuota Quota_;
            /** @brief 待关闭和排空的传输载体。 */
            Prism::SharedIoTransport Transport_;
            /** @brief 保留未退休资源并驱动重试的关闭存储。 */
            std::shared_ptr<Prism::Executor::CloseStore> Storage_;
            /** @brief 尚未归还的工作线程准入回执。 */
            std::shared_ptr<Prism::Runtime::Worker::AdmissionReceipt> WorkerReceipt_;
            /** @brief 载体退休前持有的配置代次使用租约。 */
            Prism::Foundation::GenerationUseLease GenerationUse_;
            /** @brief 载体退休前持有的源 IP 并发准入租约。 */
            Prism::Foundation::IngressLease IngressLease_;
            /** @brief 配额及准入回执是否已归还。 */
            std::atomic<bool> Returned_{false};
            /** @brief 析构时是否保留预约而不自动归还。 */
            std::atomic<bool> RetainOnDrop_{false};
            /** @brief 当前退休尝试是否已经启动。 */
            std::atomic<bool> Started_{false};
            /** @brief 当前退休协程是否完成载体排空。 */
            std::atomic<bool> Completed_{false};
            /** @brief 退休尝试是否因失败而阻塞。 */
            std::atomic<bool> Blocked_{false};
            /** @brief 载体和预约是否已经退休。 */
            std::atomic<bool> Retired_{false};
            /** @brief 最近一次退休派发的序号。 */
            std::atomic<std::uint64_t> DispatchGeneration_{0};
            /** @brief 退休过程记录的失败。 */
            Prism::Fault::FailState Failure_;
        };
    };

} // namespace Prism::Runtime::Detail
