/**
 * @file Session.hpp
 * @brief 已认证 QUIC 包根会话及 UDP 关联 owner。
 */

#pragma once
#include <Prism/Contracts/Services/PayloadBudget.hpp>

#include <Prism/Account/Auth/Lease.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Session/Admission.hpp>
#include <Prism/Protocols/Quic/PacketLink.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/co_spawn.hpp>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <functional>
#include <memory>
#include <vector>

namespace Prism::Hysteria2
{

    /**
     * @brief 一个已认证 QUIC 包根会话及其有界 UDP association 集合。
     * @details 根会话状态由其串行执行域管理。
     * @note 最多 64 个关联，每个关联最多排队 16 个输入；域名解析期限为 2 秒。
     *       关联可在独立执行域运行；相关执行域须运行至排空结束。UDP 不支持半关闭。
     * @note 入包按 SessionId 分配 UDP 关联；关联回复构建后经 QUIC 包提供者发送。
     * @note IsStarted 和 IsRetired 须在会话执行域内查询，或在状态更新结束后查询。
     */
    class DatagramSession final : public std::enable_shared_from_this<DatagramSession>
    {
    public:
        /** @brief 创建包根会话所需的资源和回调。 */
        struct Options final
        {
            /** @brief 根会话使用的执行器；必要时包装为 strand。 */
            boost::asio::any_io_executor Executor{};
            /** @brief 共享持有的 QUIC 包提供者。 */
            Prism::Quic::SharedDatagramProvider Provider{};
            /** @brief 会话持有至退休的账户流租约。 */
            Prism::Account::StreamLease Lease;
            /** @brief 用于统计的账户编号。 */
            Prism::AccountId AccountId{};
            /** @brief 关联创建和包统计所需的服务。 */
            AdmissionServices Services;
            /**
             * @brief 根任务完成或已创建状态后的提交失败时，尝试投递的回调。
             * @note 参数为空表示无异常；未启动的 Drain 路径不会调用此回调。
             */
            std::function<void(std::exception_ptr)> Completed;
            /** @brief 用于包统计的请求元数据。 */
            Prism::Contract::RequestMetadata Metadata{};
            /**
             * @brief 接收会话或关联路径异步失败的回调。
             * @note 关联失败队列满时可从关联执行域直接调用，回调不得抛异常。
             */
            std::function<void(Prism::Fault::Failure)> Failed;
            /** @brief 可选的关联执行器池；为空时尝试使用根执行器。 */
            Prism::Contract::SharedQuicExecutorPool AssociationExecutors{};
            /** @brief 完成回调的执行器；为空时使用根会话执行器。 */
            boost::asio::any_io_executor OwnerExecutor{};
            /** @brief 选择首个关联执行器的起始偏移。 */
            std::size_t AssociationExecutorOffset{0};
            /** @brief 每个 SessionId 的空闲期限；必须大于零且不超过 60 秒。 */
            std::chrono::milliseconds IdleTimeout{std::chrono::seconds(60)};
        };

        /**
         * @brief 检查配置并创建包会话。
         * @param OptionsValue 按值移交的提供者、账户租约和服务。
         * @return 选项有效时返回会话；执行器、提供者、租约或关联服务缺失，或空闲期限无效时返回空。
         * @throws std::bad_alloc 会话或执行器包装分配失败。
         */
        [[nodiscard]] static auto Create(Options OptionsValue)
            -> std::shared_ptr<DatagramSession>;

        /**
         * @brief 请求关闭；析构不等待活动排空。
         * @note 无法取得共享 owner 时在调用线程执行关闭，须保证执行域安全。
         */
        ~DatagramSession() noexcept;

        /**
         * @brief 禁止复制会话。
         * @param 1 不可复制的会话。
         */
        DatagramSession(const DatagramSession&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 不可复制的会话。
         * @return 此操作已禁用。
         */
        auto operator=(const DatagramSession&) -> DatagramSession& = delete;

        /**
         * @brief 向串行执行域提交根任务启动；分配或提交失败可抛异常。
         * @note 异步投递成功不表示根任务已经启动或成功提交。
         */
        auto Start()
            -> void;
        /**
         * @brief 请求封止会话并取消活动。
         * @return 已有请求、投递成功或同步关闭成功时返回成功；投递失败或无共享 owner 时的直接关闭失败返回错误。
         * @note 投递成功不表示关闭动作成功或资源已排空；无共享 owner 时直接在调用线程关闭。
         */
        [[nodiscard]] auto Close() noexcept
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 读取会话实际串行执行域。
         * @return 执行器副本；Options.Executor 不是目标 strand 类型时由会话包装。
         */
        [[nodiscard]] auto Executor() const
            -> boost::asio::any_io_executor
        {
            return Options_.Executor;
        }

        /**
         * @brief 切换至会话执行域重试关闭并等待资源排空。
         * @return 成功表示会话已标记退休；失败返回错误，并发调用返回 WouldBlock。
         * @note 调用方取消可能使本次等待提前结束；仍需确认退休或重试。
         * @note 未启动且无 PumpState 时，关闭请求返回成功后即标记退休，不等待载体活动排空。
         */
        [[nodiscard]] auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 查询是否已进入根任务提交阶段。
         * @return 已进入为 true，否则为 false；不表示提交成功或任务已排空。
         */
        [[nodiscard]] auto IsStarted() const noexcept
            -> bool
        {
            return Started_;
        }

        /**
         * @brief 查询会话的退休标志。
         * @return 已标记退休为 true，否则为 false。
         * @note 已启动路径要求完成标志已置位、关联清空和载体退休；未启动路径不等待载体排空。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool
        {
            return Retired_;
        }

    private:
        /** @brief 保存根收包、关联任务和载体排空状态的内部 owner。 */
        struct PumpState;
        /** @brief 接管已校验的选项并固定串行执行域。 @param OptionsValue 会话选项。 */
        explicit DatagramSession(Options OptionsValue);

        /** @brief 在会话执行域创建状态并提交根任务；已启动或关闭时不操作。 */
        auto StartOnExecutor()
            -> void;
        /**
         * @brief 标记关闭、停止关联并请求取消和关闭包载体。
         * @return 同步控制请求成功返回空结果，否则返回首个失败；不等待资源排空。
         * @note 没有共享 owner 时可由 Close 在调用线程直接执行。
         */
        auto CloseOnExecutor() noexcept
            -> std::expected<void, Prism::Fault::Failure>;
        /**
         * @brief 并行运行根收包、关联等待和失败处理，然后尝试关闭与排空。
         * @return 等待根协程退出；退出本身不保证资源已退休。
         * @throws std::system_error 致命故障或包载体报告对端关闭。
         */
        [[nodiscard]] auto Run()
            -> boost::asio::awaitable<void>;
        /**
         * @brief 在会话执行域保活 owner，关闭并尝试排空关联与载体。
         * @param Owner 按值保活的会话。
         * @return 已标记退休时成功；并发排空、取消或排空失败时返回对应错误。
         * @note 未启动且无状态时不等待载体活动排空。
         */
        [[nodiscard]] static auto DrainOwned(std::shared_ptr<DatagramSession> Owner)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;
        /**
         * @brief 累加待报告流量，达到 64 次或 64 KiB 时尝试冲刷。
         * @param Uploaded 新增上行字节数。
         * @param Downloaded 新增下行字节数。
         */
        auto ReportBytes(std::uint64_t Uploaded, std::uint64_t Downloaded) noexcept
            -> void;
        /** @brief 清零并报告非零流量增量；回调缺失或抛异常时不保留该批次。 */
        auto FlushReportBytes() noexcept
            -> void;
        /**
         * @brief 原子累计异步路径的丢弃计数，完成时并入结束报告。
         * @param Count 本次增加的计数，默认为一。
         * @note 关联失败通知队列满时也增加此计数。
         */
        auto RecordAsyncDrop(std::size_t Count = 1U) noexcept
            -> void;
        /** @brief 原子累计异步上行字节。 @param Bytes 发送路径报告的实际字节数，可含部分发送。 */
        auto RecordAsyncUploaded(std::uint64_t Bytes) noexcept
            -> void;
        /** @brief 原子累计异步下行字节。 @param Bytes 所有 QUIC 片段成功发送后的回复载荷字节数。 */
        auto RecordAsyncDownloaded(std::uint64_t Bytes) noexcept
            -> void;
        /** @brief 保留报告中的首个失败。 @param Failure 待记录的失败；成功值被忽略。 */
        auto RecordFailure(Prism::Fault::Failure Failure) noexcept
            -> void;
        /**
         * @brief 标记完成、汇总异步计数并按资源状态决定是否退休。
         * @param Error 根任务或提交异常；为空表示无异常。
         * @note 完成不一定代表退休；完成回调仅尝试投递，不等待执行。
         */
        auto Complete(std::exception_ptr Error) noexcept
            -> void;

        /** @brief 会话持有的提供者、租约、执行器及回调。 */
        Options Options_;
        /** @brief 在已认证账户下共享的传输额度。 */
        Prism::Contract::PayloadAccess Budget_{};
        /** @brief 会话累计计数、首个失败及结束报告元数据。 */
        DatagramSessionReport Report_;
        /** @brief 根任务和关联共享的状态；未启动或退休后可为空。 */
        std::shared_ptr<PumpState> State_;
        /** @brief 待提交的上行流量增量，单位为字节。 */
        std::uint64_t PendingUploadedBytes_{0};
        /** @brief 待提交的下行流量增量，单位为字节。 */
        std::uint64_t PendingDownloadedBytes_{0};
        /** @brief 当前待报告批次的累计次数；完成时可能额外计入一次。 */
        std::uint32_t PendingReportCount_{0};
        /** @brief 关联执行域累计、等待完成时合并的上行字节。 */
        std::atomic<std::uint64_t> AsyncUploadedBytes_{0};
        /** @brief 关联执行域累计、等待完成时合并的下行字节。 */
        std::atomic<std::uint64_t> AsyncDownloadedBytes_{0};
        /** @brief 异步路径累计、等待完成时合并的丢弃计数。 */
        std::atomic<std::uint64_t> AsyncDroppedDatagrams_{0};
        /** @brief 是否已开始关闭；不表示资源已排空。 */
        bool Closing_{false};
        /** @brief 无 PumpState 时，提供者的取消和关闭调用是否均未抛异常。 */
        bool ProviderClosed_{false};
        /** @brief 常规路径的关联和载体是否排空；未启动的 Drain 路径直接置位。 */
        bool ResourcesDrained_{false};
        /** @brief 会话是否已按当前路径标记退休。 */
        bool Retired_{false};
        /** @brief 有状态的排空尝试是否正在进行。 */
        bool Draining_{false};
        /** @brief Complete 已处理或未启动的 Drain 路径已标记完成。 */
        bool Completed_{false};
        /** @brief 是否已进入根任务提交阶段。 */
        bool Started_{false};
        /** @brief 关闭请求的去重标志；投递、关闭控制失败或关联取消重试时可清除。 */
        std::atomic<bool> ClosePosted_{false};
    };

} // namespace Prism::Hysteria2
