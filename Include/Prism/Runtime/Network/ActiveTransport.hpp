/**
 * @file ActiveTransport.hpp
 * @brief 载体观察 pin、真实完成源与原 executor 退休。
 */
#pragma once
#include <Prism/Contracts/Packet/Session.hpp>
#include <Prism/Contracts/Transport/MuxSession.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Runtime/Network/TransportDomain.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <array>
#include <atomic>
#include <cstddef>
#include <exception>
#include <expected>
#include <Prism/Infra/Executor/Strand.hpp>
#include <boost/container/small_vector.hpp>

#include <memory>
#include <mutex>
#include <optional>
#include <utility>

namespace Prism::Runtime
{
    /** @brief 汇集会话当前持有的入站、出站及协议载体。 */
    struct ActiveTransportSnapshot final
    {
        /** @brief 入站流载体的共享句柄，可为空。 */
        Prism::SharedIoTransport Inbound;
        /** @brief 出站流载体的共享句柄，可为空。 */
        Prism::SharedIoTransport Outbound;
        /** @brief 包会话的共享句柄，可为空。 */
        std::shared_ptr<Prism::Contract::DatagramSession> Datagram;
        /** @brief 多路复用根会话的共享句柄，可为空。 */
        std::shared_ptr<Prism::Contract::MuxSession> Mux;
    };

    /** @brief 每个物理 Identity/Domain 只登记一个 owner；各类型槽只选择可加载的 view。
     * @details Store 不封止活动源。
     * @note 生产方须让实际协程或 handler 使用返回的别名 owner，不留未计数的 native owner。
     * @note Store 对无效输入、封止、槽位耗尽或已有失败返回相应故障。
     */
    class ActTrans final
    {
        /** @brief 载体登记和退休使用的类型化故障。 */
        using Failure = Prism::Fault::Failure;
        /** @brief 区分当前可加载视图的四类槽位。 */
        enum class Kind
        {
            /** @brief 入站流视图。 */
            Inbound,
            /** @brief 出站流视图。 */
            Outbound,
            /** @brief 包协议载体。 */
            Datagram,
            /** @brief 多路复用根载体。 */
            Mux
        };
        /** @brief 按依赖顺序关闭的物理 owner 类别。 */
        enum class OwnerKind
        {
            /** @brief 入站或出站流载体 owner。 */
            Stream,
            /** @brief 包协议载体。 */
            Datagram,
            /** @brief 多路复用根载体。 */
            Mux
        };
        /**
         * @brief 读取快照中的 owner 类别。
         * @param Value 同步借用的载体快照。
         * @return mux、包或流类别。
         */
        [[nodiscard]] static auto OwnerKindOf(const ActiveTransportSnapshot& Value) noexcept
            -> OwnerKind;

        /** @brief 拥有活动载体及其关闭和排空状态。 */
        struct Resource final : Prism::Executor::ClosingResource, std::enable_shared_from_this<Resource>
        {
            /**
             * @brief 接管载体与执行域并建立退休预约。
             * @param Domain 载体执行域。
             * @param Value 载体快照。
             */
            Resource(TransportDomain Domain, ActiveTransportSnapshot Value);

            /** @brief 别名控制块的唯一预约；shared view 的副本共享它，最后一份退出才 Leave。 */
            struct ViewPin final
            {
                /** @brief 保活当前视图或回调关联的载体资源。 */
                std::shared_ptr<Resource> Owner;
                /** @brief 最后一个别名视图退出时归还的预约。 */
                Prism::Lifecycle::DrainReservation Reservation;

                /**
                 * @brief 接管资源及视图预约。
                 * @param Resource 载体资源。
                 * @param Lease 已取得的预约。
                 */
                ViewPin(std::shared_ptr<Resource> Resource, Prism::Lifecycle::DrainReservation Lease)
                    : Owner(std::move(Resource)), Reservation(std::move(Lease))
                {
                }
            };

            /** @brief 持有活动载体资源并交付其执行操作。 */
            struct Delivery final
            {
                /** @brief 保活当前视图或回调关联的载体资源。 */
                std::shared_ptr<Resource> Owner;
                /** @brief 当前回调是否已被调用。 */
                bool Invoked{false};
                /**
                 * @brief 持有待投递的资源。
                 * @param Value 共享资源。
                 */
                explicit Delivery(std::shared_ptr<Resource> Value);

                /**
                 * @brief 移交待投递资源。
                 * @param Other 移入的回调。
                 */
                Delivery(Delivery&& Other) noexcept;

                /** @brief 未调用即销毁时记录不可投递并保留资源。 */
                ~Delivery();

                /** @brief 在 owner 执行域推进资源关闭或退休。 */
                auto operator()()
                    -> void;
            };

            /** @brief 接收活动载体退休操作的完成结果。 */
            struct RetirementCompletion final
            {
                /** @brief 保活当前视图或回调关联的载体资源。 */
                std::shared_ptr<Resource> Owner;
                /** @brief 当前回调是否已被调用。 */
                bool Invoked{false};
                /**
                 * @brief 保活退休中的资源。
                 * @param Value 共享资源。
                 */
                explicit RetirementCompletion(std::shared_ptr<Resource> Value);

                /**
                 * @brief 移交退休完成回调。
                 * @param Other 移入的回调。
                 */
                RetirementCompletion(RetirementCompletion&& Other) noexcept;

                /** @brief 结束本轮退休并按实际状态释放或保留资源。 */
                ~RetirementCompletion();

                /**
                 * @brief 登记退休回调并传播异常。
                 * @param Fatal 退休协程异常；为空表示正常退出。
                 */
                auto operator()(std::exception_ptr Fatal)
                    -> void;
            };

        private:
            friend class ActTrans;
            /**
             * @brief 在 owner strand 取消活动，不关闭载体。
             * @return 请求成功或首个流载体取消错误。
             */
            [[nodiscard]] auto CancelValue()
                -> std::expected<void, Failure>;

            /**
             * @brief 先预约再读取载体视图。
             * @tparam Carrier 视图类型。
             * @param Type 槽位种类。
             * @return 保活资源的别名；预约被封止时返回 Canceled。
             */
            template <class Carrier>
            [[nodiscard]] auto View(Kind Type)
                -> std::expected<std::shared_ptr<Carrier>, Failure>;

        public:
            /**
             * @brief 比较物理身份、类别、执行器和活动源。
             * @param Other 同步借用的候选资源。
             * @return 全部相同为 true，否则为 false。
             */
            [[nodiscard]] auto Matches(const Resource& Other) const
                -> bool;

            /**
             * @brief 检查资源能否接纳新视图。
             * @return 未取消、未关闭、未释放、未退休且无失败时为 true，否则为 false。
             */
            [[nodiscard]] auto CanAcceptView() const noexcept
                -> bool;

            /** @brief 需要时保留资源并投递退休或显式重试；已退休或禁止调度时不投递。 */
            auto RequestRetirement()
                -> void override;

            /**
             * @brief 保存首个失败并保留资源。
             * @param Error 失败原因。
             * @param DispatchUnavailable 是否不能投递。
             */
            auto Fail(Failure Error, const bool DispatchUnavailable = false) noexcept
                -> void;

            /**
             * @brief 查询已记录的首个失败。
             * @return 首个故障；没有故障时返回成功值。
             */
            [[nodiscard]] auto Error() const noexcept
                -> Failure;

            /** @brief 封止新视图并请求关闭，不等待资源退休。 */
            auto Close()
                -> void;

            /** @brief 封止新 view 并在 owner executor 发送 cancel-only；保留实物与退休预约。 */
            auto MarkCancelRequested() noexcept
                -> void;

            /** @brief 新输入被拒绝时必须取消既有操作；与仍供 outer 使用的旧 inner 释放不同。 */
            auto Reject()
                -> void;

            /** @brief 保留全部已借出的 view；这里只撤销准入，不声明 传输 或 I/O 退休。 */
            auto Release()
                -> void;

            /** @brief 在 owner 执行域处理取消、关闭及退休请求。 */
            auto Execute()
                -> void;

            /**
             * @brief 等待借用和活动排空并释放内容。
             * @param Self 保活的资源。
             * @return 等待本轮退休处理结束；失败记录在资源中。
             */
            static auto Retire(std::shared_ptr<Resource> Self)
                -> Net::awaitable<void>;

            /** @brief 实际退休协程与完成通知都退出后，才归还唯一退休预约。 */
            auto FinishRetirement() noexcept
                -> void;

            /**
             * @brief 请求关闭快照中的载体。
             * @return 请求成功或首个流载体关闭错误。
             */
            auto CloseValue()
                -> std::expected<void, Failure>;

            /**
             * @brief 请求关闭流载体。
             * @param Stream 同步借用的非空载体句柄。
             * @return 请求成功或载体关闭错误。
             */
            auto CloseStream(const Prism::SharedIoTransport& Stream)
                -> std::expected<void, Failure>;

            /**
             * @brief 查询资源物理退休回执。
             * @return 已退休为 true，否则为 false。
             */
            [[nodiscard]] auto IsRetired() const noexcept
                -> bool override;

            /**
             * @brief 查询是否记录不可投递。
             * @return 不可投递为 true，否则为 false。
             */
            [[nodiscard]] auto IsDispatchUnavailable() const noexcept
                -> bool override;
            /** @brief 载体原执行域的执行器身份。 */
            const Net::any_io_executor DomainExecutor;
            /** @brief 原执行上下文的共享句柄；未关联时为空。 */
            std::shared_ptr<Prism::Executor::IoContextOwner> Context;
            /** @brief 保留尚未退休或失败资源的关闭存储。 */
            std::shared_ptr<Prism::Executor::CloseStore> Storage;
            /** @brief 在原执行域串行投递退休工作的回收器。 */
            std::shared_ptr<Prism::Executor::ExecutorReaper> Reclaimer;
            /** @brief 真实载体操作的封止与排空来源。 */
            std::shared_ptr<Prism::Contract::TransportAction> Activity;
            /** @brief 本物理资源所属的 owner 类别。 */
            OwnerKind OwnerType;
            /** @brief 跟踪已借出的载体视图。 */
            Prism::Lifecycle::DrainFence Views;
            /** @brief 跟踪本轮退休的完成。 */
            Prism::Lifecycle::DrainFence Completion;
            /** @brief 退休完成前持有的唯一完成预约。 */
            std::optional<Prism::Lifecycle::DrainReservation> CompletionReservation;
            /** @brief 资源持有的载体快照。 */
            ActiveTransportSnapshot Value;
            /** @brief 用于去重的物理载体身份，不独立拥有对象。 */
            const void* Identity{nullptr};
            /** @brief 资源处理回调是否已排队且尚未交付。 */
            std::atomic<bool> Queued{false};
            /** @brief 是否已请求关闭。 */
            std::atomic<bool> Closing{false};
            /** @brief 是否已请求撤销视图准入。 */
            std::atomic<bool> Releasing{false};
            /** @brief 是否正在处理退休。 */
            std::atomic<bool> Retiring{false};
            /** @brief 是否已完成物理退休。 */
            std::atomic<bool> Retired{false};
            /** @brief 输入被拒绝并需取消原有活动。 */
            std::atomic<bool> Rejecting{false};
            /** @brief 是否已请求取消载体活动。 */
            std::atomic<bool> CancelRequested{false};
            /** @brief 是否需要重新检查关闭投递状态。 */
            std::atomic<bool> CloseRedeliveryRequested{false};
            // 以下投递状态只由 Reclaimer 的 owner strand 访问。
            /** @brief 当前载体取消是否已全部交付。 */
            bool CancelDelivered{false};
            /** @brief 入站载体取消是否已交付。 */
            bool InboundCancelDelivered{false};
            /** @brief 出站载体取消是否已交付。 */
            bool OutboundCancelDelivered{false};
            /** @brief 关闭请求是否已交付载体。 */
            bool CloseDelivered{false};
            /** @brief 是否禁止继续调度执行。 */
            std::atomic<bool> ExecutionProhibited{false};
            /** @brief 载体内容是否已经释放。 */
            std::atomic<bool> ContentsReleased{false};
            /** @brief 最近一次退休尝试保留了失败 owner，等待 CloseStore 显式重试。 */
            std::atomic<bool> RetirementHeld{false};
            /** @brief 本次退休实际释放前已经存在历史失败，需等待一次显式重试。 */
            std::atomic<bool> HistoricalRetirementFailure{false};
            /** @brief CloseStore 对 RetirementHeld owner 发出了显式重试。 */
            std::atomic<bool> RetirementRetryRequested{false};
            /** @brief 是否已记录原执行域不可投递。 */
            std::atomic<bool> DispatchUnavailable{false};
            /** @brief 跨执行域保存的首个故障。 */
            Prism::Fault::FailState FailureState;
        };

    public:
        /** @brief 构造空的活动载体注册表。 */
        ActTrans() = default;

        /** @brief 销毁时若仍有未退休物理 owner，转交 CloseStore 并触发拒绝回收。 */
        ~ActTrans() noexcept;

        ActTrans(const ActTrans&) = delete;
        auto operator=(const ActTrans&) -> ActTrans& = delete;
        ActTrans(ActTrans&&) = delete;
        auto operator=(ActTrans&&) -> ActTrans& = delete;

        /**
         * @brief 按值接管入站载体。
         * @param Value 待交接的 native owner；Activity 须由真实 I/O producer 提供。
         * @param Domain 固定载体 executor 与 Activity 的身份。
         * @return 成功返回正式别名 owner；拒绝返回错误并保留原 executor 实物。
         * @note 调用者应在实际处理字段中使用返回的别名。
         */
        [[nodiscard]] auto StoreInbound(Prism::SharedIoTransport Value, const TransportDomain& Domain)
            -> std::expected<Prism::SharedIoTransport, Failure>;

        /**
         * @brief 接管出站载体。
         * @param Value 移交的 native owner。
         * @param Domain 原执行域及活动源。
         * @return 计数别名或失败；实际处理须使用返回的别名。
         */
        [[nodiscard]] auto StoreOutbound(Prism::SharedIoTransport Value, const TransportDomain& Domain)
            -> std::expected<Prism::SharedIoTransport, Failure>;

        /**
         * @brief 接管包协议 owner。
         * @param Value 移交的会话。
         * @param Domain 原执行域及活动源。
         * @return 计数别名或失败；执行域须来自实际 owner。
         */
        [[nodiscard]] auto StoreDatagram(std::shared_ptr<Prism::Contract::DatagramSession> Value,
            const TransportDomain& Domain)
            -> std::expected<std::shared_ptr<Prism::Contract::DatagramSession>, Failure>;

        /**
         * @brief 接管 mux 根。
         * @param Value 移交的根会话。
         * @param Domain 原执行域及活动源。
         * @return 计数别名或失败；拒绝的非空资源可能由关闭存储保留。
         */
        [[nodiscard]] auto StoreMux(std::shared_ptr<Prism::Contract::MuxSession> Value,
            const TransportDomain& Domain)
            -> std::expected<std::shared_ptr<Prism::Contract::MuxSession>, Failure>;

        /**
         * @brief 加载入站别名视图。
         * @return 保活资源的视图；当前槽不存在或已封止时为空。
         */
        [[nodiscard]] auto LoadInbound() const
            -> Prism::SharedIoTransport;

        /**
         * @brief 加载出站别名视图。
         * @return 成功时返回保活资源的视图；槽位不存在或封止时为空。
         */
        [[nodiscard]] auto LoadOutbound() const
            -> Prism::SharedIoTransport;

        /**
         * @brief 获取当前载体快照。
         * @return 每个非空字段均独立保活资源；应保留至实际 completion 退出。
         */
        [[nodiscard]] auto Load() const
            -> ActiveTransportSnapshot;

        /**
         * @brief 封止新视图并按依赖顺序请求关闭。
         * @return 请求成功或首个已记录故障；不表示物理退休。
         */
        [[nodiscard]] auto RequestClose()
            -> std::expected<void, Failure>;

        /** @brief 封止新 owner、在各 owner executor 取消活动操作；不执行 Close 或释放退休预约。 */
        auto MarkCancelRequested() noexcept
            -> void;

        /**
         * @brief 按根 owner 到 stream owner 的顺序逐层关闭并排空。
         * @return 等待本轮退休结束后返回结果；未退休资源保留相应错误或 Blocked。
         * @note 调用方须先停止 Store producer 和 传输 操作；真实 I/O 完成由 Activity::Drain 确认。
         *       mux 和 datagram 完成前不关闭下层 stream。
         * @note 本轮排空禁用调用方取消；调用方须保活本对象至协程结束。
         */
        [[nodiscard]] auto Finalize()
            -> Net::awaitable<std::expected<void, Failure>>;

        /**
         * @brief 查询所有已登记 owner 的物理退休状态。
         * @return 全部退休或无 owner 为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool;

    private:
        /**
         * @brief 检查指定类别是否仍有未退休 owner。
         * @param Type owner 类别。
         * @return 存在时为 true，否则为 false。
         */
        [[nodiscard]] auto HasUnretiredOwner(OwnerKind Type) const noexcept
            -> bool;

        /**
         * @brief 请求关闭一类 owner；根未退休时仅封止下层流视图。
         * @param Type owner 类别。
         * @return 请求成功或首个已记录故障。
         */
        [[nodiscard]] auto RequestCloseOwners(OwnerKind Type)
            -> std::expected<void, Failure>;

        /**
         * @brief 关闭并排空一类 owner。
         * @param Type owner 类别。
         * @return 等待本轮排空结束并返回首个故障或成功。
         */
        [[nodiscard]] auto FinalizeOwners(OwnerKind Type)
            -> Net::awaitable<std::expected<void, Failure>>;

        /**
         * @brief 加载带预约的当前载体视图。
         * @tparam Carrier 载体类型。
         * @param Type 槽位种类。
         * @return 视图或空指针。
         */
        template <class Carrier>
        [[nodiscard]] auto LoadView(Kind Type) const
            -> std::shared_ptr<Carrier>;

        /**
         * @brief 取得输入载体的真实活动源。
         * @param Value 同步借用的载体快照。
         * @return 活动源；未找到时为空。
         */
        [[nodiscard]] static auto ActivityOf(const ActiveTransportSnapshot& Value)
            -> std::shared_ptr<Prism::Contract::TransportAction>;

        /**
         * @brief 读取载体原执行器。
         * @param Value 同步借用的载体快照。
         * @param Activity 同步借用的活动源。
         * @return 流的执行器或活动源执行器；均不存在时为空。
         */
        [[nodiscard]] static auto CarrierExecutorOf(const ActiveTransportSnapshot& Value,
            const std::shared_ptr<Prism::Contract::TransportAction>& Activity)
            -> Net::any_io_executor;

        /**
         * @brief 在给定执行域保留拒绝资源并禁止调度。
         * @param Domain 保留资源的执行域。
         * @param Input 按值移交的载体。
         * @param Error 保存的失败原因。
         */
        static auto RetainRejectedInputOn(const TransportDomain& Domain, ActiveTransportSnapshot Input,
            const Failure Error)
            -> void;

        /**
         * @brief 优先在输入 owner 的执行域保留拒绝资源。
         * @param Domain 回退执行域。
         * @param Input 按值移交的载体。
         * @param Error 保存的失败原因。
         */
        static auto RetainRejectedInput(const TransportDomain& Domain, ActiveTransportSnapshot Input,
            const Failure Error)
            -> void;

        /**
         * @brief 登记入站或出站流。
         * @param Type 流槽位。
         * @param Value 移交的流。
         * @param Domain 原执行域。
         * @return 别名视图或错误。
         */
        [[nodiscard]] auto StoreStream(Kind Type, Prism::SharedIoTransport Value,
            const TransportDomain& Domain)
            -> std::expected<Prism::SharedIoTransport, Failure>;

        /**
         * @brief 登记或复用物理 owner。
         * @tparam Carrier 视图类型。
         * @param Type 槽位。
         * @param Input 移交的载体。
         * @param Domain 原执行域。
         * @return 别名视图或错误。
         */
        template <class Carrier>
        [[nodiscard]] auto Store(Kind Type, ActiveTransportSnapshot Input, const TransportDomain& Domain)
            -> std::expected<std::shared_ptr<Carrier>, Failure>;

        /**
         * @brief 复用或登记物理 owner。
         * @param Candidate 同步借用的候选。
         * @param Domain 登记域参数，当前实现不读取。
         * @return owner；身份冲突、已关闭或槽位耗尽时返回相应故障。
         */
        [[nodiscard]] auto ReserveResource(const std::shared_ptr<Resource>& Candidate,
            const TransportDomain& Domain)
            -> std::expected<std::shared_ptr<Resource>, Failure>;
        /** @brief 物理 owner 槽位上限。 */
        static constexpr std::size_t MaxSlots{64U};
        /** @brief 是否已请求关闭并封止后续登记。 */
        std::atomic<bool> Closing_{false};
        /** @brief 保护 Slots_ 与 Current_ 的 1 字节零分配自旋锁。 */
        mutable Prism::Executor::SpinMutex Mutex_;
        /** @brief 唯一物理 owner 集合（内联 4 槽免堆分配，上限 64 槽）。 */
        boost::container::small_vector<std::shared_ptr<Resource>, 4> Slots_;
        /** @brief 各载体类别当前可加载的 owner。 */
        std::array<std::shared_ptr<Resource>, 4> Current_{};
    };
} // namespace Prism::Runtime
