/** @file BindLifecycle.hpp @brief 协议绑定的实际退栈屏障、原 executor 退休及失败实物所有权。 */
#pragma once

#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/strand.hpp>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <tuple>
#include <utility>
#include <vector>

namespace Prism::Protocols
{
    namespace Net = boost::asio;

    /** @brief 跟踪协议绑定接管的载体及其关闭、排空状态。 */
    class BindLifecycle final
    {
        /** @brief 共享绑定代次、执行上下文和排空失败状态。 */
        struct CloseState final
        {
            /** @brief 建立代次和排空共享状态。
             * @param Executor 屏障及执行上下文查询使用的执行器。
             * @param Pin 按值接管的代次引用。
             */
            CloseState(Net::any_io_executor Executor, Prism::Foundation::GenerationPin Pin);

            /** @brief 保留绑定所需的代次引用。 */
            Prism::Foundation::GenerationPin Generation;
            /** @brief 执行器对应的上下文所有者；查找不到时为空。 */
            std::shared_ptr<Prism::Executor::IoContextOwner> Context;
            /** @brief 执行器对应的关闭资源存储弱引用。 */
            std::weak_ptr<Prism::Executor::CloseStore> Storage;
            /** @brief 跟踪绑定活动及其排空状态。 */
            Prism::Lifecycle::DrainFence Barrier;
            /** @brief 保存关闭和排空过程中的首个故障。 */
            Prism::Fault::FailState Failure;
        };

    public:
        /** @brief 接管单个载体的绑定活动。 */
        class Activity;

    private:
        /** @brief 保存单个载体活动的关闭与退休槽位。 */
        struct ClosingSlot final : Prism::Executor::ClosingResource
        {
            /** @brief 请求槽位保留的活动尝试退休；没有保留活动时不操作。 */
            auto RequestRetirement() noexcept
                -> void override;

            /** @brief 查询失败活动的保留状态；不检查物理退休。
             * @return 槽位未保留活动时为 true，否则为 false。
             */
            [[nodiscard]] auto IsRetired() const noexcept
                -> bool override
            {
                return !Failed.load();
            }

            /** @brief 查询关闭投递是否不可用。
             * @return 投递失败标志置位时为 true，否则为 false。
             */
            [[nodiscard]] auto IsDispatchUnavailable() const noexcept
                -> bool override
            {
                return DispatchFailed.load();
            }

            /** @brief 已登记载体活动的弱引用。 */
            std::weak_ptr<Activity> Active;
            /** @brief 失败或绑定释放时保留的活动。 */
            std::atomic<std::shared_ptr<Activity>> Failed;
            /** @brief 载体执行域关闭资源存储的弱引用。 */
            std::weak_ptr<Prism::Executor::CloseStore> Storage;
            /** @brief 初始为 true，并在绑定析构时置为 false 的标志。 */
            std::atomic<bool> BindingOwned{true};
            /** @brief 附加关闭回执时置位的激活标志。 */
            std::atomic<bool> Activated{false};
            /** @brief 活动退休且 I/O 归零后置位的标志。 */
            std::atomic<bool> PhysicallyRetired{false};
            /** @brief 关闭投递失败标志。 */
            std::atomic<bool> DispatchFailed{false};
            /** @brief 记录投递阶段失败的恢复标志。 */
            std::atomic<bool> DispatchOnlyFailure{false};
            /** @brief 失败关闭等待重试的标志。 */
            std::atomic<bool> RetryPending{false};
        };

    public:
        /** @brief 拥有载体、实际 executor context/allocator 和关闭状态；只 weak 联系预构造槽位。 */
        class Activity final : public std::enable_shared_from_this<Activity>
        {
        public:
            /** @brief 接管载体和绑定共享关闭状态。
             * @param State 非空的共享关闭状态。
             * @param Carrier 非空载体，按值接收共享所有权。
             */
            Activity(std::shared_ptr<CloseState> State, Prism::SharedIoTransport Carrier);

            /** @brief 归还绑定屏障中的活动预约。 */
            ~Activity();

            /** @brief 关联关闭槽位并记录载体执行域的存储。
             * @param Slot 非空槽位；活动只保留弱引用。
             */
            auto Attach(std::shared_ptr<ClosingSlot> Slot)
                -> void;

            /** @brief 冷接入独立传输控制回执；关闭期间不借用 wrapper 的生存期。
             * @param Receipt 按值接管的回执，可为空。
             */
            auto AttachCloseReceipt(std::shared_ptr<Prism::Contract::TransportCloseAck> Receipt) noexcept
                -> void;

            /** @brief 从任意线程提交载体关闭请求。
             * @return 已受理或已退休时成功；投递失败或已有失败时返回错误。
             * @details 载体控制和释放在原执行域进行。
             */
            [[nodiscard]] auto RequestClose() noexcept
                -> Prism::IoTransport::ControlResult;

            /** @brief 获取当前载体的共享所有权。
             * @return 尚未释放时返回载体，释放后返回空指针。
             */
            [[nodiscard]] auto Carrier() const noexcept
                -> Prism::SharedIoTransport
            {
                return Carrier_.load();
            }

            /** @brief 获取载体原执行器。
             * @return 保存的执行器。
             */
            [[nodiscard]] auto Executor() const
                -> Net::any_io_executor
            {
                return Executor_;
            }

            /** @brief 查询是否拒绝新数据面 I/O。
             * @return 已请求关闭或活动已退休时为 true，否则为 false。
             */
            [[nodiscard]] auto IsCloseRequested() const noexcept
                -> bool
            {
                return CloseRequested_.load(std::memory_order_acquire) ||
                    Retired_.load(std::memory_order_acquire);
            }

            /** @brief 保留实际 I/O 计数；调用者必须在载体 executor 执行并在退栈时 EndIo。 */
            auto BeginIo() noexcept
                -> void
            {
                IoActive_.fetch_add(1);
            }

            /** @brief 在载体 executor 归还一次 BeginIo 预约。 */
            auto EndIo() noexcept
                -> void;

            /** @brief L1 仅重试失败关闭 owner；普通 Close/析构保持唯一一次提交。 */
            auto RequestRetirement() noexcept
                -> void;

            /** @brief binding 最后释放时接管尚未执行的关闭请求，覆盖已投递后 executor 停止。 */
            auto ReleaseBinding() noexcept
                -> void;

        private:
            /** @brief 向载体执行域投递关闭，或合并在途请求。
             * @param Slot 可空的关闭槽位。
             * @return 已退休或请求受理时成功；投递失败或已记录失败时返回错误。
             */
            [[nodiscard]] auto DispatchClose(const std::shared_ptr<ClosingSlot>& Slot) noexcept
                -> Prism::IoTransport::ControlResult;

            /** @brief 检查已知上下文是否允许投递。
             * @return 无上下文所有者或允许投递时为 true，否则为 false；不保证投递成功。
             */
            [[nodiscard]] auto CanDispatch() const noexcept
                -> bool
            {
                return !Context_ || Context_->CanDispatch();
            }

            /** @brief 记录失败、阻塞屏障并在有槽位时保留活动。
             * @param Reason 待记录的关闭失败。
             * @param Slot 可空的关闭槽位。
             */
            auto HoldFailure(Prism::Fault::Failure Reason, const std::shared_ptr<ClosingSlot>& Slot) noexcept
                -> void;

            /** @brief 在载体执行域启动关闭与排空协程。
             * @param Slot 与关闭活动关联的槽位，可为空。
             */
            auto StartCloseOnExecutor(const std::shared_ptr<ClosingSlot>& Slot) noexcept
                -> void;

            /** @brief 根据关闭协程的异常或结果记录失败，或推进退休。
             * @param Error 协程异常；无异常时为空。
             * @param Result 关闭和排空结果。
             * @param Slot 与关闭活动关联的槽位，可为空。
             */
            auto CompleteClose(std::exception_ptr Error, Prism::IoTransport::ControlResult Result,
                const std::shared_ptr<ClosingSlot>& Slot) noexcept
                -> void;

            /** @brief 取消并关闭载体，排空活动源及可选包装层回执。
             * @return 载体已释放或活动及可选包装层退休时成功，否则返回错误；历史故障另行记录。
             */
            [[nodiscard]] auto CloseAndDrain()
                -> Net::awaitable<Prism::IoTransport::ControlResult>;

            /** @brief 向可用的上下文发布异常并保留关闭失败。
             * @param Error 待发布的异常。
             * @param Slot 可空的关闭槽位。
             */
            auto PublishFatal(std::exception_ptr Error, const std::shared_ptr<ClosingSlot>& Slot) noexcept
                -> void;

            /** @brief 标记关闭退休，并按在途 I/O 和失败状态释放载体。
             * @param Slot 可空的关闭槽位。
             */
            auto FinishClose(const std::shared_ptr<ClosingSlot>& Slot) noexcept
                -> void;

            /** @brief 尝试向原执行域提交已退休资源的释放。
             * @param Slot 可空的关闭槽位。
             */
            auto RequestRetiredRelease(const std::shared_ptr<ClosingSlot>& Slot) noexcept
                -> void;

            /** @brief 在原执行域清除载体及回执并尝试释放槽位。
             * @param Slot 与活动关联的槽位。
             */
            auto CompleteRetiredRelease(const std::shared_ptr<ClosingSlot>& Slot) noexcept
                -> void;

            /** @brief 活动退休且 I/O 归零时标记物理退休并解除活动保留。
             * @param Slot 可空的关闭槽位。
             */
            auto ReleaseFailedSlot(const std::shared_ptr<ClosingSlot>& Slot) noexcept
                -> void;

            /** @brief 保持绑定的代次、屏障和失败状态存活。 */
            std::shared_ptr<CloseState> State_;
            /** @brief 当前共享载体；释放后为空。 */
            std::atomic<Prism::SharedIoTransport> Carrier_;
            /** @brief 载体原执行器。 */
            Net::any_io_executor Executor_;
            /** @brief 原执行器的上下文所有者；查找不到时为空。 */
            std::shared_ptr<Prism::Executor::IoContextOwner> Context_;
            /** @brief 向原执行域投递关闭及释放工作的对象。 */
            std::shared_ptr<Prism::Executor::ExecutorReaper> Reclaimer_;
            /** @brief 对绑定预构造关闭槽位的弱引用。 */
            std::weak_ptr<ClosingSlot> Slot_;
            /** @brief 尚未归还的载体 I/O 预约数。 */
            std::atomic<std::size_t> IoActive_{0};
            /** @brief 外层独立关闭回执；退休时清除。 */
            std::atomic<std::shared_ptr<Prism::Contract::TransportCloseAck>> CloseReceipt_;
            /** @brief 是否已请求关闭。 */
            std::atomic<bool> CloseRequested_{false};
            /** @brief 是否有关闭或退休释放工作在途。 */
            std::atomic<bool> CloseInFlight_{false};
            /** @brief 在关闭工作期间 I/O 是否曾归零。 */
            std::atomic<bool> IoDrainedDuringClose_{false};
            /** @brief 关闭排空已退休；不保证 I/O 已归零或载体已释放。 */
            std::atomic<bool> Retired_{false};
        };

        /** @brief 共享持有的绑定载体活动。 */
        using SharedActivity = std::shared_ptr<Activity>;
        /** @brief 创建持有代际材料的绑定生命周期。
         * @param Executor 排空屏障使用的执行器。
         * @param Generation 绑定期间保留的代际引用。
         */
        BindLifecycle(Net::any_io_executor Executor, Prism::Foundation::GenerationPin Generation);

        /** @brief 请求关闭，并处理仍有活动载体的关闭交接。 */
        ~BindLifecycle() noexcept;

        /** @brief 为载体登记绑定活动及关闭槽位。
         * @param Carrier 按值接收共享所有权的载体。
         * @return 登记成功返回活动；载体为空或不再接纳时返回空指针。
         * @note 登记与关闭并发时，返回的活动可能已收到关闭请求。
         */
        [[nodiscard]] auto Enter(Prism::SharedIoTransport Carrier)
            -> SharedActivity;

        /** @brief 封止接入并请求实际 owner 关闭；不访问载体状态。 */
        auto Close() noexcept
            -> void;

        /** @brief 查询绑定是否已请求关闭。
         * @return 已请求关闭返回 true，否则返回 false。
         */
        [[nodiscard]] auto Closed() const noexcept
            -> bool
        {
            return Closed_.load();
        }

        /** @brief 查询绑定及已激活载体的物理退休状态。
         * @return 已关闭、活动预约及失败保留均为空且已激活载体均已退休时为 true，否则为 false。
         * @details 未激活的预约不接管载体关闭权。
         * @note 业务首因由 Drain 单独返回。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool;

        /** @brief 请求关闭并等待活动预约排空。
         * @return 等待排空结束；成功表示无错误，失败返回首因或排空错误。
         * @details 物理退休状态由 IsRetired 查询。
         * @note 调用者须保持此对象存活，直到协程结束。
         */
        auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

    private:
        /** @brief 按绑定保存的载体关闭槽位集合。 */
        using Entries = std::vector<std::shared_ptr<ClosingSlot>>;
        /** @brief 共享的代次、排空屏障和失败状态。 */
        std::shared_ptr<CloseState> State_;
        /** @brief 是否已请求封止绑定。 */
        std::atomic<bool> Closed_{false};
        /** @brief 已登记关闭槽位的原子快照。 */
        std::atomic<std::shared_ptr<const Entries>> Entries_{std::make_shared<const Entries>()};
    };

    /** @brief 真实传输 owner；异步调用保留 activity/传输，结果沿正式前门恰好交付一次。 */
    class BoundTransport final : public Prism::IoTransport
    {
        /** @brief 在作用域内持有一次载体 I/O 活动预约。 */
        struct IoReservation final
        {
            /** @brief 取得一次 I/O 预约。
             * @param Value 非空活动，按值接管共享引用。
             */
            explicit IoReservation(BindLifecycle::SharedActivity Value);

            /** @brief 归还本次 I/O 预约。 */
            ~IoReservation();

            /** @brief 持有预约对应的载体活动。 */
            BindLifecycle::SharedActivity Activity;
        };

        /** @brief 保存读取操作的拥有者和借用缓冲。 */
        struct ReadInput final
        {
            /** @brief 保持传输对象存活。 */
            std::shared_ptr<BoundTransport> Owner;
            /** @brief 借用的读取缓冲。 */
            std::span<std::byte> Buffer;
        };

        /** @brief 保存写入操作的拥有者和借用缓冲。 */
        struct WriteInput final
        {
            /** @brief 保持传输对象存活。 */
            std::shared_ptr<BoundTransport> Owner;
            /** @brief 借用的只读写入缓冲。 */
            std::span<const std::byte> Buffer;
        };

        /** @brief 保持写端关闭操作的传输对象存活。 */
        struct ShutdownInput final
        {
            /** @brief 保持传输对象存活。 */
            std::shared_ptr<BoundTransport> Owner;
        };

        /** @brief 构造保留原生 category/value 的 NotOpen 结果。
         * @return 零字节及 NotOpen 错误。
         */
        static auto NotOpen()
            -> Prism::IoResult;

        /** @brief 在载体执行域运行读取并交付结果。 */
        struct ReadWork final
        {
            /** @brief 在载体执行域完成读取并经组合操作交付结果。
             * @tparam State 组合异步操作状态类型。
             * @param Operation 接收 I/O 配置和完成结果的操作状态。
             * @param Input 保持 owner 存活的操作输入。
             */
            template <class State>
            auto operator()(State Operation, ReadInput Input) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
                if (!Input.Owner)
                    co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                IoReservation Io(Input.Owner->Activity_);
                if (Io.Activity->IsCloseRequested())
                    co_return std::tuple{NotOpen()};
                auto Carrier = Io.Activity->Carrier();
                if (!Carrier)
                    co_return std::tuple{NotOpen()};
                co_return std::tuple{co_await Net::co_spawn(Carrier->Executor(),
                    Carrier->ReadSome(Input.Buffer), Net::deferred)};
            }
        };

        /** @brief 在载体执行域运行写入并交付结果。 */
        struct WriteWork final
        {
            /** @brief 在载体执行域完成写入并经组合操作交付结果。
             * @tparam State 组合异步操作状态类型。
             * @param Operation 接收 I/O 配置和完成结果的操作状态。
             * @param Input 保持 owner 存活的操作输入。
             */
            template <class State>
            auto operator()(State Operation, WriteInput Input) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
                if (!Input.Owner)
                    co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                IoReservation Io(Input.Owner->Activity_);
                if (Io.Activity->IsCloseRequested())
                    co_return std::tuple{NotOpen()};
                auto Carrier = Io.Activity->Carrier();
                if (!Carrier)
                    co_return std::tuple{NotOpen()};
                co_return std::tuple{co_await Net::co_spawn(Carrier->Executor(),
                    Carrier->WriteSome(Input.Buffer), Net::deferred)};
            }
        };

        /** @brief 在载体执行域请求写端关闭并交付结果。 */
        struct ShutdownWork final
        {
            /** @brief 在载体执行域完成写端关闭并经组合操作交付结果。
             * @tparam State 组合异步操作状态类型。
             * @param Operation 接收 I/O 配置和完成结果的操作状态。
             * @param Input 保持 owner 存活的操作输入。
             */
            template <class State>
            auto operator()(State Operation, ShutdownInput Input) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
                if (!Input.Owner)
                    co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                IoReservation Io(Input.Owner->Activity_);
                if (Io.Activity->IsCloseRequested())
                    co_return std::tuple{NotOpen()};
                auto Carrier = Io.Activity->Carrier();
                if (!Carrier)
                    co_return std::tuple{NotOpen()};
                const auto Result =
                    co_await Net::co_spawn(Carrier->Executor(), Carrier->WriteShutdown(), Net::deferred);
                if (!Result)
                    co_return std::tuple{Prism::IoResult{0, Result.error()}};
                co_return std::tuple{Prism::IoResult{0, {}}};
            }
        };

    public:
        /** @brief 包装已登记的绑定活动。
         * @param Activity 非空活动，按值接收其共享所有权。
         */
        explicit BoundTransport(BindLifecycle::SharedActivity Activity);

        /** @brief 请求关闭关联的载体活动。 */
        ~BoundTransport() noexcept override;

        /** @brief 获取载体原执行器。
         * @return 活动保存的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override;

        /** @brief 部分读取，并为底层读取持有 I/O 预约。
         * @param[out] Buffer 接收缓冲，须保持有效至 Handler 开始执行。
         * @param Handler 接收读取字节数和终态的回调。
         * @note 中继字节流已借出时回调报告 WouldBlock。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override;

        /** @brief 部分写入并保留底层短写语义。
         * @param Buffer 输入缓冲，须保持有效且不变至 Handler 开始执行。
         * @param Handler 接收写入字节数和终态的回调。
         * @note 中继字节流已借出时回调报告 WouldBlock。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override;

        /** @brief 将写半关闭转交下层载体；反向读取仍然可用。
         * @param Handler 接收下层写半关闭结果的回调。
         * @note 中继字节流已借出时回调报告 WouldBlock。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override;

        /** @brief 查询是否需要外部关闭回执。
         * @return 始终返回 true。
         */
        [[nodiscard]] auto RequiresExternalCloseReceipt() const noexcept
            -> bool override;

        /** @brief 请求关闭绑定活动。
         * @return 已退休或请求成功受理时成功；投递失败或已有失败时返回错误。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override;

        /** @brief 取消真实载体的挂起操作；成功只表示命令已接管。
         * @return 载体为空或取消请求成功时成功，否则返回下层错误。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override;

        /** @brief 向仍存在的载体设置超时。
         * @param Timeout 传递给下层的超时时长。
         */
        auto SetTimeout(std::chrono::milliseconds Timeout)
            -> void override;

        /** @brief 查询下层载体的打开状态，不检查绑定关闭请求。
         * @return 载体存在且报告打开时为 true，否则为 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override;

        /** @brief 在原 executor 同步借用下一层；不得跨挂起或与最终退休并发。
         * @return 载体存在时返回借用指针，释放后返回空指针。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> IoTransport* override;

        /** @brief 在原 executor 同步借用下一层；保留外层 owner，禁止跨挂起和并发退休。
         * @return 载体存在时返回借用指针，释放后返回空指针。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const IoTransport* override;

        /** @brief 借出下层直接字节流，并持有载体和 I/O 预约。
         * @return 成功返回独占适配器；不满足借用条件或创建失败时返回空指针。
         * @note 须在原 executor 发起借用，销毁适配器后才可恢复普通读写。
         */
        [[nodiscard]] auto AcquireRelayStream()
            -> std::unique_ptr<Prism::Transport::ByteStream> override;

    private:
        /** @brief 获取持有实际 I/O 预约及下一层 owner 的透传引用。
         * @return 成功返回共享载体；关闭、借用冲突或无法预约时返回空指针。
         */
        [[nodiscard]] auto AcquireTransferNext() noexcept
            -> Prism::SharedIoTransport override;

        /** @brief 查询本层预读及终态快照。 @return 始终返回有值的空状态；数据面透传给已预约的载体。 */
        [[nodiscard]] auto SnapshotTransferRead() const noexcept
            -> std::optional<TransferReadState> override;

        /** @brief 获取传输对象的共享所有权。 @return 当前传输对象的共享引用。 */
        [[nodiscard]] auto Owner()
            -> std::shared_ptr<BoundTransport>;

        /** @brief 保留绑定预约并透传中继读写的字节流适配器。 */
        class RelayByteStream;

        /** @brief 通过组合操作启动数据面工作并交付结果。
         * @tparam Work 读取、写入或写端关闭工作类型。
         * @tparam Input 工作输入类型。
         * @param Value 按值移交的工作输入。
         * @param Handler 接收 I/O 结果的回调。
         */
        template <class Work, class Input>
        auto Initiate(Input Value, Completion Handler)
            -> void
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(Work{}, Executor()), Handler, std::move(Value));
        }

        /** @brief 共享持有的绑定载体活动。 */
        BindLifecycle::SharedActivity Activity_;
        /** @brief 是否存在尚未销毁的独占中继适配器。 */
        bool RelayBorrowed_{false};
    };
} // namespace Prism::Protocols
