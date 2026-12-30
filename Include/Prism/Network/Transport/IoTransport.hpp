/**
 * @file IoTransport.hpp
 * @brief 唯一 typed I/O 前门、真实操作预约和原 executor 控制交付。
 */
#pragma once
#include <Prism/Contracts/Io/CloseAck.hpp>
#include <Prism/Network/Transport/Activity/TrackedIo.hpp>
#include <Prism/Network/Transport/Io/Request.hpp>
#include <Prism/Network/Transport/Relay/IoTransfer.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <span>

namespace Prism::Transport::Detail
{
    class IoControl;
}

namespace Prism::Transport
{
    class ByteStream;
    class ReplayIo;
    class RelaySession;
    class Takeover;
    class Reliable;
} // namespace Prism::Transport

namespace Prism
{
    namespace Net = boost::asio;

    /**
     * @brief 以同一预约管理载体的异步读写和控制命令。
     * @details 各方向由调用方串行发起，包括跨线程调用。
     * @note 完成回调异步交付到其关联 executor；令牌的关联执行器、分配器和取消槽传入实际操作。
     *       底层操作和控制命令在原执行域启动；发起前取消交付 Canceled，在途取消交由实际操作处理。
     *       回调被丢弃时，帧留在预建槽并记录 Blocked；已完成字节不因取消而丢失。
     *       OwnsClose 决定最终关闭权；等待下层真实关闭回执的包装层保留关闭预约。
     */
    class IoTransport : public std::enable_shared_from_this<IoTransport>
    {
        friend class Transport::RelaySession;
        friend class Transport::Takeover;

    public:
        /** @brief 原 I/O 执行域使用的类型擦除执行器。 */
        using ExecutorType = Net::any_io_executor;
        /** @brief Asio 获取关联执行器时使用的类型名。 */
        using executor_type = ExecutorType;
        /** @brief 接收字节数与失败信息并保留关联属性的回调。 */
        using Completion = Transport::Detail::IoCallback;
        /** @brief 冷移交终态与预读的交付顺序。 */
        using TransferTerminalDelivery = Transport::TransferTerminalDelivery;
        /** @brief 冷移交期间借用的未消费读取状态。 */
        using TransferReadState = Transport::TransferReadState;
        /** @brief 控制操作的成功或领域失败结果。 */
        using ControlResult = std::expected<void, Prism::Fault::Failure>;
        /**
         * @brief 在回调非空时异步交付一次 I/O 结果。
         * @param QueueExecutor 首先接收交付任务的执行器。
         * @param Handler 按值接收的完成回调；保留其关联执行器、分配器和取消槽。
         * @param Result 按值接收的完整字节数及失败结果。
         * @details 结果最终在回调关联的执行器交付。
         * @note 此方法不发起 I/O，也不改变取消或关闭状态。
         */
        static auto PostResult(ExecutorType QueueExecutor, Completion Handler, IoResult Result)
            -> void;

        /**
         * @brief 配置当前组合操作的取消行为。
         * @tparam Operation Asio 组合操作的状态类型。
         * @param[in,out] Value 当前协程内的操作状态。
         * @details 禁用取消异常并启用全量取消。
         */
        template <class Operation>
        static auto ConfigureIo(Operation& Value)
            -> void;
        /** @brief 载体使用的底层传输类型。 */
        enum class Type : std::uint8_t
        {
            /** @brief 面向连接的 TCP 传输。 */
            Tcp,
            /** @brief 面向包的 UDP 传输。 */
            Udp
        };
        /**
         * @brief 在指定执行域创建活动和控制状态。
         * @param Executor 接收载体操作与控制任务的执行器。
         */
        explicit IoTransport(ExecutorType Executor);

        /**
         * @brief 禁止复制载体。
         * @param 1 不可复制的源载体。
         */
        IoTransport(const IoTransport&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 不可复制的源载体。
         * @return 此操作不可调用。
         */
        auto operator=(const IoTransport&) -> IoTransport& = delete;

        /**
         * @brief 移动载体状态。
         * @param 1 被移动的源载体。
         */
        IoTransport(IoTransport&&) = default;

        /** @brief 销毁载体基类状态；最终关闭由关闭 owner 负责。 */
        virtual ~IoTransport() noexcept;

        /**
         * @brief 获取载体执行器。
         * @return 本层操作和控制使用的执行器。
         */
        [[nodiscard]] virtual auto Executor() const
            -> ExecutorType;

        /**
         * @brief 按 Asio 约定获取执行器。
         * @return Executor() 返回的执行器。
         */
        [[nodiscard]] auto get_executor() const
            -> ExecutorType;

        /**
         * @brief 获取活动状态。
         * @return 共享持有的本层活动状态。
         */
        [[nodiscard]] virtual auto Activity() const noexcept
            -> std::shared_ptr<Contract::TransportAction>;

        /**
         * @brief 查询传输类型。
         * @return 下层的类型；无下层时默认返回 Tcp。
         */
        [[nodiscard]] virtual auto TransportType() const noexcept
            -> Type;

        /**
         * @brief 发起一次部分读取。
         * @tparam Token Asio 完成令牌类型。
         * @param[out] Buffer 接收数据的缓冲，须保持有效至完成处理返回。
         * @param Handler 接收字节数与错误的完成令牌。
         * @return 完成令牌对应的发起结果。
         */
        template <class Token>
        auto ReadSome(std::span<std::byte> Buffer, Token&& Handler);

        /**
         * @brief 发起一次部分写入。
         * @tparam Token Asio 完成令牌类型。
         * @param Buffer 待读取的输入缓冲，须保持有效且不变至完成处理返回。
         * @param Handler 接收字节数与错误的完成令牌。
         * @return 完成令牌对应的发起结果。
         */
        template <class Token>
        auto WriteSome(std::span<const std::byte> Buffer, Token&& Handler);

        /**
         * @brief 持续读取直到缓冲填满或操作失败。
         * @tparam Token Asio 完成令牌类型。
         * @param[out] Buffer 接收数据的缓冲，须保持有效至完成处理返回。
         * @param Handler 接收累计字节数与错误的完成令牌；越界结果报告 InvalidArgument。
         * @return 完成令牌对应的发起结果。
         * @details 单次成功但零进度时返回 WouldBlock。
         */
        template <class Token>
        auto ReadExact(std::span<std::byte> Buffer, Token&& Handler);

        /**
         * @brief 持续写入直到缓冲写完或操作失败。
         * @tparam Token Asio 完成令牌类型。
         * @param Buffer 待读取的输入缓冲，须保持有效且不变至完成处理返回。
         * @param Handler 接收累计字节数与错误的完成令牌；越界结果报告 InvalidArgument。
         * @return 完成令牌对应的发起结果。
         * @details 单次成功但零进度时返回 WouldBlock。
         */
        template <class Token>
        auto WriteExact(std::span<const std::byte> Buffer, Token&& Handler);

        /**
         * @brief 等待一次部分读取。
         * @param[out] Buffer 接收数据的缓冲，须保持有效至等待返回。
         * @return 等待结束后交付实际读取字节数与错误。
         */
        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
            -> Net::awaitable<IoResult>;

        /**
         * @brief 等待一次部分写入。
         * @param Buffer 输入缓冲，须保持有效且不变至等待返回。
         * @return 等待结束后交付实际写入字节数与错误。
         */
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<IoResult>;

        /**
         * @brief 等待读满缓冲或读取失败。
         * @param[out] Buffer 接收数据的缓冲，须保持有效至等待返回。
         * @return 等待结束后交付累计字节数与错误；越界结果报告 InvalidArgument。
         * @details 单次成功但零进度时返回 WouldBlock。
         */
        [[nodiscard]] auto ReadExact(std::span<std::byte> Buffer)
            -> Net::awaitable<IoResult>;

        /**
         * @brief 等待写完缓冲或写入失败。
         * @param Buffer 输入缓冲，须保持有效且不变至等待返回。
         * @return 等待结束后交付累计字节数与错误；越界结果报告 InvalidArgument。
         * @details 单次成功但零进度时返回 WouldBlock。
         */
        [[nodiscard]] auto WriteExact(std::span<const std::byte> Buffer)
            -> Net::awaitable<IoResult>;

        /**
         * @brief 发起写方向半关闭。
         * @tparam Token Asio 完成令牌类型。
         * @param Handler 接收操作结果的完成令牌。
         * @return 完成令牌对应的发起结果。
         * @details 成功后须停止写入，读取仍可用。
         */
        template <class Token>
        auto WriteShutdown(Token&& Handler);

        /**
         * @brief 等待写方向半关闭操作完成。
         * @return 等待结束后交付成功或错误；成功后须停止写入。
         * @details 读取方向仍可用。
         */
        [[nodiscard]] auto WriteShutdown()
            -> Net::awaitable<ControlResult>;

        /**
         * @brief 提交最终关闭命令。
         * @return 成功表示命令已受理或已有关闭处理，失败时返回错误。
         * @details 真实退出须另行等待 Drain。
         */
        [[nodiscard]] auto Close()
            -> ControlResult;

        /**
         * @brief 提交取消命令，可重复调用。
         * @return 成功表示已受理或无需再派发，失败时返回错误。
         * @details 命令在原执行域处理。
         */
        [[nodiscard]] auto Cancel()
            -> ControlResult;

        /**
         * @brief 等待本层关闭命令的派发结果。
         * @return 等待结束后交付派发结果；尚无关闭尝试时立即成功，失败时返回错误。
         * @details 不代表物理关闭或活动排空。
         * @note 取消只结束当前等待，不改变共享关闭状态；最终关闭仍由载体 owner 负责。
         */
        [[nodiscard]] auto AwaitCloseDispatch() const
            -> Net::awaitable<ControlResult>;

        /**
         * @brief 设置载体操作的超时。
         * @param Timeout 要设置的期限；具体适用操作和非正值含义由派生载体定义。
         * @details 默认向下层转发，无下层时不执行操作。
         */
        virtual auto SetTimeout(std::chrono::milliseconds Timeout)
            -> void;

        /**
         * @brief 查询载体是否打开。
         * @return 打开时为 true；默认查询下层，无下层时为 false。
         */
        [[nodiscard]] virtual auto IsOpen() const
            -> bool;

        /**
         * @brief 借用下层载体。
         * @return 不转移所有权的下层指针；默认返回空，指针寿命由派生载体约束。
         */
        [[nodiscard]] virtual auto NextLayer() noexcept
            -> IoTransport*;

        /**
         * @brief 借用只读的下层载体。
         * @return 不转移所有权的下层指针；默认返回空，指针寿命由派生载体约束。
         */
        [[nodiscard]] virtual auto NextLayer() const noexcept
            -> const IoTransport*;

        /**
         * @brief 请求移交下层载体的共享句柄。
         * @return 移交的句柄；默认不支持并返回空，前置条件由派生载体定义。
         */
        [[nodiscard]] virtual auto Release()
            -> std::shared_ptr<IoTransport>;

        /**
         * @brief 为中继创建借用本载体的直接字节流适配器。
         * @return 支持时返回适配器，否则返回空；适配器有效期不超过载体。
         * @details 与载体共用串行执行域。
         * @note 中继须持有载体和唯一 ConnLifetime，每个方向只发起一个实际 I/O。
         */
        [[nodiscard]] virtual auto AcquireRelayStream()
            -> std::unique_ptr<Transport::ByteStream>;

        /**
         * @brief 冷装配时取得可直通的 TCP 叶。
         * @return 支持时返回共享句柄；不支持时为空，基类默认返回空。
         */
        [[nodiscard]] virtual auto DataPlaneLeaf() noexcept
            -> std::shared_ptr<Transport::Reliable>;

        /**
         * @brief 沿下层链查找最底层并尝试转换类型。
         * @tparam T 所需的最底层载体类型。
         * @return 匹配时返回借用指针，否则返回空；使用期间须保持对应层存活。
         */
        template <class T>
        [[nodiscard]] auto lowest_layer() noexcept
            -> T*;

        /**
         * @brief 沿只读下层链查找最底层并尝试转换类型。
         * @tparam T 所需的最底层载体类型。
         * @return 匹配时返回借用指针，否则返回空；使用期间须保持对应层存活。
         */
        template <class T>
        [[nodiscard]] auto lowest_layer() const noexcept
            -> const T*;

    protected:
        /** @brief 在一段顺序 I/O 期间持有本层预约。 */
        class IoSequence;

        /**
         * @brief 在原执行域为顺序操作预约本层。
         * @return 成功返回预约；载体未被共享持有或预约失败时返回错误。
         */
        [[nodiscard]] auto AcquireIoSequence()
            -> std::expected<IoSequence, Fault::Failure>;

        /**
         * @brief 原域排他冷移交前检查活动状态。
         * @return 无活动且未阻断时为 true，否则为 false。
         * @note 调用方须同时停止所有发起者。
         */
        [[nodiscard]] auto IoIdle() const noexcept
            -> bool;

        /**
         * @brief 为移交停止普通 I/O 准入，保留最终关闭入口。
         * @return 成功封止时为 true；已有移交或关闭抢先时为 false。
         */
        [[nodiscard]] auto SealIoForTransfer() noexcept
            -> bool;

        /**
         * @brief 提交已封止的移交。
         * @return 从封止状态提交成功为 true，否则为 false。
         */
        [[nodiscard]] auto CommitIoTransfer() noexcept
            -> bool;

        /**
         * @brief 查询移交是否已离开初始状态。
         * @return 已封止、提交或被关闭抢占时为 true，否则为 false。
         */
        [[nodiscard]] auto IsIoTransferSealed() const noexcept
            -> bool;

        /**
         * @brief 等待已有操作及其完成回调退栈，不关闭底层资源。
         * @return 等待结束后，排空为成功；阻断或等待失败时返回错误。
         */
        [[nodiscard]] auto DrainIoForTransfer()
            -> Net::awaitable<ControlResult>;

        /**
         * @brief 在原域独占预约内消费本层预读字节。
         * @param[out] Buffer 接收字节的缓冲；为空时不消费。
         * @return 消费的字节数；基类默认返回零。
         */
        [[nodiscard]] virtual auto ReadForwardingPrefix(std::span<std::byte> Buffer) noexcept
            -> std::size_t;

        /**
         * @brief 为原域独占中继或唯一流冷移交取得透传下层。
         * @return 可透传的共享句柄；不支持时为空，基类默认返回空。
         * @details 不消费预读或终态。
         */
        [[nodiscard]] virtual auto AcquireTransferNext() noexcept
            -> std::shared_ptr<IoTransport>;

        /**
         * @brief 在原域借用本层完整读取状态。
         * @return 支持时返回借用快照；不支持时为空，基类默认拒绝。
         * @note 即使纯透传层也须显式声明支持。
         */
        [[nodiscard]] virtual auto SnapshotTransferRead() const noexcept
            -> std::optional<TransferReadState>;

        /** @brief 快照经全链校验且提交后，无失败地释放本层已移交的读取状态。 */
        virtual auto CommitTransferRead() noexcept
            -> void;

        /**
         * @brief 在本层预约中启动派生载体的实际操作。
         * @tparam Work 接收一次完成回调的操作类型。
         * @param Operation 在原执行域调用的操作；调用时须恰好完成一次回调。
         * @param Handler 接收字节数及失败的完成回调。
         */
        template <class Work>
        auto StartOwned(Work Operation, Completion Handler)
            -> void;

        /**
         * @brief 查询本层是否拥有底层最终关闭权。
         * @return 拥有时为 true，否则为 false；基类默认返回 true。
         */
        [[nodiscard]] virtual auto OwnsClose() const noexcept
            -> bool;

        /**
         * @brief 查询本层关闭是否依赖下层真实关闭回执。
         * @return 需要时为 true，否则为 false；基类默认返回 false。
         */
        [[nodiscard]] virtual auto RequiresExternalCloseReceipt() const noexcept
            -> bool;

        /**
         * @brief 取得独立关闭回执的共享 owner。
         * @return 本层关闭控制状态的共享句柄。
         */
        [[nodiscard]] auto CloseReceipt() const noexcept
            -> std::shared_ptr<Contract::TransportCloseAck>;

        /**
         * @brief 在原执行域和已有预约中启动读取。
         * @param[out] Buffer 借用的读取缓冲。
         * @param Handler 须保留关联属性并完成一次的回调。
         */
        virtual auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void = 0;

        /**
         * @brief 在原执行域和已有预约中启动写入。
         * @param Buffer 借用的写入缓冲。
         * @param Handler 须保留关联属性并完成一次的回调。
         */
        virtual auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void = 0;

        /**
         * @brief 在原执行域和已有预约中启动写半关闭。
         * @param Handler 须保留关联属性并完成一次的回调。
         */
        virtual auto StartWriteShutdown(Completion Handler)
            -> void = 0;

        /**
         * @brief 在原执行域执行本层关闭动作。
         * @return 成功表示动作已处理，失败时返回错误。
         */
        [[nodiscard]] virtual auto OnClose()
            -> ControlResult = 0;

        /**
         * @brief 在原执行域执行本层取消动作。
         * @return 成功表示动作已处理，失败时返回错误。
         */
        [[nodiscard]] virtual auto OnCancel()
            -> ControlResult = 0;

    private:
        friend class Transport::Detail::IoControl;
        friend class Transport::ReplayIo;
        /** @brief 已保留关联属性的完成回调及取消状态。 */
        struct ReadyCompletion;
        /** @brief 在原执行域执行一次附加操作的回调包装。 */
        template <class Work>
        struct Auxiliary;

        /** @brief 完整读取所需的载体和借用缓冲。 */
        struct ReadInput;
        /** @brief 完整写入所需的载体和借用缓冲。 */
        struct WriteInput;

        /** @brief 在已有预约内分步完成读取。 */
        struct ExactRead;
        /** @brief 在已有预约内分步完成写入。 */
        struct ExactWrite;
        /** @brief 在原执行域执行一次请求的私有发起对象。 */
        struct Invocation;
        /** @brief 按 Asio 令牌发起操作的私有发起对象。 */
        struct Initiation;

        /**
         * @brief 准备排队回调及其取消状态。
         * @param Handler 待包装回调。
         * @return 已包装回调与取消状态。
         */
        [[nodiscard]] static auto Ready(Completion Handler)
            -> ReadyCompletion;

        /**
         * @brief 等待载体操作的结果。
         * @param Value 按值保存的操作发起信息。
         * @return 等待结束后交付已处理字节数和失败。
         */
        [[nodiscard]] static auto AwaitOperation(Initiation Value)
            -> Net::awaitable<IoResult>;

        /**
         * @brief 等待写半关闭结果并转换为控制结果。
         * @param Value 按值保存的半关闭发起信息。
         * @return 等待结束后成功表示半关闭完成，失败时返回错误。
         */
        [[nodiscard]] static auto AwaitShutdown(Initiation Value)
            -> Net::awaitable<ControlResult>;

        /**
         * @brief 按令牌发起一次载体操作并预约活动槽。
         * @tparam Token Asio 完成令牌类型。
         * @param Input 按值保存的读、写或半关闭请求。
         * @param Handler 接收 I/O 结果的完成令牌。
         * @return 完成令牌对应的发起结果。
         */
        template <class Token>
        auto Initiate(Transport::Detail::IoRequest Input, Token&& Handler);

        /**
         * @brief 在已有预约内发起一个 I/O 步骤。
         * @tparam Token Asio 完成令牌类型。
         * @param Input 按值保存的读、写或半关闭请求。
         * @param Handler 接收 I/O 结果的完成令牌。
         * @return 完成令牌对应的发起结果。
         */
        template <class Token>
        auto Step(Transport::Detail::IoRequest Input, Token&& Handler);

        /**
         * @brief 在已有预约内将一步操作派发到原执行域。
         * @param Input 按值保存的操作请求。
         * @param Handler 接收操作结果的完成回调。
         */
        auto BeginStep(Transport::Detail::IoRequest Input, Completion Handler)
            -> void;

        /**
         * @brief 预约并将操作派发到原执行域。
         * @param Input 按值保存的操作请求。
         * @param Handler 接收操作结果或预约错误的完成回调。
         */
        auto Begin(Transport::Detail::IoRequest Input, Completion Handler)
            -> void;

        /**
         * @brief 根据请求类型预约活动槽。
         * @param Input 数据或半关闭请求。
         * @param Carrier 保活至预约退休的载体。
         * @return 成功返回预约，失败时返回准入错误。
         * @details 写半关闭使用独立控制槽。
         */
        [[nodiscard]] auto Reserve(const Transport::Detail::IoRequest& Input,
            std::shared_ptr<IoTransport> Carrier)
            -> std::expected<Transport::Detail::IoActivity::Operation, Fault::Failure>;

        /**
         * @brief 在原执行域执行读、写或写半关闭请求。
         * @param Input 按值保存的操作请求。
         * @param Handler 接收结果的完成回调。
         */
        auto Execute(Transport::Detail::IoRequest Input, Completion Handler)
            -> void;

        /** @brief 本层关闭与取消的控制状态类型。 */
        using ControlOwner = Prism::Transport::Detail::IoControl;
        /** @brief 本层操作的预约与活动状态。 */
        std::shared_ptr<Transport::Detail::IoActivity> Activity_;
        /** @brief 本层取消与最终关闭的控制及回执状态。 */
        std::shared_ptr<ControlOwner> Control_;
    };
} // namespace Prism

#include <Prism/Network/Transport/Io/Actions.hpp>
#include <Prism/Network/Transport/Io/Traits.hpp>
