/**
 * @file StreamTransfer.hpp
 * @brief 多路复用流传输适配器（StreamHandle → IoTransport）
 * @details 虚拟流适配器不暴露底层链。
 * @note StreamHandle::Close() / Reset() 为协程，适配器经 tracked engine scope
 *       投递到句柄 executor，并以 shared_ptr 捕获句柄保活。
 * @note 读返回 0 时先检查已保存的对端非 EOF 终态，再检查 EOF；未知关闭才映射
 *       Error::UnexpectedEof，不再用零字节成功暗示 EOF。
 */

#pragma once
#include <Prism/Infra/Fault/Category.hpp>
#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Multiplex/Session/FlowControl.hpp>
#include <Prism/Protocols/Multiplex/Session/Frames.hpp>
#include <Prism/Protocols/Multiplex/Session/Session.hpp>
#include <Prism/Protocols/Multiplex/Session/State.hpp>
#include <Prism/Protocols/Multiplex/Session/Teardown.hpp>
#include <Prism/Protocols/Multiplex/Session/Writer.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <system_error>
#include <tuple>
#include <utility>

namespace Prism::Mux
{

    /**
     * @brief 将 mux 虚拟流作为 IoTransport 叶子暴露给上层协议。
     */
    class StreamTx : public IoTransport
    {
    public:
        /**
         * @brief 构造
         * @param Handle 按值接管的非空 mux 虚拟流句柄 owner
         * @throws std::invalid_argument Handle、TaskRegistry 或 Reclaimer 为空时抛出。
         * @details 构造不启动 I/O。
         */
        explicit StreamTx(std::shared_ptr<StreamHandle<>> Handle);

        /**
         * @brief 获取执行器
         * @return 由非空 StreamHandle 提供的流执行器
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override;

        /**
         * @brief 发起虚拟流的部分读取。
         * @param[out] Buffer 接收缓冲，须保持有效至完成处理返回。
         * @param Handler 接收实际字节数和错误；已读取数据先于保存的终态交付。
         * @details 对端 FIN 按 EOF 交付。
         * @note 已保存的非 EOF 终态保留原始原因；未知关闭报告 UnexpectedEof。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief 发起虚拟流写入。
         * @param Buffer 输入缓冲，须保持有效且不变至完成处理返回。
         * @param Handler 成功时接收输入字节数，失败时接收零和错误。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief 请求发送 FIN 并关闭本地句柄。
         * @return 命令已处理；不保证 FIN 成功写出。
         * @details 无法登记终止任务时只关闭本地句柄。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override;

        /**
         * @brief 投递流重置，尝试发送 RST。
         */
        auto Reset()
            -> void;

        /**
         * @brief 请求当前虚拟流写半关闭。
         * @param Handler 接收 FIN 实际发送结果；成功时失败为空，否则交付具体错误。
         * @note 可用 DrainTerminations 等待在途终止任务退栈。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override;

        /**
         * @brief 等待本流已登记的终止任务结束。
         * @return 排空成功返回空结果，失败时返回原因；不保证对应帧写入成功。
         */
        [[nodiscard]] auto DrainTerminations()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 取消挂起操作；不改变已经确立的本地流状态。
         * @return 命令接管成功；取消请求排入句柄 executor 后返回。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override;

        /**
         * @brief 流是否打开
         * @return true = 句柄存活且未关闭
         */
        [[nodiscard]] auto IsOpen() const
            -> bool;

        /**
         * @brief 获取底层流句柄
         * @return mux 虚拟流句柄
         */
        [[nodiscard]] auto Handle() const noexcept
            -> std::shared_ptr<StreamHandle<>>;

        /**
         * @brief 为 relay 获取独占虚拟流适配器。
         * @return 获取失败返回空指针；适配器销毁前持有本传输及 I/O 租约。
         * @note 租约期间通过本对象发起的读写会以 WouldBlock 完成。
         */
        [[nodiscard]] auto AcquireRelayStream()
            -> std::unique_ptr<Prism::Transport::ByteStream> override;

    private:
        /** @brief 独占借用多路复用流的 relay 字节流适配器。 */
        class RelayStream;

        /**
         * @brief 构造任何异步 owner 前检查必需句柄，禁止补默认执行域。
         * @param Handle 待检查的流句柄。
         * @return 句柄所属的执行器；句柄为空时抛出 invalid_argument。
         */
        [[nodiscard]] static auto RequireExecutor(const std::shared_ptr<StreamHandle<>>& Handle)
            -> Net::any_io_executor;

        /** @brief 区分要投递的虚拟流终止动作。 */
        enum class Termination
        {
            /** @brief 半关闭写方向后关闭本地流句柄。 */
            Close,
            /** @brief 请求重置流。 */
            Reset,
            /** @brief 请求关闭本端写方向。 */
            Fin
        };

        /** @brief 保存流终止操作所需的句柄、屏障和动作。 */
        struct FinishRequest final
        {
            /** @brief 终止任务持有的流句柄。 */
            std::shared_ptr<StreamHandle<>> Handle;
            /** @brief 跟踪终止任务的排空屏障。 */
            std::shared_ptr<Prism::Lifecycle::DrainFence> Barrier;
            /** @brief 待执行的终止动作。 */
            Termination Action;
        };

        /**
         * @brief 执行指定终止动作并归还活动屏障。
         * @param Request 按值持有的句柄、屏障和动作。
         * @return 等待所选句柄操作完成。
         */
        static auto Finish(FinishRequest Request)
            -> Net::awaitable<void>;

        /**
         * @brief 部分读取；保留对端半关与异常 EOF 的终态判定。
         * @param[out] Buffer 借用至协程完成的接收缓冲。
         * @return 等待读取完成，交付字节数及对应终态或错误。
         */
        [[nodiscard]] auto ReadPartial(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 部分写入；底层错误保留 StreamHandle::WriteAll 的语义。
         * @param Buffer 借用至协程完成且保持不变的输入缓冲。
         * @param[out] ErrorCode 接收写入错误；成功时清除。
         * @return 等待写入结束；成功返回输入字节数，失败返回零。
         */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer, std::error_code& ErrorCode)
            -> Net::awaitable<std::size_t>;

        /**
         * @brief 部分写入并返回统一的 IoResult，供 StartWrite 直连 co_spawn。
         * @param Buffer 借用至协程完成且保持不变的输入缓冲。
         * @return 等待写入结束并返回字节数与失败。
         */
        [[nodiscard]] auto WritePartialResult(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 发送 FIN 并交付真实结果，同时计入终止排空屏障。
         * @return 等待 FIN 发送完成；发送成功时失败为空，否则返回失败结果。
         */
        [[nodiscard]] auto ShutdownWriteResult()
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 终止写保活句柄；会话已退场时只幂等关闭本地句柄，不再发布任务或 wire。
         * @param Action 要执行的终止动作。
         */
        auto Submit(Termination Action)
            -> void;
        /** @brief 共享持有的多路复用虚拟流句柄。 */
        std::shared_ptr<StreamHandle<>> Handle_;
        /** @brief 跟踪并排空本流终止任务的屏障。 */
        std::shared_ptr<Prism::Lifecycle::DrainFence> Terminations_;
        /** @brief relay 是否正独占借用本流。 */
        bool RelayBorrowed_{false};
    };

    /// 流传输共享指针
    using SharedStream = std::shared_ptr<StreamTx>;

} // namespace Prism::Mux
