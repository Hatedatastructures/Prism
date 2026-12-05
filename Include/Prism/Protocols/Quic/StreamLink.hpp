/**
 * @file StreamLink.hpp
 * @brief QUIC 流提供者与 IoCarrier 适配器。
 * @details 适配器共享持有流提供者及活动句柄。
 */

#pragma once
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <system_error>

#include <Prism/Contract/Io/CarrAct.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Common/IoBridge.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <cstdint>
#include <new>
#include <utility>

namespace Prism::Quic
{

    namespace Net = boost::asio;
    namespace Detail
    {
        class AdaptAct;
    }

    /**
     * @class StreamProvider
     * @brief QUIC 流提供者（生产者接口）
     * @details 由底层 QUIC 会话或测试实现提供。
     */
    class StreamProvider
    {
    public:
        /** @brief 销毁流 provider。 */
        virtual ~StreamProvider() = default;

        /**
         * @brief 获取流操作执行器。
         * @return 提供者状态所属的执行器。
         */
        [[nodiscard]] virtual auto Executor() const
            -> Net::any_io_executor = 0;

        /**
         * @brief 异步读取流数据。
         * @param[out] Buffer 借用的接收缓冲，须保持有效至协程结束。
         * @param[out] ErrorCode 接收错误，须保持有效至协程结束。
         * @return 等待读取结束后返回实际读取字节数。
         */
        [[nodiscard]] virtual auto Read(
            std::span<std::byte> Buffer,
            std::error_code &ErrorCode)
            -> Net::awaitable<std::size_t> = 0;

        /**
         * @brief 异步写入流数据。
         * @param[in] Buffer 借用的数据，须保持有效且不变至协程结束。
         * @param[out] ErrorCode 写入错误，须保持有效至协程结束。
         * @return 等待写入结束后返回实际写入字节数。
         */
        [[nodiscard]] virtual auto Write(
            std::span<const std::byte> Buffer,
            std::error_code &ErrorCode)
            -> Net::awaitable<std::size_t> = 0;

        /** @brief 流关闭请求的结果。 */
        using ControlResult = std::expected<void, Prism::Fault::Failure>;
        /**
         * @brief 请求终止流的读写两侧。
         * @return 关闭请求受理时成功，否则返回失败；成功不表示活动已退出。
         * @note Native provider 中止流，此操作不等价于有序 FIN 半关闭。
         */
        [[nodiscard]] virtual auto Close()
            -> ControlResult = 0;

        /**
         * @brief 获取流操作与终态的活动句柄。
         * @return 共享活动句柄。
         */
        [[nodiscard]] virtual auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::CarrAct> = 0;

        /** @brief 写半关闭或确认等待的结果。 */
        using ShutdownResult = std::expected<void, Prism::Fault::Failure>;
        /**
         * @brief 请求写半关闭并等待本地提交。
         * @return 等待本地 FIN 提交完成；成功无值，失败返回错误。
         * @note Native provider 等待 FIN 入包和 UDP 发送队列排空；成功不表示对端已确认。
         */
        [[nodiscard]] virtual auto ShutdownWrite()
            -> Net::awaitable<ShutdownResult> = 0;

        /**
         * @brief 等待对端对已提交 FIN 的 QUIC transport acknowledgement。
         * @return 等待对端确认结束；成功无值，失败返回错误。
         * @note 必须先成功完成 ShutdownWrite；本地发送完成不代表收到对端 ACK。
         */
        [[nodiscard]] virtual auto WaitForWriteAcknowledgement()
            -> Net::awaitable<ShutdownResult> = 0;

        /**
         * @brief 获取流标识。
         * @return 流标识符。
         */
        [[nodiscard]] virtual auto StreamId() const noexcept
            -> std::int64_t = 0;

        /**
         * @brief 查询流是否已关闭。
         * @return 已关闭返回 true，否则返回 false。
         * @note 终态不表示接收缓存为空；读取方仍须处理缓存和 EOF/reset。
         */
        [[nodiscard]] virtual auto IsClosed() const noexcept
            -> bool = 0;
    };

    /** @brief 流提供者共享指针。 */
    using SharedStreamProvider = std::shared_ptr<StreamProvider>;

    /**
     * @class StreamLink
     * @brief 将 StreamProvider 适配为 IoCarrier
     * @details 共享持有提供者并暴露 IoCarrier 接口。
     */
    class StreamLink final : public IoCarrier
    {
        /**
         * @brief 优先使用提供者执行器，否则使用给定执行器。
         * @param Executor 提供者执行器不可用时使用的执行器。
         * @param Provider 可选的流提供者。
         * @return 选中的执行器；均不可用时抛出 invalid_argument。
         */
        [[nodiscard]] static auto ResolveExecutor(
            const Net::any_io_executor &Executor,
            const SharedStreamProvider &Provider)
            -> Net::any_io_executor;

    public:
        /**
         * @brief 创建流适配器。
         * @param Executor 提供者没有执行器时使用的执行器。
         * @param Provider 共享持有的流提供者，必须提供活动句柄。
         * @param InitialReadTerminal 可选读取终态；非空读取时直接返回该终态。
         * @note 缺少有效执行器、提供者或提供者活动时抛出异常。
         */
        StreamLink(
            Net::any_io_executor Executor,
            SharedStreamProvider Provider,
            std::optional<Prism::Fault::Failure> InitialReadTerminal = std::nullopt);

        /**
         * @brief 获取适配器执行器。
         * @return 提供者执行器；不可用时为构造时传入的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Ex_;
        }

        /**
         * @brief 获取聚合本适配器和提供者活动的句柄。
         * @return 共享活动句柄。
         */
        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::CarrAct> override
        {
            return Activity_;
        }

        /**
         * @brief 获取被适配的 QUIC 流提供者
         * @return 共享提供者；front 用它追踪 close/drain 生命周期
         */
        [[nodiscard]] auto Provider() const noexcept
            -> SharedStreamProvider
        {
            return Provider_;
        }

        /**
         * @brief 提交一次委托提供者的读取。
         * @param[out] Buffer 借用的输出缓冲，须保持有效至 Handler 返回。
         * @param Handler 接收字节数和读取结果。
         * @note 调用前须由共享指针管理本适配器。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Prism::Protocols::StartPartialRead(
                Prism::Protocols::PartialReadInput<StreamLink>{Owner(), Buffer, Executor()},
                std::move(Handler));
        }

        /**
         * @brief 提交一次委托提供者的写入。
         * @param[in] Buffer 借用的输入缓冲，须保持有效且不变至 Handler 返回。
         * @param Handler 接收字节数和写入结果。
         * @note 调用前须由共享指针管理本适配器。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Prism::Protocols::StartPartialWrite(
                Prism::Protocols::PartialWriteInput<StreamLink>{Owner(), Buffer, Executor()},
                std::move(Handler));
        }

        /**
         * @brief 委托提供者执行写半关闭。
         * @param Handler 接收半关闭结果。
         * @note 本地提交完成不代表对端已确认 FIN。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override;

        /**
         * @brief 请求关闭流。
         * @return 提供者关闭请求的结果；活动退出须另行等待 Activity()->Drain()。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return Provider_->Close();
        }

        /**
         * @brief 通过关闭提供者请求取消挂起操作。
         * @return 提供者关闭请求的结果；活动退出须另行等待 Activity()->Drain()。
         * @note 此路径终止整个流，不是只取消单次 I/O。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return Provider_->Close();
        }

        /**
         * @brief 读取一次流数据或交付初始读取终态。
         * @param[out] Buffer 借用的输出缓冲，须保持有效至协程结束。
         * @return 等待读取结束，返回字节数和失败值。
         * @note 直接调用时须保持本对象存活至协程结束。
         * @note provider 超报时返回零字节 BadLength；初始终态对每次非空读取生效。
         */
        [[nodiscard]] auto ReadPartial(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 委托提供者写入流数据。
         * @param[in] Buffer 借用的输入缓冲，须保持有效且不变至协程结束。
         * @return 等待写入结束，返回实际字节数和失败值，保留短写。
         * @note 直接调用时须保持本对象存活至协程结束。
         * @note provider 超报时返回零字节 BadLength。
         */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 获取适配器传输类型。
         * @return 返回可靠流类型 Tcp。
         */
        [[nodiscard]] auto TransportType() const noexcept
            -> Type override
        {
            return Type::Tcp;
        }

        /**
         * @brief 查询 QUIC 流是否仍然可用。
         * @return 提供者存在且未关闭时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return Provider_ && !Provider_->IsClosed();
        }

    private:
        /** @brief 协调写半关闭提交和完成回调的共享状态。 */
        struct ShutdownSubmission;
        /**
         * @brief 聚合适配器和流提供者的活动句柄。
         * @param Parent 适配器的活动句柄。
         * @param Provider 提供流活动句柄的共享提供者。
         * @return 新建的聚合句柄；缺少必要句柄时抛出 invalid_argument。
         */
        [[nodiscard]] static auto MakeActivity(
            std::shared_ptr<Prism::Contract::CarrAct> Parent,
            const SharedStreamProvider &Provider)
            -> std::shared_ptr<Detail::AdaptAct>;

        /**
         * @brief 等待 FIN 提交并记录完成状态。
         * @param Owner 共享持有的适配器。
         * @param Submission 共享持有的提交与回执状态。
         * @return 等待本地 FIN 提交并记录结果；不等待对端确认。
         */
        [[nodiscard]] static auto CompleteWriteShutdown(
            std::shared_ptr<StreamLink> Owner,
            std::shared_ptr<ShutdownSubmission> Submission)
            -> Net::awaitable<void>;

        /**
         * @brief 获取适配器的共享所有权。
         * @return 指向当前适配器的共享指针，延长其生命周期。
         * @throws std::bad_weak_ptr 对象尚未由共享所有权管理。
         */
        [[nodiscard]] auto Owner()
            -> std::shared_ptr<StreamLink>
        {
            return std::static_pointer_cast<StreamLink>(IoCarrier::shared_from_this());
        }

        /** @brief 适配器提交 I/O 和完成回调所用的执行器。 */
        Net::any_io_executor Ex_;

        /** @brief 共享持有的流提供者。 */
        SharedStreamProvider Provider_;

        /** @brief 聚合 IoCarrier 前门与提供者的活动回执。 */
        std::shared_ptr<Prism::Contract::CarrAct> Activity_;

        /** @brief admission 已消费、供每次非空读取返回的初始终态。 */
        const std::optional<Prism::Fault::Failure> InitialReadTerminal_;
    };

    /** @brief 流适配器共享指针。 */
    using SharedStreamLink = std::shared_ptr<StreamLink>;

} // namespace Prism::Quic
