/**
 * @file WireWriter.hpp
 * @brief XHTTP 物理字节串行写入 owner。
 * @details 共享写入按提交顺序排队。
 */

#pragma once

#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Protocols/Transport/Xhttp/SplitIo/Types.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <atomic>
#include <cstddef>
#include <deque>
#include <exception>
#include <functional>
#include <memory>
#include <new>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Xhttp::Detail
{

    /**
     * @class WireWriter
     * @brief XHTTP 底层字节串行写入器。
     * @details 失败时封止并完成排队请求。
     * @note Write/Close/Drain 及失败回调必须在构造时的 executor 上调用。
     */
    class WireWriter final : public Prism::Contract::TransportAction,
                             public std::enable_shared_from_this<WireWriter>
    {
    private:
        /** @brief 单次请求等待写入完成结果的通道类型。 */
        using Completion = Net::experimental::channel<void(boost::system::error_code, Prism::Fault::Failure)>;
        /** @brief 在 writer 物理退栈时唤醒排空等待者的通道类型。 */
        using IdleChannel =
            Net::experimental::channel<void(boost::system::error_code, Prism::Fault::Failure)>;

    public:
        /** @brief 一次串行写入的成功值或 typed failure。 */
        using WriteResult = std::expected<void, Prism::Fault::Failure>;
        /**
         * @brief 在 writer 执行域串行执行实际字节写入的回调。
         * @param 1 借用的写入字节，须保持有效且不变至回调的协程结束。
         * @return 等待写入结束；成功无值，失败时返回原因。
         */
        using Sink = std::function<Net::awaitable<WriteResult>(std::span<const std::byte>)>;
        /**
         * @brief 首次写入失败时至多调用一次的通知回调。
         * @param 1 触发通知的写入失败。
         */
        using FailureCallback = std::function<void(Prism::Fault::Failure)>;

        /**
         * @brief 创建使用指定执行器和写入回调的串行写入器。
         * @param Executor 驱动队列和回调的执行器。
         * @param SinkFunction 串行接收 owning 字节并完成实际写入的回调。
         * @param FailureFunction 可选的首次实际写入失败通知；异常会转为记录失败。
         */
        WireWriter(Net::any_io_executor Executor, Sink SinkFunction, FailureCallback FailureFunction = {});

        /**
         * @brief 禁止复制 writer 及其活动队列。
         * @param 1 不可复制的 writer。
         */
        WireWriter(const WireWriter&) = delete;

        /**
         * @brief 禁止复制赋值 writer。
         * @param 1 不可复制的 writer。
         * @return 此赋值操作被禁用。
         */
        auto operator=(const WireWriter&) -> WireWriter& = delete;

        /**
         * @brief 复制字节并排队写入。
         * @param Data 借用的字节，须保持有效且不变至等待结束；协程执行时会复制。
         * @return 等待本次写入结束；空写入成功，关闭或失败时返回对应错误。
         */
        [[nodiscard]] auto Write(std::span<const std::byte> Data)
            -> Net::awaitable<WriteResult>;

        /**
         * @brief 将拥有的 wire 字节移入队列并串行写入。
         * @param Data 待移交的向量，须存活至等待结束且不得并发访问；协程执行时会移动。
         * @return 等待本次写入结束；空写入成功，关闭或失败时返回对应错误。
         */
        [[nodiscard]] auto Write(std::vector<std::byte>&& Data)
            -> Net::awaitable<WriteResult>;

        /** @brief 停止接收新写入并失败完成所有排队请求。 */
        void Close();

        /** @brief 以 Close 完成载体接口要求的写方向封止。 */
        auto Seal() noexcept
            -> void override
        {
            Close();
        }

        /**
         * @brief 返回构造时保存的执行器。
         * @return 当前 writer 使用的执行器副本。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Ex_;
        }

        /**
         * @brief 查询串行 writer 是否已完成物理退栈。
         * @return 已封止且无活动协程、请求队列或当前写入时返回 true，否则返回 false。
         * @details 历史写入 Failure 不改变物理事实。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Retired_.load(std::memory_order_acquire);
        }

        /**
         * @brief 封止写入并等待写入协程和请求队列退出。
         * @return 等待排空结束；成功表示队列与活动协程退出，失败返回历史或等待错误。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override;

    private:
        /** @brief 保存 wire 写入请求的拥有型数据和完成通道。 */
        struct RequestState final
        {
            /**
             * @brief 从借用字节复制一次拥有型写入请求。
             * @param Executor 完成通道使用的执行器。
             * @param Data 本次复制后在请求结束前保持稳定的字节。
             */
            RequestState(Net::any_io_executor Executor, std::span<const std::byte> Data);

            /**
             * @brief 从调用方向量移交一次拥有型写入请求。
             * @param Executor 完成通道使用的执行器。
             * @param Data 本次移动后交给请求持有的字节。
             */
            RequestState(Net::any_io_executor Executor, std::vector<std::byte>&& Data);

            /** @brief 保存请求生命周期内的稳定 wire 字节。 */
            std::vector<std::byte> Data;
            /** @brief 保存本次写入完成或失败的一次性交付通道。 */
            Completion Done;
        };

        /**
         * @brief 把一个请求加入队列并等待其完成。
         * @param Request 按值移交的 shared request，须非空。
         * @return 等待该请求完成；入队失败、等待失败或写入失败时返回对应错误。
         */
        [[nodiscard]] auto Enqueue(std::shared_ptr<RequestState> Request)
            -> Net::awaitable<WriteResult>;

        /** @brief 在尚无活动循环时启动一个串行 writer 协程。 */
        void Start();

        /**
         * @brief 以指定失败完成全部排队请求。
         * @param Failure 交付给每个排队请求的失败。
         * @param Record 为 true 时把失败纳入历史首因，为 false 时只完成请求。
         */
        void FailQueued(Prism::Fault::Failure Failure, bool Record);

        /**
         * @brief 只在尚无历史失败时记录本次失败。
         * @param Failure 候选首因；成功值不会替换现有失败。
         */
        auto RecordFailure(Prism::Fault::Failure Failure)
            -> void;

        /** @brief 当队列空闲且 writer 未运行时唤醒 Drain 等待者。 */
        auto SignalIdle()
            -> void;

        /** @brief 在封止且全部写入实物退栈后发布 retired 状态。 */
        auto MarkRetiredIfDrained() noexcept
            -> void;

        /**
         * @brief 依提交顺序串行执行队列中的实际写入。
         * @return writer 协程在队列耗尽或首次失败处理完成后结束。
         */
        auto Loop()
            -> Net::awaitable<void>;

        /**
         * @brief 接收 writer 协程完成并处理异常或尾随请求。
         * @param Exception writer 协程抛出的异常；空值表示正常完成。
         */
        auto CompleteLoop(std::exception_ptr Exception) noexcept
            -> void;

        /** @brief 持有队列、回调与完成通知共用的执行器。 */
        Net::any_io_executor Ex_;
        /** @brief 串行执行实际写入的回调。 */
        Sink Sink_;
        /** @brief 首次实际写入失败时的一次性通知回调。 */
        FailureCallback Failure_;
        /** @brief 按提交顺序保存尚未交给 writer 的 owning 请求。 */
        std::deque<std::shared_ptr<RequestState>> Queue_;
        /** @brief 唤醒 Drain 观察空闲状态的通道。 */
        std::shared_ptr<IdleChannel> Idle_;
        /** @brief writer 是否已满足封止和全部实物退栈条件。 */
        std::atomic_bool Retired_{false};
        /** @brief 是否已有 Loop 协程在运行。 */
        bool WriterRunning_{false};
        /** @brief 是否已封止新写入并清空排队请求。 */
        bool Closed_{false};
        /** @brief Failure_ 是否已将首次失败通知给回调。 */
        bool FailureNotified_{false};
        /** @brief 实际写入或完成回调观察到的首个失败。 */
        Prism::Fault::Failure FirstFailure_{};
        /** @brief 当前从 Queue_ 取出并等待 Sink_ 返回的请求。 */
        std::shared_ptr<RequestState> ActiveRequest_;

        /**
         * @brief 至多一次调用首次失败通知回调。
         * @param Failure 要交付给通知回调的失败。
         */
        void NotifyFailure(Prism::Fault::Failure Failure) noexcept;
    };

} // namespace Prism::Xhttp::Detail
