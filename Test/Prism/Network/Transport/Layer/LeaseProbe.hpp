/** @file LeaseProbe.hpp @brief 受控 relay 借用、半关闭与归还回执。 */
#pragma once

#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>

#include <memory>
#include <span>
#include <utility>

namespace Prism::Testing
{
    /** @brief 记录探针流的借用、归还和两种半关闭次数。 */
    struct RelayLeaseProbeState final
    {
        /** @brief 已借出中继流的次数。 */
        std::size_t Acquired{0};
        /** @brief 借出的中继流已析构归还的次数。 */
        std::size_t Released{0};
        /** @brief 借出流收到写半关闭的次数。 */
        std::size_t Shutdowns{0};
        /** @brief 外层载体收到写半关闭的次数。 */
        std::size_t FacadeShutdowns{0};
        /** @brief 是否有尚未析构归还的借出流。 */
        bool Borrowed{false};
    };

    /** @brief 析构时归还借用并计数的中继流替身。 */
    class RelayLeaseProbeStream final : public Prism::Transport::ByteStream
    {
    public:
        /**
         * @brief 创建记录归还和半关闭的中继流。
         * @param Executor 流使用的执行器。
         * @param State 与载体共享且非空的探针状态。
         */
        RelayLeaseProbeStream(Net::any_io_executor Executor, std::shared_ptr<RelayLeaseProbeState> State)
            : Executor_(std::move(Executor)), State_(std::move(State))
        {
        }

        /** @brief 清除借出标记并记录一次归还。 */
        ~RelayLeaseProbeStream() override
        {
            State_->Borrowed = false;
            ++State_->Released;
        }

        /**
         * @brief 获取探针流使用的执行器。
         * @return 构造时提供的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

        /**
         * @brief 等待探针流的读取结果。
         * @param 1 未使用的接收缓冲。
         * @return 等待读取结束，始终交付零字节和 EOF。
         */
        [[nodiscard]] auto ReadSome(std::span<std::byte>)
            -> Net::awaitable<Prism::IoResult> override
        {
            co_return Prism::IoResult{0, {Prism::Fault::Code::Eof}};
        }

        /**
         * @brief 等待探针流的写入结果。
         * @param Bytes 借用的输入缓冲，须保持有效且不变至操作完成。
         * @return 等待写入结束，交付缓冲大小和成功结果。
         */
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Bytes)
            -> Net::awaitable<Prism::IoResult> override
        {
            co_return Prism::IoResult{Bytes.size(), {}};
        }

        /**
         * @brief 记录借出流的写半关闭。
         * @return 等待计数完成，始终交付成功。
         */
        [[nodiscard]] auto ShutdownWrite()
            -> Net::awaitable<ControlResult> override
        {
            ++State_->Shutdowns;
            co_return ControlResult{};
        }

    private:
        /** @brief 保存构造时提供的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 与载体共享的借出和半关闭状态。 */
        std::shared_ptr<RelayLeaseProbeState> State_;
    };

    /** @brief 最多借出一个中继流的测试载体。 */
    class RelayLeaseProbeCarrier final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 创建具有独占中继流探针的载体。
         * @param Executor 载体和借出流使用的执行器。
         */
        explicit RelayLeaseProbeCarrier(Net::any_io_executor Executor)
            : Prism::IoTransport(Executor), State(std::make_shared<RelayLeaseProbeState>()),
              Executor_(std::move(Executor))
        {
        }

        /**
         * @brief 获取载体使用的执行器。
         * @return 构造时提供的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

        /**
         * @brief 查询测试载体的打开状态。
         * @return 始终返回 true。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return true;
        }

        /**
         * @brief 获取独占的测试中继流。
         * @return 已借出时返回空指针；否则返回流，流析构时记录归还。
         */
        [[nodiscard]] auto AcquireRelayStream()
            -> std::unique_ptr<Prism::Transport::ByteStream> override
        {
            if (State->Borrowed)
                return {};
            auto Lease = std::make_unique<RelayLeaseProbeStream>(Executor_, State);
            State->Borrowed = true;
            ++State->Acquired;
            return Lease;
        }

        /** @brief 可由测试读取的借出和半关闭统计。 */
        std::shared_ptr<RelayLeaseProbeState> State;

    protected:
        /**
         * @brief 排队交付读取 EOF。
         * @param 1 未使用的接收缓冲。
         * @param Handler 接收零字节和 EOF 的回调。
         */
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            PostResult(Executor_, std::move(Handler), {0, {Prism::Fault::Code::Eof}});
        }

        /**
         * @brief 排队报告整个缓冲的写入成功。
         * @param Bytes 借用的输入缓冲，须保持有效且不变至 Handler 返回。
         * @param Handler 接收缓冲大小和成功结果的回调。
         */
        auto StartWrite(std::span<const std::byte> Bytes, Completion Handler)
            -> void override
        {
            PostResult(Executor_, std::move(Handler), {Bytes.size(), {}});
        }

        /**
         * @brief 记录外层写半关闭并排队交付成功。
         * @param Handler 接收零字节和成功结果的回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            ++State->FacadeShutdowns;
            PostResult(Executor_, std::move(Handler), {});
        }

        /**
         * @brief 接收关闭请求。
         * @return 始终返回成功。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        /**
         * @brief 接收取消请求。
         * @return 始终返回成功。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        /** @brief 保存构造时提供的执行器。 */
        Net::any_io_executor Executor_;
    };
} // namespace Prism::Testing
