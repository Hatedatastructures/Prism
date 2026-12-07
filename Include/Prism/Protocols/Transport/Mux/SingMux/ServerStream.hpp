/** @file ServerStream.hpp @brief sing-mux typed target 与首次响应的可靠 child owner。 */
#pragma once
#include <Prism/Contracts/Io/Result.hpp>
#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Target.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Transport/Mux/Types.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <tuple>
#include <utility>

namespace Prism::Mux::SingMux
{
    /** @brief 已解析的 sing-mux 会话协商；Wire 不会是 Auto。 */
    struct SessionRequest final
    {
        /** @brief 请求中的协商版本。 */
        std::uint8_t Version{0};
        /** @brief 请求选择的多路复用协议。 */
        Prism::Mux::Mode Wire{Prism::Mux::Mode::Smux};
        /** @brief 请求是否启用填充。 */
        bool Padding{false};
    };

    /** @brief 持有 sing-mux 子流，管理目标、首次响应与待交付的读取终态。 */
    class SrvStream final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 包装已解析的 child 传输，并可先交付一次请求读取终态。
         * @param Next 共享持有的 child 传输；SrvStream 负责其关闭与取消转发。
         * @param TargetValue 按值保存的已解析目标。
         * @param PendingReadTerminal 请求解析时保存的终态，在下一次可执行的非空读取中交付一次。
         */
        SrvStream(Prism::SharedIoTransport Next, Prism::Network::Target TargetValue,
            std::optional<Prism::Fault::Failure> PendingReadTerminal)
            : Prism::IoTransport(SelectExecutor(Next)), Next_(std::move(Next)),
              Target_(std::move(TargetValue)), PendingReadTerminal_(std::move(PendingReadTerminal))
        {
        }

        /**
         * @brief 获取底层子流的执行器。
         * @return 子流存在时返回其执行器，否则返回空执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return SelectExecutor(Next_);
        }

        /**
         * @brief 先交付保存的读取终态，再透传后续读取。
         * @param[out] Buffer 接收缓冲，须保持有效至完成处理返回。
         * @param Handler 接收字节数和错误；空缓冲不消费保存的终态。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief 首次写入先发送目标响应，再写应用数据。
         * @param Buffer 待写数据，须保持有效且不变至完成处理返回。
         * @param Handler 接收应用数据的写入字节数和错误，不包含响应字节。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief 将写半关闭转交底层载体。
         * @param Handler 接收半关闭结果；借出的 relay 在途或底层缺失时接收相应错误。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (RelayBorrowed_)
            {
                Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                    Prism::IoResult{0, {Prism::Fault::Code::WouldBlock}});
                return;
            }
            if (!Next_)
            {
                Prism::IoTransport::PostResult(Executor(), std::move(Handler), Prism::IoResult{0, Missing()});
                return;
            }
            Next_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 请求关闭底层载体。
         * @return 底层缺失或关闭请求成功时返回空结果，否则返回底层错误。
         * @note 实际退出由 Activity()->Drain() 另行等待。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            if (!Next_)
            {
                return {};
            }
            return Next_->Close();
        }

        /**
         * @brief 请求取消底层挂起操作，不改变已记录的首次响应状态。
         * @return 底层缺失或取消请求成功时返回空结果，否则返回底层错误。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            if (!Next_)
            {
                return {};
            }
            return Next_->Cancel();
        }

        /**
         * @brief 将超时设置转交底层载体；底层缺失时不操作。
         * @param Timeout 传给底层的超时值。
         */
        auto SetTimeout(const std::chrono::milliseconds Timeout)
            -> void override
        {
            if (Next_)
            {
                Next_->SetTimeout(Timeout);
            }
        }

        /**
         * @brief 查询底层载体是否打开。
         * @return 底层存在且打开时为 true，否则为 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return Next_ && Next_->IsOpen();
        }

        /**
         * @brief 为 relay 获取保留首次响应和读取终态的独占适配器。
         * @return 获取失败返回空指针；适配器销毁前持有本流及底层租约。
         */
        [[nodiscard]] auto AcquireRelayStream()
            -> std::unique_ptr<Prism::Transport::ByteStream> override;

        /**
         * @brief 借用保存的目标地址。
         * @return 目标地址的引用；本流销毁时失效。
         */
        [[nodiscard]] auto Target() const noexcept
            -> const Prism::Network::Target&
        {
            return Target_;
        }

        /**
         * @brief 借用底层载体。
         * @return 底层指针；底层缺失时为空，借用期不保证超过本流存续期。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoTransport* override
        {
            return Next_.get();
        }

        /**
         * @brief 借用只读的底层载体。
         * @return 底层指针；底层缺失时为空，借用期不保证超过本流存续期。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoTransport* override
        {
            return Next_.get();
        }

    private:
        /**
         * @brief 选择子流执行器。
         * @param Next 调用期间借用的子流句柄。
         * @return 子流存在时返回其执行器，否则返回空执行器。
         */
        [[nodiscard]] static auto SelectExecutor(const Prism::SharedIoTransport& Next)
            -> Net::any_io_executor
        {
            if (Next)
            {
                return Next->Executor();
            }
            return Net::any_io_executor{};
        }

        /** @brief 独占借用服务端虚拟流的 relay 适配器。 */
        class RelayStream;

        /**
         * @brief 构造底层载体缺失的错误。
         * @return 带 not_connected 原生错误的失败结果。
         */
        [[nodiscard]] static auto Missing()
            -> Prism::Fault::Failure
        {
            return Prism::Fault::FromNative(std::make_error_code(std::errc::not_connected));
        }

        /**
         * @brief 依次写入首次响应与应用数据。
         * @param Buffer 借用的应用数据，须保持有效且不变至协程完成。
         * @return 等待写入尝试结束，交付应用字节进度及同次终态。
         */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>;

        /** @brief 部分写操作使用的 owner 和借用缓冲。 */
        struct StreamWrite final
        {
            /** @brief 写入期间持有的流。 */
            std::shared_ptr<SrvStream> Owner;
            /** @brief 写入期间借用的应用数据。 */
            std::span<const std::byte> Buffer;
        };

        /** @brief 启动部分写并向组合操作交付结果。 */
        struct WriteWork final
        {
            /**
             * @brief 执行一次服务端流写入并交付结果。
             * @tparam State 异步组合操作状态的类型。
             * @param Operation 接收完成结果的组合操作状态。
             * @param Input 持有流对象和借用缓冲的写入输入。
             */
            template <class State>
            auto operator()(State Operation, StreamWrite Input) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
                if (!Input.Owner)
                    co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                const auto Result = co_await Net::co_spawn(Input.Owner->Executor(),
                    Input.Owner->WritePartial(Input.Buffer), Net::deferred);
                co_return std::tuple{Result};
            }
        };

        /**
         * @brief 在流执行器上启动组合 I/O 操作。
         * @tparam Work 组合操作的工作对象类型。
         * @tparam Input 工作对象的输入类型。
         * @param Value 按值传递的操作输入。
         * @param Handler 接收 I/O 结果的完成处理器。
         */
        template <class Work, class Input>
        auto Initiate(Input Value, Completion Handler)
            -> void
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(Work{}, Executor()), Handler, std::move(Value));
        }

        /**
         * @brief 循环写入底层载体。
         * @param Buffer 借用的数据，须保持有效且不变至协程完成。
         * @return 等待写入结束，交付累计字节数及失败或成功结果。
         */
        [[nodiscard]] auto WriteAll(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>;

        /** @brief 持有的底层子流载体。 */
        Prism::SharedIoTransport Next_;
        /** @brief 已解析的目标地址。 */
        Prism::Network::Target Target_;
        /** @brief 请求读取时保存的终态。 */
        std::optional<Prism::Fault::Failure> PendingReadTerminal_;
        /** @brief 保存的读取终态是否已交付。 */
        std::atomic<bool> PendingReadTerminalConsumed_{false};
        /** @brief 是否已记录首次响应写出。 */
        bool ResponseWritten_{false};
        /** @brief 是否已借出 relay 适配器。 */
        bool RelayBorrowed_{false};
    };

} // namespace Prism::Mux::SingMux
