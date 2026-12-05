#pragma once

/**
 * @file MatrixHelp.hpp
 * @brief XHTTP 错误矩阵测试共用的传输、协程和退休辅助。
 */

#include <gtest/gtest.h>

#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <stdexcept>
#include <system_error>
#include <utility>
#include <vector>

#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Contract/Io/CarrAct.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Http2/Session.hpp>
#include <Prism/Protocols/Xhttp/Entry.hpp>
#include <Prism/Protocols/Xhttp/Detail/Stream/StreamIo.hpp>
#include <Prism/Protocols/Xhttp/Detail/Split/Client.hpp>
#include <Prism/Protocols/Xhttp/Detail/Split/Server.hpp>
#include <Prism/Protocols/Xhttp/ConnTypes.hpp>
#include <Prism/Protocols/Xhttp/Detail/Split/SplitIo.hpp>
#include <Prism/Protocols/Xhttp/Detail/WireWriter.hpp>
#include <TestSupport/Fixtures/ByteText.hpp>
#include <TestSupport/Prism/MockTrans.hpp>

#include "CoreKit.hpp"

namespace
{
    /** @brief 线格式写入的 expected 结果类型。 */
    using WireWriteResult = std::expected<void, Prism::Fault::Failure>;

    /** @brief 直接报告写入字节数的测试写入器。 */
    struct NoopWriter final
    {
        /**
         * @brief 直接报告输入字节已全部写入。
         * @param 1 测试写入回调提供的流标识，本写入器不检查。
         * @param Data 本次写入的只读字节。
         * @return 等待无错误的完整写入结果。
         */
        auto operator()(std::int32_t, ConstBytes Data) const
            -> Net::awaitable<Prism::IoResult>
        {
            co_return Prism::IoResult{Data.size(), {}};
        }
    };

    /**
     * @brief 丢弃线格式写入数据并报告成功。
     * @param 1 要丢弃的只读字节。
     * @return 等待无错误的线格式写入结果。
     */
    auto DiscardWire(ConstBytes)
        -> Net::awaitable<WireWriteResult>
    {
        co_return WireWriteResult{};
    }

    /** @brief 保存阻塞写入的开始、释放信号和次数。 */
    struct BlockingSplitWriteState final
    {
        /** @brief 允许阻塞写入继续的共享信号。 */
        std::shared_ptr<CompletionSignal> Release;
        /** @brief 通知写入已经开始执行的共享信号。 */
        std::shared_ptr<CompletionSignal> Started;
        /** @brief 已观察到的写入调用次数。 */
        std::size_t Calls{0};
    };

    /** @brief 用信号阻塞分离模式写入并记录调用。 */
    struct BlockingSplitWriter final
    {
        /** @brief 控制阻塞和开始通知的共享状态。 */
        std::shared_ptr<BlockingSplitWriteState> State;

        /**
         * @brief 记录调用并等待共享释放信号。
         * @param 1 本次线格式写入的数据，本夹具不读取内容。
         * @return 释放无错误时成功；信号错误转换为对应故障。
         */
        [[nodiscard]] auto operator()(std::span<const std::byte>) const
            -> Net::awaitable<WireWriteResult>
        {
            ++State->Calls;
            (void)State->Started->try_send(boost::system::error_code{});
            boost::system::error_code Error;
            co_await State->Release->async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
                co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
            co_return WireWriteResult{};
        }
    };

    /** @brief 统计测试载体的取消和关闭调用。 */
    struct ThrowingRawProbe final
    {
        /** @brief 已观察到的取消调用次数。 */
        std::size_t CancelCalls{0};
        /** @brief 已观察到的关闭调用次数。 */
        std::size_t CloseCalls{0};
    };

    /** @brief 模拟原始载体操作抛出异常的测试传输。 */
    class ThrowingRaw final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 建立会抛出控制异常的测试原始载体。
         * @param Executor 载体和异步完成使用的执行器。
         * @param Probe 记录关闭与取消调用的共享探针。
         */
        ThrowingRaw(Net::any_io_executor Executor, std::shared_ptr<ThrowingRawProbe> Probe)
            : Prism::IoCarrier(Executor), Executor_(std::move(Executor)), Probe_(std::move(Probe))
        {
        }

        /**
         * @brief 取得载体使用的执行器。
         * @return 构造时保存的执行器副本。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Executor_;
        }

        /**
         * @brief 以未连接错误完成一次读取。
         * @param 1 测试读取输出缓冲，该替身不写入。
         * @param Handler 接收读取错误的完成回调。
         */
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            const std::error_code ErrorCode = std::make_error_code(std::errc::not_connected);
            Prism::IoCarrier::PostResult(Executor_, std::move(Handler),
                                         Prism::IoResult{0, Prism::Fault::FromNative(ErrorCode)});
        }

        /**
         * @brief 以未连接错误完成一次写入。
         * @param 1 测试写入只读缓冲，该替身不读取。
         * @param Handler 接收写入错误的完成回调。
         */
        auto StartWrite(std::span<const std::byte>, Completion Handler)
            -> void override
        {
            const std::error_code ErrorCode = std::make_error_code(std::errc::not_connected);
            Prism::IoCarrier::PostResult(Executor_, std::move(Handler),
                                         Prism::IoResult{0, Prism::Fault::FromNative(ErrorCode)});
        }

        /**
         * @brief 转发或立即兑现写入半关闭。
         * @param Handler 接收半关闭结果的完成回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (auto* Inner = NextLayer())
            {
                Inner->WriteShutdown(std::move(Handler));
                return;
            }
            Prism::IoCarrier::PostResult(Executor_, std::move(Handler), {});
        }

        /**
         * @brief 记录关闭调用并抛出测试异常。
         * @return 当前实现抛出异常，不返回控制结果。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            ++Probe_->CloseCalls;
            throw std::runtime_error("raw-close");
        }

        /**
         * @brief 记录取消调用并抛出测试异常。
         * @return 当前实现抛出异常，不返回控制结果。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            ++Probe_->CancelCalls;
            throw std::runtime_error("raw-cancel");
        }

        /**
         * @brief 报告替身载体保持打开。
         * @return 固定返回 true。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return true;
        }

    private:
        /** @brief 异步完成和控件调用的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 记录关闭与取消调用的共享探针。 */
        std::shared_ptr<ThrowingRawProbe> Probe_;
    };

    /**
     * @brief 使用指定执行器创建测试流传输。
     * @param Executor 传输执行器和写入回调使用的执行器。
     * @return 使用 NoopWriter 的共享测试传输。
     */
    auto MakeTransport(Net::any_io_executor Executor)
        -> SharedTransport
    {
        return std::make_shared<Xhttp::Detail::StreamIo>(Xhttp::Detail::StreamIo::Options{
            .Executor = std::move(Executor),
            .Write = Xhttp::Detail::StreamIo::WriteCb(NoopWriter{})});
    }

    /** @brief 记录写入活动数、峰值、完成数和失败。 */
    struct WriteProbe final
    {
        /** @brief 当前正在执行的写入数。 */
        std::size_t Active{0};
        /** @brief 已观察到的最大并发写入数。 */
        std::size_t MaxActive{0};
        /** @brief 已完成的写入任务数。 */
        std::size_t Completed{0};
        /** @brief 任一写入失败时置位的状态。 */
        bool Failed{false};
        /** @brief 按完成顺序拼接的写入文本。 */
        std::string Order;
        /** @brief 可选的写入完成通知。 */
        std::shared_ptr<CompletionSignal> Completion;
    };

    /**
     * @brief 记录一次延迟写入的活动和完成状态。
     * @param Executor 控制延迟写入回调的执行器。
     * @param Probe 要更新的共享写入探针。
     * @param Data 本次写入的只读字节。
     * @return 等待投递回调并追加数据后返回成功。
     */
    auto ProbeWrite(Net::any_io_executor Executor, const std::shared_ptr<WriteProbe>& Probe, ConstBytes Data)
        -> Net::awaitable<WireWriteResult>
    {
        ++Probe->Active;
        Probe->MaxActive = (std::max)(Probe->MaxActive, Probe->Active);
        co_await Net::post(Executor, Net::use_awaitable);
        Probe->Order.append(AsStrView(Data));
        --Probe->Active;
        if (Probe->Completion)
        {
            (void)Probe->Completion->try_send(boost::system::error_code{});
        }
        co_return WireWriteResult{};
    }

    /** @brief 在传输写入时记录并发与完成状态。 */
    struct TransportProbeWriter final
    {
        /** @brief 执行延迟写入的执行器。 */
        Net::any_io_executor Executor;
        /** @brief 接收并发和完成状态的共享探针。 */
        std::shared_ptr<WriteProbe> Probe;

        /**
         * @brief 执行一次带探针的传输写入。
         * @param 1 测试传输回调提供的流标识，本夹具不检查。
         * @param Data 本次写入的只读字节。
         * @return 等待测试写入完成，并返回写入字节或首个失败。
         */
        auto operator()(std::int32_t, ConstBytes Data) const
            -> Net::awaitable<Prism::IoResult>
        {
            const auto Result = co_await ProbeWrite(Executor, Probe, Data);
            if (!Result)
                co_return Prism::IoResult{0, Result.error()};
            co_return Prism::IoResult{Data.size(), {}};
        }
    };

    /** @brief 在线格式写入时记录并发与完成状态。 */
    struct WireProbeWriter final
    {
        /** @brief 执行延迟写入的执行器。 */
        Net::any_io_executor Executor;
        /** @brief 接收并发和完成状态的共享探针。 */
        std::shared_ptr<WriteProbe> Probe;

        /**
         * @brief 执行一次带探针的线格式写入。
         * @param Data 本次写入的只读字节。
         * @return 等待测试写入完成并返回线格式结果。
         */
        auto operator()(ConstBytes Data) const
            -> Net::awaitable<WireWriteResult>
        {
            co_return co_await ProbeWrite(Executor, Probe, Data);
        }
    };

    /**
     * @brief 创建带并发探针的传输写入回调。
     * @param Executor 探针写入使用的执行器。
     * @param Probe 接收并发和完成状态的共享探针。
     * @return 包装 TransportProbeWriter 的可调用写入回调。
     */
    auto MakeTransportProbe(Net::any_io_executor Executor, const std::shared_ptr<WriteProbe>& Probe)
        -> Xhttp::Detail::StreamIo::WriteCb
    {
        return Xhttp::Detail::StreamIo::WriteCb(TransportProbeWriter{std::move(Executor), Probe});
    }

    /**
     * @brief 创建带并发探针的线格式写入器。
     * @param Executor 探针写入使用的执行器。
     * @param Probe 接收并发和完成状态的共享探针。
     * @return 包装 WireProbeWriter 的线格式写入 sink。
     */
    auto MakeWireProbe(Net::any_io_executor Executor, const std::shared_ptr<WriteProbe>& Probe)
        -> Xhttp::Detail::WireWriter::Sink
    {
        return Xhttp::Detail::WireWriter::Sink(WireProbeWriter{std::move(Executor), Probe});
    }

    /**
     * @brief 执行一次传输写入并记录成功或失败。
     * @param Transport 要写入的共享测试传输。
     * @param Probe 接收完成和失败状态的共享探针。
     * @param Data 按值持有的写入字节。
     * @return 等待写入结束并更新 Probe。
     */
    auto TransportWriteTask(const SharedTransport& Transport, const std::shared_ptr<WriteProbe>& Probe,
                            ByteVector Data)
        -> Net::awaitable<void>
    {
        std::error_code ErrorCode;
        const ConstBytes DataSpan{Data.data(), Data.size()};
        const auto Write = co_await Transport->WriteSome(DataSpan);
        ErrorCode = Prism::Fault::ToNative(Write.Failure);
        const auto Count = Write.Bytes;
        if (ErrorCode || Count != Data.size())
        {
            Probe->Failed = true;
        }
        ++Probe->Completed;
        co_return;
    }

    /**
     * @brief 执行一次线格式写入并记录成功或失败。
     * @param Writer 要执行写入的共享线格式写入器。
     * @param Probe 接收完成和失败状态的共享探针。
     * @param Data 按值持有的写入字节。
     * @return 等待写入结束并更新 Probe。
     */
    auto WireWriteTask(const std::shared_ptr<Xhttp::Detail::WireWriter>& Writer,
                       const std::shared_ptr<WriteProbe>& Probe, ByteVector Data)
        -> Net::awaitable<void>
    {
        const ConstBytes DataSpan{Data.data(), Data.size()};
        const auto Written = co_await Writer->Write(DataSpan);
        if (!Written)
            Probe->Failed = true;
        ++Probe->Completed;
        co_return;
    }

    /**
     * @brief 并行执行两个传输写入任务。
     * @param Transport 两个任务共用的共享传输。
     * @param Probe 接收并发和完成状态的共享探针。
     * @return 等待两个传输写入任务都结束。
     */
    auto RunConcurrentTransportWrites(const SharedTransport& Transport,
                                      const std::shared_ptr<WriteProbe>& Probe)
        -> Net::awaitable<void>
    {
        const auto Executor = Transport->Executor();
        auto First =
            Net::co_spawn(Executor, TransportWriteTask(Transport, Probe, {Byte{0x41}}), Net::use_awaitable);
        auto Second =
            Net::co_spawn(Executor, TransportWriteTask(Transport, Probe, {Byte{0x42}}), Net::use_awaitable);
        using Net::experimental::awaitable_operators::operator&&;
        co_await (std::move(First) && std::move(Second));
    }

    /**
     * @brief 并行执行两个线格式写入任务。
     * @param Executor 启动两个写入任务使用的执行器。
     * @param Writer 两个任务共用的共享线格式写入器。
     * @param Probe 接收并发和完成状态的共享探针。
     * @return 等待两个线格式写入任务都结束。
     */
    auto RunConcurrentWireWrites(Net::any_io_executor Executor,
                                 const std::shared_ptr<Xhttp::Detail::WireWriter>& Writer,
                                 const std::shared_ptr<WriteProbe>& Probe)
        -> Net::awaitable<void>
    {
        auto First = Net::co_spawn(Executor, WireWriteTask(Writer, Probe, {Byte{0x41}}), Net::use_awaitable);
        auto Second = Net::co_spawn(Executor, WireWriteTask(Writer, Probe, {Byte{0x42}}), Net::use_awaitable);
        using Net::experimental::awaitable_operators::operator&&;
        co_await (std::move(First) && std::move(Second));
    }

    /** @brief 保存待完成写入的流标识、数据和信号。 */
    struct BufferedWriteState final
    {
        /** @brief 最近一次写入对应的流标识。 */
        std::int32_t StreamId{-99};
        /** @brief 最近一次写入的数据文本。 */
        std::string Data;
        /** @brief 可选的写入完成通知。 */
        std::shared_ptr<CompletionSignal> Completion;
    };

    /** @brief 记录流写入数据并使用信号控制完成。 */
    struct BufferedWriter final
    {
        /** @brief 接收流标识、数据和完成通知的共享状态。 */
        std::shared_ptr<BufferedWriteState> State;

        /**
         * @brief 记录传输写入的流标识和数据。
         * @param StreamId 本次写入对应的流标识。
         * @param Data 本次写入的只读字节。
         * @return 等待记录完成并报告完整写入。
         */
        auto operator()(const std::int32_t StreamId, ConstBytes Data) const
            -> Net::awaitable<Prism::IoResult>
        {
            State->StreamId = StreamId;
            State->Data.assign(AsStrView(Data));
            if (State->Completion)
            {
                (void)State->Completion->try_send(boost::system::error_code{});
            }
            co_return Prism::IoResult{Data.size(), {}};
        }
    };

    /**
     * @brief 执行一次传输写入并等待测试完成信号。
     * @param Transport 要写入的共享测试传输。
     * @param State 接收写入记录和完成信号的共享状态。
     * @param Payload 按调用方视图读取的待写文本。
     * @return 等待写入、流绑定和完成信号处理后结束。
     */
    auto BufferedWriteTask(const SharedTransport& Transport, const std::shared_ptr<BufferedWriteState>& State,
                           const std::string& Payload)
        -> Net::awaitable<void>
    {
        std::error_code ErrorCode;
        const auto Write = co_await Transport->WriteSome(AsBytes(std::string_view(Payload)));
        ErrorCode = Prism::Fault::ToNative(Write.Failure);
        const auto Count = Write.Bytes;
        EXPECT_EQ(Count, Payload.size());
        EXPECT_FALSE(ErrorCode);

        Transport->BindStream(7);
        boost::system::error_code SignalError;
        co_await State->Completion->async_receive(Net::redirect_error(Net::use_awaitable, SignalError));
        EXPECT_FALSE(SignalError);
        co_return;
    }

    /** @brief 统计调用并模拟写入失败。 */
    struct FailingWriter final
    {
        /** @brief 累计写入调用次数的共享计数。 */
        std::shared_ptr<std::size_t> Calls;

        /**
         * @brief 记录调用并返回 broken_pipe 失败。
         * @param 1 测试回调提供的流标识，本写入器不检查。
         * @param 2 测试回调提供的写入字节，本写入器不读取。
         * @return 等待并返回零字节的 broken_pipe 故障。
         */
        auto operator()(std::int32_t, ConstBytes) const
            -> Net::awaitable<Prism::IoResult>
        {
            ++*Calls;
            co_return Prism::IoResult{0,
                                      Prism::Fault::FromNative(std::make_error_code(std::errc::broken_pipe))};
        }
    };

    /** @brief 保存两次写入的字节数和错误。 */
    struct WriteErrorResult final
    {
        /** @brief 第一次写入报告的字节数。 */
        std::size_t FirstCount{0};
        /** @brief 第二次写入报告的字节数。 */
        std::size_t SecondCount{0};
        /** @brief 第一次写入转换后的原生错误码。 */
        std::error_code FirstError;
        /** @brief 第二次写入转换后的原生错误码。 */
        std::error_code SecondError;
    };

    /**
     * @brief 连续执行两次写入并记录各自结果。
     * @param Transport 绑定流 7 并执行写入的共享传输。
     * @param Result 接收两次字节数和错误码的共享结果。
     * @return 等待两次写入调用结束后结束。
     */
    auto WriteErrorTask(const SharedTransport& Transport, const std::shared_ptr<WriteErrorResult>& Result)
        -> Net::awaitable<void>
    {
        Transport->BindStream(7);
        const std::string Payload = "write-error";
        const auto First = co_await Transport->WriteSome(AsBytes(std::string_view(Payload)));
        Result->FirstError = Prism::Fault::ToNative(First.Failure);
        Result->FirstCount = First.Bytes;
        const auto Second = co_await Transport->WriteSome(AsBytes(std::string_view(Payload)));
        Result->SecondError = Prism::Fault::ToNative(Second.Failure);
        Result->SecondCount = Second.Bytes;
        co_return;
    }

    /** @brief 记录结束写入的流标识和调用次数。 */
    struct FinishState final
    {
        /** @brief 最近一次结束操作对应的流标识。 */
        std::int32_t StreamId{-1};
        /** @brief 已观察到的结束操作调用次数。 */
        std::size_t Calls{0};
    };

    /** @brief 记录流结束写入调用并返回测试结果。 */
    struct FinishWriter final
    {
        /** @brief 接收流标识和调用次数的共享状态。 */
        std::shared_ptr<FinishState> State;

        /**
         * @brief 记录结束操作并报告成功。
         * @param StreamId 本次结束操作对应的流标识。
         * @return 等待并返回成功的线格式结果。
         */
        auto operator()(const std::int32_t StreamId) const
            -> Net::awaitable<WireWriteResult>
        {
            State->StreamId = StreamId;
            ++State->Calls;
            co_return WireWriteResult{};
        }
    };

    /** @brief 记录结束流操作、写入次数及重复结束结果。 */
    struct FinishResult final
    {
        /** @brief 首次结束操作是否成功。 */
        bool Finished{false};
        /** @brief 结束后的写入报告字节数。 */
        std::size_t WriteCount{0};
        /** @brief 结束后的写入原生错误码。 */
        std::error_code WriteError;
        /** @brief 第二次结束操作是否失败。 */
        bool SecondFinishFailed{false};
        /** @brief 第二次结束操作失败时的原生错误码。 */
        std::error_code SecondFinishError;
    };

    /**
     * @brief 测试首次结束、结束后写入和重复结束。
     * @param Transport 绑定流 7 并执行操作测试的共享传输。
     * @param Result 接收结束、写入和重复结束结果的共享状态。
     * @return 等待结束操作及后续写入检查结束后结束。
     */
    auto FinishTask(const SharedTransport& Transport, const std::shared_ptr<FinishResult>& Result)
        -> Net::awaitable<void>
    {
        Transport->BindStream(7);
        const auto Finished = co_await Transport->Finish();
        if (!Finished)
            co_return;
        Result->Finished = true;

        const std::string Payload = "after-finish";
        const auto Write = co_await Transport->WriteSome(AsBytes(std::string_view(Payload)));
        Result->WriteError = Prism::Fault::ToNative(Write.Failure);
        Result->WriteCount = Write.Bytes;
        const auto SecondFinish = co_await Transport->Finish();
        if (!SecondFinish)
        {
            Result->SecondFinishFailed = true;
            Result->SecondFinishError = Prism::Fault::ToNative(SecondFinish.error());
        }
        co_return;
    }

    /** @brief 将线格式数据写入测试用传输。 */
    struct TransmissionSink final
    {
        /** @brief 接收线格式写入的共享 mock 传输。 */
        std::shared_ptr<Prism::MockTrans> Transport;

        /**
         * @brief 将线格式数据写入 mock 传输并转换结果。
         * @param Data 本次写入的只读字节。
         * @return 等待写入完成；失败或部分写入时返回故障。
         */
        auto operator()(ConstBytes Data) const
            -> Net::awaitable<WireWriteResult>
        {
            const auto Write = co_await Transport->WriteSome(Data);
            if (Write.Failure.Failed())
                co_return std::unexpected(Write.Failure);
            if (Write.Bytes != Data.size())
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
            co_return WireWriteResult{};
        }
    };

    /** @brief 保存两次线格式写入的失败和错误结果。 */
    struct WireFailureResult final
    {
        /** @brief 第一次线格式写入是否失败。 */
        bool FirstFailed{false};
        /** @brief 第一次线格式写入转换后的原生错误码。 */
        std::error_code FirstError;
        /** @brief 第二次线格式写入是否失败。 */
        bool SecondFailed{false};
        /** @brief 第二次线格式写入转换后的原生错误码。 */
        std::error_code SecondError;
    };

    /**
     * @brief 连续执行两次线格式写入并记录失败。
     * @param Writer 要执行写入的共享线格式写入器。
     * @param Result 接收两次失败和错误码的共享结果。
     * @return 等待两次线格式写入调用结束后结束。
     */
    auto WireFailureTask(const std::shared_ptr<Xhttp::Detail::WireWriter>& Writer,
                         const std::shared_ptr<WireFailureResult>& Result)
        -> Net::awaitable<void>
    {
        const std::array<Byte, 4> Payload{Byte{0x01}, Byte{0x02}, Byte{0x03}, Byte{0x04}};
        const ConstBytes Data{Payload};
        const auto First = co_await Writer->Write(Data);
        if (!First)
        {
            Result->FirstFailed = true;
            Result->FirstError = Prism::Fault::ToNative(First.error());
        }
        const auto Second = co_await Writer->Write(Data);
        if (!Second)
        {
            Result->SecondFailed = true;
            Result->SecondError = Prism::Fault::ToNative(Second.error());
        }
        co_return;
    }

    /**
     * @brief 启动载荷读取后向传输推入测试数据并完成回合。
     * @param Transport 要读取和推入数据的共享测试传输。
     * @param Result 接收读取载荷和错误的共享结果。
     * @return 等待后台读取与本次推入数据都完成。
     */
    auto DataRoundtripTask(const SharedTransport& Transport, const std::shared_ptr<PayloadReadResult>& Result)
        -> Net::awaitable<void>
    {
        auto Reader =
            Net::co_spawn(Transport->Executor(), ReadPayloadOnce(Transport, Result), Net::use_awaitable);
        const std::string Payload = "xhttp-Data";
        Transport->Push(AsBytes(std::string_view(Payload)));
        co_await std::move(Reader);
        co_return;
    }

} // namespace
