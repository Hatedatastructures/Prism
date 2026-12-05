/**
 * @file CoreKit.hpp
 * @brief XHTTP 错误矩阵测试的传输退休、协程和读取夹具。
 */
#pragma once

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

namespace
{
    /** @brief Boost.Asio 命名空间别名。 */
    namespace Net = boost::asio;
    /** @brief Prism XHTTP 命名空间别名。 */
    namespace Xhttp = Prism::Xhttp;

    /** @brief 测试使用的单个字节类型。 */
    using Byte = std::byte;
    /** @brief 可修改的测试字节序列。 */
    using ByteVector = std::vector<Byte>;
    /** @brief 测试使用的只读字节视图。 */
    using ConstBytes = std::span<const Byte>;
    /** @brief Prism 基础错误码类型。 */
    using PrismError = Prism::Error;
    /** @brief XHTTP 测试传输的共享句柄。 */
    using SharedTransport = std::shared_ptr<Xhttp::Detail::StreamIo>;
    /** @brief 线格式写入器的共享句柄。 */
    using SharedWireWriter = std::shared_ptr<Xhttp::Detail::WireWriter>;
    /** @brief 无载荷完成或取消通知使用的信号类型。 */
    using CompletionSignal = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 记录传输退休的失败值及退休状态。 */
    struct TransportRetirementResult final
    {
        /** @brief 关闭、排空或退休检查记录的首个失败。 */
        Prism::Fault::Failure Failure;
        /** @brief 活动对象在检查结束时是否已退休。 */
        bool Retired{false};
    };

    /** @brief 引入字节序列转换辅助函数。 */
    using Prism::AsBytes;
    /** @brief 引入字节文本视图转换辅助函数。 */
    using Prism::Testing::AsStrView;

    /** @brief 把协程完成异常写入调用方观察位置。 */
    struct CoroutineCompletionHandler final
    {
        /** @brief 接收协程完成异常的调用方位置。 */
        std::exception_ptr* Exception;

        /**
         * @brief 将协程完成异常写入观察位置。
         * @param ErrorValue 协程完成时交付的异常。
         */
        auto operator()(std::exception_ptr ErrorValue) const
            -> void
        {
            *Exception = ErrorValue;
        }
    };

    /**
     * @brief 在指定上下文中启动协程并运行至结束。
     * @tparam Awaitable 可交给 co_spawn 执行的协程返回类型。
     * @param IoContext 要重启并运行至无就绪工作的上下文。
     * @param Coroutine 交由 co_spawn 启动并移走的协程。
     */
    template <typename Awaitable>
    auto RunCoroutine(Net::io_context& IoContext, Awaitable Coroutine)
        -> void
    {
        IoContext.restart();
        std::exception_ptr Exception;
        const CoroutineCompletionHandler CompletionHandler{&Exception};
        Net::co_spawn(IoContext, std::move(Coroutine), CompletionHandler);
        IoContext.run();
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
    }

    /**
     * @brief 关闭传输活动并等待其排空。
     * @param Transport 要关闭并查询活动的共享传输。
     * @param Result 接收首个失败和退休状态的共享结果。
     * @return 等待关闭后的活动排空与退休状态检查结束。
     */
    auto CloseAndDrainTransportActivity(SharedTransport Transport,
                                        const std::shared_ptr<TransportRetirementResult>& Result)
        -> Net::awaitable<void>
    {
        const auto Closed = Transport->Close();
        if (!Closed)
            Result->Failure = Closed.error();
        const auto Activity = Transport->Activity();
        if (!Activity)
        {
            if (Result->Failure.Succeeded())
                Result->Failure = {Prism::Fault::Code::InvalidArgument};
            co_return;
        }
        const auto Drained = co_await Activity->Drain();
        if (!Drained && Result->Failure.Succeeded())
            Result->Failure = Drained.error();
        Result->Retired = Activity->IsRetired();
        if (!Result->Retired && Result->Failure.Succeeded())
            Result->Failure = {Prism::Fault::Code::Blocked};
    }

    /**
     * @brief 同步运行传输关闭和排空协程。
     * @param IoContext 运行关闭协程的上下文。
     * @param Transport 要关闭和排空的共享传输。
     * @return 关闭与排空的结果。
     */
    [[nodiscard]] auto DrainTransport(Net::io_context& IoContext, SharedTransport Transport)
        -> TransportRetirementResult
    {
        const auto Result = std::make_shared<TransportRetirementResult>();
        RunCoroutine(IoContext, CloseAndDrainTransportActivity(Transport, Result));
        return *Result;
    }

    /**
     * @brief 排空原始载体的活动并检查退休。
     * @param Transport 要查询活动的共享原始载体。
     * @param Result 接收首个失败和退休状态的共享结果。
     * @return 等待活动排空与退休状态检查结束。
     */
    auto DrainRawActivity(Prism::SharedIoCarrier Transport,
                          const std::shared_ptr<TransportRetirementResult>& Result)
        -> Net::awaitable<void>
    {
        const auto Activity = Transport->Activity();
        if (!Activity)
        {
            if (Result->Failure.Succeeded())
                Result->Failure = {Prism::Fault::Code::InvalidArgument};
            co_return;
        }
        const auto Drained = co_await Activity->Drain();
        if (!Drained && Result->Failure.Succeeded())
            Result->Failure = Drained.error();
        Result->Retired = Activity->IsRetired();
        if (!Result->Retired && Result->Failure.Succeeded())
            Result->Failure = {Prism::Fault::Code::Blocked};
    }

    /**
     * @brief 关闭原始载体后排空其活动。
     * @param Transport 要关闭和排空的共享原始载体。
     * @param Result 接收首个失败和退休状态的共享结果。
     * @return 等待关闭、活动排空与退休检查结束。
     */
    auto CloseAndDrainRawActivity(Prism::SharedIoCarrier Transport,
                                  const std::shared_ptr<TransportRetirementResult>& Result)
        -> Net::awaitable<void>
    {
        const auto Closed = Transport->Close();
        if (!Closed && Result->Failure.Succeeded())
            Result->Failure = Closed.error();
        co_await DrainRawActivity(std::move(Transport), Result);
    }

    /**
     * @brief 关闭并退休测试传输，同时断言各步骤成功。
     * @param Transport 要关闭、排空并检查退休的共享载体。
     * @return 等待关闭、排空和退休检查结束。
     */
    auto CloseAndDrainTransmission(Prism::SharedIoCarrier Transport)
        -> Net::awaitable<void>
    {
        const auto Closed = Transport->Close();
        EXPECT_TRUE(Closed);
        const auto Activity = Transport->Activity();
        EXPECT_TRUE(Activity);
        if (!Activity)
            co_return;
        const auto Drained = co_await Activity->Drain();
        EXPECT_TRUE(Drained);
        EXPECT_TRUE(Activity->IsRetired());
    }

    /**
     * @brief 同步运行原始载体关闭和排空流程。
     * @param IoContext 运行关闭协程的上下文。
     * @param Transport 要关闭和退休的共享原始载体。
     * @return 关闭与排队结果。
     */
    [[nodiscard]] auto RetireRawTransport(Net::io_context& IoContext, Prism::SharedIoCarrier Transport)
        -> TransportRetirementResult
    {
        const auto Result = std::make_shared<TransportRetirementResult>();
        RunCoroutine(IoContext, CloseAndDrainRawActivity(Transport, Result));
        return *Result;
    }

    /**
     * @brief 关闭线格式写入器并等待其排空。
     * @param Writer 要关闭和排空的共享写入器。
     * @param Result 接收首个失败和退休状态的共享结果。
     * @return 等待写入器关闭、排空和退休检查结束。
     */
    auto CloseAndDrainWireWriter(SharedWireWriter Writer,
                                 const std::shared_ptr<TransportRetirementResult>& Result)
        -> Net::awaitable<void>
    {
        Writer->Close();
        const auto Drained = co_await Writer->Drain();
        if (!Drained)
            Result->Failure = Drained.error();
        Result->Retired = Writer->IsRetired();
        if (!Result->Retired && Result->Failure.Succeeded())
            Result->Failure = {Prism::Fault::Code::Blocked};
    }

    /**
     * @brief 同步运行线格式写入器的关闭与排空。
     * @param IoContext 运行关闭协程的上下文。
     * @param Writer 要关闭和退休的共享写入器。
     * @return 关闭与排队结果。
     */
    [[nodiscard]] auto RetireWireWriter(Net::io_context& IoContext, SharedWireWriter Writer)
        -> TransportRetirementResult
    {
        const auto Result = std::make_shared<TransportRetirementResult>();
        RunCoroutine(IoContext, CloseAndDrainWireWriter(Writer, Result));
        return *Result;
    }

    /** @brief 持有测试读取缓冲及完成结果。 */
    struct ReadResult final
    {
        /**
         * @brief 创建指定容量的读取缓冲结果。
         * @param BufferSize 输出缓冲的初始字节容量。
         */
        explicit ReadResult(const std::size_t BufferSize) : Buffer(BufferSize)
        {
        }

        /** @brief 接收单次读取字节的缓冲。 */
        ByteVector Buffer;
        /** @brief 最近一次读取报告的字节数。 */
        std::size_t Count{0};
        /** @brief 最近一次读取的原生错误码。 */
        std::error_code ErrorCode;
        /** @brief 读取回调是否已经完成。 */
        bool Completed{false};
        /** @brief 本次读取是否已经被准入控制接收。 */
        bool Admitted{false};
    };

    /**
     * @brief 执行一次受限缓冲读取并记录结果。
     * @tparam TransportType 提供 ReadSome 的测试传输类型。
     * @param Transport 要执行读取的共享传输。
     * @param Result 接收字节数、错误和完成状态的共享结果。
     * @param BufferLimit 本次读取最多使用的输出字节数。
     * @return 等待一次读取调用结束并写入 Result。
     */
    template <typename TransportType>
    auto ReadOnce(const std::shared_ptr<TransportType>& Transport, const std::shared_ptr<ReadResult>& Result,
                  const std::size_t BufferLimit)
        -> Net::awaitable<void>
    {
        auto Buffer = AsBytes(Result->Buffer);
        if (BufferLimit < Buffer.size())
        {
            Buffer = Buffer.first(BufferLimit);
        }
        const auto Read = co_await Transport->ReadSome(Buffer);
        Result->ErrorCode = Prism::Fault::ToNative(Read.Failure);
        Result->Count = Read.Bytes;
        Result->Completed = true;
        co_return;
    }

    /** @brief 记录分块读取的数据、错误和调用次数。 */
    struct ChunkedReadResult final
    {
        /** @brief 分块读取累计的数据。 */
        ByteVector Data;
        /** @brief 最近一次读取的原生错误码。 */
        std::error_code ErrorCode;
        /** @brief 已执行的分块读取次数。 */
        std::size_t Calls{0};
    };

    /** @brief 保存分块读取的传输、结果与读取规模。 */
    struct ChunkedReadRequest final
    {
        /** @brief 执行分块读取的共享传输。 */
        SharedTransport Transport;
        /** @brief 接收累计数据和调用状态的共享结果。 */
        std::shared_ptr<ChunkedReadResult> Result;
        /** @brief 每次读取使用的最大字节数。 */
        std::size_t ChunkSize;
        /** @brief 期望累计读取的目标字节数。 */
        std::size_t ExpectedSize;
    };

    /**
     * @brief 按固定块大小读取，直到达到目标或遇到终止条件。
     * @param Request 传输、结果位置、块大小和期望总字节数。
     * @return 等待读取达到目标、报告错误或读到零字节后结束。
     */
    auto ReadChunks(ChunkedReadRequest Request)
        -> Net::awaitable<void>
    {
        ByteVector Buffer(Request.ChunkSize);
        while (Request.Result->Data.size() < Request.ExpectedSize)
        {
            ++Request.Result->Calls;
            Request.Result->ErrorCode.clear();
            const auto Read = co_await Request.Transport->ReadSome(AsBytes(Buffer));
            Request.Result->ErrorCode = Prism::Fault::ToNative(Read.Failure);
            const auto Count = Read.Bytes;
            if (Count > Buffer.size())
            {
                Request.Result->ErrorCode = Prism::make_error_code(PrismError::BrokenPipe);
                co_return;
            }
            if (Count > 0)
            {
                Request.Result->Data.insert(Request.Result->Data.end(), Buffer.begin(),
                                            Buffer.begin() + static_cast<std::ptrdiff_t>(Count));
            }
            if (Request.Result->ErrorCode || Count == 0)
            {
                co_return;
            }
        }
        co_return;
    }

    /** @brief 保存载荷读取的数据和错误。 */
    struct PayloadReadResult final
    {
        /** @brief 单次读取得到的字节。 */
        ByteVector Data;
        /** @brief 读取报告的原生错误码。 */
        std::error_code ErrorCode;
    };

    /**
     * @brief 从测试传输读取一次载荷。
     * @param Transport 要读取的共享测试传输。
     * @param Result 接收载荷和错误码的共享结果。
     * @return 等待一次载荷读取结束并写入 Result。
     */
    auto ReadPayloadOnce(const SharedTransport& Transport, const std::shared_ptr<PayloadReadResult>& Result)
        -> Net::awaitable<void>
    {
        std::array<Byte, 64> Buffer{};
        const auto Read = co_await Transport->ReadSome(Buffer);
        Result->ErrorCode = Prism::Fault::ToNative(Read.Failure);
        const auto Count = Read.Bytes;
        if (Count > Buffer.size())
        {
            Result->ErrorCode = Prism::make_error_code(PrismError::BrokenPipe);
            co_return;
        }
        if (Count > 0)
        {
            Result->Data.assign(Buffer.begin(), Buffer.begin() + static_cast<std::ptrdiff_t>(Count));
        }
        co_return;
    }

} // namespace
