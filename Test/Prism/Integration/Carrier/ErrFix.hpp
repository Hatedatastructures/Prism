#pragma once

/**
 * @file ErrFix.hpp
 * @brief 载体握手和 VMess 数据面错误路径的共享测试辅助。
 * @details 提供内存传输和错误注入辅助。
 */

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <memory>
#include <string>
#include <string_view>
#include <system_error>
#include <span>
#include <utility>
#include <vector>

#include <TestSupport/Fixtures/MemStream.hpp>
#include <TestSupport/Fixtures/Transport.hpp>
#include <TestSupport/Prism/MockTrans.hpp>
#include <Prism/Protocols/Vmess/Vmess.hpp>
#include <Prism/Protocols/Anytls/Codec.hpp>
#include <Prism/Protocols/Anytls/Conn.hpp>
#include <Prism/Protocols/Gun/Conn.hpp>
#include <Prism/Protocols/Restls/Detail/Conn.hpp>
#include <Prism/Protocols/Shadowtls/Detail/Conn.hpp>
#include <Prism/Protocols/Trusttunnel/Codec.hpp>
#include <Prism/Protocols/Trusttunnel/Dgram.hpp>
#include <gtest/gtest.h>

namespace Prism::Testing::CarrierErrorFixture
{
    /** @brief 保存载体取消、关闭和排空的结果。 */
    struct TransmissionCloseResult final
    {
        /** @brief Cancel 控制命令的结果。 */
        Prism::IoCarrier::ControlResult Cancel;
        /** @brief Close 控制命令的结果。 */
        Prism::IoCarrier::ControlResult Close;
        /** @brief 等待活动排空的结果。 */
        Prism::IoCarrier::ControlResult Drain;
    };

    /** @brief 交付关闭协程结果；借用的输出位置须保持至完成回调执行。 */
    struct DriveCloseCompletion final
    {
        /** @brief 接收协程异常的借用位置。 */
        std::exception_ptr *Fatal;
        /** @brief 标记完成回调已执行的借用位置。 */
        bool *Completed;
        /** @brief 接收关闭结果的借用位置。 */
        TransmissionCloseResult *Result;

        /**
         * @brief 保存关闭协程的异常、结果和完成标志。
         * @param ErrorValue 关闭协程异常；成功时为空。
         * @param Value 取消、关闭与排空的结果。
         * @details 写入借用位置并标记完成。
         */
        auto operator()(
            std::exception_ptr ErrorValue,
            TransmissionCloseResult Value) const
            -> void
        {
            *Fatal = std::move(ErrorValue);
            *Result = std::move(Value);
            *Completed = true;
        }
    };
}

namespace
{
    namespace Net = boost::asio;
    namespace PrismApi = ::Prism;
    namespace Anytls = PrismApi::Anytls;
    namespace Shadowtls = PrismApi::Shadowtls;
    namespace Restls = PrismApi::Restls;
    namespace Trusttunnel = PrismApi::Trusttunnel;
    namespace Gun = PrismApi::Gun;
    namespace Vmess = PrismApi::Vmess;

    using PrismApi::AsBytes;
    using PrismApi::AsU8;
    using PrismApi::Error;
    using PrismApi::MockTrans;
    using IoResult = PrismApi::IoResult;
    using SharedIoCarrier = PrismApi::SharedIoCarrier;
    using ControlResult = PrismApi::IoCarrier::ControlResult;
    using CompletionChannel = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 持有测试使用的客户端与服务端内存载体。 */
    struct MemoryPair final
    {
        /** @brief 测试的客户端共享内存载体。 */
        SharedIoCarrier Client;
        /** @brief 测试的服务端共享内存载体。 */
        SharedIoCarrier Server;
    };

    /** @brief 持有测试任务的完成通道、异常和完成标志。 */
    struct TaskState final
    {
        /** @brief 通知测试任务完成回调的通道。 */
        std::shared_ptr<CompletionChannel> Done;
        /** @brief 保存任务完成异常的位置。 */
        std::shared_ptr<std::exception_ptr> Exception;
        /** @brief 记录完成通知是否成功入队。 */
        std::shared_ptr<bool> CompletionAccepted;
    };

    using Prism::Testing::CarrierErrorFixture::DriveCloseCompletion;
    using Prism::Testing::CarrierErrorFixture::TransmissionCloseResult;

    /**
     * @brief 在执行器上启动测试协程并保存完成状态。
     * @tparam Awaitable 可交给 co_spawn 执行的协程返回类型。
     * @param Executor 启动协程和创建完成通道的执行器。
     * @param Operation 按值移交给 co_spawn 的测试协程。
     * @return 含完成通道、异常和通知结果的共享状态。
     */
    template <typename Awaitable>
    auto SpawnTask(Net::any_io_executor Executor, Awaitable Operation)
        -> TaskState
    {
        TaskState State;
        State.Done = std::make_shared<CompletionChannel>(Executor, 1);
        State.Exception = std::make_shared<std::exception_ptr>();
        State.CompletionAccepted = std::make_shared<bool>(false);
        auto Completion = [State](std::exception_ptr ErrorValue) -> void
        {
            *State.Exception = ErrorValue;
            *State.CompletionAccepted =
                static_cast<bool>(State.Done->try_send(boost::system::error_code{}));
        };
        Net::co_spawn(Executor, std::move(Operation), std::move(Completion));
        return State;
    }

    /**
     * @brief 等待已启动测试协程结束并传播其异常。
     * @param State 按值共享持有的任务完成状态。
     * @return 等待完成通知；成功后校验通知并可能重抛协程异常。
     */
    auto WaitForTask(TaskState State)
        -> Net::awaitable<void>
    {
        boost::system::error_code WaitError;
        auto ReceiveOperation = State.Done->async_receive(
            Net::redirect_error(Net::use_awaitable, WaitError));
        (void)co_await std::move(ReceiveOperation);
        if (WaitError)
        {
            const auto Failure = PrismApi::Fault::FromNative(
                static_cast<std::error_code>(WaitError));
            ADD_FAILURE() << "任务完成通道失败："
                          << PrismApi::Fault::ToNative(Failure).message();
            co_return;
        }
        EXPECT_TRUE(*State.CompletionAccepted)
            << "任务完成通知未成功入队";
        if (*State.Exception)
        {
            std::rethrow_exception(*State.Exception);
        }
        co_return;
    }

    /**
     * @brief 驱动根协程自然完成，并在所有已排队工作退栈后返回。
     * @tparam Awaitable 可交给 co_spawn 执行的协程返回类型。
     * @param Context 运行至无就绪工作的测试上下文。
     * @param Operation 按值移交给 co_spawn 的测试协程。
     * @details 协程失败时重抛其异常。
     */
    template <typename Awaitable>
    auto RunCoroutine(Net::io_context &Context, Awaitable Operation)
        -> void
    {
        std::exception_ptr Fatal;
        auto Completion = [&Fatal](std::exception_ptr ErrorValue) -> void
        {
            Fatal = std::move(ErrorValue);
        };
        Net::co_spawn(Context, std::move(Operation), std::move(Completion));
        Context.run();
        if (Fatal)
        {
            std::rethrow_exception(Fatal);
        }
    }

    /**
     * @brief 创建两个均由 shared_ptr 持有的测试 MemStream。
     * @param Executor 两个内存传输使用的执行器。
     * @return 持有客户端和服务端端点的内存载体对。
     */
    auto MakeOwnedMemoryPair(Net::any_io_executor Executor)
        -> MemoryPair
    {
        auto Pair = PrismApi::Testing::MakeOwnedTransportPair(std::move(Executor));
        return {Pair.FirstOwner, Pair.SecondOwner};
    }

    /**
     * @brief 关闭单个真实传输 owner 并等待其 Activity 完全退栈。
     * @param Transport 按值共享持有的传输；可为空。
     * @return 等待取消、关闭和排空结束并返回三项结果；空输入全为 InvalidArgument。
     */
    auto CloseTransmission(SharedIoCarrier Transport)
        -> Net::awaitable<TransmissionCloseResult>
    {
        if (!Transport)
        {
            const PrismApi::Fault::Failure Failure{
                PrismApi::Fault::Code::InvalidArgument};
            co_return TransmissionCloseResult{
                std::unexpected(Failure), std::unexpected(Failure), std::unexpected(Failure)};
        }
        const auto CancelResult = Transport->Cancel();
        const auto CloseResult = Transport->Close();
        const auto DrainResult = co_await Transport->Activity()->Drain();
        co_return TransmissionCloseResult{
            CancelResult, CloseResult, DrainResult};
    }

    /**
     * @brief 将每个控制命令拒绝和 drain 失败保留为测试失败。
     * @param Result 要检查的取消、关闭与排空结果。
     * @details 每项失败通过 GTest 非致命断言记录。
     */
    auto CheckTransmissionClose(const TransmissionCloseResult &Result)
        -> void
    {
        if (!Result.Cancel)
        {
            ADD_FAILURE() << "Cancel 被拒绝："
                          << PrismApi::Fault::ToNative(Result.Cancel.error()).message();
        }
        if (!Result.Close)
        {
            ADD_FAILURE() << "Close 被拒绝："
                          << PrismApi::Fault::ToNative(Result.Close.error()).message();
        }
        if (!Result.Drain)
        {
            ADD_FAILURE() << "Activity Drain 失败："
                          << PrismApi::Fault::ToNative(Result.Drain.error()).message();
        }
    }

    /**
     * @brief 在当前 io_context 上完整运行一次关闭与 Drain。
     * @param Context 驱动关闭协程的测试上下文。
     * @param Transport 按值移交给关闭协程的传输。
     * @return 关闭协程结果；协程异常向调用方重抛。
     */
    auto DriveCloseTransmission(
        Net::io_context &Context,
        SharedIoCarrier Transport)
        -> TransmissionCloseResult
    {
        if (Context.stopped())
        {
            Context.restart();
        }
        std::exception_ptr Fatal;
        bool Completed = false;
        TransmissionCloseResult Result;
        Net::co_spawn(
            Context,
            CloseTransmission(std::move(Transport)),
            DriveCloseCompletion{&Fatal, &Completed, &Result});
        Context.run();
        if (Fatal)
        {
            std::rethrow_exception(Fatal);
        }
        EXPECT_TRUE(Completed) << "关闭协程没有完成";
        return Result;
    }

    /**
     * @brief 运行测试协程，并在返回或致命异常后关闭和排空两个内存端点。
     * @tparam Awaitable 可交给 co_spawn 执行的协程返回类型。
     * @param Context 驱动测试与清理操作的上下文。
     * @param Pair 借用至函数返回的双端内存载体。
     * @param Operation 按值移交给测试协程的操作。
     * @details 测试异常优先于清理异常。
     */
    template <typename Awaitable>
    auto RunMemoryCase(
        Net::io_context &Context,
        const MemoryPair &Pair,
        Awaitable Operation)
        -> void
    {
        std::exception_ptr Fatal;
        try
        {
            RunCoroutine(Context, std::move(Operation));
        }
        catch (...)
        {
            Fatal = std::current_exception();
        }
        std::exception_ptr CleanupFatal;
        try
        {
            CheckTransmissionClose(DriveCloseTransmission(Context, Pair.Client));
        }
        catch (...)
        {
            CleanupFatal = std::current_exception();
        }
        try
        {
            CheckTransmissionClose(DriveCloseTransmission(Context, Pair.Server));
        }
        catch (...)
        {
            if (!CleanupFatal)
            {
                CleanupFatal = std::current_exception();
            }
        }
        if (Fatal)
        {
            std::rethrow_exception(Fatal);
        }
        if (CleanupFatal)
        {
            std::rethrow_exception(CleanupFatal);
        }
    }

    /**
     * @brief 构造固定模式测试字节。
     * @param Seed 字节序列的起始偏移。
     * @param Length 要生成的字节数。
     * @return 长度为 Length 的确定性字节序列。
     */
    auto MakeRandom(std::uint8_t Seed, std::size_t Length)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Result(Length);
        for (std::size_t Index = 0; Index < Length; ++Index)
        {
            Result[Index] = static_cast<std::uint8_t>(Index * 7 + Seed);
        }
        return Result;
    }

    /**
     * @brief 断言 typed 写入完整交付预期字节且无失败。
     * @param Result 要检查的写入结果。
     * @param ExpectedBytes 预期完整写入的字节数。
     * @details 部分写入或失败由 GTest 断言记录。
     */
    auto ExpectFullWrite(const IoResult &Result, const std::size_t ExpectedBytes)
        -> void
    {
        EXPECT_LE(Result.Bytes, ExpectedBytes);
        EXPECT_EQ(Result.Bytes, ExpectedBytes);
        EXPECT_TRUE(Result.Failure.Succeeded());
    }

    /**
     * @brief 将测试输入写入载体并检查完成结果。
     * @param Stream 非空载体，按值共享持有。
     * @param Data 借用的输入字节，须保持有效且不变至等待结束。
     * @return 等待写入和断言结束；返回累计字节数及失败状态。
     * @details 零进度成功映射为 WouldBlock。
     */
    auto WriteRaw(SharedIoCarrier Stream, std::string_view Data)
        -> Net::awaitable<IoResult>
    {
        const auto DataBytes = std::span<const std::byte>(
            reinterpret_cast<const std::byte *>(Data.data()), Data.size());
        IoResult Result;
        while (Result.Bytes < DataBytes.size())
        {
            const auto Part = co_await Stream->WriteSome(DataBytes.subspan(Result.Bytes));
            if (Part.Bytes > DataBytes.size() - Result.Bytes)
            {
                Result.Failure = {PrismApi::Fault::Code::InvalidArgument, Part.Failure.Native};
                break;
            }
            Result.Bytes += Part.Bytes;
            Result.Failure = Part.Failure;
            if (Result.Failure.Failed())
            {
                break;
            }
            if (Part.Bytes == 0)
            {
                Result.Failure = {PrismApi::Fault::Code::WouldBlock};
                break;
            }
        }
        ExpectFullWrite(Result, DataBytes.size());
        co_return Result;
    }

    /**
     * @brief 断言未握手连接的读写仍返回 NotOpen，并排空连接自身。
     * @tparam ConnectionType 提供读写和关闭方法的协议连接类型。
     * @param Connection 按值共享持有的未握手连接。
     * @return 等待读写断言和连接关闭排空结束。
     */
    template <typename ConnectionType>
    auto CheckNotOpenReadWrite(const std::shared_ptr<ConnectionType> &Connection)
        -> Net::awaitable<void>
    {
        std::array<std::byte, 64> Buffer{};
        const auto Read = co_await Connection->ReadSome(Buffer);
        EXPECT_EQ(Read.Bytes, 0u);
        EXPECT_EQ(PrismApi::Fault::ToNative(Read.Failure), make_error_code(Error::NotOpen));
        const auto WriteBuffer = std::span<const std::byte>(Buffer.data(), 4);
        const auto Write = co_await Connection->WriteSome(WriteBuffer);
        EXPECT_EQ(Write.Bytes, 0u);
        EXPECT_EQ(PrismApi::Fault::ToNative(Write.Failure), make_error_code(Error::NotOpen));
        CheckTransmissionClose(co_await CloseTransmission(Connection));
        co_return;
    }

    /**
     * @brief 关闭并排空协议连接，逐项断言控制与活动结果。
     * @tparam ConnectionType 提供关闭与活动方法的协议连接类型。
     * @param Transport 按值共享持有的协议连接。
     * @return 等待连接取消、关闭与排空结束。
     */
    template <typename ConnectionType>
    auto ExpectCloseTransmission(const std::shared_ptr<ConnectionType> &Transport)
        -> Net::awaitable<void>
    {
        CheckTransmissionClose(co_await CloseTransmission(Transport));
        co_return;
    }

    /**
     * @brief 唯一 VMess 服务端入口的 stream 场景投影，错分支仍完整关闭。
     * @param Server 按值共享持有的服务端入站载体。
     * @param Config 按值复制的 VMess 服务端配置。
     * @return 等待接受结束；stream 返回已接受连接，失败或 datagram 返回错误。
     */
    auto AcceptVmessStream(SharedIoCarrier Server, Vmess::ServerConfig Config)
        -> Net::awaitable<std::expected<Vmess::AcceptedConnection, PrismApi::Fault::Failure>>
    {
        auto Result = co_await Vmess::AcceptSession(std::move(Server), Config);
        if (!Result) co_return std::unexpected(Result.error());
        if (auto *Stream = std::get_if<Vmess::AcceptedConnection>(&*Result))
            co_return std::move(*Stream);
        auto Datagram = std::move(std::get<Vmess::AcceptedDatagram>(*Result).Connection);
        if (Datagram)
        {
            auto Underlying = Datagram->Stream();
            co_await ExpectCloseTransmission(Datagram);
            co_await ExpectCloseTransmission(Underlying);
        }
        co_return std::unexpected(
            PrismApi::Fault::Failure{PrismApi::Fault::Code::BadMessage});
    }

    /**
     * @brief 读取 WebSocket 请求并返回错误 HTTP 状态。
     * @param Server 按值共享持有的服务端入站载体。
     * @return 等待读取、响应写入与连接关闭排空结束。
     */
    auto RunWsBadStatusServer(SharedIoCarrier Server)
        -> Net::awaitable<void>
    {
        std::array<std::uint8_t, 512> RequestBuffer{};
        const auto RequestBytes = AsBytes(std::span<std::uint8_t>(RequestBuffer));
        const auto Read = co_await Server->ReadSome(RequestBytes);
        const auto BytesRead = Read.Bytes;
        EXPECT_GT(BytesRead, 0U);
        EXPECT_TRUE(Read.Failure.Succeeded());
        const std::string Response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        const auto ResponseBytes = std::span<const std::byte>(
            reinterpret_cast<const std::byte *>(Response.data()), Response.size());
        const auto Write = co_await Server->WriteSome(ResponseBytes);
        ExpectFullWrite(Write, Response.size());
        co_await ExpectCloseTransmission(Server);
        co_return;
    }

    /**
     * @brief 读取 WebSocket 请求并返回错误的 Accept 值。
     * @param Server 按值共享持有的服务端入站载体。
     * @return 等待读取、握手响应写入与连接关闭排空结束。
     */
    auto RunWsBadAcceptServer(SharedIoCarrier Server)
        -> Net::awaitable<void>
    {
        std::array<std::uint8_t, 512> RequestBuffer{};
        const auto RequestBytes = AsBytes(std::span<std::uint8_t>(RequestBuffer));
        const auto Read = co_await Server->ReadSome(RequestBytes);
        const auto BytesRead = Read.Bytes;
        EXPECT_GT(BytesRead, 0U);
        EXPECT_TRUE(Read.Failure.Succeeded());
        const std::string Response =
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Accept: wrong-Accept-value\r\n\r\n";
        const auto ResponseBytes = std::span<const std::byte>(
            reinterpret_cast<const std::byte *>(Response.data()), Response.size());
        const auto Write = co_await Server->WriteSome(ResponseBytes);
        ExpectFullWrite(Write, Response.size());
        co_await ExpectCloseTransmission(Server);
        co_return;
    }

    /**
     * @brief 读取 WebSocket 请求后直接关闭服务端连接。
     * @param Server 按值共享持有的服务端入站载体。
     * @return 等待请求读取和连接关闭排空结束。
     */
    auto RunWsCloseServer(SharedIoCarrier Server)
        -> Net::awaitable<void>
    {
        std::array<std::uint8_t, 512> RequestBuffer{};
        const auto RequestBytes = AsBytes(std::span<std::uint8_t>(RequestBuffer));
        const auto Read = co_await Server->ReadSome(RequestBytes);
        const auto BytesRead = Read.Bytes;
        EXPECT_GT(BytesRead, 0U);
        EXPECT_TRUE(Read.Failure.Succeeded());
        co_await ExpectCloseTransmission(Server);
        co_return;
    }

    /**
     * @brief 向客户端写入固定的无效 VMess 字节。
     * @param Server 按值共享持有的服务端入站载体。
     * @return 等待 18 字节写入完成；不主动关闭载体。
     */
    auto RunVmessGarbageServer(SharedIoCarrier Server)
        -> Net::awaitable<void>
    {
        std::array<std::uint8_t, 18> Garbage{};
        Garbage.fill(0xFF);
        const auto GarbageBytes = AsBytes(std::span<const std::uint8_t>(Garbage));
        const auto Write = co_await Server->WriteSome(GarbageBytes);
        ExpectFullWrite(Write, GarbageBytes.size());
        co_return;
    }

    /**
     * @brief 接受 VMess 请求后写入认证失败的 chunk。
     * @param Server 按值共享持有的服务端入站载体。
     * @param Uuid 按值复制的 VMess 服务端 UUID。
     * @return 等待接受、坏 chunk 写入与连接关闭排空结束。
     */
    auto RunVmessBadChunkServer(
        SharedIoCarrier Server,
        std::array<std::uint8_t, 16> Uuid)
        -> Net::awaitable<void>
    {
        Vmess::ServerConfig Config;
        Config.uuid = Uuid;
        auto AcceptResult = co_await AcceptVmessStream(Server, Config);
        if (!AcceptResult)
        {
            ADD_FAILURE() << "Accept Failed: " << static_cast<int>(AcceptResult.error().Code);
            co_return;
        }
        if (!AcceptResult->Connection)
        {
            ADD_FAILURE() << "Accept succeeded without a VMess connection owner";
            co_return;
        }
        auto Request = std::move(AcceptResult->Request);
        auto Connection = std::move(AcceptResult->Connection);
        const auto ResponseBodyKey = Vmess::detail::Sha256(Request.RequestKey);
        const auto ResponseBodyIv = Vmess::detail::Sha256(Request.RequestNonce);
        std::array<std::uint8_t, 16> ResponseKey{};
        std::array<std::uint8_t, 16> ResponseNonce{};
        std::memcpy(ResponseKey.data(), ResponseBodyKey.data(), ResponseKey.size());
        std::memcpy(ResponseNonce.data(), ResponseBodyIv.data(), ResponseNonce.size());
        Vmess::ChunkEncryptor Encoder(
            std::span<const std::uint8_t, 16>(ResponseKey),
            std::span<const std::uint8_t, 16>(ResponseNonce),
            Request.Option);
        std::array<std::uint8_t, 64> Garbage{};
        const std::array<std::uint8_t, 1> Payload{0xA5};
        const auto FrameSize = Encoder.Seal(Payload, Garbage);
        Garbage[FrameSize - 1] ^= 0xFF;
        const auto GarbageBytes = AsBytes(
            std::span<const std::uint8_t>(Garbage).first(FrameSize));
        const auto Write = co_await Connection->NextLayer()->WriteSome(GarbageBytes);
        ExpectFullWrite(Write, GarbageBytes.size());
        co_await ExpectCloseTransmission(Connection);
        co_return;
    }

    /**
     * @brief 接受 VMess 请求后立即关闭连接。
     * @param Server 按值共享持有的服务端入站载体。
     * @param Uuid 按值复制的 VMess 服务端 UUID。
     * @return 等待接受和已接受连接的关闭排空结束。
     */
    auto RunVmessCloseServer(
        SharedIoCarrier Server,
        std::array<std::uint8_t, 16> Uuid)
        -> Net::awaitable<void>
    {
        Vmess::ServerConfig Config;
        Config.uuid = Uuid;
        auto AcceptResult = co_await AcceptVmessStream(Server, Config);
        EXPECT_TRUE(AcceptResult);
        if (AcceptResult) EXPECT_TRUE(AcceptResult->Connection);
        if (AcceptResult && AcceptResult->Connection)
        {
            co_await ExpectCloseTransmission(AcceptResult->Connection);
        }
        co_return;
    }

    /**
     * @brief 接受 VMess 请求并发送合法结束块后关闭连接。
     * @param Server 按值共享持有的服务端入站载体。
     * @param Uuid 按值复制的 VMess 服务端 UUID。
     * @return 等待接受、结束块写入和所有连接关闭排空结束。
     */
    auto RunVmessFinishServer(
        SharedIoCarrier Server,
        std::array<std::uint8_t, 16> Uuid)
        -> Net::awaitable<void>
    {
        Vmess::ServerConfig Config;
        Config.uuid = Uuid;
        auto AcceptResult = co_await Vmess::AcceptSession(Server, Config);
        if (!AcceptResult)
        {
            ADD_FAILURE() << "Accept Failed: " << static_cast<int>(AcceptResult.error().Code);
            co_return;
        }

        Vmess::Message Request{};
        SharedIoCarrier Connection;
        Vmess::SharedDgram Datagram;
        if (auto* Stream = std::get_if<Vmess::AcceptedConnection>(&*AcceptResult))
        {
            Request = std::move(Stream->Request);
            Connection = std::move(Stream->Connection);
        }
        else
        {
            auto& Accepted = std::get<Vmess::AcceptedDatagram>(*AcceptResult);
            Request = std::move(Accepted.Request);
            Datagram = std::move(Accepted.Connection);
            if (Datagram)
            {
                Connection = Datagram->Stream();
            }
        }
        if (!Connection)
        {
            if (Datagram)
            {
                co_await ExpectCloseTransmission(Datagram);
            }
            ADD_FAILURE() << "Accept succeeded without a VMess connection owner";
            co_return;
        }
        std::uint8_t ExpectedCommand = Vmess::CmdTcp;
        if (Datagram)
        {
            ExpectedCommand = Vmess::CmdUdp;
        }
        EXPECT_EQ(Request.Cmd, ExpectedCommand);
        const auto ResponseBodyKey = Vmess::detail::Sha256(Request.RequestKey);
        const auto ResponseBodyIv = Vmess::detail::Sha256(Request.RequestNonce);
        std::array<std::uint8_t, 16> ResponseKey{};
        std::array<std::uint8_t, 16> ResponseNonce{};
        std::memcpy(ResponseKey.data(), ResponseBodyKey.data(), ResponseKey.size());
        std::memcpy(ResponseNonce.data(), ResponseBodyIv.data(), ResponseNonce.size());
        Vmess::ChunkEncryptor Encoder(
            std::span<const std::uint8_t, 16>(ResponseKey),
            std::span<const std::uint8_t, 16>(ResponseNonce),
            Request.Option);
        std::array<std::uint8_t, 34> EndBlock{};
        const auto EndBlockSize = Encoder.Finish(EndBlock);
        const auto EndBlockBytes = AsBytes(
            std::span<const std::uint8_t>(EndBlock).first(EndBlockSize));
        const auto Write = co_await Connection->NextLayer()->WriteSome(EndBlockBytes);
        ExpectFullWrite(Write, EndBlockBytes.size());
        if (Datagram)
        {
            co_await ExpectCloseTransmission(Datagram);
        }
        co_await ExpectCloseTransmission(Connection);
        co_return;
    }

    // =========================================================================
    // AnyTLS Conn 错误路径
    // =========================================================================

} // namespace
