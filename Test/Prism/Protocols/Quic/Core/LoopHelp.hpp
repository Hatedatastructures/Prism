/**
 * @file LoopHelp.hpp
 * @brief 原生 QUIC 回环测试共用的 UDP、TLS 和协程辅助。
 */
#pragma once

#include <gtest/gtest.h>

#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <array>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <functional>
#include <future>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include <Prism/Protocols/Quic/Native.hpp>
#include <TestSupport/Prism/QuicFact.hpp>

#include "LoopBase.hpp"

namespace
{
    /**
     * @brief 将布尔值转换为测试输出使用的 0 或 1。
     * @param Value 待转换的布尔值。
     * @return true 为 1，false 为 0。
     */
    [[nodiscard]] inline auto BoolFlagCount(const bool Value)
        -> int
    {
        if (Value)
        {
            return 1;
        }
        return 0;
    }

    /**
     * @brief 计算前一个索引并在零处保持为零。
     * @param Rank 待递减的索引。
     * @return Rank 为零时返回零，否则返回 Rank - 1。
     */
    [[nodiscard]] inline auto PreviousIndex(const std::size_t Rank)
        -> std::size_t
    {
        if (Rank == 0U)
        {
            return 0U;
        }
        return Rank - 1U;
    }

    /**
     * @brief 读取排序样本的最后一个值。
     * @param Sorted 已排序的样本。
     * @return 非空时返回最后一项，空时返回零。
     */
    [[nodiscard]] inline auto LastSampleOrZero(const std::vector<std::int64_t>& Sorted)
        -> std::int64_t
    {
        if (Sorted.empty())
        {
            return 0;
        }
        return Sorted.back();
    }

    /**
     * @brief 从流读取直到缓冲填满或读取无法继续。
     * @param Stream 共享持有的流提供者。
     * @param[out] Buffer 借用的输出缓冲，须保持有效至协程结束。
     * @return 等待读取结束，返回实际读取的字节数；可能小于缓冲长度。
     */
    auto ReadExactStream(
        Prism::Quic::SharedStreamProvider Stream,
        std::span<std::byte> Buffer)
        -> Net::awaitable<std::size_t>
    {
        std::size_t Done = 0;
        while (Done < Buffer.size())
        {
            std::error_code ReadError;
            const auto Count = co_await Stream->Read(Buffer.subspan(Done), ReadError);
            if (ReadError || Count == 0 || Count > Buffer.size() - Done)
            {
                co_return Done;
            }
            Done += Count;
        }
        co_return Done;
    }

    /** @brief 数据报提供者生命周期测试要执行的操作。 */
    enum class DatagramProviderAction : std::uint8_t
    {
        /** @brief 取消当前操作。 */
        Cancel,
        /** @brief 关闭提供者。 */
        Close,
    };

    /** @brief 不带载荷的数据报生命周期同步信号。 */
    using DatagramSignal = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 保存挂起数据报读取的同步信号和结果。 */
    struct PendingDatagramRead final
    {
        /**
         * @brief 创建挂起读取及其同步信号。
         * @param Executor 两个信号通道使用的执行器。
         * @param ProviderValue 按值共享持有的数据报提供者。
         */
        PendingDatagramRead(Net::any_io_executor Executor, Prism::Quic::SharedDatagramProvider ProviderValue)
            : Started(Executor, 1), Completed(std::move(Executor), 1), Provider(std::move(ProviderValue))
        {
        }

        /** @brief 表示读取协程已经提交并开始等待。 */
        DatagramSignal Started;
        /** @brief 表示读取协程完成回调已经发布。 */
        DatagramSignal Completed;
        /** @brief 读取期间共享持有的数据报提供者。 */
        Prism::Quic::SharedDatagramProvider Provider;
        /** @brief 接收一次读取的输出缓冲。 */
        std::array<std::byte, 4> Buffer{};
        /** @brief receive 完成时交付的字节数。 */
        std::size_t Count{0};
        /** @brief receive 完成时交付的错误。 */
        std::error_code Error;
        /** @brief 读取协程或完成回调抛出的异常；为空表示没有异常。 */
        std::exception_ptr Failure;
    };

    /** @brief 在测试收尾时关闭数据报提供者。 */
    struct DatagramProviderCleanup final
    {
        /** @brief 幂等关闭已保存且非空的提供者，并忽略关闭异常。 */
        auto Close() noexcept
            -> void
        {
            if (Closed)
            {
                return;
            }
            Closed = true;
            for (const auto &Provider : Providers)
            {
                try
                {
                    if (Provider)
                    {
                        Provider->Close();
                    }
                }
                catch (...)
                {
                }
            }
        }

        /** @brief 析构时调用 Close，确保测试提供者不会遗留。 */
        ~DatagramProviderCleanup() noexcept
        {
            Close();
        }

        /** @brief 测试登记的两个数据报提供者。 */
        std::array<Prism::Quic::SharedDatagramProvider, 2> Providers;
        /** @brief Close 是否已经执行，用于保证只关闭一次。 */
        bool Closed{false};
    };

    /** @brief 保存取消后验证数据报收发所需的连接和提供者。 */
    struct DatagramProviderFollowup final
    {
        /** @brief 继续保持连接存活的客户端 owner。 */
        std::shared_ptr<Prism::Quic::Client> Client;
        /** @brief 继续保持连接存活的服务器 owner。 */
        std::shared_ptr<Prism::Quic::Server> Server;
        /** @brief 取消后继续收发验证的客户端数据报提供者。 */
        Prism::Quic::SharedDatagramProvider ClientDatagram;
        /** @brief 取消后继续收发验证的服务端数据报提供者。 */
        Prism::Quic::SharedDatagramProvider ServerDatagram;
        /** @brief 测试超时标记的 borrowed 引用，调用协程结束前保持有效。 */
        bool &TimedOut;
    };

    /**
     * @brief 在数据报读取取消后验证提供者和连接仍可收发。
     * @param Followup 按值持有的连接、提供者和 borrowed 超时标记。
     * @return 等待发送与接收检查结束；超时后提前返回且不再断言结果。
     */
    auto VerifyDatagramAfterCancel(DatagramProviderFollowup Followup)
        -> Net::awaitable<void>
    {
        const std::array<std::byte, 4> Payload{
            std::byte{0x11}, std::byte{0x22}, std::byte{0x33}, std::byte{0x44}};
        std::array<std::byte, 4> Received{};
        std::error_code SendError;
        std::error_code ReadError;
        EXPECT_EQ(co_await Followup.ClientDatagram->Send(Payload, SendError), Payload.size());
        if (Followup.TimedOut)
        {
            co_return;
        }
        EXPECT_FALSE(SendError);
        EXPECT_EQ(co_await Followup.ServerDatagram->Receive(Received, ReadError), Payload.size());
        if (Followup.TimedOut)
        {
            co_return;
        }
        EXPECT_FALSE(ReadError);
        EXPECT_EQ(Received, Payload);
    }

    /**
     * @brief 尽力关闭一个测试流并断言关闭请求成功。
     * @param Provider borrowed 共享流句柄；调用返回前保持有效。
     */
    auto CloseStreamForTest(const Prism::Quic::SharedStreamProvider &Provider)
        -> void
    {
        if (Provider)
        {
            const auto Closed = Provider->Close();
            EXPECT_TRUE(Closed);
        }
    }

    /**
     * @brief 接受双向流并读取到缓冲填满或读取无法继续。
     * @param Server 接受流期间保持有效的服务端 owner。
     * @param[out] Buffer 借用的输出缓冲，须保持有效至协程完成。
     * @return 等待接受和读取结束；接受失败时返回空流和零，否则返回流及实际字节数。
     */
    [[nodiscard]] auto AcceptAndReadStream(
        const std::shared_ptr<Prism::Quic::Server> &Server,
        std::span<std::byte> Buffer)
        -> Net::awaitable<std::pair<Prism::Quic::SharedStreamProvider, std::size_t>>
    {
        const auto Accepted = co_await Server->AcceptBidirectionalStream();
        if (!Accepted)
        {
            co_return std::pair<Prism::Quic::SharedStreamProvider, std::size_t>{nullptr, 0U};
        }
        auto Stream = std::move(*Accepted);
        const auto Count = co_await ReadExactStream(Stream, Buffer);
        co_return std::pair{std::move(Stream), Count};
    }

    /**
     * @brief 打开一个客户端流并通过服务端接受对应双向流。
     * @param Client 打开流期间保持有效的客户端 owner。
     * @param Server 接受流期间保持有效的服务端 owner。
     * @return 等待打开和接受完成；成功返回两端流，失败返回首个错误。
     */
    [[nodiscard]] auto OpenAndAcceptBidirectionalStreams(
        const std::shared_ptr<Prism::Quic::Client> &Client,
        const std::shared_ptr<Prism::Quic::Server> &Server)
        -> Net::awaitable<std::expected<
            std::pair<Prism::Quic::SharedStreamProvider,
                      Prism::Quic::SharedStreamProvider>,
            Prism::Fault::Failure>>
    {
        auto Opened = co_await Client->OpenBidirectionalStream();
        if (!Opened)
        {
            co_return std::unexpected(Opened.error());
        }
        auto ClientStream = std::move(*Opened);
        const std::array<std::byte, 1> Announcement{std::byte{0x5A}};
        std::error_code WriteError;
        const auto Written = co_await ClientStream->Write(Announcement, WriteError);
        if (WriteError || Written != Announcement.size())
        {
            CloseStreamForTest(ClientStream);
            auto Failure = Prism::Fault::Failure{Prism::Fault::Code::IoError};
            if (WriteError)
            {
                Failure = Prism::Fault::FromNative(WriteError);
            }
            co_return std::unexpected(Failure);
        }
        auto Accepted = co_await Server->AcceptBidirectionalStream();
        if (!Accepted)
        {
            CloseStreamForTest(ClientStream);
            co_return std::unexpected(Accepted.error());
        }
        co_return std::pair{
            std::move(ClientStream), std::move(*Accepted)};
    }

    /**
     * @brief 在数据报提供者关闭后验证双向流仍可创建、写入和读取。
     * @param Followup 按值持有的连接、提供者和 borrowed 超时标记。
     * @return 等待流验证结束；超时或失败时关闭已取得的流后返回。
     */
    auto VerifyBidiAfterDatagramClose(DatagramProviderFollowup Followup)
        -> Net::awaitable<void>
    {
        auto OpenedClientStream = co_await Followup.Client->OpenBidirectionalStream();
        if (Followup.TimedOut)
        {
            if (OpenedClientStream) CloseStreamForTest(*OpenedClientStream);
            co_return;
        }
        EXPECT_TRUE(OpenedClientStream);
        if (!OpenedClientStream)
        {
            co_return;
        }
        auto ClientStream = std::move(*OpenedClientStream);

        const std::array<std::byte, 1> Payload{std::byte{0xA5}};
        std::array<std::byte, 1> Received{};
        std::error_code WriteError;
        const auto Written = co_await ClientStream->Write(Payload, WriteError);
        if (Followup.TimedOut)
        {
            CloseStreamForTest(ClientStream);
            co_return;
        }
        EXPECT_EQ(Written, Payload.size());
        EXPECT_FALSE(WriteError);
        if (WriteError || Written != Payload.size())
        {
            CloseStreamForTest(ClientStream);
            co_return;
        }

        auto AcceptedServerStream = co_await Followup.Server->AcceptBidirectionalStream();
        if (Followup.TimedOut)
        {
            CloseStreamForTest(ClientStream);
            if (AcceptedServerStream) CloseStreamForTest(*AcceptedServerStream);
            co_return;
        }
        EXPECT_TRUE(AcceptedServerStream);
        if (!AcceptedServerStream)
        {
            CloseStreamForTest(ClientStream);
            co_return;
        }
        auto ServerStream = std::move(*AcceptedServerStream);

        std::error_code ReadError;
        const auto Read = co_await ServerStream->Read(Received, ReadError);
        if (Followup.TimedOut)
        {
            CloseStreamForTest(ClientStream);
            CloseStreamForTest(ServerStream);
            co_return;
        }
        EXPECT_EQ(Read, Received.size());
        EXPECT_FALSE(ReadError);
        EXPECT_EQ(Received, Payload);
        CloseStreamForTest(ClientStream);
        CloseStreamForTest(ServerStream);
    }

    /** @brief 携带数据报提供者生命周期测试所需的资源和动作。 */
    struct DatagramLifecycleRequest final
    {
        /** @brief 驱动测试协程的 borrowed 事件循环。 */
        Net::io_context &Ioc;
        /** @brief 按值共享持有的客户端 owner。 */
        std::shared_ptr<Prism::Quic::Client> Client;
        /** @brief 按值共享持有的服务端 owner。 */
        std::shared_ptr<Prism::Quic::Server> Server;
        /** @brief 对挂起的数据报读取执行取消或关闭。 */
        DatagramProviderAction Action;
        /** @brief 保存提供者并负责测试收尾关闭。 */
        std::shared_ptr<DatagramProviderCleanup> Cleanup;
        /** @brief 超时标记，协程生命周期内保持有效。 */
        std::shared_ptr<bool> TimedOut;
    };

    /**
     * @brief 驱动数据报提供者取消或关闭，并等待挂起读取完成。
     * @param Request 按值持有的测试连接、动作、清理器和超时标记。
     * @return 等待握手、读取终态、后续通信和双方排空；超时时提前返回。
     */
    auto RunDatagramProviderLifecycleOperation(DatagramLifecycleRequest Request)
        -> Net::awaitable<void>
    {
        auto ClosePeers = [&]()
        {
            Request.Client->Close();
            Request.Server->Close();
        };
        if (*Request.TimedOut)
        {
            co_return;
        }
        Request.Server->Start();
        Request.Client->Start();
        const auto Handshake = co_await (
            Request.Client->WaitHandshake() && Request.Server->WaitHandshake());
        if (*Request.TimedOut)
        {
            co_return;
        }
        EXPECT_TRUE(std::get<0>(Handshake) && std::get<1>(Handshake));
        if (!std::get<0>(Handshake) || !std::get<1>(Handshake))
        {
            ClosePeers();
            co_return;
        }
        auto ClientDatagram = Request.Client->Datagram();
        auto ServerDatagram = Request.Server->Datagram();
        Request.Cleanup->Providers = {ClientDatagram, ServerDatagram};
        EXPECT_TRUE(ClientDatagram && ServerDatagram);
        if (!ClientDatagram || !ServerDatagram)
        {
            ClosePeers();
            co_return;
        }
        auto Pending = std::make_shared<PendingDatagramRead>(
            Request.Ioc.get_executor(), ServerDatagram);
        Net::co_spawn(
            Request.Ioc,
            [Pending]() -> Net::awaitable<void>
            {
                (void)Pending->Started.try_send(boost::system::error_code{});
                Pending->Count = co_await Pending->Provider->Receive(
                    Pending->Buffer, Pending->Error);
            },
            [Pending](std::exception_ptr Ep)
            {
                Pending->Failure = std::move(Ep);
                (void)Pending->Completed.try_send(boost::system::error_code{});
            });
        co_await Pending->Started.async_receive(Net::use_awaitable);
        co_await Net::post(Request.Ioc.get_executor(), Net::use_awaitable);
        if (*Request.TimedOut)
        {
            co_await Pending->Completed.async_receive(Net::use_awaitable);
            co_return;
        }
        if (Request.Action == DatagramProviderAction::Cancel)
        {
            ServerDatagram->Cancel();
        }
        else
        {
            ServerDatagram->Close();
        }
        co_await Pending->Completed.async_receive(Net::use_awaitable);
        if (*Request.TimedOut)
        {
            co_return;
        }
        if (Pending->Failure)
        {
            Request.Cleanup->Close();
            ClosePeers();
            std::rethrow_exception(Pending->Failure);
        }
        EXPECT_EQ(Pending->Count, 0U);
        auto ExpectedErrorValue = Prism::Error::BrokenPipe;
        if (Request.Action == DatagramProviderAction::Cancel)
        {
            ExpectedErrorValue = Prism::Error::Canceled;
        }
        const auto ExpectedError = static_cast<std::error_code>(
            Prism::make_error_code(ExpectedErrorValue));
        EXPECT_EQ(Pending->Error, ExpectedError);
        EXPECT_EQ(ServerDatagram->IsClosed(),
                  Request.Action == DatagramProviderAction::Close);
        EXPECT_FALSE(Request.Server->Health().Closed ||
                     Request.Client->Health().Closed);
        const DatagramProviderFollowup Followup{
            Request.Client, Request.Server, ClientDatagram, ServerDatagram,
            *Request.TimedOut};
        if (Request.Action == DatagramProviderAction::Cancel)
        {
            co_await VerifyDatagramAfterCancel(Followup);
        }
        else
        {
            co_await VerifyBidiAfterDatagramClose(Followup);
        }
        Request.Cleanup->Close();
        ClosePeers();
        if (*Request.TimedOut)
        {
            co_return;
        }
        const auto [ClientDrain, ServerDrain] = co_await (
            Request.Client->Drain() && Request.Server->Drain());
        EXPECT_TRUE(ClientDrain);
        EXPECT_TRUE(ServerDrain);
        EXPECT_TRUE(Request.Client->IsRetired());
        EXPECT_TRUE(Request.Server->IsRetired());
    }

    /**
     * @brief 建立回环 peer 并运行一次数据报提供者生命周期场景。
     * @param Action 对挂起读取执行取消或关闭。
     */
    auto RunDatagramProviderLifecycle(const DatagramProviderAction Action)
        -> void
    {
        Net::io_context Ioc;
        NativeLoopbackPeers Peers(Ioc);
        const auto Server = Peers.Server;
        const auto Client = Peers.Client;
        auto ProviderCleanup = std::make_shared<DatagramProviderCleanup>();
        auto TimedOut = std::make_shared<bool>(false);
        RunLoopback(
            Ioc,
            RunDatagramProviderLifecycleOperation(DatagramLifecycleRequest{
                Ioc, Client, Server, Action, ProviderCleanup, TimedOut}),
            LoopbackLifecycle{
                [Client, Server, ProviderCleanup, TimedOut]
                {
                    *TimedOut = true;
                    ProviderCleanup->Close();
                    Client->Close();
                    Server->Close();
                },
                [Client, Server, ProviderCleanup]
                {
                    ProviderCleanup->Close();
                    Client->Close();
                    Server->Close();
                },
                std::chrono::seconds(10)});
        if (*TimedOut)
        {
            ADD_FAILURE() << "Native QUIC datagram provider lifecycle timed out after 10 seconds";
        }
    }

    /**
     * @brief 保留一个已接受流并验证服务端排空等待该流的生命周期。
     * @param Peers 提供借用的回环连接；协程结束前保持有效。
     * @param[out] Survivor 接收共享持有的已接受流。
     * @return 等待握手、流打开、接受和读取完成；异常由调用协程交付。
     */
    auto RetainAcceptedStream(NativeLoopbackPeers &Peers,
                              Prism::Quic::SharedStreamProvider &Survivor)
        -> Net::awaitable<void>
    {
        Peers.Server->Start();
        Peers.Client->Start();
        if (!co_await Peers.Client->WaitHandshake())
        {
            throw std::runtime_error("native handshake failed");
        }
        auto OpenedOutbound = co_await Peers.Client->OpenBidirectionalStream();
        if (!OpenedOutbound)
        {
            throw std::runtime_error("native outbound stream missing");
        }
        auto Outbound = std::move(*OpenedOutbound);
        const std::array<std::byte, 1> Payload{std::byte{'S'}};
        std::error_code Error;
        EXPECT_EQ(co_await Outbound->Write(Payload, Error), 1U);
        EXPECT_FALSE(Error);
        auto AcceptedSurvivor = co_await Peers.Server->AcceptBidirectionalStream();
        if (!AcceptedSurvivor)
        {
            throw std::runtime_error("native accepted stream missing");
        }
        Survivor = std::move(*AcceptedSurvivor);
        std::array<std::byte, 1> Received{};
        EXPECT_EQ(co_await Survivor->Read(Received, Error), 1U);
        EXPECT_FALSE(Error);
        EXPECT_EQ(Received, Payload);
        Peers.Client->Close();
        const auto Drained = co_await Peers.Server->Drain();
        EXPECT_TRUE(Drained);
    }

} // namespace
