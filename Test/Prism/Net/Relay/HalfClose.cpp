/**
 * @file HalfClose.cpp
 * @brief 双向 StreamRelay 的半关闭和 EOF 顺序测试。
 * @details 覆盖请求响应大小与空闲超时。
 */

#include <gtest/gtest.h>

#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Net/Relay/Relay.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include "XferHelp.hpp"

#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>

#include <array>
#include <chrono>
#include <exception>
#include <memory>
#include <span>
#include <stdexcept>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    using Prism::Test::Relay::RunRelayCoro;

    constexpr std::size_t RelayBufferSize{4096U};
    /** @brief 持有半关闭测试的客户端、上下游及中继载体。 */
    struct RelayConnections final
    {
        Prism::SharedIoCarrier Client;
        Prism::SharedIoCarrier Inbound;
        Prism::SharedIoCarrier Outbound;
        Prism::SharedIoCarrier Upstream;
    };

    enum class HalfCloseOrder
    {
        RequestThenResponse,
        UpstreamThenClient,
        BothBeforeRelay
    };
    /** @brief 配置半关闭测试的双向载荷、超时和关闭顺序。 */
    struct HalfCloseScenario final
    {
        std::size_t RequestSize{0};
        std::size_t ResponseSize{0};
        std::byte RequestValue{0};
        std::byte ResponseValue{0};
        std::chrono::milliseconds IdleTimeout{0};
        HalfCloseOrder Order{HalfCloseOrder::RequestThenResponse};
    };
    /** @brief 保存半关闭测试中两端接收的请求和响应。 */
    struct ExchangeResult final
    {
        std::vector<std::byte> Request;
        std::vector<std::byte> Response;
    };
    /** @brief 汇集中继执行结果与请求、响应交换结果。 */
    struct ScenarioResult final
    {
        Prism::Network::Relay::Result Relay;
        ExchangeResult Exchange;
    };
    /** @brief 保存半关闭测试的连接、场景、缓冲和结果。 */
    struct RelayTestRun final
    {
        RelayConnections Connections;
        HalfCloseScenario Scenario;
        std::shared_ptr<Prism::Memory::BytePool> Bytes;
        ScenarioResult Result;
    };
    /** @brief 按脚本返回读取数据和终态，并记录关闭行为。 */
    class ScriptedTerminalTransmission final : public Prism::IoCarrier
    {
    public:
        ScriptedTerminalTransmission(ExecutorType Executor, std::vector<std::byte> ReadBytes,
                                     Prism::Fault::Failure ReadTerminal)
            : Prism::IoCarrier(Executor), Executor_(std::move(Executor)), ReadBytes_(std::move(ReadBytes)),
              ReadTerminal_(ReadTerminal)
        {
        }

        [[nodiscard]] auto ReadCount() const noexcept
            -> std::size_t
        {
            return ReadCount_;
        }

        [[nodiscard]] auto ReadCapacities() const noexcept
            -> const std::vector<std::size_t>&
        {
            return ReadCapacities_;
        }

        [[nodiscard]] auto WriteShutdownCount() const noexcept
            -> std::size_t
        {
            return WriteShutdownCount_;
        }

        [[nodiscard]] auto CloseCount() const noexcept
            -> std::size_t
        {
            return CloseCount_;
        }

        [[nodiscard]] auto Written() const
            -> const std::vector<std::byte>&
        {
            return Written_;
        }

        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Executor_;
        }

    protected:
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            ++ReadCount_;
            ReadCapacities_.push_back(Buffer.size());
            const auto Remaining = ReadBytes_.size() - ReadOffset_;
            const auto Count = std::min(Buffer.size(), Remaining);
            std::copy_n(ReadBytes_.begin() + static_cast<std::ptrdiff_t>(ReadOffset_), Count, Buffer.begin());
            ReadOffset_ += Count;
            const auto Failure = Prism::Test::Relay::SelectCopy(
                ReadOffset_ == ReadBytes_.size(), ReadTerminal_, Prism::Fault::Failure{});
            Prism::IoCarrier::PostResult(Executor_, std::move(Handler), {Count, Failure});
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Written_.insert(Written_.end(), Buffer.begin(), Buffer.end());
            Prism::IoCarrier::PostResult(Executor_, std::move(Handler), {Buffer.size(), {}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            ++WriteShutdownCount_;
            Prism::IoCarrier::PostResult(Executor_, std::move(Handler), {});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            ++CloseCount_;
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        ExecutorType Executor_;
        std::vector<std::byte> ReadBytes_;
        Prism::Fault::Failure ReadTerminal_;
        std::vector<std::byte> Written_;
        std::vector<std::size_t> ReadCapacities_;
        std::size_t ReadOffset_{0};
        std::size_t ReadCount_{0};
        std::size_t WriteShutdownCount_{0};
        std::size_t CloseCount_{0};
    };
    /** @brief 记录脚本中继的数据、关闭和排空观测结果。 */
    struct ScriptedRelayOutcome final
    {
        Prism::Network::Relay::Result Relay;
        std::vector<std::byte> TargetBytes;
        std::size_t SourceReadCount{0};
        std::vector<std::size_t> SourceReadCapacities;
        std::size_t PoolUsedAfter{0};
        std::size_t TargetReadCount{0};
        std::size_t SourceWriteShutdownCount{0};
        std::size_t TargetWriteShutdownCount{0};
        std::size_t SourceCloseCount{0};
        std::size_t TargetCloseCount{0};
        bool SourceDrained{false};
        bool TargetDrained{false};
    };
    /** @brief 组织脚本中继输入；事件循环与结果须存活至协程结束。 */
    struct ScriptedRelayRequest final
    {
        Net::io_context& IoContext;
        std::vector<std::byte> SourceBytes;
        Prism::Fault::Failure SourceTerminal;
        ScriptedRelayOutcome* Outcome;
        std::size_t BufferSize{RelayBufferSize};
        std::size_t PoolBlockSize{RelayBufferSize};
        std::size_t PoolBlockCount{2U};
    };

    [[nodiscard]] auto MakePayload(const std::size_t Size, const std::byte Value)
        -> std::vector<std::byte>
    {
        return std::vector<std::byte>(Size, Value);
    }

    [[nodiscard]] auto MakeConnections(Net::any_io_executor Executor)
        -> RelayConnections
    {
        auto [ClientValue, InboundValue] = Prism::MakeMemoryPair(Executor);
        auto [OutboundValue, UpstreamValue] = Prism::MakeMemoryPair(std::move(Executor));
        return RelayConnections{std::make_shared<Prism::MemStream>(std::move(ClientValue)),
                                std::make_shared<Prism::MemStream>(std::move(InboundValue)),
                                std::make_shared<Prism::MemStream>(std::move(OutboundValue)),
                                std::make_shared<Prism::MemStream>(std::move(UpstreamValue))};
    }

    [[nodiscard]] auto MakeRelayRequest(const RelayTestRun& Run)
        -> Prism::Network::Relay::Request
    {
        return Prism::Network::Relay::Request{.Inbound = Run.Connections.Inbound,
                                              .Outbound = Run.Connections.Outbound,
                                              .BufferSize = RelayBufferSize,
                                              .IdleTimeout = Run.Scenario.IdleTimeout,
                                              .Bytes = Run.Bytes};
    }

    [[nodiscard]] auto WriteAll(const Prism::SharedIoCarrier& Carrier, const std::vector<std::byte>& Payload)
        -> Net::awaitable<void>
    {
        const auto Result = co_await Carrier->WriteExact(std::span<const std::byte>(Payload));
        if (Result.Failure.Failed() || Result.Bytes != Payload.size())
        {
            throw std::runtime_error("MemoryStream payload write failed");
        }
    }

    [[nodiscard]] auto ShutdownWrite(const Prism::SharedIoCarrier& Carrier)
        -> Net::awaitable<void>
    {
        const auto Result = co_await Carrier->WriteShutdown();
        if (!Result)
        {
            throw std::runtime_error("MemoryStream write half-close failed");
        }
    }

    [[nodiscard]] auto ReadUntilEof(const Prism::SharedIoCarrier& Carrier)
        -> Net::awaitable<std::vector<std::byte>>
    {
        std::vector<std::byte> Payload;
        std::array<std::byte, RelayBufferSize> Buffer{};
        while (true)
        {
            const auto Result = co_await Carrier->ReadSome(std::span<std::byte>(Buffer));
            if (Result.Bytes > Buffer.size())
            {
                throw std::runtime_error("MemoryStream reported an oversized read");
            }
            Payload.insert(Payload.end(), Buffer.begin(),
                           Buffer.begin() + static_cast<std::ptrdiff_t>(Result.Bytes));
            if (Result.Failure.Code == Prism::Fault::Code::Eof)
            {
                co_return Payload;
            }
            if (Result.Failure.Failed() || Result.Bytes == 0U)
            {
                throw std::runtime_error("MemoryStream read ended before EOF");
            }
        }
    }

    [[nodiscard]] auto ReadPayload(const Prism::SharedIoCarrier& Carrier, const std::size_t ExpectedSize)
        -> Net::awaitable<std::vector<std::byte>>
    {
        std::vector<std::byte> Payload;
        std::array<std::byte, RelayBufferSize> Buffer{};
        while (Payload.size() < ExpectedSize)
        {
            const auto Result = co_await Carrier->ReadSome(std::span<std::byte>(Buffer));
            if (Result.Bytes > Buffer.size() || Result.Failure.Failed() || Result.Bytes == 0U)
            {
                throw std::runtime_error("MemoryStream payload read failed");
            }
            Payload.insert(Payload.end(), Buffer.begin(),
                           Buffer.begin() + static_cast<std::ptrdiff_t>(Result.Bytes));
        }
        co_return Payload;
    }

    [[nodiscard]] auto RunRequestThenResponse(const RelayConnections& Connections,
                                              const HalfCloseScenario& Scenario)
        -> Net::awaitable<ExchangeResult>
    {
        const auto Request = MakePayload(Scenario.RequestSize, Scenario.RequestValue);
        const auto Response = MakePayload(Scenario.ResponseSize, Scenario.ResponseValue);
        co_await WriteAll(Connections.Client, Request);
        co_await ShutdownWrite(Connections.Client);

        auto ObservedRequest = co_await ReadUntilEof(Connections.Upstream);
        if (!Response.empty())
        {
            co_await WriteAll(Connections.Upstream, Response);
            co_await ShutdownWrite(Connections.Upstream);
        }
        auto ObservedResponse = co_await ReadUntilEof(Connections.Client);
        co_return ExchangeResult{std::move(ObservedRequest), std::move(ObservedResponse)};
    }

    [[nodiscard]] auto RunUpstreamThenClientHalfClose(const RelayConnections& Connections,
                                                      const HalfCloseScenario& Scenario)
        -> Net::awaitable<ExchangeResult>
    {
        const auto Request = MakePayload(Scenario.RequestSize, Scenario.RequestValue);
        const auto Response = MakePayload(Scenario.ResponseSize, Scenario.ResponseValue);
        co_await WriteAll(Connections.Client, Request);
        auto ObservedRequest = co_await ReadPayload(Connections.Upstream, Request.size());
        co_await WriteAll(Connections.Upstream, Response);
        co_await ShutdownWrite(Connections.Upstream);
        co_await ShutdownWrite(Connections.Client);
        auto ObservedResponse = co_await ReadUntilEof(Connections.Client);
        co_return ExchangeResult{std::move(ObservedRequest), std::move(ObservedResponse)};
    }

    [[nodiscard]] auto PreparePreclosedDirections(const RelayConnections& Connections,
                                                  const HalfCloseScenario& Scenario)
        -> Net::awaitable<void>
    {
        const auto Request = MakePayload(Scenario.RequestSize, Scenario.RequestValue);
        const auto Response = MakePayload(Scenario.ResponseSize, Scenario.ResponseValue);
        co_await WriteAll(Connections.Client, Request);
        co_await WriteAll(Connections.Upstream, Response);
        co_await ShutdownWrite(Connections.Client);
        co_await ShutdownWrite(Connections.Upstream);
    }

    [[nodiscard]] auto ReadPreclosedDirections(const RelayConnections& Connections)
        -> Net::awaitable<ExchangeResult>
    {
        using Net::experimental::awaitable_operators::operator&&;
        auto [Request, Response] =
            co_await (ReadUntilEof(Connections.Upstream) && ReadUntilEof(Connections.Client));
        co_return ExchangeResult{std::move(Request), std::move(Response)};
    }

    [[nodiscard]] auto CloseAndDrain(const Prism::SharedIoCarrier& Carrier)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        const auto Closed = Carrier->Close();
        if (!Closed)
        {
            co_return Closed.error();
        }
        const auto Activity = Carrier->Activity();
        if (!Activity)
        {
            co_return Prism::Fault::Failure{Prism::Fault::Code::Blocked};
        }
        const auto Drained = co_await Activity->Drain();
        if (!Drained)
        {
            co_return Drained.error();
        }
        co_return Prism::Fault::Failure{};
    }

    [[nodiscard]] auto RunScenario(RelayTestRun& Run)
        -> Net::awaitable<void>
    {
        using Net::experimental::awaitable_operators::operator&&;
        if (Run.Scenario.Order == HalfCloseOrder::BothBeforeRelay)
        {
            co_await PreparePreclosedDirections(Run.Connections, Run.Scenario);
            auto [RelayResult, Exchange] = co_await (Prism::Network::Relay::Run(MakeRelayRequest(Run)) &&
                                                     ReadPreclosedDirections(Run.Connections));
            Run.Result.Relay = std::move(RelayResult);
            Run.Result.Exchange = std::move(Exchange);
        }
        else if (Run.Scenario.Order == HalfCloseOrder::UpstreamThenClient)
        {
            auto [RelayResult, Exchange] =
                co_await (Prism::Network::Relay::Run(MakeRelayRequest(Run)) &&
                          RunUpstreamThenClientHalfClose(Run.Connections, Run.Scenario));
            Run.Result.Relay = std::move(RelayResult);
            Run.Result.Exchange = std::move(Exchange);
        }
        else
        {
            auto [RelayResult, Exchange] = co_await (Prism::Network::Relay::Run(MakeRelayRequest(Run)) &&
                                                     RunRequestThenResponse(Run.Connections, Run.Scenario));
            Run.Result.Relay = std::move(RelayResult);
            Run.Result.Exchange = std::move(Exchange);
        }

        const auto ClientClose = co_await CloseAndDrain(Run.Connections.Client);
        const auto UpstreamClose = co_await CloseAndDrain(Run.Connections.Upstream);
        if (ClientClose.Failed() || UpstreamClose.Failed())
        {
            throw std::runtime_error("MemoryStream endpoint retirement failed");
        }
    }

    [[nodiscard]] auto RunRejectedScenario(RelayTestRun& Run)
        -> Net::awaitable<void>
    {
        Run.Result.Relay = co_await Prism::Network::Relay::Run(MakeRelayRequest(Run));
        const auto ClientClose = co_await CloseAndDrain(Run.Connections.Client);
        const auto UpstreamClose = co_await CloseAndDrain(Run.Connections.Upstream);
        if (ClientClose.Failed() || UpstreamClose.Failed())
        {
            throw std::runtime_error("MemoryStream endpoint retirement failed");
        }
    }

    [[nodiscard]] auto RunScriptedRelayScenario(ScriptedRelayRequest Request)
        -> Net::awaitable<void>
    {
        auto Source = std::make_shared<ScriptedTerminalTransmission>(
            Request.IoContext.get_executor(), std::move(Request.SourceBytes), Request.SourceTerminal);
        auto Target = std::make_shared<ScriptedTerminalTransmission>(
            Request.IoContext.get_executor(), std::vector<std::byte>{},
            Prism::Fault::Failure{Prism::Fault::Code::Eof});
        auto Bytes = std::make_shared<Prism::Memory::BytePool>(
            Prism::Memory::BytePoolOptions{Request.PoolBlockSize, Request.PoolBlockCount});
        Request.Outcome->Relay = co_await Prism::Network::Relay::Run(
            Prism::Network::Relay::Request{.Inbound = Source,
                                           .Outbound = Target,
                                           .BufferSize = Request.BufferSize,
                                           .Bytes = Bytes});
        Request.Outcome->TargetBytes = Target->Written();
        Request.Outcome->SourceReadCount = Source->ReadCount();
        Request.Outcome->SourceReadCapacities = Source->ReadCapacities();
        Request.Outcome->PoolUsedAfter = Bytes->UsedBytes();
        Request.Outcome->TargetReadCount = Target->ReadCount();
        Request.Outcome->SourceWriteShutdownCount = Source->WriteShutdownCount();
        Request.Outcome->TargetWriteShutdownCount = Target->WriteShutdownCount();
        Request.Outcome->SourceCloseCount = Source->CloseCount();
        Request.Outcome->TargetCloseCount = Target->CloseCount();
        Request.Outcome->SourceDrained = static_cast<bool>(co_await Source->Activity()->Drain());
        Request.Outcome->TargetDrained = static_cast<bool>(co_await Target->Activity()->Drain());
    }

    [[nodiscard]] auto RunHalfCloseScenario(const HalfCloseScenario& Scenario)
        -> ScenarioResult
    {
        Net::io_context Io;
        RelayTestRun Run{.Connections = MakeConnections(Io.get_executor()),
                         .Scenario = Scenario,
                         .Bytes = std::make_shared<Prism::Memory::BytePool>(
                             Prism::Memory::BytePoolOptions{RelayBufferSize, 2U})};
        RunRelayCoro(Io, RunScenario(Run));
        return Run.Result;
    }

    [[nodiscard]] auto RunScriptedRelayScenario(std::vector<std::byte> SourceBytes,
                                                Prism::Fault::Failure SourceTerminal)
        -> ScriptedRelayOutcome
    {
        Net::io_context Io;
        ScriptedRelayOutcome Outcome;
        RunRelayCoro(Io,
                     RunScriptedRelayScenario(
                         ScriptedRelayRequest{Io, std::move(SourceBytes), SourceTerminal, &Outcome}));
        return Outcome;
    }

    auto ExpectScriptedRelayPayloadAndRetirement(const ScriptedRelayOutcome& Outcome,
                                                 const std::vector<std::byte>& ExpectedPayload)
        -> void
    {
        EXPECT_EQ(Outcome.Relay.Total[0], ExpectedPayload.size());
        EXPECT_EQ(Outcome.Relay.Total[1], 0U);
        EXPECT_EQ(Outcome.TargetBytes, ExpectedPayload);
        EXPECT_EQ(Outcome.SourceReadCount, 1U);
        EXPECT_EQ(Outcome.TargetReadCount, 1U);
        EXPECT_EQ(Outcome.SourceCloseCount, 1U);
        EXPECT_EQ(Outcome.TargetCloseCount, 1U);
        EXPECT_TRUE(Outcome.SourceDrained);
        EXPECT_TRUE(Outcome.TargetDrained);
    }
    /** @brief 保存并发中继测试的连接、字节池和完成结果。 */
    struct ActiveRelayRun final
    {
        explicit ActiveRelayRun(Net::any_io_executor Executor)
            : Done(Executor, 1), Bytes(std::make_shared<Prism::Memory::BytePool>(
                                     Prism::Memory::BytePoolOptions{64U * 1024U, 16U}))
        {
        }

        Net::experimental::channel<void(boost::system::error_code)> Done;
        std::shared_ptr<Prism::Memory::BytePool> Bytes;
        std::vector<RelayConnections> Connections;
        std::vector<Prism::Network::Relay::Result> Results;
        std::exception_ptr Failure;
    };

    auto ExerciseActiveRelays(ActiveRelayRun& Run)
        -> Net::awaitable<void>
    {
        constexpr std::size_t Count{16U};
        const auto Executor = co_await Net::this_coro::executor;
        for (std::size_t Index = 0; Index < Count; ++Index)
        {
            Run.Connections.push_back(MakeConnections(Executor));
            const auto& Pair = Run.Connections.back();
            Prism::Network::Relay::Request Request{.Inbound = Pair.Inbound,
                                                   .Outbound = Pair.Outbound,
                                                   .BufferSize = 16U * 1024U,
                                                   .Bytes = Run.Bytes};
            Net::co_spawn(Executor, Prism::Network::Relay::Run(std::move(Request)),
                          [&Run](std::exception_ptr Error, Prism::Network::Relay::Result Result)
                          {
                              if (Error)
                                  Run.Failure = std::move(Error);
                              Run.Results.push_back(std::move(Result));
                              (void)Run.Done.try_send(boost::system::error_code{});
                          });
        }
        const std::array Payload{std::byte{0x5a}};
        for (const auto& Pair : Run.Connections)
        {
            std::array<std::byte, 1> Received{};
            EXPECT_FALSE((co_await Pair.Client->WriteExact(Payload)).Failure.Failed());
            EXPECT_FALSE((co_await Pair.Upstream->ReadExact(Received)).Failure.Failed());
            EXPECT_EQ(Received, Payload);
            EXPECT_FALSE((co_await Pair.Upstream->WriteExact(Payload)).Failure.Failed());
            EXPECT_FALSE((co_await Pair.Client->ReadExact(Received)).Failure.Failed());
            EXPECT_EQ(Received, Payload);
        }
        EXPECT_LE(Run.Bytes->UsedBytes(), 2U * 64U * 1024U);
        for (const auto& Pair : Run.Connections)
        {
            EXPECT_TRUE(co_await Pair.Client->WriteShutdown());
            EXPECT_TRUE(co_await Pair.Upstream->WriteShutdown());
        }
        while (Run.Results.size() < Count)
            co_await Run.Done.async_receive(Net::use_awaitable);
        for (const auto& Pair : Run.Connections)
        {
            EXPECT_FALSE((co_await CloseAndDrain(Pair.Client)).Failed());
            EXPECT_FALSE((co_await CloseAndDrain(Pair.Upstream)).Failed());
        }
    }

} // namespace

TEST(TunnelHalfClose, SharedBlockKeepsDirectionsSeparateAndReturnsLease)
{
    Net::io_context Io;
    const HalfCloseScenario Scenario{.RequestSize = 3071U,
                                     .ResponseSize = 3579U,
                                     .RequestValue = std::byte{0x13},
                                     .ResponseValue = std::byte{0x57},
                                     .Order = HalfCloseOrder::BothBeforeRelay};
    RelayTestRun Run{.Connections = MakeConnections(Io.get_executor()),
                     .Scenario = Scenario,
                     .Bytes = std::make_shared<Prism::Memory::BytePool>(
                         Prism::Memory::BytePoolOptions{RelayBufferSize * 2, 1U})};
    RunRelayCoro(Io, RunScenario(Run));

    EXPECT_FALSE(Run.Result.Relay.Failure.Failed());
    EXPECT_EQ(Run.Result.Relay.Total[0], Scenario.RequestSize);
    EXPECT_EQ(Run.Result.Relay.Total[1], Scenario.ResponseSize);
    EXPECT_EQ(Run.Result.Exchange.Request, MakePayload(Scenario.RequestSize, Scenario.RequestValue));
    EXPECT_EQ(Run.Result.Exchange.Response, MakePayload(Scenario.ResponseSize, Scenario.ResponseValue));
    EXPECT_EQ(Run.Bytes->UsedBytes(), 0U);
    EXPECT_EQ(Run.Bytes->AvailableBlocks(), 1U);
}

TEST(TunnelHalfClose, TwoBlockAllocationFailureReturnsFirstLease)
{
    Net::io_context Io;
    RelayTestRun Run{.Connections = MakeConnections(Io.get_executor()),
                     .Bytes = std::make_shared<Prism::Memory::BytePool>(
                         Prism::Memory::BytePoolOptions{RelayBufferSize, 1U})};
    RunRelayCoro(Io, RunRejectedScenario(Run));

    EXPECT_EQ(Run.Result.Relay.Failure.Code, Prism::Fault::Code::ResourceUnavailable);
    EXPECT_EQ(Run.Bytes->UsedBytes(), 0U);
    EXPECT_EQ(Run.Bytes->AvailableBlocks(), 1U);
}

TEST(TunnelHalfClose, SingleFullReadKeepsInitialBufferAndReturnsItsLease)
{
    Net::io_context Io;
    ScriptedRelayOutcome Outcome;
    const auto Payload = MakePayload(4U * 1024U + 1U, std::byte{0x27});
    RunRelayCoro(Io,
                 RunScriptedRelayScenario(ScriptedRelayRequest{Io,
                                                               Payload,
                                                               {Prism::Fault::Code::Eof},
                                                               &Outcome,
                                                               16U * 1024U,
                                                               64U * 1024U,
                                                               1U}));
    ASSERT_EQ(Outcome.SourceReadCapacities.size(), 2U);
    EXPECT_EQ(Outcome.SourceReadCapacities[0], 4U * 1024U);
    EXPECT_EQ(Outcome.SourceReadCapacities[1], 4U * 1024U);
    EXPECT_EQ(Outcome.TargetBytes, Payload);
    EXPECT_FALSE(Outcome.Relay.Failure.Failed());
    EXPECT_EQ(Outcome.PoolUsedAfter, 0U);
    EXPECT_TRUE(Outcome.SourceDrained);
    EXPECT_TRUE(Outcome.TargetDrained);
}

TEST(TunnelHalfClose, SustainedReadsGrowBufferAndReturnItsLease)
{
    Net::io_context Io;
    ScriptedRelayOutcome Outcome;
    const auto Payload = MakePayload(96U * 1024U, std::byte{0x3a});
    RunRelayCoro(Io,
                 RunScriptedRelayScenario(ScriptedRelayRequest{Io,
                                                               Payload,
                                                               {Prism::Fault::Code::Eof},
                                                               &Outcome,
                                                               16U * 1024U,
                                                               64U * 1024U,
                                                               1U}));

    ASSERT_GE(Outcome.SourceReadCapacities.size(), 5U);
    EXPECT_EQ(Outcome.SourceReadCapacities[0], 4U * 1024U);
    EXPECT_EQ(Outcome.SourceReadCapacities[1], 4U * 1024U);
    EXPECT_EQ(Outcome.SourceReadCapacities[2], 8U * 1024U);
    EXPECT_EQ(Outcome.SourceReadCapacities[3], 8U * 1024U);
    EXPECT_EQ(Outcome.SourceReadCapacities[4], 16U * 1024U);
    EXPECT_EQ(Outcome.TargetBytes, Payload);
    EXPECT_FALSE(Outcome.Relay.Failure.Failed());
    EXPECT_EQ(Outcome.PoolUsedAfter, 0U);
    EXPECT_TRUE(Outcome.SourceDrained);
    EXPECT_TRUE(Outcome.TargetDrained);
}

TEST(TunnelHalfClose, IdleDirectionsShareSmallInitialReservations)
{
    Net::io_context Io;
    ActiveRelayRun Run(Io.get_executor());
    RunRelayCoro(Io, ExerciseActiveRelays(Run));
    EXPECT_FALSE(Run.Failure);
    ASSERT_EQ(Run.Results.size(), 16U);
    for (const auto& Result : Run.Results)
        EXPECT_FALSE(Result.Failure.Failed());
    EXPECT_EQ(Run.Bytes->UsedBytes(), 0U);
}

TEST(TunnelHalfClose, SmallRequestLargeResponse)
{
    const HalfCloseScenario Scenario{.RequestSize = 128U,
                                     .ResponseSize = 64U * 1024U,
                                     .RequestValue = std::byte{0x11},
                                     .ResponseValue = std::byte{0x22}};
    const auto Result = RunHalfCloseScenario(Scenario);

    EXPECT_FALSE(Result.Relay.Failure.Failed());
    EXPECT_EQ(Result.Relay.Total[0], Scenario.RequestSize);
    EXPECT_EQ(Result.Relay.Total[1], Scenario.ResponseSize);
    EXPECT_EQ(Result.Exchange.Request, MakePayload(Scenario.RequestSize, Scenario.RequestValue));
    EXPECT_EQ(Result.Exchange.Response, MakePayload(Scenario.ResponseSize, Scenario.ResponseValue));
}

TEST(TunnelHalfClose, LargeRequestSmallResponse)
{
    const HalfCloseScenario Scenario{.RequestSize = 64U * 1024U,
                                     .ResponseSize = 128U,
                                     .RequestValue = std::byte{0x33},
                                     .ResponseValue = std::byte{0x44},
                                     .Order = HalfCloseOrder::UpstreamThenClient};
    const auto Result = RunHalfCloseScenario(Scenario);

    EXPECT_FALSE(Result.Relay.Failure.Failed());
    EXPECT_EQ(Result.Relay.Total[0], Scenario.RequestSize);
    EXPECT_EQ(Result.Relay.Total[1], Scenario.ResponseSize);
    EXPECT_EQ(Result.Exchange.Request, MakePayload(Scenario.RequestSize, Scenario.RequestValue));
    EXPECT_EQ(Result.Exchange.Response, MakePayload(Scenario.ResponseSize, Scenario.ResponseValue));
}

TEST(TunnelHalfClose, MultipleExecutorThreadsPreserveBothDirectionsAndDrain)
{
    Net::io_context Io;
    const HalfCloseScenario Scenario{.RequestSize = 64U * 1024U,
                                     .ResponseSize = 64U * 1024U,
                                     .RequestValue = std::byte{0x36},
                                     .ResponseValue = std::byte{0x63},
                                     .Order = HalfCloseOrder::UpstreamThenClient};
    RelayTestRun Run{.Connections = MakeConnections(Io.get_executor()),
                     .Scenario = Scenario,
                     .Bytes = std::make_shared<Prism::Memory::BytePool>(
                         Prism::Memory::BytePoolOptions{RelayBufferSize, 2U})};
    RunRelayCoro(Io, RunScenario(Run), true);
    EXPECT_FALSE(Run.Result.Relay.Failure.Failed());
    EXPECT_EQ(Run.Result.Relay.Total[0], Scenario.RequestSize);
    EXPECT_EQ(Run.Result.Relay.Total[1], Scenario.ResponseSize);
    EXPECT_EQ(Run.Result.Exchange.Request, MakePayload(Scenario.RequestSize, Scenario.RequestValue));
    EXPECT_EQ(Run.Result.Exchange.Response, MakePayload(Scenario.ResponseSize, Scenario.ResponseValue));
    EXPECT_EQ(Run.Bytes->UsedBytes(), 0U);
}

TEST(TunnelHalfClose, BidirectionalEOF)
{
    const HalfCloseScenario Scenario{.RequestSize = 1U,
                                     .ResponseSize = 1U,
                                     .RequestValue = std::byte{0x01},
                                     .ResponseValue = std::byte{0x02},
                                     .Order = HalfCloseOrder::BothBeforeRelay};
    const auto Result = RunHalfCloseScenario(Scenario);

    EXPECT_FALSE(Result.Relay.Failure.Failed());
    EXPECT_EQ(Result.Relay.Total[0], 1U);
    EXPECT_EQ(Result.Relay.Total[1], 1U);
    EXPECT_EQ(Result.Exchange.Request, MakePayload(1U, std::byte{0x01}));
    EXPECT_EQ(Result.Exchange.Response, MakePayload(1U, std::byte{0x02}));
}

TEST(TunnelHalfClose, IdleTimeoutMidHalfClose)
{
    const HalfCloseScenario Scenario{.RequestSize = 10U,
                                     .RequestValue = std::byte{0x55},
                                     .IdleTimeout = std::chrono::milliseconds{250}};
    const auto Result = RunHalfCloseScenario(Scenario);

    EXPECT_EQ(Result.Relay.Failure.Code, Prism::Fault::Code::Timeout);
    EXPECT_EQ(Result.Relay.Total[0], Scenario.RequestSize);
    EXPECT_EQ(Result.Relay.Total[1], 0U);
    EXPECT_EQ(Result.Exchange.Request, MakePayload(Scenario.RequestSize, Scenario.RequestValue));
    EXPECT_TRUE(Result.Exchange.Response.empty());
}

TEST(TunnelHalfClose, SameReadEofFlushesPayloadBeforeHalfClose)
{
    const auto Payload = MakePayload(17U, std::byte{0x61});
    const auto Result = RunScriptedRelayScenario(Payload, Prism::Fault::Failure{Prism::Fault::Code::Eof});

    ExpectScriptedRelayPayloadAndRetirement(Result, Payload);
    EXPECT_FALSE(Result.Relay.Failure.Failed());
    EXPECT_EQ(Result.TargetWriteShutdownCount, 1U);
}

TEST(TunnelHalfClose, SameReadNativeResetFlushesPayloadBeforeClose)
{
    const auto Payload = MakePayload(19U, std::byte{0x72});
    const auto Reset = std::make_error_code(std::errc::connection_reset);
    const auto Result =
        RunScriptedRelayScenario(Payload, Prism::Fault::Failure{Prism::Fault::Code::IoError, Reset});

    ExpectScriptedRelayPayloadAndRetirement(Result, Payload);
    EXPECT_EQ(Result.Relay.Failure.Code, Prism::Fault::Code::IoError);
    EXPECT_EQ(Result.Relay.Failure.Native, Reset);
    EXPECT_EQ(Result.TargetWriteShutdownCount, 0U);
}
