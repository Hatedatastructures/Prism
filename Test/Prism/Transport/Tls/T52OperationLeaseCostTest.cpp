/**
 * @file T52OperationLeaseCostTest.cpp
 * @brief 隔离测量 Preview + Reliable 逐操作 direct token 与 leaf-only token 的成本。
 * @details 本测试不建立 TLS 握手，也不发送业务字节；它只复用真实 open loopback socket、
 *          真实 Reliable 和真实 PreviewTransport 链，在同一 strand 上重复 token 获取/释放。
 *          计时前用真实 operation lease 验证 leaf/Preview 活动门，每个阶段都要求完整 checksum。
 *          Close 不在 token 活跃期间调用；所有 token 退栈后只校验基类 IoActivity 的 IsIdle。
 *          输出是成本隔离数据，不是端到端性能门禁。
 */
#include <Prism/Transport/Activity/Io.hpp>
#include <Prism/Transport/Detail/DirectTlsByteStream.hpp>
#include <Prism/Transport/IByteStream.hpp>
#include <Prism/Transport/Preview.hpp>
#include <Prism/Transport/Reliable.hpp>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <exception>
#include <iostream>
#include <memory>
#include <span>
#include <stdexcept>
#include <utility>

#include "../Core/Resources.hpp"

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace
{
    namespace Net = boost::asio;
    namespace Transport = Prism::Transport;

    constexpr std::size_t WarmupIterations = 4096;
    constexpr std::size_t MeasurementIterations = 65536;
    constexpr std::size_t Repeats = 3;

    enum class LeaseMode : std::size_t
    {
        NoOp = 0,
        Leaf = 1,
        PreviewAndLeaf = 2
    };

    struct Sample final
    {
        std::uint64_t WallNs{0};
        std::uint64_t CpuNs{0};
    };

    struct LoopResult final
    {
        Sample Timing{};
        bool TokenFailed{false};
        std::size_t Checksum{0};
    };

    struct Group final
    {
        LoopResult Warmup{};
        std::array<LoopResult, Repeats> Measurements{};
    };

    struct SampleRecord final
    {
        const char* Phase;
        LeaseMode Mode;
        int Repeat;
        std::size_t Iterations;
    };

    struct RunRequest final
    {
        LeaseMode Mode;
        std::size_t Iterations;
    };

    struct ExperimentState final
    {
        Prism::SharedTransmission Preview;
        std::shared_ptr<Transport::Reliable> Leaf;
        std::array<Group, 3> Groups{};
        std::exception_ptr Failure;
        bool Completed{false};
    };

    /** @brief 在真实 loopback 上建立一对同步连接。 */
    [[nodiscard]] auto ConnectLoopback(Net::any_io_executor Executor)
        -> std::pair<Net::ip::tcp::socket, Net::ip::tcp::socket>
    {
        Net::ip::tcp::acceptor Acceptor(Executor, {Net::ip::address_v4::loopback(), 0});
        Net::ip::tcp::socket Peer(Executor);
        Peer.connect(Acceptor.local_endpoint());
        return {Acceptor.accept(), std::move(Peer)};
    }

    /** @brief 读取当前进程已消耗的 user+kernel CPU 纳秒；Windows 使用 100 ns 精度的进程计数。 */
    [[nodiscard]] auto ProcessCpuNanoseconds() -> std::uint64_t
    {
#ifdef _WIN32
        FILETIME Creation{};
        FILETIME Exit{};
        FILETIME Kernel{};
        FILETIME User{};
        if (::GetProcessTimes(::GetCurrentProcess(), &Creation, &Exit, &Kernel, &User) == 0)
            return 0;
        ULARGE_INTEGER KernelTime{};
        ULARGE_INTEGER UserTime{};
        KernelTime.LowPart = Kernel.dwLowDateTime;
        KernelTime.HighPart = Kernel.dwHighDateTime;
        UserTime.LowPart = User.dwLowDateTime;
        UserTime.HighPart = User.dwHighDateTime;
        return (KernelTime.QuadPart + UserTime.QuadPart) * 100ULL;
#else
        const auto Ticks = std::clock();
        if (Ticks == static_cast<std::clock_t>(-1))
            return 0;
        return static_cast<std::uint64_t>(
            static_cast<long double>(Ticks) * 1000000000.0L / static_cast<long double>(CLOCKS_PER_SEC));
#endif
    }

    /** @brief 结束一次循环并返回 wall 与进程 CPU 的唯一采样。 */
    [[nodiscard]] auto FinishSample(const std::uint64_t CpuStart,
        const std::chrono::steady_clock::time_point WallStart) -> Sample
    {
        const auto WallEnd = std::chrono::steady_clock::now();
        const auto CpuEnd = ProcessCpuNanoseconds();
        return {static_cast<std::uint64_t>(
                    std::chrono::duration_cast<std::chrono::nanoseconds>(WallEnd - WallStart).count()),
            CpuEnd >= CpuStart ? CpuEnd - CpuStart : 0};
    }

    /** @brief 空循环基线；volatile 计数防止编译器删除循环。 */
    [[nodiscard]] auto RunNoOp(const std::size_t Iterations) -> LoopResult
    {
        volatile std::size_t Checksum = 0;
        const auto CpuStart = ProcessCpuNanoseconds();
        const auto WallStart = std::chrono::steady_clock::now();
        for (std::size_t Index = 0; Index < Iterations; ++Index)
            Checksum = Checksum + 1;
        return {FinishSample(CpuStart, WallStart), false, static_cast<std::size_t>(Checksum)};
    }

    /** @brief 只获取 Reliable leaf direct token，形成单层基线。 */
    [[nodiscard]] auto RunLeaf(Transport::Reliable& Leaf, const std::size_t Iterations) -> LoopResult
    {
        volatile std::size_t Checksum = 0;
        bool TokenFailed = false;
        const auto CpuStart = ProcessCpuNanoseconds();
        const auto WallStart = std::chrono::steady_clock::now();
        for (std::size_t Index = 0; Index < Iterations; ++Index)
        {
            auto Token = Leaf.AcquireDirectOperation();
            if (!Token)
            {
                TokenFailed = true;
                break;
            }
            Checksum = Checksum + 1;
        }
        return {FinishSample(CpuStart, WallStart), TokenFailed, static_cast<std::size_t>(Checksum)};
    }

    /** @brief 获取 Preview + Reliable 两层逐操作 token，模拟直接 TLS 写路径的生命周期登记。 */
    [[nodiscard]] auto RunPreview(Transport::Detail::DirectTlsByteStream& View, const std::size_t Iterations)
        -> LoopResult
    {
        volatile std::size_t Checksum = 0;
        bool TokenFailed = false;
        const auto CpuStart = ProcessCpuNanoseconds();
        const auto WallStart = std::chrono::steady_clock::now();
        for (std::size_t Index = 0; Index < Iterations; ++Index)
        {
            auto Token = View.AcquireOperationLease();
            if (!Token)
            {
                TokenFailed = true;
                break;
            }
            Checksum = Checksum + 1;
        }
        return {FinishSample(CpuStart, WallStart), TokenFailed, static_cast<std::size_t>(Checksum)};
    }

    [[nodiscard]] auto RunMode(const RunRequest Request, Transport::Reliable& Leaf,
        Transport::Detail::DirectTlsByteStream& View) -> LoopResult
    {
        switch (Request.Mode)
        {
        case LeaseMode::NoOp:
            return RunNoOp(Request.Iterations);
        case LeaseMode::Leaf:
            return RunLeaf(Leaf, Request.Iterations);
        case LeaseMode::PreviewAndLeaf:
            return RunPreview(View, Request.Iterations);
        }
        throw std::logic_error("unknown lease cost mode");
    }

    [[nodiscard]] auto ModeIndex(const LeaseMode Mode) noexcept -> std::size_t
    {
        return static_cast<std::size_t>(Mode);
    }

    /** @brief 通过公开 Activity() 读取 Transmission 自身基类 IoActivity 的 idle 门。 */
    [[nodiscard]] auto IsTransmissionActivityIdle(const Prism::Transmission& Owner) -> bool
    {
        const auto Gate =
            std::dynamic_pointer_cast<Transport::Detail::IoActivity>(Owner.Prism::Transmission::Activity());
        if (!Gate)
            throw std::runtime_error("transmission activity is not an IoActivity");
        return Gate->IsIdle();
    }

    /** @brief 在计时前证明真实 operation lease 会同时激活并释放 leaf 与 Preview 活动门。 */
    auto ProbeOperationLease(Transport::Reliable& Leaf, const Prism::SharedTransmission& Preview,
        Transport::Detail::DirectTlsByteStream& View) -> void
    {
        if (Leaf.HasActiveDirectOperation() || !IsTransmissionActivityIdle(Leaf) ||
            !IsTransmissionActivityIdle(*Preview))
            throw std::runtime_error("lease probe did not start from an idle direct state");
        auto Token = View.AcquireOperationLease();
        if (!Token)
            throw std::runtime_error("lease probe token acquisition failed");
        if (!Leaf.HasActiveDirectOperation())
            throw std::runtime_error("lease probe did not activate the leaf direct operation");
        if (IsTransmissionActivityIdle(Leaf) || IsTransmissionActivityIdle(*Preview))
            throw std::runtime_error("lease probe did not activate both activity gates");
        Token.reset();
        if (Leaf.HasActiveDirectOperation())
            throw std::runtime_error("lease probe left the leaf direct operation active");
        if (!IsTransmissionActivityIdle(Leaf) || !IsTransmissionActivityIdle(*Preview))
            throw std::runtime_error("lease probe did not restore both activity gates");
    }

    /** @brief 先预热三组，再按轮转顺序执行三组各三次正式测量，降低固定顺序偏差。 */
    auto RunAllGroups(ExperimentState& State, Transport::Reliable& Leaf,
        Transport::Detail::DirectTlsByteStream& View) -> void
    {
        for (const auto Mode : {LeaseMode::NoOp, LeaseMode::Leaf, LeaseMode::PreviewAndLeaf})
        {
            auto Result = RunMode({Mode, WarmupIterations}, Leaf, View);
            if (Result.TokenFailed || Result.Checksum != WarmupIterations)
                throw std::runtime_error("warmup operation loop did not complete");
            State.Groups[ModeIndex(Mode)].Warmup = Result;
        }
        for (std::size_t Repeat = 0; Repeat < Repeats; ++Repeat)
        {
            for (std::size_t Offset = 0; Offset < 3; ++Offset)
            {
                const auto Mode = static_cast<LeaseMode>((Repeat + Offset) % 3);
                auto Result = RunMode({Mode, MeasurementIterations}, Leaf, View);
                if (Result.TokenFailed || Result.Checksum != MeasurementIterations)
                    throw std::runtime_error("measured operation loop did not complete");
                State.Groups[ModeIndex(Mode)].Measurements[Repeat] = Result;
            }
        }
    }

    /** @brief 在同一 strand 上建立真实链路、取得写专用 lease 并执行测量。 */
    auto RunExperiment(ExperimentState& State) -> void
    {
        try
        {
            if (!State.Leaf->IsOpen())
                throw std::runtime_error("leaf socket is not open");
            auto View = State.Preview->AcquireRelayStream();
            if (!View)
                throw std::runtime_error("preview relay stream was rejected");
            auto* Direct = dynamic_cast<Transport::Detail::DirectTlsByteStream*>(View.get());
            if (!Direct || !Direct->PrepareWriteOnlyLease())
                throw std::runtime_error("direct write lease was rejected");
            ProbeOperationLease(*State.Leaf, State.Preview, *Direct);
            RunAllGroups(State, *State.Leaf, *Direct);
            if (State.Leaf->HasActiveDirectOperation())
                throw std::runtime_error("direct token leaked after measurement");
            if (!IsTransmissionActivityIdle(*State.Leaf) || !IsTransmissionActivityIdle(*State.Preview))
                throw std::runtime_error("activity gate did not become idle after measurement");
            if (!State.Leaf->IsOpen())
                throw std::runtime_error("leaf socket changed open state during measurement");
            State.Completed = true;
        }
        catch (...)
        {
            State.Failure = std::current_exception();
        }
    }

    [[nodiscard]] auto ModeName(const LeaseMode Mode) noexcept -> const char*
    {
        switch (Mode)
        {
        case LeaseMode::NoOp:
            return "noop";
        case LeaseMode::Leaf:
            return "leaf";
        case LeaseMode::PreviewAndLeaf:
            return "preview_leaf";
        }
        return "unknown";
    }

    auto PrintResult(const SampleRecord& Record, const LoopResult& Result) -> void
    {
        std::cout << "T52_OPERATION_LEASE_COST {\"phase\":\"" << Record.Phase << "\",\"mode\":\""
                  << ModeName(Record.Mode) << "\",\"repeat\":" << Record.Repeat
                  << ",\"iterations\":" << Record.Iterations << ",\"wall_ns\":" << Result.Timing.WallNs
                  << ",\"cpu_ns\":" << Result.Timing.CpuNs << ",\"checksum\":" << Result.Checksum << "}\n";
    }

    [[nodiscard]] auto Median(std::array<std::uint64_t, Repeats> Values) -> std::uint64_t
    {
        std::sort(Values.begin(), Values.end());
        return Values[Values.size() / 2];
    }

    auto PrintSummary(const LeaseMode Mode, const Group& Values) -> void
    {
        std::array<std::uint64_t, Repeats> Wall{};
        std::array<std::uint64_t, Repeats> Cpu{};
        for (std::size_t Index = 0; Index < Repeats; ++Index)
        {
            Wall[Index] = Values.Measurements[Index].Timing.WallNs;
            Cpu[Index] = Values.Measurements[Index].Timing.CpuNs;
        }
        std::cout << "T52_OPERATION_LEASE_COST_SUMMARY {\"mode\":\"" << ModeName(Mode)
                  << "\",\"iterations\":" << MeasurementIterations << ",\"wall_ns\":[" << Wall[0] << ','
                  << Wall[1] << ',' << Wall[2] << "],\"cpu_ns\":[" << Cpu[0] << ',' << Cpu[1] << ',' << Cpu[2]
                  << "],\"wall_median_ns\":" << Median(Wall) << ",\"cpu_median_ns\":" << Median(Cpu) << "}\n";
    }

    auto PrintGroups(const ExperimentState& State) -> void
    {
        for (const auto Mode : {LeaseMode::NoOp, LeaseMode::Leaf, LeaseMode::PreviewAndLeaf})
        {
            const auto& Values = State.Groups[ModeIndex(Mode)];
            PrintResult({"warmup", Mode, -1, WarmupIterations}, Values.Warmup);
            for (std::size_t Repeat = 0; Repeat < Repeats; ++Repeat)
                PrintResult({"measured", Mode, static_cast<int>(Repeat), MeasurementIterations},
                    Values.Measurements[Repeat]);
            PrintSummary(Mode, Values);
        }
    }

    TEST(T52OperationLeaseCost, RealPreviewAndLeafTokenCostIsolation)
    {
        Net::io_context Context;
        const Net::strand<Net::any_io_executor> Strand(Context.get_executor());
        const Net::any_io_executor Executor(Strand);
        auto Pair = ConnectLoopback(Executor);
        auto Leaf = std::make_shared<Transport::Reliable>(std::move(Pair.first));
        std::array<std::byte, 1> Prefix{std::byte{0x42}};
        const std::span<const std::byte> PrefixView(Prefix);
        Prism::SharedTransmission LeafCarrier = Leaf;
        auto Created = Transport::PreviewTransport::Create(LeafCarrier,
            Transport::PrefixInput{PrefixView, Prism::Testing::MakeTransportBytes(), {}});
        ASSERT_TRUE(Created.has_value());
        ExperimentState State{std::move(*Created), Leaf};
        Net::dispatch(Executor, [&State] { RunExperiment(State); });
        Context.run();
        if (State.Failure)
            std::rethrow_exception(State.Failure);
        ASSERT_TRUE(State.Completed);
        ASSERT_FALSE(State.Leaf->HasActiveDirectOperation());
        ASSERT_TRUE(IsTransmissionActivityIdle(*State.Leaf));
        ASSERT_TRUE(IsTransmissionActivityIdle(*State.Preview));
        ASSERT_TRUE(State.Leaf->IsOpen());
        PrintGroups(State);
    }
} // namespace
