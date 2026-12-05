/**
 * @file PipePerf.cpp
 * @brief 配置、确定性和混合识别 pipeline 性能 owner。
 */
#include <TestSupport/Prism/Protocol/Ingress.hpp>
#include <TestSupport/Prism/ProvBind.hpp>

#include "RecogPerf.hpp"

#include <Prism/Composition/Recognition/CandFact.hpp>
#include <Prism/Composition/Recognition/ProfBuild.hpp>
#include <Prism/Protocols/Vless/Vless.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <TestSupport/Fixtures/RecogWire.hpp>
#include <Prism/Protocols/Vmess/Vmess.hpp>

#include <cmath>

namespace
{
    namespace Net = boost::asio;
    namespace Core = Prism::Recognition;
    namespace Composition = Prism::Composition::Recognition;
    using Prism::Recognition::Perf::Measurement;
    using Prism::Recognition::Perf::MetricContext;
    using Prism::Recognition::Perf::Scenario;
    /** @brief 包装入站载体并统计读取；借用计数器须覆盖包装器及在途读取的访问。 */
    class CountingTransmission final : public Prism::IoCarrier
    {
    public:
        CountingTransmission(Prism::SharedIoCarrier Inner, std::size_t &ReadCalls)
            : Prism::IoCarrier(Inner->Executor()), Inner_(std::move(Inner)), ReadCalls_(&ReadCalls)
        {
        }

        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            if (!Inner_)
            {
                return {};
            }
            return Inner_->Executor();
        }

        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(ReadWork{}, Executor()), Handler,
                ReadInput{
                    std::static_pointer_cast<CountingTransmission>(Prism::IoCarrier::shared_from_this()),
                    Buffer});
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(WriteWork{}, Executor()), Handler,
                WriteInput{
                    std::static_pointer_cast<CountingTransmission>(Prism::IoCarrier::shared_from_this()),
                    Buffer});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (auto *Inner = NextLayer())
            {
                Inner->WriteShutdown(std::move(Handler));
                return;
            }
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            if (Inner_)
            {
                (void)Inner_->Close();
            }
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            if (Inner_)
            {
                (void)Inner_->Cancel();
            }
            return {};
        }

        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return Inner_ && Inner_->IsOpen();
        }

        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoCarrier * override
        {
            return Inner_.get();
        }

        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoCarrier * override
        {
            return Inner_.get();
        }

    private:
        /** @brief 保活读取 owner；借用缓冲须保持至读取完成。 */
        struct ReadInput final
        {
            std::shared_ptr<CountingTransmission> Owner;
            std::span<std::byte> Buffer;
        };
        /** @brief 保活写入 owner；借用缓冲须保持有效且不变至写入完成。 */
        struct WriteInput final
        {
            std::shared_ptr<CountingTransmission> Owner;
            std::span<const std::byte> Buffer;
        };
        /** @brief 在组合操作中统计并转发一次识别载体读取。 */
        struct ReadWork final
        {
            template<class State>
            auto operator()(State Operation, ReadInput Input) const
                -> void
            {
                Prism::IoCarrier::ConfigureIo(Operation);
                ++*Input.Owner->ReadCalls_;
                if (!Input.Owner->Inner_)
                {
                    co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                }
                const auto Result = co_await Input.Owner->Inner_->ReadSome(Input.Buffer, Net::deferred);
                co_return std::tuple{Result};
            }
        };

        /** @brief 在组合操作中向下层转发一次写入。 */
        struct WriteWork final
        {
            template<class State>
            auto operator()(State Operation, WriteInput Input) const
                -> void
            {
                Prism::IoCarrier::ConfigureIo(Operation);
                if (!Input.Owner->Inner_)
                {
                    co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                }
                const auto Result = co_await Input.Owner->Inner_->WriteSome(Input.Buffer, Net::deferred);
                co_return std::tuple{Result};
            }
        };

        [[nodiscard]] auto ReadPartial(std::span<std::byte> Buffer, std::error_code &Error)
            -> Net::awaitable<std::size_t>
        {
            ++*ReadCalls_;
            if (!Inner_)
            {
                Error = std::make_error_code(std::errc::bad_file_descriptor);
                co_return 0;
            }
            const auto Read = co_await Inner_->ReadSome(Buffer);
            Error = Prism::Fault::ToNative(Read.Failure);
            co_return Read.Bytes;
        }

        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer, std::error_code &Error)
            -> Net::awaitable<std::size_t>
        {
            if (!Inner_)
            {
                Error = std::make_error_code(std::errc::bad_file_descriptor);
                co_return 0;
            }
            const auto Write = co_await Inner_->WriteSome(Buffer);
            Error = Prism::Fault::ToNative(Write.Failure);
            co_return Write.Bytes;
        }
        Prism::SharedIoCarrier Inner_;
        std::size_t *ReadCalls_;
    };

    /** @brief 保存识别流水线状态；借用的场景和输出须保持至识别协程退出。 */
    struct PipelineExecutionState final
    {
        std::shared_ptr<Prism::MemStream> Writer;
        Prism::SharedIoCarrier Inbound;
        Core::Pipeline Pipeline;
        Measurement &Output;
        const Scenario &ScenarioValue;
    };

    auto RunRecognition(std::shared_ptr<PipelineExecutionState> State)
        -> Net::awaitable<void>
    {
        std::error_code Error;
        const auto WireSpan = std::span<const std::byte>(State->ScenarioValue.Wire);
        const auto Write = co_await State->Writer->WriteSome(WireSpan);
        Error = Prism::Fault::ToNative(Write.Failure);
        const auto Written = Write.Bytes;
        if (Error || Written != State->ScenarioValue.Wire.size())
        {
            co_return;
        }
        (void)co_await State->Writer->WriteShutdown();
        auto Recognition = State->Pipeline.Recognize(State->Inbound);
        auto Result = co_await std::move(Recognition);
        State->Output.Success = Result.success;
        State->Output.Candidate = Result.Candidate;
        State->Output.CryptoTrials = Result.CryptoTrials;
        if (Result.transport)
        {
            (void)Result.transport->Close();
            Result.transport.reset();
        }
        (void)State->Writer->Close();
    }

    /**
     * @brief 在内存载体上执行一次识别并记录测量值。
     * @param ScenarioValue 同步借用的输入、配置和预期候选。
     * @return 本次识别结果、读取次数、耗时和分配统计。
     * @note 计时从提交协程前开始，结束于事件循环及两次载体关闭请求之后。
     */
    auto Execute(const Scenario &ScenarioValue)
        -> Measurement
    {
        Measurement Output;
        Net::io_context Io;
        auto [WriterValue, ReaderValue] = Prism::MakeMemoryPair(Io.get_executor());
        auto Writer = std::make_shared<Prism::MemStream>(std::move(WriterValue));
        auto Reader = std::make_shared<Prism::MemStream>(std::move(ReaderValue));
        auto Inbound = std::make_shared<CountingTransmission>(Reader, Output.ReadCalls);
        auto State = std::make_shared<PipelineExecutionState>(PipelineExecutionState{
            Writer,
            Inbound,
            Core::Pipeline(ScenarioValue.Profile,
                std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 8})),
            Output,
            ScenarioValue});
        Prism::Recognition::Perf::ResetAllocationCounters();
        std::exception_ptr Failure;
        const auto Started = std::chrono::steady_clock::now();

        Net::co_spawn(
            Io,
            RunRecognition(State),
            [&](std::exception_ptr Error)
            {
                Failure = std::move(Error);
                Io.stop();
            });
        Io.run();
        Writer->Close();
        Inbound->Close();
        Output.ElapsedNanoseconds = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - Started)
                .count());
        Output.Allocations = Prism::Recognition::Perf::ReadAllocationCounters();
        if (Failure)
        {
            Output.Success = false;
            Output.Candidate = Core::InvalidCandidate;
        }
        return Output;
    }

    auto MakeProfile(Core::RecognitionMode Mode, std::string_view Protocol, std::size_t Count)
        -> Core::SharedProfile
    {
        const auto Uuid = Prism::Recognition::Perf::FixedUuid;
        std::vector<Composition::CandidateBinding> Bindings;
        auto BindingCount = Count;
        if (Mode == Core::RecognitionMode::Configured)
        {
            BindingCount = 1;
        }
        Bindings.reserve(BindingCount);
        for (std::size_t Index = 0; Index < BindingCount; ++Index)
        {
            const auto Id = static_cast<Core::CandidateId>(100 + Index);
            Composition::CandidateBinding Binding;
            if (Index == 0 && Protocol == "HTTP")
            {
                Binding = Composition::CandFact::MakeHttp(
                    Composition::CandidateOptions{Id}, Prism::Testing::MakeHttp1Binding());
            }
            else if (Index == 0 && Protocol == "VLESS")
            {
                Binding = Prism::Testing::MakeVlessCandidate(
                    Composition::CandidateOptions{Id}, Prism::Vless::ServerConfig{Uuid});
            }
            else
            {
                Composition::CandidateOptions Options;
                Options.Id = Id;
                if (Protocol == "VLESS")
                {
                    Options.Name = "http-" + std::to_string(Index);
                }
                else
                {
                    Options.Name = "vmess-" + std::to_string(Index);
                }
                if (Protocol == "VLESS")
                {
                    Binding = Composition::CandFact::MakeHttp(
                        std::move(Options), Prism::Testing::MakeHttp1Binding());
                }
                else
                {
                    Binding = Prism::Testing::MakeVmessCandidate(
                        std::move(Options), Prism::Vmess::ServerConfig{Uuid});
                }
            }
            if (Mode == Core::RecognitionMode::Deterministic && Index > 0)
            {
                Binding.Spec.Fallback = false;
                Binding.Spec.FirstBytes = {static_cast<std::uint8_t>(0x80U + Index)};
            }
            Bindings.push_back(std::move(Binding));
        }
        Composition::ProfileBuilderOptions Options;
        Options.Mode = Mode;
        auto Built = Composition::ProfBuild::Build(std::move(Bindings), std::move(Options));
        if (!Built)
        {
            std::cerr << "profile build failed: " << Core::ToStringView(Built.error()) << "\n";
            return {};
        }
        return Built->Profile;
    }

    auto Percentile(const std::vector<std::uint64_t> &Values, double Fraction)
        -> std::uint64_t
    {
        if (Values.empty())
        {
            return 0;
        }
        const auto Position = static_cast<std::size_t>(std::ceil(Fraction * Values.size())) - 1U;
        return Values[(std::min)(Position, Values.size() - 1U)];
    }

    auto MedianAbsoluteDeviation(const std::vector<std::uint64_t> &Values,
                                 std::uint64_t Median)
        -> std::uint64_t
    {
        std::vector<std::uint64_t> Deviations;
        Deviations.reserve(Values.size());
        for (const auto Value : Values)
        {
            if (Value > Median)
            {
                Deviations.push_back(Value - Median);
            }
            else
            {
                Deviations.push_back(Median - Value);
            }
        }
        std::sort(Deviations.begin(), Deviations.end());
        if (Deviations.empty())
        {
            return 0;
        }
        return Deviations[(Deviations.size() - 1U) / 2U];
    }

    /**
     * @brief 计算每个样本对应的平均计数。
     * @param Samples 同步借用的测量样本。
     * @param Total 同步借用的计数总和。
     * @return 无样本时返回零，否则返回向下取整的平均计数。
     */
    [[nodiscard]] auto MeanSampleCount(const std::vector<Measurement>& Samples,
        const std::uint64_t& Total) noexcept
        -> decltype(std::uint64_t{} / std::size_t{})
    {
        if (Samples.empty())
        {
            return 0U;
        }
        return Total / Samples.size();
    }

    /**
     * @brief 汇总样本并输出识别性能报告。
     * @param ScenarioValue 同步借用的场景与预期候选。
     * @param Samples 同步借用的测量样本。
     * @param Context 预热次数和每个样本的试验次数。
     * @return 全部样本成功且候选符合预期时返回 true，否则返回 false。
     */
    auto PrintMetrics(const Scenario &ScenarioValue, const std::vector<Measurement> &Samples,
                      MetricContext Context)
        -> bool
    {
        std::vector<std::uint64_t> Timings;
        Timings.reserve(Samples.size());
        std::size_t Failures = 0;
        std::size_t CandidateMismatches = 0;
        std::int64_t WinnerIndex = -1;
        std::uint64_t Trials = 0;
        std::uint64_t Reads = 0;
        std::uint64_t Allocations = 0;
        std::uint64_t AllocationBytesValue = 0;
        std::uint64_t AlignedAllocations = 0;
        std::uint64_t AlignedAllocationBytesValue = 0;
        for (const auto &Sample : Samples)
        {
            Timings.push_back(Sample.ElapsedNanoseconds);
            if (!Sample.Success)
            {
                ++Failures;
            }
            else if (Sample.Candidate != ScenarioValue.ExpectedCandidate)
            {
                ++Failures;
                ++CandidateMismatches;
            }
            if (Sample.Success && Sample.Candidate != Core::InvalidCandidate)
            {
                WinnerIndex = static_cast<std::int64_t>(Sample.Candidate) - 100;
            }
            Trials += Sample.CryptoTrials;
            Reads += Sample.ReadCalls;
            Allocations += Sample.Allocations.Count;
            AllocationBytesValue += Sample.Allocations.Bytes;
            AlignedAllocations += Sample.Allocations.AlignedCount;
            AlignedAllocationBytesValue += Sample.Allocations.AlignedBytes;
        }
        std::sort(Timings.begin(), Timings.end());
        const auto Median = Percentile(Timings, 0.50);
        std::uint64_t Average = 0;
        std::uint64_t AverageReads = 0;
        std::uint64_t AverageAllocations = 0;
        std::uint64_t AverageAllocationBytes = 0;
        if (!Samples.empty())
        {
            Average = static_cast<std::uint64_t>(Trials / Samples.size());
            AverageReads = static_cast<std::uint64_t>(Reads / Samples.size());
            AverageAllocations = static_cast<std::uint64_t>(Allocations / Samples.size());
            AverageAllocationBytes =
                static_cast<std::uint64_t>(AllocationBytesValue / Samples.size());
        }
        auto SampleCount = Context.TrialsPerSample;
        if (SampleCount == 0)
        {
            SampleCount = 1;
        }
        std::cout << "{\"case\":\"recognition_pipeline\",\"path_model\":\"production_recognition_pipeline\","
                     "\"production_entry\":\"Prism::Runtime::Recognition::Pipeline::Recognize\","
                     "\"fixed_uuid\":\""
                  << Prism::Recognition::Perf::FixedUuidText << "\",\"mode\":\""
                  << ScenarioValue.ModeName << "\",\"protocol\":\""
                  << ScenarioValue.Protocol << "\",\"wire_size\":" << ScenarioValue.Wire.size()
                  << ",\"candidate_count\":" << ScenarioValue.CandidateCount
                  << ",\"expected_candidate\":"
                  << static_cast<unsigned long long>(ScenarioValue.ExpectedCandidate)
                  << ",\"winner_index\":" << WinnerIndex << ",\"candidate_mismatches\":"
                  << CandidateMismatches << ",\"trial_count\":" << Average
                  << ",\"read_calls\":" << AverageReads << ",\"ordinary_allocation_count\":"
                  << AverageAllocations << ",\"ordinary_allocation_bytes\":" << AverageAllocationBytes
                  << ",\"aligned_allocation_count\":"
                  << MeanSampleCount(Samples, AlignedAllocations)
                  << ",\"aligned_allocation_bytes\":"
                  << MeanSampleCount(Samples, AlignedAllocationBytesValue)
                  << ",\"median_ns\":" << Median << ",\"p95_ns\":" << Percentile(Timings, 0.95)
                  << ",\"p99_ns\":" << Percentile(Timings, 0.99)
                  << ",\"mad_ns\":" << MedianAbsoluteDeviation(Timings, Median)
                  << ",\"failures\":" << Failures << ",\"warmup\":" << Context.Warmup
                  << ",\"samples\":" << Samples.size() / SampleCount
                   << ",\"trials_per_sample\":" << Context.TrialsPerSample
                   << ",\"latency_sampled\":true,\"throughput_sampled\":false"
                   << ",\"throughput_coverage\":\"not_sampled_by_this_harness\""
                   << ",\"allocation_sampled\":true,\"rss_sampled\":false"
                   << ",\"rss_coverage\":\"not_sampled_by_this_harness\""
                   << ",\"allocation_boundary\":\"ordinary_and_aligned_process_new_requested_bytes_"
                      "spawn_and_recognition_window\"}\n";
        return Failures == 0;
    }


    /**
     * @brief 运行配置识别的预热和采样场景。
     * @param Warmup 每个场景的预热次数。
     * @param Samples 每个场景的采样轮数。
     * @param Trials 每轮采样的执行次数。
     * @return 所有场景通过时返回 0，准备或运行失败时返回非零。
     */
    auto RunConfiguredCompareInternal(
        const std::size_t Warmup, const std::size_t Samples, const std::size_t Trials)
        -> int
    {
        bool AllPassed = true;
        const auto Uuid = Prism::Recognition::Perf::FixedUuid;
        const std::array<Core::RecognitionMode, 3> Modes{
            Core::RecognitionMode::Configured,
            Core::RecognitionMode::Deterministic,
            Core::RecognitionMode::MixedTrial};
        for (const auto Mode : Modes)
        {
            const auto ModeName = Core::ToStringView(Mode);
            for (const auto Protocol : {std::string_view{"HTTP"}, std::string_view{"VLESS"}})
            {
                std::vector<std::size_t> CandidateCounts;
                if (Mode == Core::RecognitionMode::Configured)
                {
                    CandidateCounts = {1};
                }
                else if (Mode == Core::RecognitionMode::Deterministic)
                {
                    CandidateCounts = {2};
                }
                else
                {
                    CandidateCounts = {2, 4, 8};
                }
                for (const auto CandidateCount : CandidateCounts)
                {
                    Scenario ScenarioValue;
                    ScenarioValue.Mode = Mode;
                    ScenarioValue.ModeName = ModeName;
                    ScenarioValue.Protocol = Protocol;
                    ScenarioValue.CandidateCount = CandidateCount;
                    if (Protocol == "HTTP")
                    {
                        ScenarioValue.Wire = Prism::Testing::RecognitionWire::MakeHttp("perf");
                    }
                    else
                    {
                        ScenarioValue.Wire = Prism::Testing::RecognitionWire::MakeVless(Uuid);
                    }
                    ScenarioValue.Profile = MakeProfile(Mode, Protocol, CandidateCount);
                    if (!ScenarioValue.Profile)
                    {
                        std::cerr << "profile build failed\n";
                        return 1;
                    }
                    ScenarioValue.ExpectedCandidate = Core::CandidateId{100};
                    for (std::size_t Index = 0; Index < Warmup; ++Index)
                    {
                        (void)Execute(ScenarioValue);
                    }
                    std::vector<Measurement> Results;
                    Results.reserve(Samples * Trials);
                    for (std::size_t Sample = 0; Sample < Samples; ++Sample)
                    {
                        for (std::size_t Trial = 0; Trial < Trials; ++Trial)
                        {
                            Results.push_back(Execute(ScenarioValue));
                        }
                    }
                    AllPassed =
                        PrintMetrics(ScenarioValue, Results, MetricContext{Warmup, Trials}) && AllPassed;
                }
            }
        }
        if (AllPassed)
        {
            return 0;
        }
        return 1;
    }
}
namespace Prism::Recognition::Perf
{
    auto RunConfiguredCompare(const std::size_t Warmup, const std::size_t Samples,
                              const std::size_t Trials)
        -> int
    {
        return RunConfiguredCompareInternal(Warmup, Samples, Trials);
    }
}
