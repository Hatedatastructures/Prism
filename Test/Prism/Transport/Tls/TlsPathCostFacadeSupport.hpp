/** @file TlsPathCostFacadeSupport.hpp @brief T74 facade 对比实验的共享 ABBA、桥接与输出夹具。 */
#pragma once

#include <Prism/Transport/Io/Completion.hpp>
#include <Prism/Transport/TlsStream.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/as_tuple.hpp>
#include <boost/asio/async_result.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/bind_executor.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <map>
#include <memory>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "TlsPathCostSupport.hpp"

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <process.h>
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace Prism::Test::TlsPathCostFacade
{
    namespace Net = boost::asio;
    namespace Transport = Prism::Transport;
    namespace Cost = Prism::Test::TlsPathCost;

    constexpr std::size_t FullCheckEveryChunks = 256;
    constexpr auto ArmDeadline = std::chrono::minutes(8);
    constexpr std::string_view Schema = "tls-path-cost-facade/1";
    constexpr std::string_view VerificationText =
        "offset-header-each-16KiB; full-body-every-256-chunks-in-timed-windows; "
        "full-64MiB-unmeasured-correctness-pass";
    constexpr std::string_view LedgerPath = "Test/Prism/Transport/Tls/TlsPathCostFacadeTest.cpp";
    constexpr std::string_view SupportPath = "Test/Prism/Transport/Tls/TlsPathCostSupport.hpp";
    constexpr std::string_view FacadeSupportPath = "Test/Prism/Transport/Tls/TlsPathCostFacadeSupport.hpp";
    constexpr std::string_view DesignText = "abba-quartets-alternating-first-arm";
    constexpr std::string_view SettlementText = "WaitReturned+post+IsIdle+no-direct-token";
    constexpr std::string_view WitnessPolicyText =
        "pid+instance;highest-snapshotIndex;complete;direct==leafCalls;leafBytes>=64MiB;zero-failures";
    constexpr std::uint64_t WindowsCpuTickNs = 15'625'000ULL;
    constexpr double PairedTCritical = 3.182;

    enum class FacadeKind : std::size_t
    {
        RelayApi = 0,
        AsioFacade = 1
    };

    /** @brief 每个 facade 的尝试/短写计数；partial 只指正字节但小于本次剩余请求。 */
    struct TransferCounters final
    {
        std::size_t Bytes{0};
        std::size_t LogicalChunks{0};
        std::size_t WriteAttempts{0};
        std::size_t WritePartials{0};
        std::size_t ReadAttempts{0};
        std::size_t ReadPartials{0};
    };

    struct TransferObservation final
    {
        std::uint64_t WallNs{0};
        std::uint64_t CpuNs{0};
    };

    struct TransferRequest final
    {
        FacadeKind Kind{FacadeKind::RelayApi};
        std::size_t Bytes{0};
        bool FullVerify{false};
        bool Timed{true};
        bool Reverse{false};
    };

    struct Witness final
    {
        bool Confirmed{false};
        std::size_t Instances{0};
        std::size_t Lines{0};
        std::uint64_t DirectInitiated{0};
        std::uint64_t FallbackWrites{0};
        std::uint64_t LeafCompletedCalls{0};
        std::uint64_t LeafCompletedBytes{0};
        std::uint64_t LeafZeroCompletions{0};
        std::uint64_t LeafFailures{0};
        std::uint64_t LeafCanceled{0};
        std::uint64_t DirectInitiationFailures{0};
        std::uint64_t DirectRejected{0};
        std::uint64_t FallbackInitiationFailures{0};
        std::uint64_t AbandonedCompletions{0};
        std::string Detail;
    };

    struct FacadeSample final
    {
        std::string Arm;
        std::string Facade;
        std::string Phase;
        std::size_t OrderIndex{0};
        std::size_t BlockId{0};
        std::size_t Position{0};
        std::size_t PairIndex{0};
        std::size_t Repeat{0};
        std::uint64_t WallNs{0};
        std::uint64_t CpuNs{0};
        std::size_t Bytes{0};
        std::size_t LogicalChunks{0};
        std::size_t WriteAttempts{0};
        std::size_t WritePartials{0};
        std::size_t ReadAttempts{0};
        std::size_t ReadPartials{0};
        bool Settled{false};
        bool Valid{false};
        std::string Failure;
    };

    struct FacadeState final
    {
        Cost::TlsMetadata Metadata;
        std::string SocketOptions;
        std::vector<FacadeSample> Samples;
        bool TimedOut{false};
        bool Finished{false};
        bool Completed{false};
        bool CorrectnessPassed{false};
        std::exception_ptr Failure;
    };

    struct RunRequest final
    {
        std::vector<FacadeKind> Order;
        std::string RelayArm;
        std::string AsioArm;
    };

    struct SuiteIdentity final
    {
        std::string SourceSha;
        std::string SupportSha;
        std::string FacadeSupportSha;
        std::string ExeSha;
        unsigned long Pid{0};
        std::string Order;
        std::size_t AbbaBlocks{0};
        std::size_t SamplesPerArm{0};
    };

    [[nodiscard]] inline auto ExceptionText(const std::exception_ptr& Failure) -> std::string
    {
        if (!Failure)
            return {};
        try
        {
            std::rethrow_exception(Failure);
        }
        catch (const std::exception& Error)
        {
            return Error.what();
        }
        catch (...)
        {
            return "unknown exception";
        }
    }

    [[nodiscard]] inline auto FacadeName(const FacadeKind Kind) -> const char*
    {
        return Kind == FacadeKind::RelayApi ? "relay" : "asio";
    }

    [[nodiscard]] inline auto ArmName(const FacadeKind Kind, const bool DirectWitness) -> std::string
    {
        if (Kind == FacadeKind::RelayApi)
            return DirectWitness ? "RelayApi" : "PrismTlsRelayApiMixed";
        return DirectWitness ? "AsioFacade" : "PrismTlsAsioFacadeMixed";
    }

    /** @brief 每个 ABBA block 为四样本；相邻 block 交换首臂以抵消固定顺序偏差。 */
    [[nodiscard]] inline auto BuildOrder(const std::size_t AbbaBlocks) -> std::vector<FacadeKind>
    {
        if (AbbaBlocks != 4)
            throw std::runtime_error("T74 requires exactly 4 balanced ABBA quartets; 3 is rejected");
        std::vector<FacadeKind> Result;
        Result.reserve(AbbaBlocks * 4U);
        for (std::size_t Block = 0; Block < AbbaBlocks; ++Block)
        {
            const auto First = Block % 2U == 0U ? FacadeKind::RelayApi : FacadeKind::AsioFacade;
            const auto Second = Block % 2U == 0U ? FacadeKind::AsioFacade : FacadeKind::RelayApi;
            Result.push_back(First);
            Result.push_back(Second);
            Result.push_back(Second);
            Result.push_back(First);
        }
        return Result;
    }

    [[nodiscard]] inline auto OrderText(const std::vector<FacadeKind>& Order) -> std::string
    {
        std::string Result;
        for (const auto Kind : Order)
        {
            if (!Result.empty())
                Result.push_back(',');
            Result += FacadeName(Kind);
        }
        return Result;
    }

    [[nodiscard]] inline auto GetAbbaBlocks() -> std::size_t
    {
        const auto* Value = std::getenv("PRISM_TLS_PATH_COST_BLOCKS");
        if (!Value || !*Value)
            return 4;
        char* End = nullptr;
        const auto Parsed = std::strtoul(Value, &End, 10);
        if (!End || *End != '\0')
            throw std::runtime_error("PRISM_TLS_PATH_COST_BLOCKS must be an integer");
        if (Parsed != 4)
            throw std::runtime_error(
                "PRISM_TLS_PATH_COST_BLOCKS must be 4; 3 is rejected as position-unbalanced");
        return Parsed;
    }

    [[nodiscard]] inline auto ExtractNumber(const std::string& Line, const std::string_view Key)
        -> std::uint64_t
    {
        const auto Position = Line.find(Key);
        if (Position == std::string::npos)
            return 0;
        const auto Begin = Position + Key.size();
        if (Begin >= Line.size())
            return 0;
        return std::strtoull(Line.c_str() + Begin, nullptr, 10);
    }

    [[nodiscard]] inline auto ProcessId() noexcept -> unsigned long
    {
#ifdef _WIN32
        return static_cast<unsigned long>(::_getpid());
#else
        return static_cast<unsigned long>(::getpid());
#endif
    }

    /**
     * @brief 按 pid+instance 取最高 snapshotIndex 的最终行，拒绝 handshake-only 或未闭合证据。
     * @details 每个 instance 必须 snapshotComplete=true、directInitiated==leafCompletedCalls、
     *          leafCompletedBytes 至少一个 warmup payload，且所有 fallback/拒绝/失败/零字节计数为零。
     */
    [[nodiscard]] inline auto ReadWitness(const std::filesystem::path& Path) -> Witness
    {
        struct DiagnosticLine final
        {
            std::uint64_t SnapshotIndex{0};
            bool Complete{false};
            std::uint64_t DirectInitiated{0};
            std::uint64_t DirectInitiationFailures{0};
            std::uint64_t DirectRejected{0};
            std::uint64_t FallbackWrites{0};
            std::uint64_t FallbackInitiationFailures{0};
            std::uint64_t LeafCompletedCalls{0};
            std::uint64_t LeafCompletedBytes{0};
            std::uint64_t LeafZeroCompletions{0};
            std::uint64_t LeafFailures{0};
            std::uint64_t LeafCanceled{0};
            std::uint64_t AbandonedCompletions{0};
        };

        Witness Result;
        std::ifstream Input(Path, std::ios::binary);
        if (!Input)
        {
            Result.Detail = "leaf diagnostic file was not created";
            return Result;
        }
        std::map<std::pair<std::uint64_t, std::uint64_t>, DiagnosticLine> Latest;
        std::string Line;
        while (std::getline(Input, Line))
        {
            ++Result.Lines;
            const auto Pid = ExtractNumber(Line, "\"pid\":");
            if (Pid != ProcessId())
                continue;
            const auto Instance = ExtractNumber(Line, "\"instance\":");
            DiagnosticLine Parsed;
            Parsed.SnapshotIndex = ExtractNumber(Line, "\"snapshotIndex\":");
            Parsed.Complete = Line.find("\"snapshotComplete\":true") != std::string::npos;
            Parsed.DirectInitiated = ExtractNumber(Line, "\"directInitiated\":");
            Parsed.DirectInitiationFailures = ExtractNumber(Line, "\"directInitiationFailures\":");
            Parsed.DirectRejected = ExtractNumber(Line, "\"directRejected\":");
            Parsed.FallbackWrites = ExtractNumber(Line, "\"fallbackWrites\":");
            Parsed.FallbackInitiationFailures = ExtractNumber(Line, "\"fallbackInitiationFailures\":");
            Parsed.LeafCompletedCalls = ExtractNumber(Line, "\"leafCompletedCalls\":");
            Parsed.LeafCompletedBytes = ExtractNumber(Line, "\"leafCompletedBytes\":");
            Parsed.LeafZeroCompletions = ExtractNumber(Line, "\"leafZeroCompletions\":");
            Parsed.LeafFailures = ExtractNumber(Line, "\"leafFailures\":");
            Parsed.LeafCanceled = ExtractNumber(Line, "\"leafCanceled\":");
            Parsed.AbandonedCompletions = ExtractNumber(Line, "\"abandonedCompletions\":");
            auto& Slot = Latest[{Pid, Instance}];
            if (Parsed.SnapshotIndex > Slot.SnapshotIndex ||
                (Parsed.SnapshotIndex == Slot.SnapshotIndex && Parsed.Complete))
                Slot = Parsed;
        }
        bool AllValid = !Latest.empty();
        for (const auto& [Key, Value] : Latest)
        {
            (void)Key;
            ++Result.Instances;
            Result.DirectInitiated += Value.DirectInitiated;
            Result.DirectInitiationFailures += Value.DirectInitiationFailures;
            Result.DirectRejected += Value.DirectRejected;
            Result.FallbackWrites += Value.FallbackWrites;
            Result.FallbackInitiationFailures += Value.FallbackInitiationFailures;
            Result.LeafCompletedCalls += Value.LeafCompletedCalls;
            Result.LeafCompletedBytes += Value.LeafCompletedBytes;
            Result.LeafZeroCompletions += Value.LeafZeroCompletions;
            Result.LeafFailures += Value.LeafFailures;
            Result.LeafCanceled += Value.LeafCanceled;
            Result.AbandonedCompletions += Value.AbandonedCompletions;
            const bool Valid = Value.Complete && Value.DirectInitiated > 0 &&
                Value.DirectInitiated == Value.LeafCompletedCalls &&
                Value.LeafCompletedBytes >= Cost::WarmupBytes && Value.FallbackWrites == 0 &&
                Value.DirectInitiationFailures == 0 && Value.DirectRejected == 0 &&
                Value.FallbackInitiationFailures == 0 && Value.LeafZeroCompletions == 0 &&
                Value.LeafFailures == 0 && Value.LeafCanceled == 0 && Value.AbandonedCompletions == 0;
            AllValid = AllValid && Valid;
        }
        Result.Confirmed = AllValid;
        if (Result.Confirmed)
            Result.Detail = "final per-instance snapshot proves direct writes and no fallback";
        else if (Result.Instances == 0)
            Result.Detail = "no diagnostic line for the current pid";
        else
            Result.Detail = "final per-instance diagnostic counters did not satisfy the witness";
        return Result;
    }

    [[nodiscard]] inline auto SetEnvironment(const char* Name, const std::string& Value) -> bool
    {
#ifdef _WIN32
        return ::_putenv_s(Name, Value.c_str()) == 0;
#else
        return ::setenv(Name, Value.c_str(), 1) == 0;
#endif
    }

    [[nodiscard]] inline auto FileSha256(const std::filesystem::path& Path) -> std::string
    {
        std::ifstream Input(Path, std::ios::binary);
        if (!Input)
            throw std::runtime_error("could not open hash input: " + Path.generic_string());
        std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> Context(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
        if (!Context || EVP_DigestInit_ex(Context.get(), EVP_sha256(), nullptr) != 1)
            throw std::runtime_error("could not initialize source hash");
        std::array<unsigned char, 64U * 1024U> Buffer{};
        while (Input)
        {
            Input.read(reinterpret_cast<char*>(Buffer.data()), static_cast<std::streamsize>(Buffer.size()));
            const auto Count = static_cast<std::size_t>(Input.gcount());
            if (Count != 0 && EVP_DigestUpdate(Context.get(), Buffer.data(), Count) != 1)
                throw std::runtime_error("could not update source hash");
        }
        std::array<unsigned char, EVP_MAX_MD_SIZE> Digest{};
        unsigned int DigestSize = 0;
        if (EVP_DigestFinal_ex(Context.get(), Digest.data(), &DigestSize) != 1)
            throw std::runtime_error("could not finalize source hash");
        std::ostringstream Text;
        Text << std::hex << std::setfill('0');
        for (unsigned int Index = 0; Index < DigestSize; ++Index)
            Text << std::setw(2) << static_cast<unsigned>(Digest[Index]);
        return Text.str();
    }

    [[nodiscard]] inline auto ExecutablePath() -> std::filesystem::path
    {
#ifdef _WIN32
        std::array<char, 32768> Buffer{};
        const auto Length = ::GetModuleFileNameA(nullptr, Buffer.data(), static_cast<DWORD>(Buffer.size()));
        if (Length == 0 || Length >= Buffer.size())
            throw std::runtime_error("could not determine executable path");
        return std::filesystem::path{std::string(Buffer.data(), Length)};
#else
        return std::filesystem::read_symlink("/proc/self/exe");
#endif
    }

    inline auto EnsureOutputDirectory(const std::filesystem::path& Directory) -> void
    {
        std::error_code Error;
        std::filesystem::create_directories(Directory, Error);
        if (Error)
            throw std::runtime_error("could not create T74 output directory");
    }

    /** @brief 直接使用 TlsStream 的公共 Asio facade；签名、executor、allocator 与取消槽由它保留。 */
    template <class Token>
    auto AwaitReadSome(const std::shared_ptr<Transport::TlsStream>& Stream, std::span<std::byte> Input,
        Token&& CompletionToken)
    {
        return Stream->async_read_some(Net::buffer(Input.data(), Input.size()),
            std::forward<Token>(CompletionToken));
    }

    /** @brief 直接使用 TlsStream 的公共 Asio facade；签名、executor、allocator 与取消槽由它保留。 */
    template <class Token>
    auto AwaitWriteSome(const std::shared_ptr<Transport::TlsStream>& Stream, std::span<const std::byte> Input,
        Token&& CompletionToken)
    {
        return Stream->async_write_some(Net::buffer(Input.data(), Input.size()),
            std::forward<Token>(CompletionToken));
    }

    class Jsonl final
    {
    public:
        explicit Jsonl(const std::filesystem::path& Directory)
        {
            EnsureOutputDirectory(Directory);
            Path_ = Directory / "tls-path-cost-facade.jsonl";
            File_.open(Path_, std::ios::out | std::ios::trunc);
            if (!File_)
                throw std::runtime_error("could not create T74 JSONL");
        }

        [[nodiscard]] auto Path() const noexcept -> const std::filesystem::path&
        {
            return Path_;
        }

        auto WriteSuite(const SuiteIdentity& Identity) -> void
        {
            File_ << "{\"schema\":\"" << Schema << "\",\"record\":\"suite\",\"pid\":" << Identity.Pid
                  << ",\"sourceSha256\":\"" << Identity.SourceSha << "\",\"supportSha256\":\""
                  << Identity.SupportSha << "\",\"facadeSupportSha256\":\"" << Identity.FacadeSupportSha
                  << "\",\"exeSha256\":\"" << Identity.ExeSha << "\",\"design\":\"" << DesignText
                  << "\",\"order\":\"" << Identity.Order << "\",\"abbaBlocks\":" << Identity.AbbaBlocks
                  << ",\"samplesPerArm\":" << Identity.SamplesPerArm << ",\"settlement\":\"" << SettlementText
                  << "\",\"witnessPolicy\":\"" << WitnessPolicyText << "\""
                  << ",\"warmupBytes\":" << Cost::WarmupBytes << ",\"payloadBytes\":" << Cost::PayloadBytes
                  << ",\"writeBytes\":" << Cost::WriteBytes << "}\n";
        }

        auto WriteWitness(const char* Facade, const Witness& Value, const std::filesystem::path& WitnessPath)
            -> void
        {
            File_ << "{\"schema\":\"" << Schema << "\",\"record\":\"witness\",\"facade\":\"" << Facade
                  << "\",\"path\":\"" << Cost::EscapeJson(WitnessPath.generic_string())
                  << "\",\"confirmed\":" << (Value.Confirmed ? "true" : "false")
                  << ",\"instances\":" << Value.Instances << ",\"lines\":" << Value.Lines
                  << ",\"directInitiated\":" << Value.DirectInitiated << ",\"directComplete\":"
                  << (Value.DirectInitiated == Value.LeafCompletedCalls ? "true" : "false")
                  << ",\"fallbackWrites\":" << Value.FallbackWrites
                  << ",\"leafCompletedCalls\":" << Value.LeafCompletedCalls
                  << ",\"leafCompletedBytes\":" << Value.LeafCompletedBytes
                  << ",\"leafZeroCompletions\":" << Value.LeafZeroCompletions
                  << ",\"leafFailures\":" << Value.LeafFailures << ",\"leafCanceled\":" << Value.LeafCanceled
                  << ",\"directInitiationFailures\":" << Value.DirectInitiationFailures
                  << ",\"directRejected\":" << Value.DirectRejected
                  << ",\"fallbackInitiationFailures\":" << Value.FallbackInitiationFailures
                  << ",\"abandonedCompletions\":" << Value.AbandonedCompletions << ",\"detail\":\""
                  << Cost::EscapeJson(Value.Detail) << "\"}\n";
        }

        auto WriteSample(const FacadeSample& Value, const Cost::TlsMetadata& Metadata,
            const std::string& SocketOptions) -> void
        {
            File_ << "{\"schema\":\"" << Schema << "\",\"record\":\"sample\",\"arm\":\""
                  << Cost::EscapeJson(Value.Arm) << "\",\"facade\":\"" << Value.Facade << "\",\"phase\":\""
                  << Value.Phase << "\",\"orderIndex\":" << Value.OrderIndex
                  << ",\"blockId\":" << Value.BlockId << ",\"position\":" << Value.Position
                  << ",\"pairIndex\":" << Value.PairIndex << ",\"repeat\":" << Value.Repeat
                  << ",\"pid\":" << SuitePid() << ",\"bytes\":" << Value.Bytes
                  << ",\"logicalChunks\":" << Value.LogicalChunks
                  << ",\"writeAttempts\":" << Value.WriteAttempts
                  << ",\"writePartials\":" << Value.WritePartials
                  << ",\"readAttempts\":" << Value.ReadAttempts << ",\"readPartials\":" << Value.ReadPartials
                  << ",\"facadeCalls\":" << (Value.WriteAttempts + Value.ReadAttempts)
                  << ",\"leafCalls\":\"not_observed\""
                  << ",\"settled\":" << (Value.Settled ? "true" : "false") << ",\"wallNs\":" << Value.WallNs
                  << ",\"cpuNs\":" << Value.CpuNs << ",\"tlsVersion\":\""
                  << Cost::EscapeJson(Metadata.Version) << "\",\"cipher\":\""
                  << Cost::EscapeJson(Metadata.Cipher)
                  << "\",\"peerVerified\":" << (Metadata.PeerVerified ? "true" : "false")
                  << ",\"socketOptions\":\"" << Cost::EscapeJson(SocketOptions)
                  << "\",\"valid\":" << (Value.Valid ? "true" : "false") << ",\"failure\":\""
                  << Cost::EscapeJson(Value.Failure) << "\"}\n";
        }

        auto WriteSummary(const SuiteIdentity& Identity, const FacadeState& State, const std::string& Arm,
            const bool DirectWitness, const std::string& DirectEvidence) -> void
        {
            std::vector<std::uint64_t> Cpu;
            std::vector<std::uint64_t> Wall;
            std::vector<std::size_t> Bytes;
            std::vector<std::size_t> Blocks;
            std::size_t FacadeCalls = 0;
            for (const auto& Sample : State.Samples)
            {
                if (Sample.Phase != "measured" || Sample.Arm != Arm || !Sample.Settled || !Sample.Valid)
                    continue;
                Cpu.push_back(Sample.CpuNs);
                Wall.push_back(Sample.WallNs);
                Bytes.push_back(Sample.Bytes);
                Blocks.push_back(Sample.BlockId);
                FacadeCalls += Sample.WriteAttempts + Sample.ReadAttempts;
            }
            if (Cpu.empty())
                return;
            std::sort(Cpu.begin(), Cpu.end());
            std::sort(Wall.begin(), Wall.end());
            std::sort(Bytes.begin(), Bytes.end());
            std::sort(Blocks.begin(), Blocks.end());
            Blocks.erase(std::unique(Blocks.begin(), Blocks.end()), Blocks.end());
            const auto MedianCpu = Cpu[Cpu.size() / 2U];
            const auto MedianWall = Wall[Wall.size() / 2U];
            const auto MedianBytes = Bytes[Bytes.size() / 2U];
            const auto CpuPerGiB = MedianBytes == 0 ? 0.0
                                                    : static_cast<double>(MedianCpu) *
                    static_cast<double>(Cost::PayloadBytes) / static_cast<double>(MedianBytes);
            File_ << "{\"schema\":\"" << Schema << "\",\"record\":\"armSummary\",\"arm\":\""
                  << Cost::EscapeJson(Arm) << "\",\"measuredSamples\":" << Cpu.size()
                  << ",\"validSamples\":" << Cpu.size() << ",\"blockCount\":" << Blocks.size()
                  << ",\"facadeCalls\":" << FacadeCalls << ",\"leafCalls\":\"not_observed\""
                  << ",\"medianCpuNs\":" << MedianCpu << ",\"medianWallNs\":" << MedianWall
                  << ",\"medianIsDescriptiveOnly\":true"
                  << ",\"cpuNsPerGiB\":" << std::fixed << std::setprecision(3) << CpuPerGiB
                  << ",\"directWitness\":" << (DirectWitness ? "true" : "false") << ",\"directEvidence\":\""
                  << Cost::EscapeJson(DirectEvidence) << "\""
                  << ",\"directScope\":\"separate-witness-session\""
                  << ",\"timedOut\":" << (State.TimedOut ? "true" : "false")
                  << ",\"correctnessPassed\":" << (State.CorrectnessPassed ? "true" : "false")
                  << ",\"completed\":" << (State.Completed ? "true" : "false") << ",\"order\":\""
                  << Identity.Order << "\",\"failure\":\"" << Cost::EscapeJson(ExceptionText(State.Failure))
                  << "\"}\n";
        }

        auto WriteFailure(const SuiteIdentity& Identity, const std::string& Failure) -> void
        {
            File_ << "{\"schema\":\"" << Schema << "\",\"record\":\"runFailure\",\"pid\":" << Identity.Pid
                  << ",\"sourceSha256\":\"" << Identity.SourceSha << "\",\"supportSha256\":\""
                  << Identity.SupportSha << "\",\"facadeSupportSha256\":\"" << Identity.FacadeSupportSha
                  << "\",\"exeSha256\":\"" << Identity.ExeSha << "\",\"order\":\"" << Identity.Order
                  << "\",\"failure\":\"" << Cost::EscapeJson(Failure) << "\"}\n";
        }

        /** @brief 每个 ABBA quartet 两对配差；正值表示 RelayApi 比 AsioFacade 多耗 CPU。 */
        auto WriteContrast(const SuiteIdentity& Identity, const FacadeState& State,
            const std::string& RelayArm, const std::string& AsioArm) -> void
        {
            std::vector<double> BlockCpuDeltas;
            std::vector<double> BlockWallDeltas;
            for (std::size_t Block = 0; Block < Identity.AbbaBlocks; ++Block)
            {
                std::array<const FacadeSample*, 4> Slots{};
                bool Complete = true;
                for (const auto& Sample : State.Samples)
                {
                    if (Sample.Phase != "measured" || !Sample.Settled || !Sample.Valid ||
                        Sample.BlockId != Block)
                        continue;
                    if (Sample.Position >= Slots.size() || Slots[Sample.Position])
                        Complete = false;
                    else
                        Slots[Sample.Position] = &Sample;
                }
                for (const auto* Slot : Slots)
                    Complete = Complete && Slot != nullptr;
                double RelayCpu = 0.0;
                double AsioCpu = 0.0;
                double RelayWall = 0.0;
                double AsioWall = 0.0;
                double CpuDelta = 0.0;
                double WallDelta = 0.0;
                if (Complete)
                {
                    double PairCpuDeltas[2]{};
                    double PairWallDeltas[2]{};
                    for (std::size_t Pair = 0; Pair < 2; ++Pair)
                    {
                        const auto* Left = Slots[Pair * 2U];
                        const auto* Right = Slots[Pair * 2U + 1U];
                        const auto* Relay = Left->Arm == RelayArm ? Left : Right;
                        const auto* Asio = Left->Arm == AsioArm ? Left : Right;
                        if (Relay->Arm != RelayArm || Asio->Arm != AsioArm)
                            Complete = false;
                        else
                        {
                            PairCpuDeltas[Pair] =
                                static_cast<double>(Relay->CpuNs) - static_cast<double>(Asio->CpuNs);
                            PairWallDeltas[Pair] =
                                static_cast<double>(Relay->WallNs) - static_cast<double>(Asio->WallNs);
                        }
                    }
                    if (Complete)
                    {
                        CpuDelta = (PairCpuDeltas[0] + PairCpuDeltas[1]) / 2.0;
                        WallDelta = (PairWallDeltas[0] + PairWallDeltas[1]) / 2.0;
                        for (const auto* Slot : Slots)
                        {
                            if (Slot->Arm == RelayArm)
                            {
                                RelayCpu += static_cast<double>(Slot->CpuNs);
                                RelayWall += static_cast<double>(Slot->WallNs);
                            }
                            else if (Slot->Arm == AsioArm)
                            {
                                AsioCpu += static_cast<double>(Slot->CpuNs);
                                AsioWall += static_cast<double>(Slot->WallNs);
                            }
                            else
                                Complete = false;
                        }
                        RelayCpu /= 2.0;
                        AsioCpu /= 2.0;
                        RelayWall /= 2.0;
                        AsioWall /= 2.0;
                        if (Complete)
                        {
                            BlockCpuDeltas.push_back(CpuDelta);
                            BlockWallDeltas.push_back(WallDelta);
                        }
                    }
                }
                File_ << "{\"schema\":\"" << Schema << "\",\"record\":\"blockContrast\",\"block\":" << Block
                      << ",\"complete\":" << (Complete ? "true" : "false") << ",\"relayCpuNs\":" << std::fixed
                      << std::setprecision(1) << RelayCpu << ",\"asioCpuNs\":" << AsioCpu
                      << ",\"cpuDeltaNs\":" << CpuDelta << ",\"relayWallNs\":" << RelayWall
                      << ",\"asioWallNs\":" << AsioWall << ",\"wallDeltaNs\":" << WallDelta << "}\n";
            }
            const auto Count = BlockCpuDeltas.size();
            const auto Total = Identity.AbbaBlocks;
            std::size_t Positive = 0;
            for (const auto Value : BlockCpuDeltas)
                if (Value > 0.0)
                    ++Positive;
            double MeanCpu = 0.0;
            double MeanWall = 0.0;
            for (std::size_t Index = 0; Index < Count; ++Index)
            {
                MeanCpu += BlockCpuDeltas[Index];
                MeanWall += BlockWallDeltas[Index];
            }
            if (Count != 0)
            {
                MeanCpu /= static_cast<double>(Count);
                MeanWall /= static_cast<double>(Count);
            }
            auto Sorted = BlockCpuDeltas;
            std::sort(Sorted.begin(), Sorted.end());
            double Median = 0.0;
            double Min = 0.0;
            double Max = 0.0;
            if (Count != 0)
            {
                Min = Sorted.front();
                Max = Sorted.back();
                Median = Count % 2U == 0U ? (Sorted[Count / 2U - 1U] + Sorted[Count / 2U]) / 2.0
                                          : Sorted[Count / 2U];
            }
            const bool CiAvailable = Count == 4U && Total == 4U;
            double CiLow = 0.0;
            double CiHigh = 0.0;
            if (CiAvailable)
            {
                double SumSquares = 0.0;
                for (const auto Value : BlockCpuDeltas)
                {
                    const auto Difference = Value - MeanCpu;
                    SumSquares += Difference * Difference;
                }
                const auto StandardDeviation = std::sqrt(SumSquares / 3.0);
                const auto HalfWidth = PairedTCritical * StandardDeviation / 2.0;
                CiLow = MeanCpu - HalfWidth;
                CiHigh = MeanCpu + HalfWidth;
            }
            const auto WriteNullable = [this](const bool HasValue, const double Value)
            {
                if (!HasValue)
                {
                    File_ << "null";
                    return;
                }
                File_ << std::fixed << std::setprecision(1) << Value;
            };
            File_ << "{\"schema\":\"" << Schema << "\",\"record\":\"contrast\",\"relayArm\":\""
                  << Cost::EscapeJson(RelayArm) << "\",\"asioArm\":\"" << Cost::EscapeJson(AsioArm)
                  << "\",\"estimator\":\"pairedBlockMean\",\"unit\":\"nsPerGiB\""
                  << ",\"direction\":\"relayMinusAsio\",\"positiveBlocks\":" << Positive
                  << ",\"totalBlocks\":" << Total << ",\"completeBlocks\":" << Count
                  << ",\"pairedBlockCount\":" << Count << ",\"pairedMeanCpuDeltaNs\":";
            WriteNullable(Count != 0, MeanCpu);
            File_ << ",\"medianCpuDeltaNs\":";
            WriteNullable(Count != 0, Median);
            File_ << ",\"minCpuDeltaNs\":";
            WriteNullable(Count != 0, Min);
            File_ << ",\"maxCpuDeltaNs\":";
            WriteNullable(Count != 0, Max);
            File_ << ",\"ci95LowCpuDeltaNs\":";
            WriteNullable(CiAvailable, CiLow);
            File_ << ",\"ci95HighCpuDeltaNs\":";
            WriteNullable(CiAvailable, CiHigh);
            File_ << ",\"df\":3,\"tCritical\":3.182,\"ciMethod\":";
            File_ << (CiAvailable ? "\"paired-block-t;df=3;t=3.182\""
                                  : "\"requires-4-complete-blocks;df=3;t=3.182\"");
            File_ << ",\"cpuTickNs\":" << WindowsCpuTickNs << ",\"pairedMeanWallDeltaNs\":";
            WriteNullable(Count != 0, MeanWall);
            File_ << "}\n";
        }

        auto Flush() -> void
        {
            File_.flush();
        }

    private:
        [[nodiscard]] static auto SuitePid() noexcept -> unsigned long
        {
#ifdef _WIN32
            return static_cast<unsigned long>(::_getpid());
#else
            return static_cast<unsigned long>(::getpid());
#endif
        }

        std::filesystem::path Path_;
        std::ofstream File_;
    };
} // namespace Prism::Test::TlsPathCostFacade
