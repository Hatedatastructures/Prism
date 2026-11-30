/** @file TlsPathCostRawAsioSupport.hpp @brief T75c raw Asio 与 TlsStream Asio facade 的同进程 ABBA 夹具。 */
#pragma once

#include <boost/asio/as_tuple.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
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
#include <memory>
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

namespace Prism::Test::TlsPathCostRawAsio
{
    namespace Net = boost::asio;
    namespace Cost = Prism::Test::TlsPathCost;
    using Net::experimental::awaitable_operators::operator&&;

    constexpr std::size_t AbbaBlocks = 4;
    constexpr std::size_t SamplesPerArm = 8;
    constexpr std::size_t FullCheckEveryChunks = 256;
    constexpr std::chrono::minutes ArmDeadline{8};
    constexpr std::string_view Schema = "tls-path-cost-raw-asio/1";
    constexpr std::string_view Design = "fresh-session-pair-per-block;four-abba-quartets";
    constexpr std::string_view PartialIoText = "async-write-some/async-read-some-partial-loops";
    constexpr std::string_view SourcePath = "Test/Prism/Transport/Tls/TlsPathCostRawAsioTest.cpp";
    constexpr std::string_view SupportPath = "Test/Prism/Transport/Tls/TlsPathCostRawAsioSupport.hpp";
    constexpr std::uint64_t WindowsCpuTickNs = 15'625'000ULL;
    constexpr double PairedTCritical = 3.182;

    enum class ArmKind : std::size_t
    {
        RawAsioSsl = 0,
        TlsStreamAsioFacade = 1
    };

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

    struct MeasurementEvidence final
    {
        const TransferObservation& Observation;
        const Cost::TlsMetadata& Metadata;
        const std::string& SocketOptions;
    };

    struct TransferRequest final
    {
        std::size_t Bytes{0};
        bool FullVerify{false};
        bool Timed{true};
    };

    struct TransferPlan final
    {
        TransferRequest Request;
        const char* Label{""};
    };

    template <typename WriteStream, typename ReadStream>
    struct TransferStreams final
    {
        TransferStreams(WriteStream& WriteValue, ReadStream& ReadValue) : Write(WriteValue), Read(ReadValue)
        {
        }

        WriteStream& Write;
        ReadStream& Read;
    };

    class ChunkVerifier final
    {
    public:
        ChunkVerifier(const std::vector<std::byte>& Template, const bool FullVerify, const char* Label)
            : Expected_(Template), FullVerify_(FullVerify), Label_(Label)
        {
        }

        auto Check(const std::vector<std::byte>& Received, const std::size_t Offset) -> void
        {
            Cost::SetChunkOffset(Expected_, Offset);
            if (FullVerify_ || (Offset / Cost::WriteBytes) % FullCheckEveryChunks == 0)
            {
                if (!Cost::MatchesChunk(Expected_, Received))
                    throw std::runtime_error(std::string{Label_} + " peer plaintext mismatch");
            }
            else if (!Cost::MatchesChunkHeader(Received, Offset))
            {
                throw std::runtime_error(std::string{Label_} + " peer offset mismatch");
            }
        }

    private:
        std::vector<std::byte> Expected_;
        bool FullVerify_{false};
        const char* Label_{nullptr};
    };

    template <typename StreamType>
    auto WriteSomeLoop(StreamType& Stream, const TransferPlan& Plan, TransferCounters& Counters)
        -> Net::awaitable<void>
    {
        auto Chunk = Cost::MakeChunkTemplate(0x75C1ULL);
        for (std::size_t Offset = 0; Offset < Plan.Request.Bytes; Offset += Cost::WriteBytes)
        {
            Cost::SetChunkOffset(Chunk, Offset);
            std::size_t Written = 0;
            while (Written != Chunk.size())
            {
                const auto Remaining = Chunk.size() - Written;
                ++Counters.WriteAttempts;
                const auto [Error, Count] = co_await Stream.async_write_some(
                    Net::buffer(Chunk.data() + Written, Remaining), Net::as_tuple(Net::use_awaitable));
                if (Error || Count == 0)
                    throw std::runtime_error(std::string{Plan.Label} + " async_write_some failed");
                if (Count > Remaining)
                    throw std::runtime_error(std::string{Plan.Label} + " write returned more than requested");
                if (Count < Remaining)
                    ++Counters.WritePartials;
                Written += Count;
            }
            ++Counters.LogicalChunks;
        }
    }

    template <typename StreamType>
    auto ReadSomeLoop(StreamType& Stream, const TransferPlan& Plan, TransferCounters& Counters)
        -> Net::awaitable<void>
    {
        std::vector<std::byte> Received(Cost::WriteBytes);
        ChunkVerifier Verifier{Cost::MakeChunkTemplate(0x75C1ULL), Plan.Request.FullVerify, Plan.Label};
        for (std::size_t Offset = 0; Offset < Plan.Request.Bytes; Offset += Cost::WriteBytes)
        {
            std::size_t ReadBytes = 0;
            while (ReadBytes != Received.size())
            {
                const auto Remaining = Received.size() - ReadBytes;
                ++Counters.ReadAttempts;
                const auto [Error, Count] = co_await Stream.async_read_some(
                    Net::buffer(Received.data() + ReadBytes, Remaining), Net::as_tuple(Net::use_awaitable));
                if (Error || Count == 0)
                    throw std::runtime_error(std::string{Plan.Label} + " async_read_some failed");
                if (Count > Remaining)
                    throw std::runtime_error(std::string{Plan.Label} + " read returned more than requested");
                if (Count < Remaining)
                    ++Counters.ReadPartials;
                ReadBytes += Count;
            }
            Verifier.Check(Received, Offset);
            Counters.Bytes += Cost::WriteBytes;
        }
    }

    template <typename WriteStream, typename ReadStream>
    auto TransferSome(TransferStreams<WriteStream, ReadStream> Streams, const TransferPlan& Plan,
        TransferCounters& Counters) -> Net::awaitable<TransferObservation>
    {
        if (!Plan.Request.Timed)
        {
            co_await (
                WriteSomeLoop(Streams.Write, Plan, Counters) && ReadSomeLoop(Streams.Read, Plan, Counters));
            co_return TransferObservation{};
        }
        const auto CpuStart = Cost::ProcessCpuNanoseconds();
        const auto WallStart = std::chrono::steady_clock::now();
        co_await (WriteSomeLoop(Streams.Write, Plan, Counters) && ReadSomeLoop(Streams.Read, Plan, Counters));
        const auto WallEnd = std::chrono::steady_clock::now();
        const auto CpuEnd = Cost::ProcessCpuNanoseconds();
        const auto CpuDelta = CpuStart != 0 && CpuEnd >= CpuStart ? CpuEnd - CpuStart : 0;
        co_return TransferObservation{
            static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::nanoseconds>(WallEnd - WallStart).count()),
            CpuDelta};
    }

    struct Sample final
    {
        ArmKind Arm{ArmKind::RawAsioSsl};
        std::string Phase;
        std::size_t BlockId{0};
        std::size_t Position{0};
        std::size_t PairIndex{0};
        std::size_t Repeat{0};
        std::size_t OrderIndex{0};
        std::size_t SessionId{0};
        std::size_t SessionReuse{0};
        bool FreshSession{true};
        std::uint64_t WallNs{0};
        std::uint64_t CpuNs{0};
        std::size_t Bytes{0};
        std::size_t LogicalChunks{0};
        std::size_t WriteAttempts{0};
        std::size_t WritePartials{0};
        std::size_t ReadAttempts{0};
        std::size_t ReadPartials{0};
        std::string TlsVersion;
        std::string Cipher;
        bool PeerVerified{false};
        std::string SocketOptions;
        std::string DirectWitness;
        bool Settled{false};
        bool Valid{false};
        std::string Failure;
    };

    struct SampleSpec final
    {
        ArmKind Arm{ArmKind::RawAsioSsl};
        std::string Phase;
        std::size_t BlockId{0};
        std::size_t Position{0};
        std::size_t PairIndex{0};
        std::size_t Repeat{0};
        std::size_t OrderIndex{0};
        std::size_t SessionId{0};
        std::size_t SessionReuse{0};
        TransferCounters Counters;
        TransferObservation Observation;
        Cost::TlsMetadata Metadata;
        std::string SocketOptions;
        bool Settled{false};
        bool Valid{false};
        std::string Failure;
    };

    struct BlockRecord final
    {
        std::size_t BlockId{0};
        bool FreshPair{false};
        std::size_t RawSessionId{0};
        std::size_t TlsSessionId{0};
        std::uint64_t HandshakeNs{0};
        std::uint64_t RawHandshakeNs{0};
        std::uint64_t TlsHandshakeNs{0};
        std::uint64_t RawWarmupNs{0};
        std::uint64_t TlsWarmupNs{0};
        std::uint64_t CloseNs{0};
        std::uint64_t RawCloseNs{0};
        std::uint64_t TlsCloseNs{0};
        std::size_t RawWarmupBytes{0};
        std::size_t TlsWarmupBytes{0};
        std::size_t MeasuredSamples{0};
        std::size_t ValidSamples{0};
        bool Completed{false};
        std::string Failure;
    };

    struct SuiteIdentity final
    {
        std::string SourceSha;
        std::string SupportSha;
        std::string ExeSha;
        unsigned long Pid{0};
        std::uint64_t AffinityMask{0};
        unsigned ProcessorCount{0};
        std::string Order;
        std::size_t Blocks{0};
        std::size_t SamplesPerArm{0};
    };

    struct SummaryRequest final
    {
        const SuiteIdentity& Identity;
        ArmKind Arm{ArmKind::RawAsioSsl};
        const std::vector<Sample>& Samples;
        const std::vector<BlockRecord>& Blocks;
    };

    struct SuiteResult final
    {
        std::vector<Sample> Samples;
        std::vector<BlockRecord> Blocks;
        std::string Failure;
        bool IdentityPreflightOk{false};
        bool IdentityPostflightOk{false};
        bool Completed{false};
        bool TimedOut{false};
        bool Finished{false};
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

    [[nodiscard]] inline auto ArmName(const ArmKind Arm) noexcept -> const char*
    {
        return Arm == ArmKind::RawAsioSsl ? "RawAsioSsl" : "TlsStreamAsioFacadeMixed";
    }

    [[nodiscard]] inline auto ArmIndex(const ArmKind Arm) noexcept -> std::size_t
    {
        return static_cast<std::size_t>(Arm);
    }

    [[nodiscard]] inline auto DirectWitnessText(const ArmKind Arm) noexcept -> const char*
    {
        return Arm == ArmKind::RawAsioSsl ? "not_applicable" : "not_observed";
    }

    [[nodiscard]] inline auto IsValid(const TransferCounters& Counters,
        const TransferObservation& Observation) -> bool
    {
        return Observation.WallNs != 0 && Observation.CpuNs != 0 && Counters.Bytes == Cost::PayloadBytes &&
            Counters.LogicalChunks == Cost::PayloadBytes / Cost::WriteBytes &&
            Counters.WriteAttempts >= Counters.LogicalChunks &&
            Counters.ReadAttempts >= Counters.LogicalChunks;
    }

    [[nodiscard]] inline auto IsMeasurementValid(const TransferCounters& Counters,
        const MeasurementEvidence& Evidence) -> bool
    {
        return IsValid(Counters, Evidence.Observation) && Evidence.Metadata.PeerVerified &&
            Evidence.Metadata.Version == std::string{Cost::ExpectedVersion} &&
            Evidence.Metadata.Cipher == std::string{Cost::ExpectedCipher} &&
            Evidence.SocketOptions.find("production-tls-leaf") != std::string::npos &&
            Evidence.SocketOptions.find("TCP_NODELAY=1/1") != std::string::npos &&
            Evidence.SocketOptions.find("buffers=OS-default") != std::string::npos;
    }

    [[nodiscard]] inline auto MakeSample(const SampleSpec& Spec) -> Sample
    {
        Sample Result;
        Result.Arm = Spec.Arm;
        Result.Phase = Spec.Phase;
        Result.BlockId = Spec.BlockId;
        Result.Position = Spec.Position;
        Result.PairIndex = Spec.PairIndex;
        Result.Repeat = Spec.Repeat;
        Result.OrderIndex = Spec.OrderIndex;
        Result.SessionId = Spec.SessionId;
        Result.SessionReuse = Spec.SessionReuse;
        Result.FreshSession = Spec.SessionReuse == 1U;
        Result.WallNs = Spec.Observation.WallNs;
        Result.CpuNs = Spec.Observation.CpuNs;
        Result.Bytes = Spec.Counters.Bytes;
        Result.LogicalChunks = Spec.Counters.LogicalChunks;
        Result.WriteAttempts = Spec.Counters.WriteAttempts;
        Result.WritePartials = Spec.Counters.WritePartials;
        Result.ReadAttempts = Spec.Counters.ReadAttempts;
        Result.ReadPartials = Spec.Counters.ReadPartials;
        Result.TlsVersion = Spec.Metadata.Version;
        Result.Cipher = Spec.Metadata.Cipher;
        Result.PeerVerified = Spec.Metadata.PeerVerified;
        Result.SocketOptions = Spec.SocketOptions;
        Result.DirectWitness = DirectWitnessText(Spec.Arm);
        Result.Settled = Spec.Settled;
        Result.Valid = Spec.Valid;
        Result.Failure = Spec.Failure;
        return Result;
    }

    [[nodiscard]] inline auto BuildOrder(const std::size_t Blocks) -> std::vector<ArmKind>
    {
        if (Blocks != AbbaBlocks)
            throw std::runtime_error("T75c requires exactly four ABBA blocks");
        std::vector<ArmKind> Result;
        Result.reserve(Blocks * 4U);
        for (std::size_t Block = 0; Block < Blocks; ++Block)
        {
            const auto First = Block % 2U == 0U ? ArmKind::RawAsioSsl : ArmKind::TlsStreamAsioFacade;
            const auto Second = Block % 2U == 0U ? ArmKind::TlsStreamAsioFacade : ArmKind::RawAsioSsl;
            Result.push_back(First);
            Result.push_back(Second);
            Result.push_back(Second);
            Result.push_back(First);
        }
        return Result;
    }

    [[nodiscard]] inline auto OrderText(const std::vector<ArmKind>& Order) -> std::string
    {
        std::string Result;
        for (const auto Arm : Order)
        {
            if (!Result.empty())
                Result.push_back(',');
            Result += ArmName(Arm);
        }
        return Result;
    }

    [[nodiscard]] inline auto OutputDirectory() -> std::filesystem::path
    {
        const auto* Value = std::getenv("PRISM_TLS_PATH_COST_RAW_ASIO_OUTPUT_DIR");
        if (!Value || !*Value)
            throw std::runtime_error("PRISM_TLS_PATH_COST_RAW_ASIO_OUTPUT_DIR must name a new directory");
        return std::filesystem::path{Value};
    }

    inline auto RequireFreshOutputDirectory(const std::filesystem::path& Directory) -> void
    {
        std::error_code Error;
        const auto Exists = std::filesystem::exists(Directory, Error);
        if (Error)
            throw std::runtime_error("could not inspect raw Asio output directory");
        if (Exists)
            throw std::runtime_error("raw Asio output directory must not already exist");
    }

    [[nodiscard]] inline auto ProcessId() noexcept -> unsigned long
    {
#ifdef _WIN32
        return static_cast<unsigned long>(::_getpid());
#else
        return static_cast<unsigned long>(::getpid());
#endif
    }

    struct AffinityObservation final
    {
        std::uint64_t Mask{0};
        unsigned ProcessorCount{0};
    };

    [[nodiscard]] inline auto ReadAffinity() noexcept -> AffinityObservation
    {
#ifdef _WIN32
        SYSTEM_INFO Info{};
        ::GetSystemInfo(&Info);
        DWORD_PTR ProcessMask = 0;
        DWORD_PTR SystemMask = 0;
        if (::GetProcessAffinityMask(::GetCurrentProcess(), &ProcessMask, &SystemMask) == 0)
            return {0, static_cast<unsigned>(Info.dwNumberOfProcessors)};
        return {static_cast<std::uint64_t>(ProcessMask), static_cast<unsigned>(Info.dwNumberOfProcessors)};
#else
        return {};
#endif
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

    inline auto EnsureFreshOutputDirectory(const std::filesystem::path& Directory) -> void
    {
        RequireFreshOutputDirectory(Directory);
        std::error_code Error;
        const auto Created = std::filesystem::create_directories(Directory, Error);
        if (Error || !Created)
            throw std::runtime_error("could not create raw Asio output directory");
    }

    inline auto ClearDiagnosticEnvironment() -> bool
    {
        constexpr std::array Names{"PRISM_TLS_LEAF_DIAGNOSTICS", "PRISM_RELAY_DIAGNOSTICS",
            "PRISM_RELAY_IO_COUNT_FILE", "PRISM_IO_COUNT_FILE", "PRISM_RELAY_DIAGNOSTICS_TIMING",
            "PRISM_DISABLE_TCP_READ_COALESCING"};
        for (const auto* Name : Names)
        {
#ifdef _WIN32
            if (::_putenv_s(Name, "") != 0)
                return false;
#else
            if (::unsetenv(Name) != 0)
                return false;
#endif
        }
        for (const auto* Name : Names)
            if (std::getenv(Name) != nullptr)
                return false;
        return true;
    }

    class JsonlOutput final
    {
    public:
        explicit JsonlOutput(const std::filesystem::path& Directory)
        {
            EnsureFreshOutputDirectory(Directory);
            Path_ = Directory / "tls-path-cost-raw-asio.jsonl";
            File_.open(Path_, std::ios::out | std::ios::trunc);
            if (!File_)
                throw std::runtime_error("could not create tls-path-cost-raw-asio.jsonl");
        }

        [[nodiscard]] auto Path() const noexcept -> const std::filesystem::path&
        {
            return Path_;
        }

        auto WriteSuite(const SuiteIdentity& Identity, const SuiteResult& Outcome) -> void
        {
            File_ << "{\"schema\":\"" << Schema << "\",\"record\":\"suite\",\"pid\":" << Identity.Pid
                  << ",\"sourceSha256\":\"" << Identity.SourceSha << "\",\"supportSha256\":\""
                  << Identity.SupportSha << "\",\"exeSha256\":\"" << Identity.ExeSha
                  << "\",\"affinityMask\":" << Identity.AffinityMask
                  << ",\"processorCount\":" << Identity.ProcessorCount << ",\"design\":\"" << Design
                  << "\",\"partialIo\":\"" << PartialIoText << "\",\"order\":\"" << Identity.Order
                  << "\",\"abbaBlocks\":" << Identity.Blocks
                  << ",\"samplesPerArm\":" << Identity.SamplesPerArm
                  << ",\"warmupBytes\":" << Cost::WarmupBytes << ",\"payloadBytes\":" << Cost::PayloadBytes
                  << ",\"writeBytes\":" << Cost::WriteBytes
                  << ",\"directWitness\":\"raw=not_applicable;facade=not_observed\""
                  << ",\"facadeMode\":\"mixed\",\"outputDirFresh\":true"
                  << ",\"identityPreflightOk\":" << (Outcome.IdentityPreflightOk ? "true" : "false")
                  << ",\"identityPostflightOk\":" << (Outcome.IdentityPostflightOk ? "true" : "false")
                  << ",\"completed\":" << (Outcome.Completed ? "true" : "false")
                  << ",\"finished\":" << (Outcome.Finished ? "true" : "false")
                  << ",\"timedOut\":" << (Outcome.TimedOut ? "true" : "false") << ",\"failure\":\""
                  << Cost::EscapeJson(Outcome.Failure) << "\"}\n";
        }

        auto WriteBlock(const BlockRecord& Value) -> void
        {
            File_ << "{\"schema\":\"" << Schema << "\",\"record\":\"block\",\"block\":" << Value.BlockId
                  << ",\"freshPair\":" << (Value.FreshPair ? "true" : "false")
                  << ",\"rawSessionId\":" << Value.RawSessionId << ",\"tlsSessionId\":" << Value.TlsSessionId
                  << ",\"handshakeNs\":" << Value.HandshakeNs
                  << ",\"rawHandshakeNs\":" << Value.RawHandshakeNs
                  << ",\"tlsHandshakeNs\":" << Value.TlsHandshakeNs
                  << ",\"rawWarmupNs\":" << Value.RawWarmupNs << ",\"tlsWarmupNs\":" << Value.TlsWarmupNs
                  << ",\"closeNs\":" << Value.CloseNs << ",\"rawCloseNs\":" << Value.RawCloseNs
                  << ",\"tlsCloseNs\":" << Value.TlsCloseNs << ",\"rawWarmupBytes\":" << Value.RawWarmupBytes
                  << ",\"tlsWarmupBytes\":" << Value.TlsWarmupBytes
                  << ",\"measuredSamples\":" << Value.MeasuredSamples
                  << ",\"validSamples\":" << Value.ValidSamples
                  << ",\"completed\":" << (Value.Completed ? "true" : "false") << ",\"failure\":\""
                  << Cost::EscapeJson(Value.Failure) << "\"}\n";
        }

        auto WriteSample(const Sample& Value) -> void
        {
            File_ << "{\"schema\":\"" << Schema << "\",\"record\":\"sample\",\"arm\":\"" << ArmName(Value.Arm)
                  << "\",\"phase\":\"" << Cost::EscapeJson(Value.Phase) << "\",\"blockId\":" << Value.BlockId
                  << ",\"position\":" << Value.Position << ",\"pairIndex\":" << Value.PairIndex
                  << ",\"repeat\":" << Value.Repeat << ",\"orderIndex\":" << Value.OrderIndex
                  << ",\"sessionId\":" << Value.SessionId << ",\"sessionReuse\":" << Value.SessionReuse
                  << ",\"freshSession\":" << (Value.FreshSession ? "true" : "false")
                  << ",\"bytes\":" << Value.Bytes << ",\"logicalChunks\":" << Value.LogicalChunks
                  << ",\"writeAttempts\":" << Value.WriteAttempts
                  << ",\"writePartials\":" << Value.WritePartials
                  << ",\"readAttempts\":" << Value.ReadAttempts << ",\"readPartials\":" << Value.ReadPartials
                  << ",\"wallNs\":" << Value.WallNs << ",\"cpuNs\":" << Value.CpuNs
                  << ",\"cpuTickNs\":" << WindowsCpuTickNs << ",\"tlsVersion\":\""
                  << Cost::EscapeJson(Value.TlsVersion) << "\",\"cipher\":\""
                  << Cost::EscapeJson(Value.Cipher)
                  << "\",\"peerVerified\":" << (Value.PeerVerified ? "true" : "false")
                  << ",\"socketOptions\":\"" << Cost::EscapeJson(Value.SocketOptions)
                  << "\",\"directWitness\":\"" << Value.DirectWitness
                  << "\",\"settled\":" << (Value.Settled ? "true" : "false")
                  << ",\"valid\":" << (Value.Valid ? "true" : "false") << ",\"failure\":\""
                  << Cost::EscapeJson(Value.Failure) << "\"}\n";
        }

        auto WriteSummary(const SummaryRequest& Request) -> void
        {
            std::vector<std::uint64_t> Wall;
            std::vector<std::uint64_t> Cpu;
            std::vector<std::size_t> Bytes;
            std::size_t Valid = 0;
            for (const auto& Item : Request.Samples)
            {
                if (Item.Arm != Request.Arm || Item.Phase != "measured")
                    continue;
                Wall.push_back(Item.WallNs);
                Cpu.push_back(Item.CpuNs);
                Bytes.push_back(Item.Bytes);
                if (Item.Valid)
                    ++Valid;
            }
            std::sort(Wall.begin(), Wall.end());
            std::sort(Cpu.begin(), Cpu.end());
            std::sort(Bytes.begin(), Bytes.end());
            const auto MedianWall = Wall.empty() ? 0ULL : Wall[Wall.size() / 2U];
            const auto MedianCpu = Cpu.empty() ? 0ULL : Cpu[Cpu.size() / 2U];
            const auto MedianBytes = Bytes.empty() ? 0ULL : Bytes[Bytes.size() / 2U];
            const auto CpuPerGiB = MedianBytes == 0 ? 0.0
                                                    : static_cast<double>(MedianCpu) *
                    static_cast<double>(Cost::PayloadBytes) / static_cast<double>(MedianBytes);
            std::size_t FreshPairs = 0;
            for (const auto& Block : Request.Blocks)
                if (Block.FreshPair && Block.Completed)
                    ++FreshPairs;
            const Sample* Metadata = nullptr;
            for (const auto& Item : Request.Samples)
            {
                if (Item.Arm == Request.Arm)
                {
                    Metadata = &Item;
                    break;
                }
            }
            if (!Metadata)
                throw std::runtime_error(
                    std::string{"T75c summary metadata missing for "} + ArmName(Request.Arm));
            File_ << "{\"schema\":\"" << Schema << "\",\"record\":\"armSummary\",\"arm\":\""
                  << ArmName(Request.Arm) << "\",\"measuredSamples\":" << Wall.size()
                  << ",\"validSamples\":" << Valid << ",\"freshSessionPairs\":" << FreshPairs
                  << ",\"medianBytes\":" << MedianBytes << ",\"medianWallNs\":" << MedianWall
                  << ",\"medianCpuNs\":" << MedianCpu << ",\"cpuNsPerGiB\":" << std::fixed
                  << std::setprecision(3) << CpuPerGiB << ",\"partialIo\":\"" << PartialIoText
                  << "\",\"tlsVersion\":\""
                  << (Metadata ? Cost::EscapeJson(Metadata->TlsVersion) : std::string{}) << "\",\"cipher\":\""
                  << (Metadata ? Cost::EscapeJson(Metadata->Cipher) : std::string{})
                  << "\",\"peerVerified\":" << (Metadata && Metadata->PeerVerified ? "true" : "false")
                  << ",\"socketOptions\":\""
                  << (Metadata ? Cost::EscapeJson(Metadata->SocketOptions) : std::string{})
                  << "\",\"directWitness\":\"" << DirectWitnessText(Request.Arm) << "\",\"order\":\""
                  << Request.Identity.Order << "\"}\n";
        }

        auto WriteFailure(const SuiteIdentity& Identity, const SuiteResult& Outcome,
            const std::string& Failure) -> void
        {
            File_ << "{\"schema\":\"" << Schema << "\",\"record\":\"runFailure\",\"pid\":" << Identity.Pid
                  << ",\"sourceSha256\":\"" << Identity.SourceSha << "\",\"supportSha256\":\""
                  << Identity.SupportSha << "\",\"exeSha256\":\"" << Identity.ExeSha
                  << "\",\"affinityMask\":" << Identity.AffinityMask
                  << ",\"processorCount\":" << Identity.ProcessorCount
                  << ",\"facadeMode\":\"mixed\",\"outputDirFresh\":true,\"order\":\"" << Identity.Order
                  << "\",\"identityPreflightOk\":" << (Outcome.IdentityPreflightOk ? "true" : "false")
                  << ",\"identityPostflightOk\":" << (Outcome.IdentityPostflightOk ? "true" : "false")
                  << ",\"completed\":" << (Outcome.Completed ? "true" : "false")
                  << ",\"finished\":" << (Outcome.Finished ? "true" : "false")
                  << ",\"timedOut\":" << (Outcome.TimedOut ? "true" : "false") << ",\"failure\":\""
                  << Cost::EscapeJson(Failure) << "\"}\n";
        }

        auto Flush() -> void
        {
            File_.flush();
            if (!File_)
                throw std::runtime_error("could not flush tls-path-cost-raw-asio.jsonl");
        }

    private:
        std::filesystem::path Path_;
        std::ofstream File_;
    };
} // namespace Prism::Test::TlsPathCostRawAsio
