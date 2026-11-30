/** @file BioCopyProbe.cpp @brief TLS 密文 BIO 复制的临时同步采样。 */
/**
 * @file TlsBioAttribution.hpp
 * @brief T323 限定采样的 XHTTP、Relay、H2 与 TLS 分阶段归因。
 * @details 仅在设置 PRISM_BIO_COPY_TRACE_FILE 时启用。热路径按固定 stride 采样，
 *          终态与关闭事件单独记录；诊断对象不改变协议、流控或关闭状态。
 */



#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <mutex>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace Prism::Foundation::Utility::Diagnose::Detail::TlsBioAttribution
{
    enum class Stage : std::uint8_t
    {
        RelayOpen,
        RelayMode,
        RelayFastAcquire,
        RelayRead,
        RelayWrite,
        RelayShutdown,
        RelayTerminal,
        XhttpSubmit,
        XhttpH2Wait,
        XhttpCollect,
        XhttpWireWait,
        XhttpTlsWrite,
        XhttpRead,
        XhttpParse,
        XhttpQueueCopy,
        XhttpQueueWait,
        XhttpQueueDispatch,
        XhttpClose,
        WireCopy,
        WireWait,
        WireSink,
        TlsReadStart,
        TlsUpperWritePrepare,
        TlsEngineIoInitiation,
        TlsBoringSslWrite,
        TlsDirectPreSubmit,
        TlsDirectAsioSubmit,
        TlsDirectPostSubmit,
        TlsSocketAdapterPrelude,
        TlsSocketOperationConstruct,
        TlsSocketStartPrepare,
        TlsWsaSend,
        TlsWriteStart,
        TlsWriteRelay,
        TlsDirectWriteStart,
        TlsDirectWriteCompletion,
        TlsDirectCompletionWrapper,
        TlsDirectDownstream,
        TlsFallbackWriteStart,
        TlsFallbackWriteCompletion,
        StreamWriteLoopProbe,
        StreamWriteLoopResume,
        WireLoopProbe,
        WireLoopResume,
        XhttpWritePartialResume,
        Http2QueueFrame,
        Http2Collect,
        BioReadCopy,
        BioWriteCopy,
        BioReadTimer,
        BioWriteTimer,
        StageCount,
    };

    [[nodiscard]] inline auto Name(const Stage Value) noexcept -> const char*
    {
        switch (Value)
        {
        case Stage::BioReadCopy:
            return "BioReadCopy";
        case Stage::BioWriteCopy:
            return "BioWriteCopy";
        case Stage::BioReadTimer:
            return "BioReadTimer";
        case Stage::BioWriteTimer:
            return "BioWriteTimer";
        case Stage::RelayOpen:
            return "RelayOpen";
        case Stage::RelayMode:
            return "RelayMode";
        case Stage::RelayFastAcquire:
            return "RelayFastAcquire";
        case Stage::RelayRead:
            return "RelayRead";
        case Stage::RelayWrite:
            return "RelayWrite";
        case Stage::RelayShutdown:
            return "RelayShutdown";
        case Stage::RelayTerminal:
            return "RelayTerminal";
        case Stage::XhttpSubmit:
            return "XhttpSubmit";
        case Stage::XhttpH2Wait:
            return "XhttpH2Wait";
        case Stage::XhttpCollect:
            return "XhttpCollect";
        case Stage::XhttpWireWait:
            return "XhttpWireWait";
        case Stage::XhttpTlsWrite:
            return "XhttpTlsWrite";
        case Stage::XhttpRead:
            return "XhttpRead";
        case Stage::XhttpParse:
            return "XhttpParse";
        case Stage::XhttpQueueCopy:
            return "XhttpQueueCopy";
        case Stage::XhttpQueueWait:
            return "XhttpQueueWait";
        case Stage::XhttpQueueDispatch:
            return "XhttpQueueDispatch";
        case Stage::XhttpClose:
            return "XhttpClose";
        case Stage::WireCopy:
            return "WireCopy";
        case Stage::WireWait:
            return "WireWait";
        case Stage::WireSink:
            return "WireSink";
        case Stage::TlsReadStart:
            return "TlsReadStart";
        case Stage::TlsUpperWritePrepare:
            return "TlsUpperWritePrepare";
        case Stage::TlsEngineIoInitiation:
            return "TlsEngineIoInitiation";
        case Stage::TlsBoringSslWrite:
            return "TlsBoringSslWrite";
        case Stage::TlsDirectPreSubmit:
            return "TlsDirectPreSubmit";
        case Stage::TlsDirectAsioSubmit:
            return "TlsDirectAsioSubmit";
        case Stage::TlsDirectPostSubmit:
            return "TlsDirectPostSubmit";
        case Stage::TlsSocketAdapterPrelude:
            return "TlsSocketAdapterPrelude";
        case Stage::TlsSocketOperationConstruct:
            return "TlsSocketOperationConstruct";
        case Stage::TlsSocketStartPrepare:
            return "TlsSocketStartPrepare";
        case Stage::TlsWsaSend:
            return "TlsWsaSend";
        case Stage::TlsWriteStart:
            return "TlsWriteStart";
        case Stage::TlsWriteRelay:
            return "TlsWriteRelay";
        case Stage::TlsDirectWriteStart:
            return "TlsDirectWriteStart";
        case Stage::TlsDirectWriteCompletion:
            return "TlsDirectWriteCompletion";
        case Stage::TlsDirectCompletionWrapper:
            return "TlsDirectCompletionWrapper";
        case Stage::TlsDirectDownstream:
            return "TlsDirectDownstream";
        case Stage::TlsFallbackWriteStart:
            return "TlsFallbackWriteStart";
        case Stage::TlsFallbackWriteCompletion:
            return "TlsFallbackWriteCompletion";
        case Stage::StreamWriteLoopProbe:
            return "StreamWriteLoopProbe";
        case Stage::StreamWriteLoopResume:
            return "StreamWriteLoopResume";
        case Stage::WireLoopProbe:
            return "WireLoopProbe";
        case Stage::WireLoopResume:
            return "WireLoopResume";
        case Stage::XhttpWritePartialResume:
            return "XhttpWritePartialResume";
        case Stage::Http2QueueFrame:
            return "Http2QueueFrame";
        case Stage::Http2Collect:
            return "Http2Collect";
        case Stage::StageCount:
            return "StageCount";
        }
        return "Unknown";
    }

    [[nodiscard]] inline auto Qpc() noexcept -> std::uint64_t;

    class Sink final
    {
    public:
        [[nodiscard]] static auto Instance() noexcept -> Sink&
        {
            static Sink Value;
            return Value;
        }

        [[nodiscard]] auto Enabled() noexcept -> bool
        {
            Initialize();
            return Enabled_.load(std::memory_order_acquire);
        }

        void Event(const Stage Value, const std::uint64_t ValueA, const std::uint64_t ValueB,
            const std::uint64_t ValueC) noexcept
        {
            Initialize();
            std::lock_guard Lock{Mutex_};
            if (File_ == nullptr)
                return;
#if defined(_WIN32)
            (void)std::fprintf(File_,
                "{\"schema\":\"PrismTlsBioAttribution/1\",\"kind\":\"event\",\"stage\":\"%s\","
                "\"pid\":%lu,\"tid\":%lu,\"qpc\":%lld,\"value_a\":%llu,\"value_b\":%llu,"
                "\"value_c\":%llu}\n",
                Name(Value), static_cast<unsigned long>(GetCurrentProcessId()),
                static_cast<unsigned long>(GetCurrentThreadId()), static_cast<long long>(Qpc()),
                static_cast<unsigned long long>(ValueA), static_cast<unsigned long long>(ValueB),
                static_cast<unsigned long long>(ValueC));
            (void)std::fflush(File_);
#else
            static_cast<void>(Value);
            static_cast<void>(ValueA);
            static_cast<void>(ValueB);
            static_cast<void>(ValueC);
#endif
        }

        void Sample(const char* Kind, const Stage Value, const std::uint64_t CallIndex,
            const std::uint64_t Stride, const std::uint64_t QpcStart, const std::uint64_t QpcDelta,
            const std::uint64_t Cycles, const double CyclesPerSecond, const std::uint64_t ValueA,
            const std::uint64_t ValueB, const std::uint64_t ValueC) noexcept
        {
            std::lock_guard Lock{Mutex_};
            if (File_ == nullptr)
                return;
#if defined(_WIN32)
            (void)std::fprintf(File_,
                "{\"schema\":\"PrismTlsBioAttribution/1\",\"kind\":\"%s\",\"stage\":\"%s\","
                "\"pid\":%lu,\"tid\":%lu,\"call_index\":%llu,\"stride\":%llu,"
                "\"qpc\":%llu,\"qpc_delta\":%llu,\"cycles\":%llu,\"cycles_per_second\":%.3f,"
                "\"value_a\":%llu,\"value_b\":%llu,\"value_c\":%llu}\n",
                Kind, Name(Value), static_cast<unsigned long>(GetCurrentProcessId()),
                static_cast<unsigned long>(GetCurrentThreadId()),
                static_cast<unsigned long long>(CallIndex), static_cast<unsigned long long>(Stride),
                static_cast<unsigned long long>(QpcStart), static_cast<unsigned long long>(QpcDelta),
                static_cast<unsigned long long>(Cycles),
                CyclesPerSecond, static_cast<unsigned long long>(ValueA),
                static_cast<unsigned long long>(ValueB), static_cast<unsigned long long>(ValueC));
            ++SampleWrites_;
            if ((SampleWrites_ & 0x1FU) == 0U)
                (void)std::fflush(File_);
#else
            static_cast<void>(Kind);
            static_cast<void>(Value);
            static_cast<void>(CallIndex);
            static_cast<void>(Stride);
            static_cast<void>(QpcStart);
            static_cast<void>(QpcDelta);
            static_cast<void>(Cycles);
            static_cast<void>(CyclesPerSecond);
            static_cast<void>(ValueA);
            static_cast<void>(ValueB);
            static_cast<void>(ValueC);
#endif
        }

        void Flush() noexcept
        {
            std::lock_guard Lock{Mutex_};
            if (File_ != nullptr)
                (void)std::fflush(File_);
        }

        void Calibration(const double CyclesPerSecond, const std::uint64_t ElapsedQpc,
            const std::uint64_t StartCycles, const std::uint64_t EndCycles) noexcept
        {
            std::lock_guard Lock{Mutex_};
            if (File_ == nullptr)
                return;
#if defined(_WIN32)
            (void)std::fprintf(File_,
                "{\"schema\":\"PrismTlsBioAttribution/1\",\"kind\":\"calibration\",\"pid\":%lu,"
                "\"tid\":%lu,\"qpc_frequency\":%lld,\"elapsed_qpc\":%llu,"
                "\"start_cycles\":%llu,\"end_cycles\":%llu,\"cycles_per_second\":%.3f}\n",
                static_cast<unsigned long>(GetCurrentProcessId()),
                static_cast<unsigned long>(GetCurrentThreadId()),
                static_cast<long long>(QpcFrequency()), static_cast<unsigned long long>(ElapsedQpc),
                static_cast<unsigned long long>(StartCycles), static_cast<unsigned long long>(EndCycles),
                CyclesPerSecond);
            (void)std::fflush(File_);
#else
            static_cast<void>(CyclesPerSecond);
            static_cast<void>(ElapsedQpc);
            static_cast<void>(StartCycles);
            static_cast<void>(EndCycles);
#endif
        }

    private:
        Sink() = default;

        ~Sink()
        {
            std::lock_guard Lock{Mutex_};
            if (File_ != nullptr)
            {
                (void)std::fclose(File_);
                File_ = nullptr;
            }
        }

        void Initialize() noexcept
        {
            std::call_once(InitOnce_,
                [this]()
                {
#if defined(_WIN32)
                    const auto* Path = std::getenv("PRISM_BIO_COPY_TRACE_FILE");
                    if (Path == nullptr || *Path == '\0')
                        return;
                    std::lock_guard Lock{Mutex_};
                    (void)::fopen_s(&File_, Path, "ab");
                    if (File_ == nullptr)
                        return;
                    (void)std::setvbuf(File_, nullptr, _IOFBF, 1U << 20U);
                    (void)std::fprintf(File_,
                        "{\"schema\":\"PrismTlsBioAttribution/1\",\"kind\":\"meta\",\"pid\":%lu,"
                        "\"qpc_frequency\":%lld}\n",
                        static_cast<unsigned long>(GetCurrentProcessId()),
                        static_cast<long long>(QpcFrequency()));
                    (void)std::fflush(File_);
                    Enabled_.store(true, std::memory_order_release);
#endif
                });
        }

        [[nodiscard]] static auto QpcFrequency() noexcept -> std::int64_t
        {
#if defined(_WIN32)
            LARGE_INTEGER Frequency{};
            return ::QueryPerformanceFrequency(&Frequency) != 0 ? Frequency.QuadPart : 0;
#else
            return 0;
#endif
        }

        mutable std::mutex Mutex_;
        std::once_flag InitOnce_;
        std::FILE* File_{nullptr};
        std::atomic<bool> Enabled_{false};
        std::uint64_t SampleWrites_{0};
    };

    [[nodiscard]] inline auto Qpc() noexcept -> std::uint64_t
    {
#if defined(_WIN32)
        LARGE_INTEGER Value{};
        return ::QueryPerformanceCounter(&Value) != 0 ? static_cast<std::uint64_t>(Value.QuadPart) : 0U;
#else
        return 0U;
#endif
    }

    [[nodiscard]] inline auto ReadCycles(std::uint64_t& Value) noexcept -> bool
    {
#if defined(_WIN32)
        return ::QueryThreadCycleTime(::GetCurrentThread(), &Value) != 0;
#else
        static_cast<void>(Value);
        return false;
#endif
    }

    [[nodiscard]] inline auto QpcFrequencyLocal() noexcept -> std::uint64_t;

    [[nodiscard]] inline auto CyclesPerSecond() noexcept -> double
    {
#if defined(_WIN32)
        static thread_local double Cached = 0.0;
        if (Cached > 0.0)
            return Cached;
        const auto StartQpc = Qpc();
        std::uint64_t StartCycles = 0;
        if (!ReadCycles(StartCycles))
            return 0.0;
        const auto TargetTicks = static_cast<std::uint64_t>(QpcFrequencyLocal() / 50);
        std::uint64_t Accumulator = 0;
        std::uint64_t EndQpc = StartQpc;
        do
        {
            ++Accumulator;
            std::atomic_signal_fence(std::memory_order_seq_cst);
            EndQpc = Qpc();
        }
        while (EndQpc - StartQpc < TargetTicks);
        std::uint64_t EndCycles = 0;
        if (!ReadCycles(EndCycles) || EndCycles <= StartCycles || EndQpc <= StartQpc)
            return 0.0;
        const auto Frequency = QpcFrequencyLocal();
        const auto Seconds = static_cast<double>(EndQpc - StartQpc) / static_cast<double>(Frequency);
        Cached = static_cast<double>(EndCycles - StartCycles) / Seconds;
        Sink::Instance().Calibration(Cached, EndQpc - StartQpc, StartCycles, EndCycles);
        static_cast<void>(Accumulator);
        return Cached;
#else
        return 0.0;
#endif
    }

    [[nodiscard]] inline auto QpcFrequencyLocal() noexcept -> std::uint64_t
    {
#if defined(_WIN32)
        LARGE_INTEGER Frequency{};
        return ::QueryPerformanceFrequency(&Frequency) != 0 ? static_cast<std::uint64_t>(Frequency.QuadPart)
                                                            : 1U;
#else
        return 1U;
#endif
    }

    inline thread_local std::array<std::uint64_t, static_cast<std::size_t>(Stage::StageCount)> CallCounters{};
    inline thread_local std::array<std::uint64_t, static_cast<std::size_t>(Stage::StageCount)>
        WallCounters{};
    inline thread_local bool DirectTlsSocketSubmitActive{false};

    [[nodiscard]] inline auto IsDirectTlsSocketSubmitActive() noexcept -> bool
    {
        return DirectTlsSocketSubmitActive;
    }

    class DirectTlsSocketSubmitContext final
    {
    public:
        DirectTlsSocketSubmitContext() noexcept : Previous_{DirectTlsSocketSubmitActive}
        {
            DirectTlsSocketSubmitActive = true;
        }

        ~DirectTlsSocketSubmitContext() { DirectTlsSocketSubmitActive = Previous_; }

        DirectTlsSocketSubmitContext(const DirectTlsSocketSubmitContext&) = delete;
        auto operator=(const DirectTlsSocketSubmitContext&)
            -> DirectTlsSocketSubmitContext& = delete;

    private:
        bool Previous_;
    };

    class Scope final
    {
    public:
        Scope(const Stage Value, const std::uint64_t Stride = 64, const std::uint64_t ValueA = 0,
            const std::uint64_t ValueB = 0, const std::uint64_t ValueC = 0,
            const bool Eligible = true) noexcept
            : Stage_{Value}, Stride_{Stride == 0U ? 1U : Stride}, ValueA_{ValueA}, ValueB_{ValueB},
              ValueC_{ValueC}
        {
            if (!Eligible || !Sink::Instance().Enabled())
                return;
            auto& Counter = CallCounters[static_cast<std::size_t>(Stage_)];
            CallIndex_ = ++Counter;
            if (CallIndex_ % Stride_ != 0U)
                return;
            CyclesPerSecond_ = CyclesPerSecond();
            if (CyclesPerSecond_ <= 0.0)
                return;
            StartQpc_ = Qpc();
            Active_ = ReadCycles(StartCycles_);
        }

        ~Scope()
        {
            Finish();
        }

        Scope(const Scope&) = delete;
        auto operator=(const Scope&) -> Scope& = delete;
        Scope(Scope&&) = delete;
        auto operator=(Scope&&) -> Scope& = delete;

        void SetValueA(const std::uint64_t Value) noexcept
        {
            ValueA_ = Value;
        }

        void SetValueB(const std::uint64_t Value) noexcept
        {
            ValueB_ = Value;
        }

        void SetValueC(const std::uint64_t Value) noexcept
        {
            ValueC_ = Value;
        }

        void Finish() noexcept
        {
            if (!Active_)
                return;
            std::uint64_t EndCycles = 0;
            const auto EndQpc = Qpc();
            if (ReadCycles(EndCycles) && EndCycles >= StartCycles_ && EndQpc >= StartQpc_)
            {
                Sink::Instance().Sample("sync", Stage_, CallIndex_, Stride_, StartQpc_,
                    EndQpc - StartQpc_, EndCycles - StartCycles_, CyclesPerSecond_, ValueA_, ValueB_,
                    ValueC_);
            }
            Active_ = false;
        }

    private:
        Stage Stage_{Stage::StageCount};
        std::uint64_t Stride_{1};
        std::uint64_t ValueA_{0};
        std::uint64_t ValueB_{0};
        std::uint64_t ValueC_{0};
        std::uint64_t CallIndex_{0};
        std::uint64_t StartQpc_{0};
        std::uint64_t StartCycles_{0};
        double CyclesPerSecond_{0.0};
        bool Active_{false};
    };

    class WallScope final
    {
    public:
        WallScope(const Stage Value, const std::uint64_t Stride = 64, const std::uint64_t ValueA = 0,
            const std::uint64_t ValueB = 0, const std::uint64_t ValueC = 0) noexcept
            : Stage_{Value}, Stride_{Stride == 0U ? 1U : Stride}, ValueA_{ValueA}, ValueB_{ValueB},
              ValueC_{ValueC}
        {
            if (!Sink::Instance().Enabled())
                return;
            auto& Counter = WallCounters[static_cast<std::size_t>(Stage_)];
            CallIndex_ = ++Counter;
            if (CallIndex_ % Stride_ == 0U)
            {
                StartQpc_ = Qpc();
                Active_ = true;
            }
        }

        ~WallScope()
        {
            Finish();
        }

        WallScope(const WallScope&) = delete;
        auto operator=(const WallScope&) -> WallScope& = delete;
        WallScope(WallScope&&) = delete;
        auto operator=(WallScope&&) -> WallScope& = delete;

        void SetValueA(const std::uint64_t Value) noexcept
        {
            ValueA_ = Value;
        }

        void SetValueB(const std::uint64_t Value) noexcept
        {
            ValueB_ = Value;
        }

        void SetValueC(const std::uint64_t Value) noexcept
        {
            ValueC_ = Value;
        }

        void Finish() noexcept
        {
            if (!Active_)
                return;
            const auto EndQpc = Qpc();
            Sink::Instance().Sample("wall", Stage_, CallIndex_, Stride_, StartQpc_,
                EndQpc - StartQpc_, 0U, 0.0, ValueA_, ValueB_, ValueC_);
            Active_ = false;
        }

    private:
        Stage Stage_{Stage::StageCount};
        std::uint64_t Stride_{1};
        std::uint64_t ValueA_{0};
        std::uint64_t ValueB_{0};
        std::uint64_t ValueC_{0};
        std::uint64_t CallIndex_{0};
        std::uint64_t StartQpc_{0};
        bool Active_{false};
    };

    inline auto Event(const Stage Value, const std::uint64_t ValueA = 0, const std::uint64_t ValueB = 0,
        const std::uint64_t ValueC = 0) noexcept -> void
    {
        Sink::Instance().Event(Value, ValueA, ValueB, ValueC);
    }

    inline auto Flush() noexcept -> void
    {
        Sink::Instance().Flush();
    }
} // namespace Prism::Foundation::Utility::Diagnose::Detail::TlsBioAttribution


#include <openssl/bio.h>

#include <cstdint>
#include <cstdlib>

namespace
{
    namespace Trace = Prism::Foundation::Utility::Diagnose::Detail::TlsBioAttribution;

    /** @brief 只记录稳态数据面的大块 BIO pair 调用。 */
    [[nodiscard]] auto IsMeasuredPair(const BIO* Bio, const int Length) noexcept -> bool
    {
        static const auto Enabled = std::getenv("PRISM_BIO_COPY_TRACE_FILE") != nullptr;
        return Enabled && Bio && Length >= 4096 && BIO_method_type(Bio) == BIO_TYPE_BIO;
    }
} // namespace

extern "C" auto __real_BIO_read(BIO* Bio, void* Output, int Length) -> int;
extern "C" auto __real_BIO_write(BIO* Bio, const void* Input, int Length) -> int;

extern "C" auto __wrap_BIO_read(BIO* Bio, void* Output, int Length) -> int
{
    if (!IsMeasuredPair(Bio, Length))
    {
        return __real_BIO_read(Bio, Output, Length);
    }
    {
        Trace::Scope Floor(Trace::Stage::BioReadTimer, 256);
    }
    Trace::Scope Sample(Trace::Stage::BioReadCopy, 256, 0, static_cast<std::uint64_t>(Length));
    const auto Result = __real_BIO_read(Bio, Output, Length);
    Sample.SetValueA(Result > 0 ? static_cast<std::uint64_t>(Result) : 0U);
    return Result;
}

extern "C" auto __wrap_BIO_write(BIO* Bio, const void* Input, int Length) -> int
{
    if (!IsMeasuredPair(Bio, Length))
    {
        return __real_BIO_write(Bio, Input, Length);
    }
    {
        Trace::Scope Floor(Trace::Stage::BioWriteTimer, 256);
    }
    Trace::Scope Sample(Trace::Stage::BioWriteCopy, 256, 0, static_cast<std::uint64_t>(Length));
    const auto Result = __real_BIO_write(Bio, Input, Length);
    Sample.SetValueA(Result > 0 ? static_cast<std::uint64_t>(Result) : 0U);
    return Result;
}
