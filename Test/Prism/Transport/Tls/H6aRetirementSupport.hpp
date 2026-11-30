/** @file H6aRetirementSupport.hpp @brief H6a 测试运行的完整长期 owner 与退休回执。 */
#pragma once

#include <Prism/Foundation/Executor/ContextOwner.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>

#include <atomic>
#include <exception>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace Prism::Test::H6aProductionAdapter
{
    namespace Net = boost::asio;

    enum class ArmKind : std::size_t
    {
        AsioFacade = 0,
        RelayPreview = 1,
        AttachedPreview = 2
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

    struct TransferPlan final
    {
        std::size_t Bytes{0};
        bool Timed{false};
        bool FullVerify{false};
    };

    struct SampleSeed final
    {
        ArmKind Arm{ArmKind::AsioFacade};
        std::size_t BlockId{0};
        std::size_t Position{0};
        std::size_t Repeat{0};
        std::size_t SessionId{0};
    };

    struct Sample final
    {
        std::string Arm;
        ArmKind Kind{ArmKind::AsioFacade};
        std::string Phase{"measured"};
        std::size_t BlockId{0};
        std::size_t Position{0};
        std::size_t Repeat{0};
        std::size_t SessionId{0};
        bool FreshSession{true};
        std::size_t RequestBytes{0};
        std::size_t Bytes{0};
        std::size_t LogicalChunks{0};
        std::size_t WriteAttempts{0};
        std::size_t WritePartials{0};
        std::size_t ReadAttempts{0};
        std::size_t ReadPartials{0};
        std::uint64_t WallNs{0};
        std::uint64_t CpuNs{0};
        std::uint64_t HandshakeNs{0};
        std::uint64_t WarmupNs{0};
        std::uint64_t CloseNs{0};
        std::string TlsVersion;
        std::string Cipher;
        std::string SocketOptions;
        std::string ShutdownMode{"tcp-close-only"};
        bool PeerVerified{false};
        bool TlsSessionReused{false};
        bool PreviewPresent{false};
        bool HasTls{false};
        bool AttachedCommitted{false};
        bool ShapeMixed{false};
        bool ClientInProcess{true};
        bool Settled{false};
        bool Completed{false};
        bool Valid{false};
        std::string DirectWitness{"not_observed"};
        std::string Failure;
    };

    struct BlockRecord final
    {
        std::size_t BlockId{0};
        std::size_t SampleCount{0};
        std::size_t ValidSamples{0};
        bool Completed{false};
        std::string Failure;
    };

    struct SuiteIdentity final
    {
        std::string SourceSha;
        std::string SupportSha;
        std::string RetirementSha;
        std::string TlsSupportSha;
        std::string FacadeSupportSha;
        std::string RawSupportSha;
        std::string TlsInputSha;
        std::string TlsEngineSha;
        std::string TlsStreamSha;
        std::string RelaySessionSha;
        std::string NativeTlsSha;
        std::string CmakeSha;
        std::string ExeSha;
        std::string ExePostSha;
        unsigned long Pid{0};
        std::string Order;
        std::string ShutdownMode{"tcp-close-only"};
        std::size_t Blocks{0};
        std::size_t SamplesPerArm{0};
        bool OutputDirFresh{false};
        bool Completed{false};
        bool Finished{false};
        bool TimedOut{false};
        bool CorrectnessPassed{false};
        bool IdentityPreflightOk{false};
        bool IdentityPostflightOk{false};
    };

    struct WitnessEvidence;
    class JsonlOutput final
    {
    public:
        explicit JsonlOutput(const std::filesystem::path& Directory);
        JsonlOutput(const JsonlOutput&) = delete;
        auto operator=(const JsonlOutput&) -> JsonlOutput& = delete;

        auto WriteSuite(const SuiteIdentity& Identity) -> void;
        auto WriteWitness(const WitnessEvidence& Evidence) -> void;
        auto WriteBlock(const BlockRecord& Block) -> void;
        auto WriteSample(const Sample& Value) -> void;
        auto WriteFailure(const SuiteIdentity& Identity, const std::string& Failure) -> void;
        auto Flush() -> void;
        [[nodiscard]] auto Path() const noexcept -> const std::filesystem::path&
        {
            return Path_;
        }

    private:
        std::filesystem::path Path_;
        std::ofstream File_;
    };

    enum class RetirementStage
    {
        Running,
        CancelRequested,
        OperationsJoined,
        Unwound,
        ReservationsReturned,
        CarriersRetired,
        Released,
        RetainedFailure
    };

    /** @brief 业务首因和退休错误独立保存；Released 不代表业务成功。 */
    struct RetirementResult final
    {
        RetirementStage Stage{RetirementStage::Running};
        std::exception_ptr FirstFailure;
        std::exception_ptr CleanupFailure;
        Prism::Fault::Failure ReservationFailure;
        boost::system::error_code ServerCancel;
        boost::system::error_code ClientCancel;
        bool TimedOut{false};
        bool DirectActive{false};
        bool PendingReservation{false};
        bool OperationsJoined{false};
        std::size_t OuterDrains{0};
        std::size_t Releases{0};

        auto Preserve(std::exception_ptr Error) noexcept -> void
        {
            if (!FirstFailure)
                FirstFailure = std::move(Error);
        }
    };

    /**
     * @brief 先登记再启动的测试专用进程存储槽；所有可挂起的借用都保留在此 owner 或其协程帧。
     * @details Start/Run/AddSession 由唯一测试线程调用，其余动作在 Strand 上串行。
     *          永久停止 executor 只能保留实物，无法证明有限时间内完全退休；禁止线程外 reset。
     *          RequestRetirement 只请求取消，不创建第二条 Finish 链；失败不自动重试或 post 自旋。
     */
    template <class SessionType, class ContextsType>
    class H6aRunOwner final : public Prism::Executor::ClosingResource,
                              public std::enable_shared_from_this<H6aRunOwner<SessionType, ContextsType>>
    {
    private:
        H6aRunOwner()
            : Context(Prism::Executor::ContextOwner::Create()), Strand(Context->Io.get_executor()),
              Deadline(Strand), Contexts(std::make_shared<ContextsType>())
        {
        }

    public:
        [[nodiscard]] static auto Create() -> std::shared_ptr<H6aRunOwner>
        {
            auto Owner = std::shared_ptr<H6aRunOwner>(new H6aRunOwner);
            Prism::Executor::ClosingStorage::ProcessStorage()->Retain(Owner);
            return Owner;
        }

        template <class ArmType>
        [[nodiscard]] auto AddSession(ArmType Arm) -> std::shared_ptr<SessionType>
        {
            if (Stopping_)
                throw std::runtime_error("H6a run stopped accepting work");
            std::erase_if(Sessions_,
                [](const auto& Session) { return Session->Retirement().Stage == RetirementStage::Released; });
            auto Session = std::make_shared<SessionType>(Strand, *Contexts, Arm);
            Sessions_.push_back(Session);
            return Session;
        }

        /** @brief 启动唯一根任务；回调只能按值捕获长期结果，禁止借用测试栈。 */
        auto Start(Net::awaitable<void> Work, std::function<void(std::exception_ptr)> Completion) -> void
        {
            if (Started_)
                throw std::logic_error("H6a run already started");
            Started_ = true;
            Completion_ = std::move(Completion);
            const auto Self = this->shared_from_this();
            try
            {
                Deadline.expires_after(Limit);
                Deadline.async_wait([Self](boost::system::error_code Error) { Self->OnDeadline(Error); });
                Net::co_spawn(Strand, std::move(Work),
                    Net::bind_cancellation_slot(Cancel_.slot(),
                        [Self](std::exception_ptr Error) { Self->OnComplete(Error); }));
            }
            catch (...)
            {
                Result.CleanupFailure = std::current_exception();
                RetainFailure();
                Context->Io.stop();
            }
        }

        /** @brief 驱动真实完成；run 返回不是退休证明。context 最后由本调用者的强句柄释放。 */
        auto Run() -> void
        {
            try
            {
                Context->Io.run();
            }
            catch (...)
            {
                Result.CleanupFailure = std::current_exception();
            }
            if (!IsRetired())
                RetainFailure();
            Prism::Executor::ClosingStorage::ProcessStorage()->Collect();
        }

        auto RequestRetirement() -> void override
        {
            if (IsRetired() || Requested_.exchange(true))
                return;
            if (!Context->CanDispatch())
            {
                Unavailable_.store(true);
                return;
            }
            try
            {
                const auto Self = this->shared_from_this();
                Net::post(Strand, [Self]() { Self->StopWork(); });
            }
            catch (...)
            {
                Unavailable_.store(true);
            }
        }

        [[nodiscard]] auto IsRetired() const noexcept -> bool override
        {
            return Retired_.load();
        }
        [[nodiscard]] auto IsDispatchUnavailable() const noexcept -> bool override
        {
            return Unavailable_.load();
        }

        std::shared_ptr<Prism::Executor::ContextOwner> Context;
        Net::strand<Net::any_io_executor> Strand;
        Net::steady_timer Deadline;
        std::shared_ptr<ContextsType> Contexts;
        std::shared_ptr<void> Results;
        RetirementResult Result;
        std::chrono::steady_clock::duration Limit{std::chrono::seconds(1700)};

    private:
        auto RetainFailure() noexcept -> void
        {
            Stopping_ = true;
            Result.Stage = RetirementStage::RetainedFailure;
            Unavailable_.store(true);
        }

        auto StopWork() -> void
        {
            if (IsRetired())
                return;
            Stopping_ = true;
            if (Result.Stage != RetirementStage::RetainedFailure)
                Result.Stage = RetirementStage::CancelRequested;
            for (const auto& Session : Sessions_)
                Session->RequestCancellation();
            Cancel_.emit(Net::cancellation_type::all);
        }

        auto OnDeadline(boost::system::error_code Error) -> void
        {
            if (Error || IsRetired())
                return;
            if (Result.TimedOut)
            {
                RetainFailure();
                Context->Io.stop();
                return;
            }
            Result.TimedOut = true;
            StopWork();
            Deadline.expires_after(std::chrono::seconds(5));
            const auto Self = this->shared_from_this();
            Deadline.async_wait([Self](boost::system::error_code Next) { Self->OnDeadline(Next); });
        }

        auto OnComplete(std::exception_ptr Error) -> void
        {
            Stopping_ = true;
            for (const auto& Session : Sessions_)
            {
                Result.Preserve(Session->Retirement().FirstFailure);
                if (!Result.CleanupFailure)
                    Result.CleanupFailure = Session->Retirement().CleanupFailure;
            }
            Result.Preserve(Error);
            if (Result.Stage == RetirementStage::RetainedFailure)
                return;
            Result.Stage = RetirementStage::OperationsJoined;
            try
            {
                if (Completion_)
                    Completion_(Error);
                const auto Self = this->shared_from_this();
                Net::post(Strand, [Self]() { Self->ReleaseCompleted(); });
            }
            catch (...)
            {
                Result.CleanupFailure = std::current_exception();
                RetainFailure();
                Context->Io.stop();
            }
        }

        auto ReleaseCompleted() -> void
        {
            Result.Stage = RetirementStage::Unwound;
            for (const auto& Session : Sessions_)
            {
                if (Session->Retirement().Stage != RetirementStage::Released)
                {
                    RetainFailure();
                    Context->Io.stop();
                    return;
                }
            }
            (void)Deadline.cancel();
            Sessions_.clear();
            Completion_ = {};
            Result.Stage = RetirementStage::Released;
            ++Result.Releases;
            Retired_.store(true);
        }

        std::vector<std::shared_ptr<SessionType>> Sessions_;
        std::function<void(std::exception_ptr)> Completion_;
        Net::cancellation_signal Cancel_;
        std::atomic<bool> Retired_{false};
        std::atomic<bool> Unavailable_{false};
        std::atomic<bool> Requested_{false};
        bool Started_{false};
        bool Stopping_{false};
    };
} // namespace Prism::Test::H6aProductionAdapter
