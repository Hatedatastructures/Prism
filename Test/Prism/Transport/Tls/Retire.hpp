/** @file Retire.hpp @brief H6a 测试运行的完整长期 owner 与退休回执。 */
#pragma once

#include <Prism/Foundation/Executor/IoCtxOwner.hpp>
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

    /** @brief 区分 TLS 测试采用的三种传输路径。 */
    enum class ArmKind : std::size_t
    {
        /** @brief 使用 Asio TLS 流接口。 */
        AsioFacade = 0,
        /** @brief 使用 TLS 中继预览路径。 */
        RelayPreview = 1,
        /** @brief 使用已接管的预览中继路径。 */
        AttachedPreview = 2
    };

    /** @brief 记录传输字节数、逻辑块和读写尝试。 */
    struct TransferCounters final
    {
        /** @brief 传输的字节数。 */
        std::size_t Bytes{0};
        /** @brief 传输的逻辑块数。 */
        std::size_t LogicalChunks{0};
        /** @brief 发起写入的次数。 */
        std::size_t WriteAttempts{0};
        /** @brief 未一次写完所请求数据的次数。 */
        std::size_t WritePartials{0};
        /** @brief 发起读取的次数。 */
        std::size_t ReadAttempts{0};
        /** @brief 未一次读完所请求数据的次数。 */
        std::size_t ReadPartials{0};
    };

    /** @brief 保存一次传输的墙钟和 CPU 耗时。 */
    struct TransferObservation final
    {
        /** @brief 实际经过的墙钟时间，单位为纳秒。 */
        std::uint64_t WallNs{0};
        /** @brief 消耗的 CPU 时间，单位为纳秒。 */
        std::uint64_t CpuNs{0};
    };

    /** @brief 配置传输字节预算、计时和校验方式。 */
    struct TransferPlan final
    {
        /** @brief 本次传输的数据量，单位为字节。 */
        std::size_t Bytes{0};
        /** @brief 是否记录传输耗时。 */
        bool Timed{false};
        /** @brief 是否校验全部读取内容。 */
        bool FullVerify{false};
    };

    /** @brief 保存测试样本所属分组、顺序和会话标识。 */
    struct SampleSeed final
    {
        /** @brief 测量所用的传输路径。 */
        ArmKind Arm{ArmKind::AsioFacade};
        /** @brief 测量块的编号。 */
        std::size_t BlockId{0};
        /** @brief 样本在测量顺序中的位置。 */
        std::size_t Position{0};
        /** @brief 本组测量的重复序号。 */
        std::size_t Repeat{0};
        /** @brief 测试会话的编号。 */
        std::size_t SessionId{0};
    };

    /** @brief 保存一次测量样本及其传输和会话信息。 */
    struct Sample final
    {
        /** @brief 测量路径的文本名称。 */
        std::string Arm;
        /** @brief 测量使用的传输路径。 */
        ArmKind Kind{ArmKind::AsioFacade};
        /** @brief 样本所属的测试阶段。 */
        std::string Phase{"measured"};
        /** @brief 样本所属测量块的编号。 */
        std::size_t BlockId{0};
        /** @brief 样本在测量顺序中的位置。 */
        std::size_t Position{0};
        /** @brief 本组测量的重复序号。 */
        std::size_t Repeat{0};
        /** @brief 产生样本的会话编号。 */
        std::size_t SessionId{0};
        /** @brief 样本是否使用新建会话。 */
        bool FreshSession{true};
        /** @brief 单次请求的数据量，单位为字节。 */
        std::size_t RequestBytes{0};
        /** @brief 样本传输的数据量，单位为字节。 */
        std::size_t Bytes{0};
        /** @brief 样本传输的逻辑块数。 */
        std::size_t LogicalChunks{0};
        /** @brief 样本发起写入的次数。 */
        std::size_t WriteAttempts{0};
        /** @brief 样本中部分写入的次数。 */
        std::size_t WritePartials{0};
        /** @brief 样本发起读取的次数。 */
        std::size_t ReadAttempts{0};
        /** @brief 样本中部分读取的次数。 */
        std::size_t ReadPartials{0};
        /** @brief 测量墙钟耗时，单位为纳秒。 */
        std::uint64_t WallNs{0};
        /** @brief 测量 CPU 耗时，单位为纳秒。 */
        std::uint64_t CpuNs{0};
        /** @brief 握手耗时，单位为纳秒。 */
        std::uint64_t HandshakeNs{0};
        /** @brief 预热耗时，单位为纳秒。 */
        std::uint64_t WarmupNs{0};
        /** @brief 关闭耗时，单位为纳秒。 */
        std::uint64_t CloseNs{0};
        /** @brief 协商得到的 TLS 版本。 */
        std::string TlsVersion;
        /** @brief 协商得到的加密套件。 */
        std::string Cipher;
        /** @brief 样本记录的 socket 选项。 */
        std::string SocketOptions;
        /** @brief 样本采用的关闭方式。 */
        std::string ShutdownMode{"tcp-close-only"};
        /** @brief 是否完成对端身份验证。 */
        bool PeerVerified{false};
        /** @brief 是否复用了 TLS 会话。 */
        bool TlsSessionReused{false};
        /** @brief 传输链中是否存在预览层。 */
        bool PreviewPresent{false};
        /** @brief 传输链中是否存在 TLS 层。 */
        bool HasTls{false};
        /** @brief 接管预览中继是否已提交。 */
        bool AttachedCommitted{false};
        /** @brief 是否使用混合数据形态。 */
        bool ShapeMixed{false};
        /** @brief 客户端是否位于当前进程。 */
        bool ClientInProcess{true};
        /** @brief 样本相关操作是否已经收尾。 */
        bool Settled{false};
        /** @brief 样本测量是否已完成。 */
        bool Completed{false};
        /** @brief 样本是否满足有效性检查。 */
        bool Valid{false};
        /** @brief 直通路径的观察结果。 */
        std::string DirectWitness{"not_observed"};
        /** @brief 样本失败时记录的原因。 */
        std::string Failure;
    };

    /** @brief 保存一组样本的数量、完成状态和失败原因。 */
    struct BlockRecord final
    {
        /** @brief 测量块的编号。 */
        std::size_t BlockId{0};
        /** @brief 测量块的样本总数。 */
        std::size_t SampleCount{0};
        /** @brief 通过有效性检查的样本数。 */
        std::size_t ValidSamples{0};
        /** @brief 测量块是否已完成。 */
        bool Completed{false};
        /** @brief 测量块失败时记录的原因。 */
        std::string Failure;
    };

    /** @brief 保存测试使用的源码、构建和可执行文件身份。 */
    struct SuiteIdentity final
    {
        /** @brief 测试源码的 SHA 摘要。 */
        std::string SourceSha;
        /** @brief 测试支持源码的 SHA 摘要。 */
        std::string SupportSha;
        /** @brief 退休辅助源码的 SHA 摘要。 */
        std::string RetirementSha;
        /** @brief TLS 测试支持源码的 SHA 摘要。 */
        std::string TlsSupportSha;
        /** @brief facade 支持源码的 SHA 摘要。 */
        std::string FacadeSupportSha;
        /** @brief 原始传输支持源码的 SHA 摘要。 */
        std::string RawSupportSha;
        /** @brief TLS 输入实现的 SHA 摘要。 */
        std::string TlsInputSha;
        /** @brief TLS 引擎实现的 SHA 摘要。 */
        std::string TlsEngineSha;
        /** @brief TLS 流实现的 SHA 摘要。 */
        std::string TlsStreamSha;
        /** @brief 中继会话实现的 SHA 摘要。 */
        std::string RelaySessionSha;
        /** @brief 原生 TLS 实现的 SHA 摘要。 */
        std::string NativeTlsSha;
        /** @brief CMake 构建配置的 SHA 摘要。 */
        std::string CmakeSha;
        /** @brief 运行前可执行文件的 SHA 摘要。 */
        std::string ExeSha;
        /** @brief 运行后可执行文件的 SHA 摘要。 */
        std::string ExePostSha;
        /** @brief 执行测试的进程编号。 */
        unsigned long Pid{0};
        /** @brief 测量路径的执行顺序。 */
        std::string Order;
        /** @brief 本轮使用的关闭方式。 */
        std::string ShutdownMode{"tcp-close-only"};
        /** @brief 本轮计划的测量块数。 */
        std::size_t Blocks{0};
        /** @brief 每条测量路径的样本数。 */
        std::size_t SamplesPerArm{0};
        /** @brief 输出目录是否为本轮新建。 */
        bool OutputDirFresh{false};
        /** @brief 测量是否完成。 */
        bool Completed{false};
        /** @brief 整轮运行是否结束。 */
        bool Finished{false};
        /** @brief 整轮运行是否超时。 */
        bool TimedOut{false};
        /** @brief 正确性检查是否通过。 */
        bool CorrectnessPassed{false};
        /** @brief 运行前的身份核对是否通过。 */
        bool IdentityPreflightOk{false};
        /** @brief 运行后的身份核对是否通过。 */
        bool IdentityPostflightOk{false};
    };

    /** @brief 表示测试资源从运行到释放或保留失败的阶段。 */
    enum class RetirementStage
    {
        /** @brief 测试仍在运行。 */
        Running,
        /** @brief 已请求取消运行中的任务。 */
        CancelRequested,
        /** @brief 在途任务已汇合。 */
        OperationsJoined,
        /** @brief 根任务已退栈。 */
        Unwound,
        /** @brief 已归还相关操作预约。 */
        ReservationsReturned,
        /** @brief 载体已完成退休。 */
        CarriersRetired,
        /** @brief 资源已释放。 */
        Released,
        /** @brief 退休失败，保留资源及失败状态。 */
        RetainedFailure
    };

    /** @brief 业务首因和退休错误独立保存；Released 不代表业务成功。 */
    struct RetirementResult final
    {
        /** @brief 当前退休阶段。 */
        RetirementStage Stage{RetirementStage::Running};
        /** @brief 首个业务异常。 */
        std::exception_ptr FirstFailure;
        /** @brief 清理或退休过程中的异常。 */
        std::exception_ptr CleanupFailure;
        /** @brief 操作预约归还时记录的失败。 */
        Prism::Fault::Failure ReservationFailure;
        /** @brief 服务端取消操作的原生错误。 */
        boost::system::error_code ServerCancel;
        /** @brief 客户端取消操作的原生错误。 */
        boost::system::error_code ClientCancel;
        /** @brief 运行是否触发超时。 */
        bool TimedOut{false};
        /** @brief 直通操作是否仍在运行。 */
        bool DirectActive{false};
        /** @brief 是否仍有待归还的操作预约。 */
        bool PendingReservation{false};
        /** @brief 会话操作是否已经汇合。 */
        bool OperationsJoined{false};
        /** @brief 外层排空的调用次数。 */
        std::size_t OuterDrains{0};
        /** @brief 完成资源释放的次数。 */
        std::size_t Releases{0};

        /**
         * @brief 保留首个业务异常。
         * @param Error 待记录的异常；已有首因时忽略。
         */
        auto Preserve(std::exception_ptr Error) noexcept
            -> void
        {
            if (!FirstFailure)
                FirstFailure = std::move(Error);
        }
    };

    /**
     * @brief 由进程存储保留的测试运行所有者，持有上下文和会话。
     * @tparam SessionType 测试会话类型。
     * @tparam ContextsType 会话共用的上下文类型。
     * @details 启动、驱动和加会话由测试线程调用。
     */
    template <class SessionType, class ContextsType>
    class H6aRunOwner final : public Prism::Executor::ClosingResource,
                              public std::enable_shared_from_this<H6aRunOwner<SessionType, ContextsType>>
    {
    private:
        /** @brief 创建运行上下文、串行执行域和截止计时器。 */
        H6aRunOwner()
            : Context(Prism::Executor::IoCtxOwner::Create()), Strand(Context->Io.get_executor()),
              Deadline(Strand), Contexts(std::make_shared<ContextsType>())
        {
        }

    public:
        /**
         * @brief 创建运行所有者并登记到进程级关闭存储。
         * @return 新建所有者的共享句柄。
         */
        [[nodiscard]] static auto Create()
            -> std::shared_ptr<H6aRunOwner>
        {
            auto Owner = std::shared_ptr<H6aRunOwner>(new H6aRunOwner);
            Prism::Executor::CloseStore::ProcessStorage()->Retain(Owner);
            return Owner;
        }

        /**
         * @brief 添加一个会话，并移除已经释放的会话引用。
         * @tparam ArmType 场景类型。
         * @param Arm 会话使用的场景。
         * @return 新会话的共享所有权。
         * @throws std::runtime_error 运行所有者已停止接收新会话。
         */
        template <class ArmType>
        [[nodiscard]] auto AddSession(ArmType Arm)
            -> std::shared_ptr<SessionType>
        {
            if (Stopping_)
                throw std::runtime_error("H6a run stopped accepting work");
            std::erase_if(Sessions_, [](const auto& Session)
                          { return Session->Retirement().Stage == RetirementStage::Released; });
            auto Session = std::make_shared<SessionType>(Strand, *Contexts, Arm);
            Sessions_.push_back(Session);
            return Session;
        }

        /**
         * @brief 启动唯一根任务。
         * @param Work 待执行的根任务。
         * @param Completion 接收任务异常的回调，只能按值捕获长期结果。
         * @note 重复启动会抛出异常；启动失败时保留 owner，不保证回调交付。
         */
        auto Start(Net::awaitable<void> Work, std::function<void(std::exception_ptr)> Completion)
            -> void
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
                              Net::bind_cancellation_slot(Cancel_.slot(), [Self](std::exception_ptr Error)
                                                          { Self->OnComplete(Error); }));
            }
            catch (...)
            {
                Result.CleanupFailure = std::current_exception();
                RetainFailure();
                Context->Io.stop();
            }
        }

        /** @brief 驱动事件循环；返回时若未退休则保留失败状态。 */
        auto Run()
            -> void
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
            Prism::Executor::CloseStore::ProcessStorage()->Collect();
        }

        /**
         * @brief 请求在所属 strand 上取消工作；不能投递时记录不可交付。
         * @details 不等待退休，失败不自动重试。
         */
        auto RequestRetirement()
            -> void override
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

        /**
         * @brief 查询运行所有者是否已完成退休。
         * @return 完成释放时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Retired_.load();
        }

        /**
         * @brief 查询退休请求是否无法派发。
         * @return 已记录派发不可用时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsDispatchUnavailable() const noexcept
            -> bool override
        {
            return Unavailable_.load();
        }

        /** @brief 运行测试事件循环的上下文。 */
        std::shared_ptr<Prism::Executor::IoCtxOwner> Context;
        /** @brief 串行执行任务和退休操作的执行域。 */
        Net::strand<Net::any_io_executor> Strand;
        /** @brief 控制本轮运行和取消宽限期的计时器。 */
        Net::steady_timer Deadline;
        /** @brief 由本轮会话共同使用的上下文。 */
        std::shared_ptr<ContextsType> Contexts;
        /** @brief 保活调用方提供的长期结果。 */
        std::shared_ptr<void> Results;
        /** @brief 本轮运行和退休的结果。 */
        RetirementResult Result;
        /** @brief 根任务首次触发取消前的运行时限。 */
        std::chrono::steady_clock::duration Limit{std::chrono::seconds(1700)};

    private:
        /** @brief 标记退休失败并停止接收新工作。 */
        auto RetainFailure() noexcept
            -> void
        {
            Stopping_ = true;
            Result.Stage = RetirementStage::RetainedFailure;
            Unavailable_.store(true);
        }

        /** @brief 请求各会话和根任务取消，不等待其退出。 */
        auto StopWork()
            -> void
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

        /**
         * @brief 超时后请求取消；宽限期再次超时则保留失败并停止循环。
         * @param Error 计时器完成错误；非零时忽略本次回调。
         */
        auto OnDeadline(boost::system::error_code Error)
            -> void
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

        /**
         * @brief 汇总任务和会话错误，并安排退休检查。
         * @param Error 根任务交付的异常，成功时为空。
         */
        auto OnComplete(std::exception_ptr Error)
            -> void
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

        /** @brief 已有会话均释放时清理引用并确认本轮退休。 */
        auto ReleaseCompleted()
            -> void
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

        /** @brief 保活本轮尚未释放的会话。 */
        std::vector<std::shared_ptr<SessionType>> Sessions_;
        /** @brief 接收根任务异常的完成回调。 */
        std::function<void(std::exception_ptr)> Completion_;
        /** @brief 向根任务发送取消的信号。 */
        Net::cancellation_signal Cancel_;
        /** @brief 是否已经完成退休。 */
        std::atomic<bool> Retired_{false};
        /** @brief 是否无法继续派发退休请求。 */
        std::atomic<bool> Unavailable_{false};
        /** @brief 是否已经提交退休请求。 */
        std::atomic<bool> Requested_{false};
        /** @brief 唯一根任务是否已经启动。 */
        bool Started_{false};
        /** @brief 是否已经停止接收新会话。 */
        bool Stopping_{false};
    };
} // namespace Prism::Test::H6aProductionAdapter
