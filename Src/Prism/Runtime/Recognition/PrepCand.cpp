/** @file PrepCand.cpp @brief 一次性已准备候选提交实现。 */
#include <Prism/Runtime/Recognition/PrepCand.hpp>
#include <Prism/Runtime/Recognition/Detail/RecConfig.hpp>
#include <Prism/Runtime/Recognition/CandHandle.hpp>

#include <system_error>
#include <utility>

namespace Prism::Recognition
{
    auto CandHandle::PrepareOwned(SharedCandidateStore Owner, CandidateId Id, PrepareContext Context)
        -> Net::awaitable<PrepareResult>
    {
        const CandidateSpec* Candidate = nullptr;
        if (Owner)
        {
            Candidate = Owner->Find(Id);
        }
        if (!Candidate || !Candidate->Prepare)
        {
            PrepareResult Result;
            Result.Candidate = Id;
            co_return Result;
        }
        Context.Candidate = Id;
        co_return co_await Candidate->Prepare(std::move(Context));
    }

    auto CandHandle::CommitOwned(SharedCandidateStore Owner, CandidateId Id, CommitContext Context)
        -> Net::awaitable<CommitResult>
    {
        const CandidateSpec* Candidate = nullptr;
        if (Owner)
        {
            Candidate = Owner->Find(Id);
        }
        if (!Candidate || !Candidate->Commit)
        {
            CommitResult Result;
            Result.Candidate = Id;
            co_return Result;
        }
        Context.Candidate = Id;
        co_return co_await Candidate->Commit(std::move(Context));
    }

    PrepCand::PrepCand(CandHandle Handle, PrepareResult Result)
        : Handle_(std::move(Handle)), Result_(std::move(Result))
    {
    }

    auto PrepCand::IsValid() const noexcept
        -> bool
    {
        return Handle_.IsValid() && Result_.Status == RecognitionStatus::Accepted && !Result_.Polluted &&
            !detail::IsCancellationError(Result_.Error);
    }

    auto PrepCand::Id() const noexcept
        -> CandidateId
    {
        return Handle_.Id();
    }

    auto PrepCand::Handle() const
        -> CandHandle
    {
        return Handle_;
    }

    auto PrepCand::Result() const noexcept
        -> const PrepareResult&
    {
        return Result_;
    }

    auto PrepCand::Commit(CommitContext Context)
        -> Net::awaitable<CommitResult>
    {
        const bool AlreadyAttempted = Committed_;
        Committed_ = true;
        if (AlreadyAttempted || !IsValid() || Context.Polluted)
        {
            CommitResult Result;
            Result.Candidate = Handle_.Id();
            Result.Status = RecognitionStatus::Polluted;
            Result.Error = std::make_error_code(std::errc::operation_not_permitted);
            Result.Polluted = true;
            co_return Result;
        }
        Context.Candidate = Handle_.Id();
        Context.PreparedState = Result_.PreparedState;
        Context.Polluted = Context.Polluted || Result_.Polluted;
        co_return co_await Handle_.Commit(std::move(Context));
    }

}
