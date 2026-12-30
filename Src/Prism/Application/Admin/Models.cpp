/**
 * @file Models.cpp
 * @brief Operations 命令目标身份映射实现。
 */
#include <Prism/Application/Admin/Models.hpp>

#include <variant>

namespace Prism::Operations
{
    auto ApplyCommandTarget(CommandResult& Result, const ProcessTargetScope& Target) noexcept
        -> void
    {
        Result.Process = Target.Process;
    }

    auto ApplyCommandTarget(CommandResult& Result, const WorkerTargetScope& Target) noexcept
        -> void
    {
        Result.Process = Target.Process;
        Result.Generation = Target.Generation;
        Result.Worker = Target.Worker;
    }

    auto ApplyCommandTarget(CommandResult& Result, const AccountTargetScope& Target) noexcept
        -> void
    {
        Result.Generation = Target.Generation;
        Result.Account = Target.Account;
    }

    auto ApplyCommandTarget(CommandResult& Result, const SessionTargetScope& Target) noexcept
        -> void
    {
        Result.Process = Target.Process;
        Result.Generation = Target.Generation;
        Result.Worker = Target.Worker;
        Result.Session = Target.Session;
    }

    namespace
    {
        template <typename TargetType>
        auto ApplyScopedTaskTarget(CommandResult& Result, const TargetType& Target) noexcept
            -> void
        {
            Result.Process = Target.Process;
            Result.Generation = Target.Generation;
            Result.Worker = Target.Worker;
            Result.Session = Target.Session;
            Result.Stream = Target.Stream;
            Result.ParentTask = Target.ParentTask;
            Result.Task = Target.Task;
        }
    } // namespace

    auto ApplyCommandTarget(CommandResult& Result, const StreamTargetScope& Target) noexcept
        -> void
    {
        ApplyScopedTaskTarget(Result, Target);
    }

    auto ApplyCommandTarget(CommandResult& Result, const TaskTargetScope& Target) noexcept
        -> void
    {
        ApplyScopedTaskTarget(Result, Target);
    }

    auto ApplyCommandTarget(CommandResult& Result, const CommandTargetScope& Scope) noexcept
        -> void
    {
        std::visit([&Result](const auto& Target) { ApplyCommandTarget(Result, Target); }, Scope);
    }
} // namespace Prism::Operations
