/**
 * @file FileTransaction.cpp
 * @brief Reload 配置文件原子替换事务实现。
 */
#include <Prism/Application/Commands/Control/FileTransaction.hpp>

#include <algorithm>
#include <cerrno>
#include <fstream>
#include <iterator>
#include <system_error>

#if defined(_WIN32)
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace Prism::Application::OperationsConfigurationPersistence
{
    FileTxn::FileTxn(FileTxn&& Other) noexcept
        : Path_(std::move(Other.Path_)), Temporary_(std::move(Other.Temporary_)),
          Original_(std::move(Other.Original_)), OriginalPermissions_(Other.OriginalPermissions_),
          HadOriginal_(Other.HadOriginal_), Active_(std::exchange(Other.Active_, false))
    {
    }

    auto FileTxn::operator=(FileTxn&& Other) noexcept -> FileTxn&
    {
        if (this != &Other)
        {
            (void)Rollback();
            Wipe(Original_);
            Path_ = std::move(Other.Path_);
            Temporary_ = std::move(Other.Temporary_);
            Original_ = std::move(Other.Original_);
            OriginalPermissions_ = Other.OriginalPermissions_;
            HadOriginal_ = Other.HadOriginal_;
            Active_ = std::exchange(Other.Active_, false);
        }
        return *this;
    }

    FileTxn::~FileTxn() noexcept
    {
        (void)Rollback();
        Wipe(Original_);
    }

    auto FileTxn::Replace(const std::filesystem::path& Path, const std::string_view Json,
        const std::uint64_t Operation)
        -> std::expected<FileTxn, Failure>
    {
        if (Path.empty() || Json.empty() || Operation == 0U)
            return std::unexpected(Failure{Prism::Fault::Code::InvalidArgument});
        FileTxn Result;
        Result.Path_ = Path;
        Result.Temporary_ = Path;
        Result.Temporary_ += ".operations-" + std::to_string(Operation) + ".tmp";
        std::error_code Error;
        if (std::filesystem::exists(Result.Temporary_, Error) || Error)
            return std::unexpected(Failure{Prism::Fault::Code::ResourceUnavailable});
        Result.HadOriginal_ = std::filesystem::exists(Path, Error);
        if (Error)
            return std::unexpected(Failure{Prism::Fault::Code::IoError});
        if (Result.HadOriginal_)
        {
            const auto Status = std::filesystem::status(Path, Error);
            if (Error)
                return std::unexpected(Failure{Prism::Fault::Code::IoError});
            Result.OriginalPermissions_ = Status.permissions();
            std::ifstream File(Path, std::ios::binary);
            if (!File)
                return std::unexpected(Failure{Prism::Fault::Code::IoError});
            Result.Original_.assign(std::istreambuf_iterator<char>(File), std::istreambuf_iterator<char>());
            if (File.bad())
                return std::unexpected(Failure{Prism::Fault::Code::IoError});
        }
        if (!WriteExclusive(Result.Temporary_, Json, Result.OriginalPermissions_))
        {
            (void)Remove(Result.Temporary_);
            return std::unexpected(Failure{Prism::Fault::Code::IoError});
        }
        if (!ReplacePath(Result.Temporary_, Path))
        {
            (void)Remove(Result.Temporary_);
            return std::unexpected(Failure{Prism::Fault::Code::IoError});
        }
        Result.Active_ = true;
        return Result;
    }

    auto FileTxn::Commit() noexcept
        -> void
    {
        Active_ = false;
        Wipe(Original_);
    }

    auto FileTxn::Rollback() noexcept
        -> std::expected<void, Failure>
    {
        if (!Active_)
            return {};
        auto Restored = false;
        if (HadOriginal_)
        {
            (void)Remove(Temporary_);
            if (!WriteExclusive(Temporary_, Original_, OriginalPermissions_))
            {
                (void)Remove(Temporary_);
                return std::unexpected(Failure{Prism::Fault::Code::IoError});
            }
            Restored = ReplacePath(Temporary_, Path_);
            if (!Restored)
                (void)Remove(Temporary_);
        }
        else
            Restored = Remove(Path_);
        if (!Restored)
            return std::unexpected(Failure{Prism::Fault::Code::IoError});
        Active_ = false;
        Wipe(Original_);
        return {};
    }

    auto FileTxn::WriteExclusive(const std::filesystem::path& Path, const std::string_view Text,
        const std::optional<std::filesystem::perms> Permissions) noexcept
        -> bool
    {
        try
        {
#if defined(_WIN32)
            HANDLE Handle = ::CreateFileW(Path.c_str(), GENERIC_WRITE, 0U, nullptr, CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL, nullptr);
            if (Handle == INVALID_HANDLE_VALUE)
                return false;
            std::size_t Offset = 0U;
            bool Ok = true;
            while (Offset < Text.size())
            {
                const auto Chunk = (std::min)(Text.size() - Offset, std::size_t{1U << 20U});
                DWORD Written = 0U;
                if (::WriteFile(Handle, Text.data() + Offset, static_cast<DWORD>(Chunk), &Written, nullptr) ==
                        FALSE ||
                    Written == 0U)
                {
                    Ok = false;
                    break;
                }
                Offset += static_cast<std::size_t>(Written);
            }
            if (Ok && ::FlushFileBuffers(Handle) == FALSE)
                Ok = false;
            if (::CloseHandle(Handle) == FALSE)
                Ok = false;
            if (!Ok)
                return false;
#else
            const int Fd = ::open(Path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
                static_cast<mode_t>(0600));
            if (Fd < 0)
                return false;
            std::size_t Offset = 0U;
            bool Ok = true;
            while (Offset < Text.size())
            {
                const auto Written = ::write(Fd, Text.data() + Offset, Text.size() - Offset);
                if (Written < 0)
                {
                    if (errno == EINTR)
                        continue;
                    Ok = false;
                    break;
                }
                if (Written == 0)
                {
                    Ok = false;
                    break;
                }
                Offset += static_cast<std::size_t>(Written);
            }
            if (Ok && ::fsync(Fd) != 0)
                Ok = false;
            if (::close(Fd) != 0)
                Ok = false;
            if (!Ok)
                return false;
#endif
            if (Permissions)
            {
                std::error_code Error;
                std::filesystem::permissions(Path, *Permissions, Error);
                if (Error)
                    return false;
            }
            return true;
        }
        catch (...)
        {
            return false;
        }
    }

    auto FileTxn::Remove(const std::filesystem::path& Path) noexcept
        -> bool
    {
        std::error_code Error;
        (void)std::filesystem::remove(Path, Error);
        if (Error)
            return false;
        return !std::filesystem::exists(Path, Error) && !Error;
    }

    auto FileTxn::ReplacePath(const std::filesystem::path& Source,
        const std::filesystem::path& Destination) noexcept
        -> bool
    {
#if defined(_WIN32)
        return ::MoveFileExW(Source.c_str(), Destination.c_str(),
                   MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != FALSE;
#else
        std::error_code Error;
        std::filesystem::rename(Source, Destination, Error);
        if (Error)
            return false;
        auto Parent = Destination.parent_path();
        if (Parent.empty())
            Parent = ".";
        const int DirFd = ::open(Parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (DirFd >= 0)
        {
            (void)::fsync(DirFd);
            (void)::close(DirFd);
        }
        return true;
#endif
    }

    auto FileTxn::Wipe(std::string& Value) noexcept
        -> void
    {
        volatile char* Bytes = Value.data();
        for (std::size_t Index = 0; Index < Value.size(); ++Index)
            Bytes[Index] = 0;
        Value.clear();
    }
} // namespace Prism::Application::OperationsConfigurationPersistence
