/** @file DirLock.cpp @brief 验证重复打开失败后仍保留原目录锁。 */
#include <gtest/gtest.h>

#include <Prism/Application/Storage/Detail/DirLock.hpp>

#include <chrono>
#include <filesystem>
#include <string>
#include <system_error>

namespace
{
    /**
     * @brief 尝试打开目录并捕获系统错误。
     * @param Lock 待打开的目录锁。
     * @param Directory 目标目录。
     * @return 捕获到的系统错误码；正常返回时为空错误码。
     */
    [[nodiscard]] auto CaptureOpenFailure(Prism::Application::Storage::Detail::DirLock& Lock,
                                          const std::filesystem::path& Directory)
        -> std::error_code
    {
        try
        {
            Lock.Open(Directory);
        }
        catch (const std::system_error& Error)
        {
            return Error.code();
        }
        return {};
    }

    /** @brief 持有本用例使用的临时目录并在析构时尝试清理。 */
    class TemporaryDirectory final
    {
    public:
        /** @brief 创建本用例使用的临时目录。 */
        TemporaryDirectory()
        {
            const auto Stamp = std::chrono::steady_clock::now().time_since_epoch().count();
            Path_ =
                std::filesystem::temp_directory_path() / ("PrismDirectoryLockTest-" + std::to_string(Stamp));
            std::filesystem::create_directory(Path_);
        }

        /** @brief 尝试清理临时目录并忽略清理错误。 */
        ~TemporaryDirectory() noexcept
        {
            static_cast<void>(Cleanup());
        }

        /**
         * @brief 尝试删除临时目录及其内容。
         * @return 删除失败的错误码；成功时为空错误码。
         */
        [[nodiscard]] auto Cleanup() noexcept
            -> std::error_code
        {
            std::error_code Error;
            std::filesystem::remove_all(Path_, Error);
            return Error;
        }

        /**
         * @brief 获取临时目录路径。
         * @return 借用的路径引用，在对象存活期间有效。
         */
        [[nodiscard]] auto Path() const noexcept
            -> const std::filesystem::path&
        {
            return Path_;
        }

    private:
        /** @brief 本用例使用的临时目录路径。 */
        std::filesystem::path Path_;
    };
}

TEST(ResourceDirectoryLock, ReopenFailurePreservesOriginalHandleUntilClose)
{
    TemporaryDirectory Directory;
    Prism::Application::Storage::Detail::DirLock Owner;
    Owner.Open(Directory.Path());
    EXPECT_THROW(Owner.Open(Directory.Path()), std::system_error);

    Prism::Application::Storage::Detail::DirLock Contender;
    EXPECT_THROW(Contender.Open(Directory.Path()), std::system_error);

    Owner.Close();
    EXPECT_NO_THROW(Contender.Open(Directory.Path()));
    Contender.Close();

    const auto CleanupError = Directory.Cleanup();
    EXPECT_EQ(CleanupError, std::error_code{}) << CleanupError.message();
}

TEST(ResourceDirectoryLock, DifferentDirectoryReopenIsRejectedAndBothLocksRemainUsable)
{
    TemporaryDirectory Directories;
    const auto FirstDirectory = Directories.Path() / "first";
    const auto SecondDirectory = Directories.Path() / "second";
    Prism::Application::Storage::Detail::DirLock Owner;
    Owner.Open(FirstDirectory);

    EXPECT_EQ(CaptureOpenFailure(Owner, SecondDirectory),
              std::make_error_code(std::errc::device_or_resource_busy));

    Prism::Application::Storage::Detail::DirLock FirstContender;
    Prism::Application::Storage::Detail::DirLock SecondContender;
    EXPECT_THROW(FirstContender.Open(FirstDirectory), std::system_error);
    EXPECT_NO_THROW(SecondContender.Open(SecondDirectory));

    Owner.Close();
    EXPECT_NO_THROW(FirstContender.Open(FirstDirectory));
    SecondContender.Close();
    EXPECT_NO_THROW(SecondContender.Open(SecondDirectory));
    FirstContender.Close();
    SecondContender.Close();

    const auto CleanupError = Directories.Cleanup();
    EXPECT_EQ(CleanupError, std::error_code{}) << CleanupError.message();
}
