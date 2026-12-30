/**
 * @file DirectoryLock.hpp
 * @brief Application 存储目录单写锁的私有 OS 句柄。
 */
#pragma once

#include <cstdint>
#include <filesystem>

namespace Prism::Application::Storage::Detail
{
    /** @brief 管理存储目录锁文件的操作系统句柄。 */
    class DirLock final
    {
    public:
        /** @brief 创建尚未持有锁的对象。 */
        DirLock() = default;

        /**
         * @brief 禁止复制目录锁。
         * @param 1 被禁止复制的目录锁。
         */
        DirLock(const DirLock&) = delete;

        /**
         * @brief 禁止复制赋值目录锁。
         * @param 1 被禁止复制的目录锁。
         * @return 此操作已禁用。
         */
        auto operator=(const DirLock&) -> DirLock& = delete;

        /** @brief 关闭当前持有的锁句柄。 */
        ~DirLock() noexcept;

        /**
         * @brief 尝试获取目录锁；换目录前必须显式 Close。
         * @param Directory 锁文件所属目录，缺失时尝试创建。
         * @throws std::system_error 已打开或创建目录、打开和锁定失败时抛出。
         */
        auto Open(const std::filesystem::path& Directory)
            -> void;

        /** @brief 关闭持有的句柄并清除本地状态；可重复调用。 */
        auto Close() noexcept
            -> void;

    private:
#ifdef _WIN32
        /** @brief Windows 无效句柄标记。 */
        static constexpr auto InvalidHandle = static_cast<std::uintptr_t>(-1);
        /** @brief 持有的 Windows 锁文件句柄；无锁时为无效标记。 */
        std::uintptr_t Handle_{InvalidHandle};
#else
        /** @brief 持有的 POSIX 锁文件描述符；无锁时为负值。 */
        int Handle_{-1};
#endif
    };
} // namespace Prism::Application::Storage::Detail
