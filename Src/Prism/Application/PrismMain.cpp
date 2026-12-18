/**
 * @file PrismMain.cpp
 * @brief Prism 独立进程入口与当前可执行路径解析。
 */

#include <Prism/Application/App.hpp>
#include <Prism/Infra/Crypto/PasswordHash.hpp>
#include <Prism/Infra/Fault/Failure.hpp>

#include <openssl/mem.h>

#include <array>
#include <cctype>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <expected>
#include <filesystem>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <termios.h>
#include <unistd.h>
#if defined(__APPLE__)
// GCC 14 无法解析 macOS SDK 中 dyld.h 间接引入的 Mach 断言。
extern "C" int _NSGetExecutablePath(char* Buffer, std::uint32_t* BufferSize);
#endif
#endif

namespace Prism::Application::Main
{

    [[nodiscard]] auto ExecutablePath()
        -> std::expected<std::filesystem::path, Prism::Fault::Failure>
    {
#if defined(_WIN32)
        std::array<wchar_t, 32768> Buffer{};
        const auto Count = GetModuleFileNameW(nullptr, Buffer.data(), static_cast<DWORD>(Buffer.size()));
        if (Count == 0)
        {
            return std::unexpected(Prism::Fault::FromNative(
                std::error_code(static_cast<int>(GetLastError()), std::system_category())));
        }
        if (Count >= Buffer.size())
        {
            return std::unexpected(
                Prism::Fault::FromNative(std::make_error_code(std::errc::filename_too_long)));
        }
        return std::filesystem::path(std::wstring_view(Buffer.data(), Count));
#elif defined(__APPLE__)
        std::string Buffer(1024, '\0');
        auto BufferSize = static_cast<std::uint32_t>(Buffer.size());
        if (_NSGetExecutablePath(Buffer.data(), &BufferSize) != 0)
        {
            Buffer.resize(BufferSize);
            if (_NSGetExecutablePath(Buffer.data(), &BufferSize) != 0)
            {
                return std::unexpected(
                    Prism::Fault::FromNative(std::make_error_code(std::errc::filename_too_long)));
            }
        }
        std::error_code Error;
        auto Result = std::filesystem::canonical(std::filesystem::path(Buffer.c_str()), Error);
        if (Error)
        {
            return std::unexpected(Prism::Fault::FromNative(Error));
        }
        return Result;
#elif defined(__linux__)
        std::error_code Error;
        auto Result = std::filesystem::read_symlink("/proc/self/exe", Error);
        if (Error)
        {
            return std::unexpected(Prism::Fault::FromNative(Error));
        }
        if (!Result.is_absolute())
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
        }
        return Result;
#else
        return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::NotSupported});
#endif
    }

} // namespace Prism::Application::Main

namespace
{

    [[nodiscard]] auto ResolvePrismSecret(const std::string_view Reference)
        -> std::optional<std::string>
    {
        std::string Name{"PRISM_SECRET_"};
        Name.reserve(Name.size() + Reference.size());
        for (const auto Character : Reference)
        {
            const auto Byte = static_cast<unsigned char>(Character);
            if (std::isalnum(Byte) != 0)
            {
                Name.push_back(static_cast<char>(std::toupper(Byte)));
            }
            else
            {
                Name.push_back('_');
            }
        }
        const auto* Value = std::getenv(Name.c_str());
        if (Value == nullptr || *Value == '\0')
        {
            return std::nullopt;
        }
        return std::string(Value);
    }

    auto HandleProcessTerminate() noexcept
        -> void
    {
        std::fputs("PrismFatalTerminate: unhandled exception or noexcept violation\n", stderr);
        std::fflush(stderr);
        std::_Exit(EXIT_FAILURE);
    }

#if defined(_WIN32)
    auto HandleUnhandledWinException(EXCEPTION_POINTERS* Info) noexcept
        -> LONG
    {
        unsigned long Code = 0UL;
        if (Info != nullptr && Info->ExceptionRecord != nullptr)
        {
            Code = static_cast<unsigned long>(Info->ExceptionRecord->ExceptionCode);
        }
        std::fprintf(stderr, "PrismUnhandledException Code=0x%08lX\n", Code);
        std::fflush(stderr);
        return EXCEPTION_EXECUTE_HANDLER;
    }
#endif

    auto InstallCrashGuards() noexcept
        -> void
    {
        std::set_terminate(HandleProcessTerminate);
#if defined(_WIN32)
        const LPTOP_LEVEL_EXCEPTION_FILTER Filter = [](EXCEPTION_POINTERS* Info) noexcept -> LONG
        {
            return HandleUnhandledWinException(Info);
        };
        (void)SetUnhandledExceptionFilter(Filter);
#elif defined(SIGPIPE)
        (void)std::signal(SIGPIPE, SIG_IGN);
#endif
    }

    /** @brief 作用域内关闭交互式终端的输入回显并在退出时恢复原模式。 */
    class ScopedTerminalNoEcho final
    {
    public:
        /** @brief 检测标准输入是否为交互终端并尝试关闭回显。 */
        ScopedTerminalNoEcho() noexcept
        {
#if defined(_WIN32)
            Handle_ = GetStdHandle(STD_INPUT_HANDLE);
            const bool ValidHandle = Handle_ != nullptr && Handle_ != INVALID_HANDLE_VALUE;
            if (ValidHandle && GetConsoleMode(Handle_, &SavedMode_) != 0)
            {
                Interactive_ = true;
                const DWORD MaskedMode = SavedMode_ & ~static_cast<DWORD>(ENABLE_ECHO_INPUT);
                EchoDisabled_ = SetConsoleMode(Handle_, MaskedMode) != 0;
            }
#else
            if (isatty(STDIN_FILENO) == 1)
            {
                Interactive_ = true;
                if (tcgetattr(STDIN_FILENO, &SavedTermios_) == 0)
                {
                    termios Updated = SavedTermios_;
                    Updated.c_lflag &= ~static_cast<tcflag_t>(ECHO);
                    EchoDisabled_ = tcsetattr(STDIN_FILENO, TCSANOW, &Updated) == 0;
                }
            }
#endif
        }

        /** @brief 退出作用域时恢复先前修改的终端回显模式。 */
        ~ScopedTerminalNoEcho() noexcept
        {
            if (!EchoDisabled_)
            {
                return;
            }
#if defined(_WIN32)
            (void)SetConsoleMode(Handle_, SavedMode_);
#else
            (void)tcsetattr(STDIN_FILENO, TCSANOW, &SavedTermios_);
#endif
        }

        ScopedTerminalNoEcho(const ScopedTerminalNoEcho&) = delete;
        auto operator=(const ScopedTerminalNoEcho&)
            -> ScopedTerminalNoEcho& = delete;

        /** @brief 查询当前标准输入是否连接到交互式终端。 */
        [[nodiscard]] auto IsInteractive() const noexcept
            -> bool
        {
            return Interactive_;
        }

    private:
#if defined(_WIN32)
        HANDLE Handle_{INVALID_HANDLE_VALUE};
        DWORD SavedMode_{0};
#else
        termios SavedTermios_{};
#endif
        bool Interactive_{false};
        bool EchoDisabled_{false};
    };

    /** @brief 作用域结束时以恒定时间擦除明文密码字符串。 */
    struct ScopedPasswordWiper final
    {
        /** @brief 绑定待擦除的明文密码字符串引用。 */
        explicit ScopedPasswordWiper(std::string& TargetValue) noexcept
            : Target(TargetValue)
        {
        }

        /** @brief 离开作用域时安全清零密码内容。 */
        ~ScopedPasswordWiper() noexcept
        {
            if (!Target.empty())
            {
                OPENSSL_cleanse(Target.data(), Target.size());
                Target.clear();
            }
        }

        ScopedPasswordWiper(const ScopedPasswordWiper&) = delete;
        auto operator=(const ScopedPasswordWiper&)
            -> ScopedPasswordWiper& = delete;

        /** @brief 待擦除的密码字符串引用。 */
        std::string& Target;
    };

    /** @brief 从环境变量 PRISM_ADMIN_PASSWORD 或标准输入读取密码并输出规范 scrypt 哈希。 */
    [[nodiscard]] auto RunHashAdminPassword()
        -> int
    {
        std::string Password;
        ScopedPasswordWiper Wiper{Password};
        const auto* EnvPassword = std::getenv("PRISM_ADMIN_PASSWORD");
        const bool HasEnvPassword = EnvPassword != nullptr && *EnvPassword != '\0';
        if (HasEnvPassword)
        {
            Password.assign(EnvPassword);
        }
        else
        {
            ScopedTerminalNoEcho NoEcho;
            if (NoEcho.IsInteractive())
            {
                std::cerr << "请输入管理员密码（12..1024 位强密码，输入不回显）：" << std::flush;
            }
            const bool ReadOk = static_cast<bool>(std::getline(std::cin, Password));
            if (NoEcho.IsInteractive())
            {
                std::cerr << '\n';
            }
            if (!ReadOk)
            {
                std::cerr << "未读取到管理员密码。请通过标准输入或 PRISM_ADMIN_PASSWORD 环境变量提供。\n";
                return EXIT_FAILURE;
            }
        }
        if (!Password.empty() && Password.back() == '\r')
        {
            Password.pop_back();
        }
        const auto Hashed = Prism::Crypto::HashPassword(Password);
        if (!Hashed)
        {
            std::cerr << "管理员密码不符合安全要求（须为 12..1024 字节非弱口令且不含控制字符）。\n";
            return EXIT_FAILURE;
        }
        std::cout << *Hashed << '\n';
        return EXIT_SUCCESS;
    }

} // namespace

auto main(int Argc, char* Argv[])
    -> int
{
    InstallCrashGuards();
#if defined(_WIN32)
    (void)SetConsoleOutputCP(CP_UTF8);
#endif
    try
    {
        if (Argc == 2 && std::string_view(Argv[1]) == "--hash-admin-password")
        {
            return RunHashAdminPassword();
        }
        const auto Executable = Prism::Application::Main::ExecutablePath();
        if (!Executable)
        {
            std::cerr << "无法确定当前 Prism 可执行文件位置，原生错误值：" << Executable.error().Native.value()
                      << '\n';
            return EXIT_FAILURE;
        }
        std::filesystem::path ConfigurationPath;
        if (Argc > 1)
        {
            ConfigurationPath = std::filesystem::path(Argv[1]);
        }
        else
        {
            ConfigurationPath = Executable->parent_path() / "Prism.json";
        }
        Prism::Application::Options Options;
        Options.ConfigurationPath = std::move(ConfigurationPath);
        Options.SecretResolver = ResolvePrismSecret;
        Prism::Application::App App(std::move(Options));
        return App.Run();
    }
    catch (const std::exception& Error)
    {
        std::cerr << "PrismFatalException: " << Error.what() << '\n';
        return EXIT_FAILURE;
    }
    catch (...)
    {
        std::cerr << "PrismFatalException: unknown\n";
        return EXIT_FAILURE;
    }
}
