/**
 * @file PrismMain.cpp
 * @brief Prism 独立进程入口与当前可执行路径解析。
 */

#include <Prism/Application/App.hpp>
#include <Prism/Infra/Fault/Failure.hpp>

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
#elif defined(__APPLE__)
// GCC 14 无法解析 macOS SDK 中 dyld.h 间接引入的 Mach 断言。
extern "C" int _NSGetExecutablePath(char* Buffer, std::uint32_t* BufferSize);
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
        Options.OperationsWebDirectory = Executable->parent_path().parent_path() / "Web";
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
