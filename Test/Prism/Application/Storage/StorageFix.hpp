/** @file StorageFix.hpp @brief 存储用例共享真实临时目录与完整协程驱动，不运行网络服务。 */
#pragma once
#include <Prism/Application/Storage/StoreRun.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <chrono>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <optional>
#include <random>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <gtest/gtest.h>

namespace Prism::StorageTests
{
    /** @brief 拥有隔离存储目录并驱动存储协程的测试夹具。 */
    class StorageFix : public ::testing::Test
    {
    public:
        /** @brief 创建唯一的临时目录；创建失败时抛出文件系统异常。 */
        StorageFix()
        {
            std::random_device Random;
            const auto Root = std::filesystem::temp_directory_path();
            std::uint64_t Attempt = 0U;
            for (;;)
            {
                Directory = Root /
                    ("PrismStorageTest-" + std::to_string(Random()) + "-" + std::to_string(Random()) + "-" +
                     std::to_string(Attempt++));
                std::error_code CreateError;
                if (std::filesystem::create_directory(Directory, CreateError))
                    return;
                if (CreateError == std::errc::file_exists)
                    continue;
                if (CreateError)
                    throw std::filesystem::filesystem_error("create Prism storage test directory", Directory,
                                                            CreateError);
                std::error_code ExistsError;
                if (std::filesystem::exists(Directory, ExistsError) && !ExistsError)
                    continue;
                if (ExistsError)
                    throw std::filesystem::filesystem_error("check Prism storage test directory", Directory,
                                                            ExistsError);
                throw std::filesystem::filesystem_error("create Prism storage test directory", Directory,
                                                        std::make_error_code(std::errc::io_error));
            }
        }

        /** @brief 尝试关闭存储、等待工作线程并移除目录，清理失败记录测试失败。 */
        ~StorageFix() override
        {
            bool ShutdownFailed = false;
            bool ShutdownThrew = false;
            bool JoinThrew = false;
            bool RemoveThrew = false;
            int ShutdownCode = 0;
            std::error_code RemoveError;
            if (Owner)
            {
                try
                {
                    const auto Result = Run(Owner->Shutdown());
                    if (!Result)
                    {
                        ShutdownFailed = true;
                        ShutdownCode = static_cast<int>(Result.error().Code);
                    }
                }
                catch (...)
                {
                    ShutdownThrew = true;
                }
                try
                {
                    Owner->Join();
                }
                catch (...)
                {
                    JoinThrew = true;
                }
            }
            try
            {
                std::filesystem::remove_all(Directory, RemoveError);
            }
            catch (...)
            {
                RemoveThrew = true;
            }
            Owner.reset();
            if (RemoveError || RemoveThrew)
            {
                RemoveError.clear();
                RemoveThrew = false;
                try
                {
                    std::filesystem::remove_all(Directory, RemoveError);
                }
                catch (...)
                {
                    RemoveThrew = true;
                }
            }
            if (ShutdownFailed)
                ADD_FAILURE() << "StorageRuntime shutdown returned Fault code " << ShutdownCode;
            if (ShutdownThrew)
                ADD_FAILURE() << "StorageRuntime shutdown threw during fixture cleanup";
            if (JoinThrew)
                ADD_FAILURE() << "StorageRuntime join threw during fixture cleanup";
            if (RemoveThrew)
                ADD_FAILURE() << "Removing the isolated storage test directory threw";
            if (RemoveError)
                ADD_FAILURE() << "Removing the isolated storage test directory failed: "
                              << RemoveError.message();
        }

        /**
         * @brief 驱动存储协程并返回其结果。
         * @tparam Result 协程结果类型。
         * @param Work 按值移交的存储协程。
         * @return 协程结果；协程异常或未完成时抛出异常。
         */
        template <class Result>
        auto Run(boost::asio::awaitable<Result> Work)
            -> Result
        {
            Context.restart();
            std::optional<Result> Value;
            std::exception_ptr Error;
            boost::asio::co_spawn(Context, std::move(Work),
                                  [&](std::exception_ptr Failure, Result Output)
                                  {
                                      Error = Failure;
                                      Value.emplace(std::move(Output));
                                  });
            Context.run();
            if (Error)
                std::rethrow_exception(Error);
            if (!Value)
                throw std::runtime_error("storage operation did not complete");
            return std::move(*Value);
        }

        /**
         * @brief 打开当前测试目录中的存储。
         * @param Incarnation 按值移交的进程代次。
         * @note 打开失败时抛出错误。
         */
        auto Open(std::string Incarnation = "test-first")
            -> void
        {
            auto Value = Run(Application::Storage::StoreRun::Open({Directory, std::move(Incarnation)}));
            if (!Value)
                throw std::system_error(Fault::ToNative(Value.error()));
            Owner = std::move(*Value);
        }

        /**
         * @brief 关闭已打开的存储并等待工作线程，关闭失败时抛出错误。
         * @note 调用前须已成功打开存储且 Owner 仍有效。
         */
        auto Close()
            -> void
        {
            auto Result = Run(Owner->Shutdown());
            if (!Result)
                throw std::system_error(Fault::ToNative(Result.error()));
            Owner->Join();
            Owner.reset();
        }

        /** @brief 驱动调用方协程的事件循环。 */
        boost::asio::io_context Context;
        /** @brief 此夹具拥有的临时目录。 */
        std::filesystem::path Directory;
        /** @brief 当前打开的存储运行时。 */
        std::shared_ptr<Application::Storage::StoreRun> Owner;
    };
}
