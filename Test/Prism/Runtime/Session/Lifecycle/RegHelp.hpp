/** @file RegHelp.hpp @brief SessionRegistry 测试共用数据与执行器。 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Runtime/Session/Lifecycle/Registry.hpp>

#include <boost/asio/io_context.hpp>

#include <cstdint>
#include <expected>
#include <memory>
#include <string>
#include <utility>

namespace Prism::Testing::RegistrySupport
{
    /**
     * @brief 提取注册表关闭结果中的失败原因。
     * @param Result 待检查的关闭结果。
     * @return 关闭失败时返回原因，成功时返回空失败值。
     */
    [[nodiscard]] inline auto ResultFailure(const std::expected<void, Prism::Fault::Failure>& Result)
        -> Prism::Fault::Failure
    {
        if (!Result)
        {
            return Result.error();
        }
        return {};
    }

    /** @brief 在控制对象析构后驱动本地执行器上的退休命令。 */
    struct SessionRegistryTestExecutor final
    {
        /** @brief 测试控制对象使用的本地事件循环。 */
        boost::asio::io_context Io;

        /**
         * @brief 析构时重启已停止的事件循环并驱动剩余任务。
         * @note 持续存在的工作会使 run 等待；此辅助对象没有自己的截止时刻。
         */
        ~SessionRegistryTestExecutor()
        {
            if (Io.stopped())
                Io.restart();
            Io.run();
        }
    };

    /**
     * @brief 构造带固定测试字段的会话信息。
     * @param Id 用于会话和账户的标识值。
     * @return 填充了测试身份、目标和开始时间的会话信息。
     */
    inline auto MakeInfo(std::uint64_t Id)
        -> Prism::Runtime::SessionInfo
    {
        Prism::Runtime::SessionInfo Info;
        Info.Id = Id;
        Info.AccountId = Prism::AccountId{Id};
        Info.AccountRuntime = Prism::Account::AccountRuntime{Info.AccountId, 1}.RuntimeIdentity();
        Info.identity = "user-" + std::to_string(Id);
        Info.peer = "127.0.0.1";
        Info.Target = "example.com:443";
        Info.Protocol = 1;
        Info.StartedAt = Id * 100;
        return Info;
    }

    /**
     * @brief 以指定事件循环创建控制对象并注册测试会话。
     * @param Registry 接收会话的注册表。
     * @param Io 控制对象使用的事件循环，须在控制对象使用期间保持有效。
     * @param Info 待注册的会话信息。
     * @return 注册成功时返回注册句柄；注册失败时返回空句柄。
     */
    inline auto RegisterForTest(Prism::Runtime::SessionRegistry& Registry, boost::asio::io_context& Io,
        Prism::Runtime::SessionInfo Info)
        -> Prism::Runtime::SessionRegistry::Registration
    {
        return Registry.Register(std::move(Info),
            std::make_shared<Prism::Runtime::SessionControl>(Io.get_executor()));
    }
} // namespace Prism::Testing::RegistrySupport
