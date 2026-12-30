/**
 * @file AcceptKit.hpp
 * @brief Mux root 测试输入和真实父任务 owner。
 */
#pragma once

#include <Prism/Contracts/Plane/StreamFactory.hpp>
#include <Prism/Infra/Lifecycle/TaskRegistry.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>

#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <expected>
#include <memory>
#include <utility>

namespace Prism::Testing::MuxAcceptSupport
{
    /** @brief Boost.Asio 网络命名空间别名。 */
    namespace Net = boost::asio;

    /** @brief 根任务取消和释放使用的单槽通道。 */
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 保存根任务登记及其子任务作用域。 */
    struct RootParentTask final
    {
        /** @brief 持有已提交根任务的注册表。 */
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Registry;

        /** @brief 根任务创建的子任务作用域。 */
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Children;

        /** @brief 已提交根任务的生命周期身份。 */
        Prism::Lifecycle::TaskIdentity Identity;
    };

    /**
     * @brief 等待根任务的取消信号。
     * @param Release 发出根任务取消通知的共享通道。
     * @return 等待根任务收到并处理取消通知。
     */
    inline auto WaitForRootParentTask(std::shared_ptr<Signal> Release)
        -> Net::awaitable<void>
    {
        co_await Release->async_receive(Net::use_awaitable);
    }

    /**
     * @brief 用活动任务构造 Mux root 的父任务作用域与身份。
     * @param Executor 任务注册表使用的执行器。
     * @param Context 父任务上下文。
     * @param Failure 子任务作用域的失败处理器。
     * @return 等待任务提交，成功返回父任务资源；提交失败返回错误。
     */
    [[nodiscard]] inline auto CreateRootParentTask(Net::any_io_executor Executor,
        Prism::Lifecycle::TaskContext Context, Prism::Lifecycle::TaskRegistry::FailureHandler Failure)
        -> Net::awaitable<std::expected<RootParentTask, Prism::Fault::Failure>>
    {
        auto Registry = std::make_shared<Prism::Lifecycle::TaskRegistry>(Executor);
        auto Children = Registry->CreateChild(std::move(Failure));
        auto Release = std::make_shared<Signal>(Executor, 1U);
        Prism::Lifecycle::TaskRequest Request;
        Request.Context = Context;
        Request.StartOnSubmit = true;
        Request.Cancel = [Release] { (void)Release->try_send(boost::system::error_code{}); };
        const auto Task = Registry->SpawnTracked(std::move(Request), WaitForRootParentTask(Release));
        if (!Task)
            co_return std::unexpected(Task.error());
        co_return RootParentTask{std::move(Registry), std::move(Children), Task->Identity()};
    }

    /**
     * @brief 请求父任务取消并等待任务注册表排空。
     * @param Registry 按值持有的任务注册表。
     * @return 等待排空结束，成功返回空结果，失败返回错误。
     */
    [[nodiscard]] inline auto DrainRootParentTask(std::shared_ptr<Prism::Lifecycle::TaskRegistry> Registry)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        (void)Registry->Cancel();
        co_return co_await Registry->Drain();
    }

    /**
     * @brief 为 Mux root owner 用例构造带真实有界字节池的输入。
     * @param Inbound 测试 fixture 移交的入站传输 owner。
     * @param Bytes 测试 fixture 与 root relay 共用的有界字节池 owner。
     * @return 包含空元数据并与 root relay 共用字节池的 StreamFactory 输入。
     */
    [[nodiscard]] inline auto MakeMuxRootAcceptInput(Prism::SharedIoTransport Inbound,
        std::shared_ptr<Prism::Memory::BytePool> Bytes)
        -> Prism::Contract::StreamAcceptInput
    {
        return {std::move(Inbound), {}, std::move(Bytes)};
    }

    /**
     * @brief 为真实 Mux root 负载用例构造带真实有界字节池的输入。
     * @param Inbound 测试 fixture 移交的入站传输 owner。
     * @param Metadata 测试 fixture 收集的请求元数据快照。
     * @param Bytes 测试 fixture 与 root relay 共用的有界字节池 owner。
     * @return 包含元数据和共享字节池的 StreamFactory 输入。
     */
    [[nodiscard]] inline auto MakeRealRootAcceptInput(Prism::SharedIoTransport Inbound,
        Prism::Contract::RequestMetadata Metadata, std::shared_ptr<Prism::Memory::BytePool> Bytes)
        -> Prism::Contract::StreamAcceptInput
    {
        return {std::move(Inbound), std::move(Metadata), std::move(Bytes)};
    }
} // namespace Prism::Testing::MuxAcceptSupport
