/** @file ProvCfg.hpp @brief Mux provider 场景共享接入与退休辅助。 */
#pragma once

#include <Prism/Contracts/Plane/StreamFactory.hpp>
#include <Prism/Contracts/Services/Stream.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>

#include <boost/asio/awaitable.hpp>

#include <expected>
#include <memory>
#include <TestSupport/Fixtures/Wire/StreamFact.hpp>
#include <utility>

namespace Prism::Testing::ConfiguredMuxProvider
{
    namespace Net = boost::asio;

    /**
     * @brief 创建拒绝拨号并使用有界字节池的测试服务。
     * @return 包含不可用出站能力和字节池的服务集合。
     */
    inline auto MakeUnavailableMuxServices()
        -> Prism::Contract::StreamServices
    {
        Prism::Contract::StreamServices Services;
        Services.Egress = Prism::Testing::UnavailableEgress();
        Services.Bytes =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 8});
        return Services;
    }

    /**
     * @brief 构造携带有界字节池的协议接入输入。
     * @param Inbound 按值传入的入站传输。
     * @param Metadata 接入元数据。
     * @return 持有传输、元数据和新字节池的输入。
     */
    [[nodiscard]] inline auto MakeStreamAcceptInput(Prism::SharedIoTransport Inbound,
        Prism::Contract::RequestMetadata Metadata = {})
        -> Prism::Contract::StreamAcceptInput
    {
        return {std::move(Inbound), std::move(Metadata),
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 8})};
    }

    /**
     * @brief 请求关闭并等待活动排空和退休。
     * @tparam TOwner 提供 Activity 和 Close 的所有者类型。
     * @param Owner 等待期间持有的所有者；空指针返回 InvalidArgument。
     * @return 排空和退休成功返回成功结果，否则返回相应错误。
     * @details Close 返回值不检查，异常映射为 IoError。
     */
    template <typename TOwner>
    auto CloseAndDrain(std::shared_ptr<TOwner> Owner)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        if (!Owner)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        decltype(Owner->Activity()) Activity;
        bool Failed = false;
        try
        {
            Activity = Owner->Activity();
        }
        catch (...)
        {
            Failed = true;
        }
        try
        {
            Owner->Close();
        }
        catch (...)
        {
            Failed = true;
        }
        if (!Activity)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
        try
        {
            const auto Drained = co_await Activity->Drain();
            if (!Drained)
                co_return std::unexpected(Drained.error());
            if (!Activity->IsRetired())
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            if constexpr (requires { Owner->IsRetired(); })
                if (!Owner->IsRetired())
                    co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            if (Failed)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
            co_return std::expected<void, Prism::Fault::Failure>{};
        }
        catch (...)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
        }
    }
} // namespace Prism::Testing::ConfiguredMuxProvider
