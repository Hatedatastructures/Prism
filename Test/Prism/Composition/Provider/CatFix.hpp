/** @file CatFix.hpp @brief provider 准备和绑定测试共用的材料。 */
#pragma once

#include <Prism/Composition/Provider/ProvCat.hpp>
#include <TestSupport/Prism/ProvBind.hpp>

#include <boost/asio/io_context.hpp>

#include <memory>
#include <string>

namespace ProviderTesting
{
    namespace P = Prism::Composition::Provider;

    /** @brief 持有 provider 测试需要的事件循环、代次和账户材料。 */
    class CatFix final
    {
    public:
        /** @brief 驱动测试服务的事件循环。 */
        boost::asio::io_context Io;
        /** @brief 测试准备输入使用的代次句柄。 */
        Prism::Foundation::GenerationPin Pin = Prism::Testing::ProviderPin();
        /** @brief 测试准备输入使用的代次使用状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState =
            std::make_shared<Prism::Foundation::GenerationUseState>();
        /** @brief 测试认证使用的账户材料。 */
        std::shared_ptr<Prism::Testing::ProvAcct> Accounts =
            Prism::Testing::ProviderAccount(Prism::Account::Credential::Password("provider-password"));

        /**
         * @brief 构造 SOCKS5 provider 准备输入。
         * @param Id 实例标识。
         * @return 包含实例配置、代次和认证材料的准备输入。
         */
        auto Input(std::string Id = "socks-instance")
            -> P::Preparation
        {
            Prism::Contract::ProtConfig Protocol{Id, "socks5", "socks5", {}, {}};
            return {Pin,
                    UseState,
                    {{Protocol, true, false, {Pin, Accounts->Credentials, Accounts->Authenticator}}},
                    {}};
        }

        /**
         * @brief 创建基于测试事件循环的绑定服务。
         * @return 包含事件循环执行器和默认服务项的绑定服务。
         */
        auto Services()
            -> P::BindingServices
        {
            return {Io.get_executor(), {}, {}, {}};
        }
    };
} // namespace ProviderTesting
