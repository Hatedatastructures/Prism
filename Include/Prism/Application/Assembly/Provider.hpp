/** @file Provider.hpp @brief Application 到 Composition 的 provider 装配接口。 */
#pragma once

#include <Prism/Application/App.hpp>
#include <Prism/Composition/Provider/ProvCat.hpp>

#include <expected>

namespace Prism::Application::Assembly
{

    /**
     * @brief 编译、冻结并绑定协议 provider 目录。
     * @param Input 按值接管的 provider 配置。
     * @param Services 按值接管的绑定服务。
     * @return 成功返回已绑定目录；准备、冻结或绑定失败时返回启动错误。
     */
    [[nodiscard]] auto BuildProviderCatalog(Prism::Composition::Provider::ConfigurationInput Input,
                                            Prism::Composition::Provider::BindingServices Services)
        -> std::expected<Prism::Composition::Provider::BoundCat, StartupError>;

} // namespace Prism::Application::Assembly
