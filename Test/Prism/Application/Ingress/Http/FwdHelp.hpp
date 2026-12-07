/**
 * @file FwdHelp.hpp
 * @brief 提供 HTTP 正向代理入口测试的共享夹具和别名。
 */
#pragma once

#include <gtest/gtest.h>

#include "../Tls/HttpClient.hpp"
#include "../Tls/OriginSrv.hpp"
#include "HttpApp.hpp"

namespace
{

    namespace Net = boost::asio;
    /** @brief 正向代理测试共用的 TCP 协议类型。 */
    using Tcp = Net::ip::tcp;
    namespace Fixture = Prism::Testing::HttpForward;

    using Fixture::CloseSocket;
    using Fixture::Connect;
    using Fixture::DialFailureTimeout;
    using Fixture::FindFreePort;
    using Fixture::IoTimeout;
    using Fixture::MakeOriginHost;
    using Fixture::OperationsDrainObservation;
    using Fixture::OriginCloseMode;
    using Fixture::OriginSrv;
    using Fixture::ProxyAuthorization;
    using Fixture::ReadUntilClose;
    using Fixture::RunningApplication;
    using Fixture::TemporaryConfiguration;
    using Fixture::TemporaryConfigurationOptions;
    using Fixture::WaitForResourcesEmpty;
    using Fixture::WriteAll;

} // namespace
