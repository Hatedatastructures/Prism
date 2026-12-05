/**
 * @file FwdOps.cpp
 * @brief HTTP 正向代理认证、失败映射与 Operations drain 测试。
 */
#include "FwdHelp.hpp"

#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <thread>

#include <Prism/Foundation/Utility/Diagnose/Facade.hpp>

#include <boost/system/errc.hpp>

namespace
{

    /** @brief 保存一次同步管理请求的端口及借用文本视图。 */
    struct OperationsRequest final
    {
        std::uint16_t Port;
        std::string_view MethodTarget;
        std::string_view CommandToken;
        std::string_view Body;
    };

    /**
     * @brief 通过管理 HTTP 端口发送请求并读取响应。
     * @param RequestValue 请求参数及借用文本，须保持有效直至调用返回。
     * @return 收到的字节、关闭、超时或错误状态；响应可能不完整。
     */
    [[nodiscard]] auto ReadOperationsResponse(const OperationsRequest& RequestValue)
        -> Prism::Testing::HttpForward::ReadObservation
    {
        Net::io_context Io;
        Tcp::socket Client(Io);
        boost::system::error_code Error;
        if (!Connect(Client, RequestValue.Port, &Error))
        {
            Prism::Testing::HttpForward::ReadObservation Result;
            Result.Error = Error;
            return Result;
        }
        auto Message = std::string(RequestValue.MethodTarget) +
            " HTTP/1.1\r\nHost: 127.0.0.1:" + std::to_string(RequestValue.Port) + "\r\nConnection: close\r\n";
        if (!RequestValue.CommandToken.empty())
        {
            Message.append("Authorization: Bearer ").append(RequestValue.CommandToken).append("\r\n");
        }
        if (RequestValue.Body.empty())
        {
            Message.append("Content-Length: 0\r\n\r\n");
        }
        else
        {
            Message.append("Content-Type: application/json\r\nContent-Length: ")
                .append(std::to_string(RequestValue.Body.size()))
                .append("\r\n\r\n")
                .append(RequestValue.Body);
        }
        if (!WriteAll(Client, Message))
        {
            Prism::Testing::HttpForward::ReadObservation Result;
            Result.Error = boost::system::errc::make_error_code(boost::system::errc::io_error);
            return Result;
        }
        const auto Result = ReadUntilClose(Client, IoTimeout);
        CloseSocket(Client);
        return Result;
    }

    /**
     * @brief 发送无正文的管理请求。
     * @param Port 本机管理端口。
     * @param MethodTarget 借用至调用返回的方法和目标文本。
     * @param CommandToken 借用至调用返回的可选命令令牌。
     * @return 收到的字节、关闭、超时或错误状态；响应可能不完整。
     */
    [[nodiscard]] auto ReadOperationsResponse(const std::uint16_t Port, const std::string_view MethodTarget,
                                              const std::string_view CommandToken = {})
        -> Prism::Testing::HttpForward::ReadObservation
    {
        return ReadOperationsResponse(OperationsRequest{Port, MethodTarget, CommandToken, {}});
    }

    /**
     * @brief 读取文件中的文本字节。
     * @param Path 要读取的文件路径。
     * @return 已读取的内容；打开失败或空文件均可能返回空串。
     */
    [[nodiscard]] auto ReadFileText(const std::filesystem::path& Path)
        -> std::string
    {
        std::ifstream File(Path, std::ios::binary);
        return std::string(std::istreambuf_iterator<char>(File), std::istreambuf_iterator<char>());
    }

    /**
     * @brief 原地替换文本中的首个匹配项。
     * @param[in,out] Text 待修改的文本。
     * @param Before 借用的查找文本。
     * @param After 借用的替换文本。
     * @return 找到并替换时返回 true，否则返回 false。
     */
    [[nodiscard]] auto ReplaceOnce(std::string& Text, const std::string_view Before,
                                   const std::string_view After)
        -> bool
    {
        const auto Position = Text.find(Before);
        if (Position == std::string::npos)
        {
            return false;
        }
        Text.replace(Position, Before.size(), After);
        return true;
    }

    /**
     * @brief 在响应文本中查找 Bootstrap 命令令牌。
     * @param Response 借用的响应文本。
     * @return 找到 64 字符令牌时返回副本，否则返回空值。
     * @note 此辅助函数按文本搜索，不校验十六进制字符或解析 JSON。
     */
    [[nodiscard]] auto ReadBootstrapToken(const std::string& Response)
        -> std::optional<std::string>
    {
        constexpr std::string_view Key{"\"command_token\":\""};
        const auto Begin = Response.find(Key);
        if (Begin == std::string::npos)
        {
            return std::nullopt;
        }
        const auto First = Begin + Key.size();
        const auto End = Response.find('"', First);
        if (End == std::string::npos || End - First != 64U)
        {
            return std::nullopt;
        }
        return Response.substr(First, End - First);
    }

    /**
     * @brief 从响应文本中提取十进制 OperationId。
     * @param Response 借用的响应文本。
     * @return 完整数字可解析时返回其值，否则返回空值；零值不被排除。
     * @note 此辅助函数按文本搜索，不解析 JSON。
     */
    [[nodiscard]] auto ReadOperationId(const std::string& Response)
        -> std::optional<std::uint64_t>
    {
        constexpr std::string_view Key = "\"operation\":\"";
        const auto Position = Response.find(Key);
        if (Position == std::string::npos)
            return {};
        const auto FirstDigit = Position + Key.size();
        const auto EndQuote = Response.find('"', FirstDigit);
        if (EndQuote == std::string::npos)
            return {};
        std::uint64_t Value{};
        const auto Parsed = std::from_chars(Response.data() + FirstDigit, Response.data() + EndQuote, Value);
        if (Parsed.ec != std::errc{} || Parsed.ptr != Response.data() + EndQuote)
        {
            return {};
        }
        return Value;
    }

    /**
     * @brief 按文本查找包含指定 operation 和 kind 的花括号范围。
     * @param Response 借用的响应文本。
     * @param Operation 要匹配的操作标识。
     * @param Kind 要匹配的事件种类文本。
     * @return 匹配范围的起始字节偏移；未找到时返回 string_view::npos。
     * @note 仅搜索相邻花括号，不解析 JSON 结构。
     */
    [[nodiscard]] auto FindOperationEventPosition(const std::string_view Response,
                                                  const std::uint64_t Operation, const std::string_view Kind)
        -> std::size_t
    {
        const auto OperationField = "\"operation\":\"" + std::to_string(Operation) + "\"";
        const auto KindField = "\"kind\":\"" + std::string(Kind) + "\"";
        auto Search = Response.find(OperationField);
        while (Search != std::string_view::npos)
        {
            const auto Begin = Response.rfind('{', Search);
            const auto End = Response.find('}', Search);
            if (Begin != std::string_view::npos && End != std::string_view::npos &&
                Response.substr(Begin, End - Begin + 1U).find(KindField) != std::string_view::npos)
            {
                return Begin;
            }
            Search = Response.find(OperationField, Search + OperationField.size());
        }
        return std::string_view::npos;
    }

} // namespace

TEST(HttpForwardIngress, RejectsMissingCredentialsBeforeUpstreamDial)
{
    OriginSrv Origin;
    Origin.Start(std::string{}, std::string{});

    const auto TcpPort = FindFreePort();
    auto OperationsPort = FindFreePort();
    while (OperationsPort == TcpPort)
    {
        OperationsPort = FindFreePort();
    }
    TemporaryConfiguration Configuration(TcpPort, OperationsPort);
    RunningApplication Application(Configuration.Path());
    ASSERT_TRUE(Application.Start()) << Application.Error();

    Net::io_context Io;
    Tcp::socket Client(Io);
    ASSERT_TRUE(Connect(Client, Application.Port()));
    const auto Request = "GET http://127.0.0.1:" + std::to_string(Origin.Port()) +
        "/private HTTP/1.1\r\nHost: origin.example\r\n\r\n";
    ASSERT_TRUE(WriteAll(Client, Request));

    const auto Observation = ReadUntilClose(Client);
    CloseSocket(Client);
    const auto& Response = Observation.Bytes;
    ASSERT_TRUE(Observation.Closed) << Observation.Description();
    EXPECT_NE(Response.find("HTTP/1.1 407 Proxy Authentication Required"), std::string::npos);
    EXPECT_FALSE(Origin.WaitForAccepted(std::chrono::milliseconds(250)));
    EXPECT_TRUE(WaitForResourcesEmpty(Application.OperationsPort()));
    Application.Stop();
    EXPECT_EQ(Application.ExitCode(), 0);
}

TEST(HttpForwardIngress, RelaysConnectPayloadAndResponse)
{
    OriginSrv Origin;
    constexpr std::string_view Payload = "client-tunnel-payload";
    constexpr std::string_view OriginResponse = "origin-tunnel-response";
    Origin.Start(std::string(Payload), std::string(OriginResponse));

    const auto TcpPort = FindFreePort();
    auto OperationsPort = FindFreePort();
    while (OperationsPort == TcpPort)
    {
        OperationsPort = FindFreePort();
    }
    TemporaryConfiguration Configuration(TcpPort, OperationsPort);
    RunningApplication Application(Configuration.Path());
    ASSERT_TRUE(Application.Start()) << Application.Error();

    Net::io_context Io;
    Tcp::socket Client(Io);
    ASSERT_TRUE(Connect(Client, Application.Port()));
    const auto Request = "CONNECT 127.0.0.1:" + std::to_string(Origin.Port()) +
        " HTTP/1.1\r\nHost: 127.0.0.1:" + std::to_string(Origin.Port()) +
        "\r\nProxy-Authorization: " + std::string(ProxyAuthorization) + "\r\n\r\n" + std::string(Payload);
    ASSERT_TRUE(WriteAll(Client, Request));

    const auto Observation = ReadUntilClose(Client);
    CloseSocket(Client);
    const auto& Response = Observation.Bytes;
    ASSERT_TRUE(Observation.Closed) << Observation.Description();
    EXPECT_NE(Response.find("HTTP/1.1 200 Connection Established"), std::string::npos);
    EXPECT_TRUE(Response.ends_with(OriginResponse));
    ASSERT_TRUE(Origin.WaitForAccepted(IoTimeout));
    ASSERT_TRUE(Origin.WaitForComplete(IoTimeout));
    EXPECT_EQ(Origin.Captured(), Payload);
    EXPECT_TRUE(Origin.Extra().empty());
    EXPECT_TRUE(WaitForResourcesEmpty(Application.OperationsPort()));
    Application.Stop();
    EXPECT_EQ(Application.ExitCode(), 0);
}

TEST(HttpForwardIngress, MapsUpstreamDialFailureToBadGateway)
{
    const auto UnusedPort = FindFreePort();
    auto TcpPort = FindFreePort();
    while (TcpPort == UnusedPort)
    {
        TcpPort = FindFreePort();
    }
    auto OperationsPort = FindFreePort();
    while (OperationsPort == TcpPort || OperationsPort == UnusedPort)
    {
        OperationsPort = FindFreePort();
    }
    TemporaryConfiguration Configuration(TcpPort, OperationsPort);
    RunningApplication Application(Configuration.Path());
    ASSERT_TRUE(Application.Start()) << Application.Error();

    Net::io_context Io;
    Tcp::socket Client(Io);
    ASSERT_TRUE(Connect(Client, Application.Port()));
    const auto Request = "GET http://127.0.0.1:" + std::to_string(UnusedPort) +
        "/unreachable HTTP/1.1\r\nHost: unreachable\r\n"
        "Proxy-Authorization: " +
        std::string(ProxyAuthorization) + "\r\n\r\n";
    ASSERT_TRUE(WriteAll(Client, Request));

    const auto Observation = ReadUntilClose(Client, DialFailureTimeout);
    CloseSocket(Client);
    const auto& Response = Observation.Bytes;
    EXPECT_TRUE(Observation.Closed) << Observation.Description();
    EXPECT_NE(Response.find("HTTP/1.1 502 Bad Gateway"), std::string::npos);
    OperationsDrainObservation Drain;
    EXPECT_TRUE(WaitForResourcesEmpty(Application.OperationsPort(), DialFailureTimeout, &Drain))
        << Drain.Description();
    Application.Stop();
    EXPECT_EQ(Application.ExitCode(), 0);
}

TEST(HttpForwardIngress, PropagatesUpstreamCloseAndDrainsSession)
{
    OriginSrv Origin;
    const auto OriginHost = MakeOriginHost(Origin.Port());
    const auto Expected = "GET /close HTTP/1.1\r\nHost: " + OriginHost + "\r\n\r\n";
    Origin.Start(Expected, {});

    const auto TcpPort = FindFreePort();
    auto OperationsPort = FindFreePort();
    while (OperationsPort == TcpPort)
    {
        OperationsPort = FindFreePort();
    }
    TemporaryConfiguration Configuration(TcpPort, OperationsPort);
    RunningApplication Application(Configuration.Path());
    ASSERT_TRUE(Application.Start()) << Application.Error();

    Net::io_context Io;
    Tcp::socket Client(Io);
    ASSERT_TRUE(Connect(Client, Application.Port()));
    const auto Request = "GET http://" + OriginHost +
        "/close HTTP/1.1\r\nHost: ignored.example\r\n"
        "Proxy-Authorization: " +
        std::string(ProxyAuthorization) + "\r\n\r\n";
    ASSERT_TRUE(WriteAll(Client, Request));

    const auto Observation = ReadUntilClose(Client);
    CloseSocket(Client);
    const auto& Response = Observation.Bytes;
    ASSERT_TRUE(Observation.Closed) << Observation.Description();
    EXPECT_TRUE(Response.empty());
    ASSERT_TRUE(Origin.WaitForAccepted(IoTimeout));
    ASSERT_TRUE(Origin.WaitForComplete(IoTimeout));
    EXPECT_EQ(Origin.Captured(), Expected);
    EXPECT_TRUE(WaitForResourcesEmpty(Application.OperationsPort()));
    Application.Stop();
    EXPECT_EQ(Application.ExitCode(), 0);
}

TEST(HttpForwardIngress, DoesNotRelayPipelinedFollowupWithoutASecondAdmission)
{
    OriginSrv Origin;
    const auto OriginHost = MakeOriginHost(Origin.Port());
    const auto FirstRequest =
        "POST /first HTTP/1.1\r\nHost: " + OriginHost + "\r\nContent-Length: 3\r\n\r\none";
    Origin.Start(FirstRequest, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nfirst");

    const auto TcpPort = FindFreePort();
    auto OperationsPort = FindFreePort();
    while (OperationsPort == TcpPort)
    {
        OperationsPort = FindFreePort();
    }
    TemporaryConfiguration Configuration(TcpPort, OperationsPort);
    RunningApplication Application(Configuration.Path());
    ASSERT_TRUE(Application.Start()) << Application.Error();

    Net::io_context Io;
    Tcp::socket Client(Io);
    ASSERT_TRUE(Connect(Client, Application.Port()));
    const auto First = "POST http://" + OriginHost +
        "/first HTTP/1.1\r\nHost: ignored.example\r\n"
        "Proxy-Authorization: " +
        std::string(ProxyAuthorization) + "\r\nContent-Length: 3\r\n\r\none";
    constexpr std::string_view Followup = "GET /second HTTP/1.1\r\nHost: second.example\r\n\r\n";
    ASSERT_TRUE(WriteAll(Client, First + std::string(Followup)));

    const auto Observation = ReadUntilClose(Client);
    CloseSocket(Client);
    const auto& Response = Observation.Bytes;
    ASSERT_TRUE(Observation.Closed) << Observation.Description();
    const auto UpstreamAccepted = Origin.WaitForAccepted(std::chrono::milliseconds(250));
    if (UpstreamAccepted)
    {
        ASSERT_TRUE(Origin.WaitForComplete(IoTimeout));
        EXPECT_EQ(Origin.Captured(), FirstRequest);
        EXPECT_TRUE(Origin.Extra().empty());
        EXPECT_NE(Response.find("HTTP/1.1 200 OK"), std::string::npos);
    }
    else
    {
        EXPECT_TRUE(Response.empty() || Response.find("HTTP/1.1 400") != std::string::npos);
    }
    EXPECT_TRUE(WaitForResourcesEmpty(Application.OperationsPort()));
    Application.Stop();
    EXPECT_EQ(Application.ExitCode(), 0);
}

TEST(HttpForwardIngress, RejectsHttpsAbsoluteFormWithoutCleartextDial)
{
    OriginSrv Origin;
    Origin.Start(std::string{}, std::string{});

    const auto TcpPort = FindFreePort();
    auto OperationsPort = FindFreePort();
    while (OperationsPort == TcpPort)
    {
        OperationsPort = FindFreePort();
    }
    TemporaryConfiguration Configuration(TcpPort, OperationsPort);
    RunningApplication Application(Configuration.Path());
    ASSERT_TRUE(Application.Start()) << Application.Error();

    Net::io_context Io;
    Tcp::socket Client(Io);
    ASSERT_TRUE(Connect(Client, Application.Port()));
    const auto Request = "GET https://127.0.0.1:" + std::to_string(Origin.Port()) +
        "/secure HTTP/1.1\r\nHost: ignored.example\r\n"
        "Proxy-Authorization: " +
        std::string(ProxyAuthorization) + "\r\n\r\n";
    ASSERT_TRUE(WriteAll(Client, Request));

    const auto Observation = ReadUntilClose(Client);
    CloseSocket(Client);
    const auto& Response = Observation.Bytes;
    ASSERT_TRUE(Observation.Closed) << Observation.Description();
    EXPECT_NE(Response.find("HTTP/1.1 400"), std::string::npos);
    EXPECT_FALSE(Origin.WaitForAccepted(std::chrono::milliseconds(250)));
    EXPECT_TRUE(WaitForResourcesEmpty(Application.OperationsPort()));
    Application.Stop();
    EXPECT_EQ(Application.ExitCode(), 0);
}

TEST(HttpForwardOperations, WorkerDrainReturnsOperationIdAndTrueTerminalReceipt)
{
    const auto TcpPort = FindFreePort();
    auto OperationsPort = FindFreePort();
    while (OperationsPort == TcpPort)
    {
        OperationsPort = FindFreePort();
    }
    TemporaryConfiguration Configuration(TcpPort, OperationsPort);
    RunningApplication Application(Configuration.Path());
    ASSERT_TRUE(Application.Start()) << Application.Error();

    const auto Bootstrap = ReadOperationsResponse(Application.OperationsPort(), "GET /Operations/Bootstrap");
    ASSERT_TRUE(Bootstrap.Closed) << Bootstrap.Description();
    const auto Token = ReadBootstrapToken(Bootstrap.Bytes);
    ASSERT_TRUE(Token);
    const auto Accepted = ReadOperationsResponse(
        Application.OperationsPort(), "POST /Operations/Drain?worker=1&force=false&correlation=701", *Token);
    ASSERT_TRUE(Accepted.Closed) << Accepted.Description();
    ASSERT_NE(Accepted.Bytes.find("HTTP/1.1 202"), std::string::npos) << Accepted.Description();
    ASSERT_NE(Accepted.Bytes.find("\"status\":\"accepted\""), std::string::npos);
    EXPECT_NE(Accepted.Bytes.find("\"worker\":\"1\""), std::string::npos);
    const auto Operation = ReadOperationId(Accepted.Bytes);
    ASSERT_TRUE(Operation);
    ASSERT_NE(*Operation, 0U);

    bool TerminalCompleted = false;
    const auto Deadline = std::chrono::steady_clock::now() + IoTimeout;
    while (std::chrono::steady_clock::now() < Deadline && !TerminalCompleted)
    {
        const auto Status = ReadOperationsResponse(Application.OperationsPort(),
                                                   "GET /Operations/Operations/" +
                                                       std::to_string(*Operation) + "?correlation=702");
        const auto StatusOperation = ReadOperationId(Status.Bytes);
        TerminalCompleted = Status.Closed && StatusOperation && *StatusOperation == *Operation &&
            Status.Bytes.find("\"status\":\"completed\"") != std::string::npos;
        if (!TerminalCompleted)
        {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    }
    EXPECT_TRUE(TerminalCompleted);

    auto AcceptedEvent = std::string_view::npos;
    auto TerminalEvent = std::string_view::npos;
    while (std::chrono::steady_clock::now() < Deadline &&
           (AcceptedEvent == std::string_view::npos || TerminalEvent == std::string_view::npos))
    {
        const auto Events =
            ReadOperationsResponse(Application.OperationsPort(), "GET /Operations/Events?correlation=704");
        if (Events.Closed)
        {
            AcceptedEvent = FindOperationEventPosition(Events.Bytes, *Operation, "operation_accepted");
            TerminalEvent = FindOperationEventPosition(Events.Bytes, *Operation, "operation_completed");
        }
        if (AcceptedEvent == std::string_view::npos || TerminalEvent == std::string_view::npos)
        {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    }
    ASSERT_NE(AcceptedEvent, std::string_view::npos);
    ASSERT_NE(TerminalEvent, std::string_view::npos);
    EXPECT_LT(AcceptedEvent, TerminalEvent);

    const auto Workers =
        ReadOperationsResponse(Application.OperationsPort(), "GET /Operations/Workers?id=1&correlation=703");
    ASSERT_TRUE(Workers.Closed) << Workers.Description();
    EXPECT_NE(Workers.Bytes.find("\"accepting\":false"), std::string::npos);
    EXPECT_NE(Workers.Bytes.find("\"active_tasks\":\"0\""), std::string::npos);
    Application.Stop();
    EXPECT_EQ(Application.ExitCode(), 0);
}

TEST(HttpForwardOperations, HotReloadPublishesNewDiagnoseRenderEpoch)
{
    const auto TcpPort = FindFreePort();
    auto OperationsPort = FindFreePort();
    while (OperationsPort == TcpPort)
    {
        OperationsPort = FindFreePort();
    }
    const auto LogDirectory = (std::filesystem::temp_directory_path() /
                               ("PrismDiagnoseReload-" +
                                std::to_string(std::chrono::steady_clock::now().time_since_epoch().count())))
                                  .generic_string();
    TemporaryConfiguration Configuration(TcpPort, OperationsPort,
                                         TemporaryConfigurationOptions{.LogDirectory = LogDirectory,
                                                                       .LogFileName = "prism.log",
                                                                       .HotReloadEnabled = true,
                                                                       .IncludeTestAccount = false});
    RunningApplication Application(Configuration.Path());
    ASSERT_TRUE(Application.Start()) << Application.Error();

    const auto OldContext = Prism::Diagnose::CaptureCurrentContext();
    const auto Before = Prism::Diagnose::Info(OldContext, "A5ReloadHumanMarker");
    ASSERT_EQ(Before.Status, Prism::Diagnose::SubmissionStatus::Accepted);

    const auto Bootstrap = ReadOperationsResponse(Application.OperationsPort(), "GET /Operations/Bootstrap");
    ASSERT_TRUE(Bootstrap.Closed) << Bootstrap.Description();
    const auto Token = ReadBootstrapToken(Bootstrap.Bytes);
    ASSERT_TRUE(Token);

    auto CandidateConfiguration = ReadFileText(Configuration.Path());
    ASSERT_FALSE(CandidateConfiguration.empty());
    ASSERT_TRUE(ReplaceOnce(CandidateConfiguration, "\"Level\": \"Trace\"", "\"Level\":\"Error\""));
    ASSERT_TRUE(ReplaceOnce(CandidateConfiguration, "\"FileName\": \"prism.log\"",
                            "\"FileName\":\"reload-prism.log\""));
    ASSERT_TRUE(ReplaceOnce(CandidateConfiguration, "\"RenderMode\": \"CompactHuman\"",
                            "\"RenderMode\":\"Structured\""));
    const auto Body = std::string("{\"mode\":\"apply\",\"base_generation\":\"1\",\"configuration\":") +
        CandidateConfiguration + "}";
    const auto Accepted = ReadOperationsResponse(
        OperationsRequest{Application.OperationsPort(), "POST /Operations/Reload", *Token, Body});
    ASSERT_TRUE(Accepted.Closed) << Accepted.Description();
    ASSERT_NE(Accepted.Bytes.find("HTTP/1.1 202"), std::string::npos)
        << Accepted.Description() << " response=" << Accepted.Bytes;
    ASSERT_NE(Accepted.Bytes.find("\"status\":\"accepted\""), std::string::npos);
    const auto Operation = ReadOperationId(Accepted.Bytes);
    ASSERT_TRUE(Operation);

    bool Completed = false;
    std::string LastStatusBytes;
    const auto Deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(5000);
    while (std::chrono::steady_clock::now() < Deadline && !Completed)
    {
        const auto Status = ReadOperationsResponse(Application.OperationsPort(),
                                                   "GET /Operations/Operations/" +
                                                       std::to_string(*Operation) + "?correlation=812");
        LastStatusBytes = Status.Bytes;
        const auto StatusOperation = ReadOperationId(Status.Bytes);
        Completed = Status.Closed && StatusOperation && *StatusOperation == *Operation &&
            Status.Bytes.find("\"status\":\"completed\"") != std::string::npos;
        if (!Completed)
        {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    }
    ASSERT_TRUE(Completed) << "response=" << LastStatusBytes;

    const auto Retained = Prism::Diagnose::Error(OldContext, "A5ReloadRetainedHumanMarker");
    ASSERT_EQ(Retained.Status, Prism::Diagnose::SubmissionStatus::Accepted);
    const auto After =
        Prism::Diagnose::Error(Prism::Diagnose::LogContext::Empty(), "A5ReloadStructuredMarker");
    ASSERT_EQ(After.Status, Prism::Diagnose::SubmissionStatus::Accepted);
    Application.Stop();
    ASSERT_EQ(Application.ExitCode(), 0);

    std::size_t HumanMarkerFiles = 0;
    std::size_t StructuredMarkerFiles = 0;
    for (const auto& Entry : std::filesystem::directory_iterator(LogDirectory))
    {
        if (!Entry.is_regular_file())
        {
            continue;
        }
        const auto Contents = ReadFileText(Entry.path());
        if (Contents.find("A5ReloadHumanMarker") != std::string::npos ||
            Contents.find("A5ReloadRetainedHumanMarker") != std::string::npos)
        {
            ++HumanMarkerFiles;
            EXPECT_NE(Contents.find("A5ReloadHumanMarker"), std::string::npos);
            EXPECT_NE(Contents.find("A5ReloadRetainedHumanMarker"), std::string::npos);
            EXPECT_EQ(Contents.find("\"Message\""), std::string::npos);
            EXPECT_EQ(Contents.find("A5ReloadStructuredMarker"), std::string::npos);
        }
        if (Contents.find("A5ReloadStructuredMarker") != std::string::npos)
        {
            ++StructuredMarkerFiles;
            EXPECT_NE(Contents.find("\"Message\":\"A5ReloadStructuredMarker\""), std::string::npos);
            EXPECT_EQ(Contents.find("A5ReloadHumanMarker"), std::string::npos);
        }
    }
    EXPECT_EQ(HumanMarkerFiles, 1U);
    EXPECT_EQ(StructuredMarkerFiles, 1U);
    const auto OldSink = ReadFileText(std::filesystem::path(LogDirectory) / "prism.log");
    const auto NewSink = ReadFileText(std::filesystem::path(LogDirectory) / "reload-prism.log");
    EXPECT_NE(OldSink.find("A5ReloadHumanMarker"), std::string::npos);
    EXPECT_NE(OldSink.find("A5ReloadRetainedHumanMarker"), std::string::npos);
    EXPECT_EQ(OldSink.find("A5ReloadStructuredMarker"), std::string::npos);
    EXPECT_NE(NewSink.find("A5ReloadStructuredMarker"), std::string::npos);
    EXPECT_EQ(NewSink.find("A5ReloadHumanMarker"), std::string::npos);
}
