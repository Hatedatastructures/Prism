/**
 * @file ParserTest.cpp
 * @brief Operations HTTP 请求解析与安全头验证测试。
 */

#include <gtest/gtest.h>

#include <Prism/Operations/Routes/ReqParser.hpp>

/** @brief 检查重复 Host、Origin 和 Authorization 被拒绝。 */
TEST(Task10OperationsHttpParser, RejectsRepeatedSecurityHeaders)
{
    Prism::Operations::HttpReq Request;
    EXPECT_EQ(Prism::Operations::RequestParserDetail::ParseRequest(
                  "GET /Operations/Health HTTP/1.1\r\nHost: 127.0.0.1:9090\r\n"
                  "Host: 127.0.0.1:9090\r\n\r\n",
                  Request),
              Prism::Operations::RequestParserDetail::ParseStatus::Malformed);
    EXPECT_EQ(Prism::Operations::RequestParserDetail::ParseRequest(
                  "GET /Operations/Health HTTP/1.1\r\nHost: 127.0.0.1:9090\r\n"
                  "Origin: http://127.0.0.1:9090\r\nOrigin: http://127.0.0.1:9090\r\n\r\n",
                  Request),
              Prism::Operations::RequestParserDetail::ParseStatus::Malformed);
    EXPECT_EQ(Prism::Operations::RequestParserDetail::ParseRequest(
                  "POST /Operations/Reload HTTP/1.1\r\nHost: 127.0.0.1:9090\r\n"
                  "Authorization: Bearer one\r\nAuthorization: Bearer two\r\n"
                  "Content-Length: 0\r\n\r\n",
                  Request),
              Prism::Operations::RequestParserDetail::ParseStatus::Malformed);
}

/** @brief 检查不允许正文的路径、方法或内容类型被拒绝。 */
TEST(Task10OperationsHttpParser, RejectsUnauthorizedBodyAfterHeaders)
{
    Prism::Operations::HttpReq Request;
    EXPECT_EQ(Prism::Operations::RequestParserDetail::ParseRequest(
                  "GET /Operations/Health HTTP/1.1\r\nHost: 127.0.0.1:9090\r\n"
                  "Content-Length: 1\r\n\r\n",
                  Request),
              Prism::Operations::RequestParserDetail::ParseStatus::Malformed);
    EXPECT_EQ(Prism::Operations::RequestParserDetail::ParseRequest(
                  "POST /Operations/Health HTTP/1.1\r\nHost: 127.0.0.1:9090\r\n"
                  "Content-Type: application/json\r\nContent-Length: 1\r\n\r\n",
                  Request),
              Prism::Operations::RequestParserDetail::ParseStatus::Malformed);
    EXPECT_EQ(Prism::Operations::RequestParserDetail::ParseRequest(
                  "POST /Operations/Reload HTTP/1.1\r\nHost: 127.0.0.1:9090\r\n"
                  "Content-Type: text/plain\r\nContent-Length: 1\r\n\r\n",
                  Request),
              Prism::Operations::RequestParserDetail::ParseStatus::Malformed);
}

/** @brief 检查符合正文条件的重载请求在正文到达前保持未完成。 */
TEST(Task10OperationsHttpParser, KeepsAuthorizedBodyIncompleteUntilBodyArrives)
{
    Prism::Operations::HttpReq Request;
    EXPECT_EQ(Prism::Operations::RequestParserDetail::ParseRequest(
                  "POST /Operations/Reload HTTP/1.1\r\nHost: 127.0.0.1:9090\r\n"
                  "Content-Type: application/json\r\nContent-Length: 2\r\n\r\n",
                  Request),
              Prism::Operations::RequestParserDetail::ParseStatus::Incomplete);
}
