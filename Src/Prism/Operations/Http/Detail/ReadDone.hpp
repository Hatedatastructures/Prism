/**
 * @file ReadDone.hpp
 * @brief Operations HTTP socket read completion 与请求解析的私有边界。
 */
#pragma once

#include <Prism/Operations/Http/Limits.hpp>
#include <Prism/Operations/HttpReq.hpp>
#include <Prism/Operations/Routes/ReqParser.hpp>

#include <boost/system/error_code.hpp>

#include <cstddef>
#include <span>
#include <string>

namespace Prism::Operations::HttpConnection::Detail
{

    /** @brief 保存请求读取期间累积的字节和解析状态。 */
    struct RequestReadState final
    {
        /** @brief 已接收并拥有的请求字节。 */
        std::string Bytes;
        /** @brief 最近一次解析得到的请求；其中视图借用 Bytes。 */
        HttpReq Parsed;
        /** @brief 最近一次请求解析状态。 */
        RequestParserDetail::ParseStatus Status{RequestParserDetail::ParseStatus::Incomplete};
    };

    /** @brief 描述一次读取交付的借用字节和错误码。 */
    struct ReadDone final
    {
        /** @brief 本次完成借用的字节；调用期间须保持有效。 */
        std::span<const char> Bytes;
        /** @brief 本次读取携带的原生终态，可以与字节同时出现。 */
        boost::system::error_code Error;
    };

    /** @brief 读取完成后连接 owner 应采取的下一步。 */
    enum class ReadAction
    {
        /** @brief 请求尚不完整且本次取得字节，继续读取。 */
        Continue,
        /** @brief 已解析出完整请求或无效请求。 */
        Parsed,
        /** @brief 请求字节或解析结果超过上限。 */
        Oversized,
        /** @brief 请求尚不完整且读取携带终态。 */
        Terminal,
        /** @brief 请求不完整，且本次没有字节或终态。 */
        NoProgress,
    };

    /** @brief 保存处理一次读取完成后的动作、解析状态和终止错误。 */
    struct ReadDoneResult final
    {
        /** @brief 连接 owner 应采取的动作。 */
        ReadAction Action{ReadAction::NoProgress};
        /** @brief 本次处理后的解析状态。 */
        RequestParserDetail::ParseStatus Status{RequestParserDetail::ParseStatus::Incomplete};
        /** @brief 与本次读取同时交付的原生终态。 */
        boost::system::error_code Terminal;
    };

    /**
     * @brief 先提交同次读取字节并解析，再按解析状态与 native terminal 选择 owner 动作。
     * @param State 借用并更新的请求缓冲与解析结果；视图依赖 Bytes 存活且不被修改。
     * @param Completion 借用的本次读取字节及终态；超限时字节不追加，其他情况返回前复制。
     * @return 超限为 Oversized，完整或无效请求为 Parsed；未完成时按终态和进展选择其余动作。
     */
    [[nodiscard]] auto ApplyReadCompletion(RequestReadState& State, ReadDone Completion)
        -> ReadDoneResult;

} // namespace Prism::Operations::HttpConnection::Detail
