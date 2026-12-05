/**
 * @file ReadResult.hpp
 * @brief HTTP 请求读入与解析结果的私有 owner 边界。
 */
#pragma once

#include <Prism/Operations/Http/Detail/ReadDone.hpp>
#include <Prism/Operations/ReqBudget.hpp>

#include <boost/system/error_code.hpp>

#include <string>
#include <utility>

namespace Prism::Operations::HttpConnection
{

    /** @brief 保存请求头原文；借用视图仅在拥有该字符串的协程帧内生成。 */
    struct ReadResult final
    {
        /** @brief 是否已获得完整或无效的请求解析结果。 */
        bool Ready{false};
        /** @brief 由本结果拥有的请求字节。 */
        std::string Bytes;
        /** @brief 伴随请求字节转移的输入额度租约。 */
        ReqLease Budget;
        /** @brief 与请求字节同次读取交付的原生终态。 */
        boost::system::error_code Terminal;
    };

    /**
     * @brief 将已解析请求的字节、预算和同次终态移交连接 owner。
     * @param ReadState 按值接收的读取与解析状态。
     * @param Budget 按值接收的输入额度租约；未移交时析构归还额度。
     * @param Terminal 本次读取的原生终态。
     * @return 完整或无效请求返回 Ready 结果；未完成或超限返回空结果。
     */
    [[nodiscard]] inline auto MakeRequestReadResult(Detail::RequestReadState ReadState,
                                                    ReqLease Budget,
                                                    boost::system::error_code Terminal)
        -> ReadResult
    {
        if (ReadState.Status == RequestParserDetail::ParseStatus::Incomplete ||
            ReadState.Status == RequestParserDetail::ParseStatus::Oversized)
        {
            return {};
        }
        return {true, std::move(ReadState.Bytes), std::move(Budget), std::move(Terminal)};
    }

} // namespace Prism::Operations::HttpConnection
