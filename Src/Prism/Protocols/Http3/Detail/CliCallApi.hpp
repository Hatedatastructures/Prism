/**
 * @file CliCallApi.hpp
 * @brief 声明 H3 client 的私有 nghttp3 回调绑定点。
 * @details 仅供 Detail 实现使用。
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

#include <nghttp3/nghttp3.h>

namespace Prism::Http3::Detail
{
    class CliOwner;

    /** @brief 为客户端会话绑定 nghttp3 回调并转换响应头。 */
    struct NativeClientCallbacks final
    {
        /** @brief 初始化期间供随机数回调借用的当前线程会话。 */
        inline static thread_local CliOwner *ActiveRandomOwner{nullptr};

        /**
         * @brief 创建客户端连接并绑定三个已打开的 HTTP/3 单向流。
         * @param[in,out] Owner 持有连接状态和非空控制流、QPACK 流的会话。
         * @return 创建与绑定均成功时返回 true，否则返回 false。
         */
        static auto Initialize(CliOwner &Owner)
            -> bool;

        /**
         * @brief 向 nghttp3 提交当前请求头。
         * @param[in,out] Owner 持有连接、请求流和请求头的会话。
         * @return 请求提交成功返回 true，前置条件不满足或提交失败返回 false。
         */
        static auto Submit(CliOwner &Owner)
            -> bool;

        /**
         * @brief 清空响应头暂存并记录当前响应流。
         * @param 1 nghttp3 连接；当前回调不使用。
         * @param StreamId 开始接收响应头的流编号。
         * @param UserData 指向客户端会话的 nghttp3 用户数据。
         * @param 4 nghttp3 流用户数据；当前回调不使用。
         * @return 会话和响应头暂存存在时返回零，否则返回回调失败。
         */
        static auto BeginHeaders(
            nghttp3_conn *, std::int64_t StreamId, void *UserData, void *)
            -> int;

        /**
         * @brief 校验并复制一个响应头字段。
         * @param 1 nghttp3 连接；当前回调不使用。
         * @param StreamId 响应头所属的流编号。
         * @param Token QPACK 静态表令牌。
         * @param Name 借用的字段名；仅在回调期间有效。
         * @param Value 借用的字段值；仅在回调期间有效。
         * @param 6 字段标志；当前回调不使用。
         * @param UserData 指向客户端会话的 nghttp3 用户数据。
         * @param 8 nghttp3 流用户数据；当前回调不使用。
         * @return 状态字段和响应头复制成功时返回零，否则返回回调失败。
         */
        static auto ReceiveHeader(
            nghttp3_conn *, std::int64_t StreamId, std::int32_t Token,
            nghttp3_rcbuf *Name, nghttp3_rcbuf *Value, std::uint8_t,
            void *UserData, void *)
            -> int;

        /**
         * @brief 记录响应头结束并更新响应完成状态。
         * @param 1 nghttp3 连接；当前回调不使用。
         * @param StreamId 响应头所属的流编号。
         * @param Fin 头字段后是否同时结束响应流。
         * @param UserData 指向客户端会话的 nghttp3 用户数据。
         * @param 5 nghttp3 流用户数据；当前回调不使用。
         * @return 会话存在时返回零，否则返回回调失败。
         */
        static auto EndHeaders(
            nghttp3_conn *, std::int64_t StreamId, int Fin, void *UserData, void *)
            -> int;

        /**
         * @brief 处理响应数据回调。
         * @param 1 nghttp3 连接；当前回调不使用。
         * @param 2 响应数据所属的流编号；当前回调不使用。
         * @param 3 借用的响应数据；当前回调不使用。
         * @param 4 响应数据长度；当前回调不使用。
         * @param 5 nghttp3 会话用户数据；当前回调不使用。
         * @param 6 nghttp3 流用户数据；当前回调不使用。
         * @return 始终返回零。
         */
        static auto ReceiveData(
            nghttp3_conn *, std::int64_t, const std::uint8_t *, std::size_t, void *, void *)
            -> int;

        /**
         * @brief 记录响应流结束。
         * @param 1 nghttp3 连接；当前回调不使用。
         * @param StreamId 结束的响应流编号。
         * @param UserData 指向客户端会话的 nghttp3 用户数据。
         * @param 4 nghttp3 流用户数据；当前回调不使用。
         * @return 会话存在时返回零，否则返回回调失败。
         */
        static auto EndStream(
            nghttp3_conn *, std::int64_t StreamId, void *UserData, void *)
            -> int;

        /**
         * @brief 处理停止发送回调。
         * @param 1 nghttp3 连接；当前回调不使用。
         * @param 2 目标流编号；当前回调不使用。
         * @param 3 对端提供的错误码；当前回调不使用。
         * @param 4 nghttp3 会话用户数据；当前回调不使用。
         * @param 5 nghttp3 流用户数据；当前回调不使用。
         * @return 始终返回零。
         */
        static auto StopSending(
            nghttp3_conn *, std::int64_t, std::uint64_t, void *, void *)
            -> int;

        /**
         * @brief 处理流重置回调。
         * @param 1 nghttp3 连接；当前回调不使用。
         * @param 2 目标流编号；当前回调不使用。
         * @param 3 对端提供的错误码；当前回调不使用。
         * @param 4 nghttp3 会话用户数据；当前回调不使用。
         * @param 5 nghttp3 流用户数据；当前回调不使用。
         * @return 始终返回零。
         */
        static auto ResetStream(
            nghttp3_conn *, std::int64_t, std::uint64_t, void *, void *)
            -> int;

        /**
         * @brief 为 nghttp3 填写指定长度的随机字节。
         * @param Destination 接收随机字节的调用方缓冲。
         * @param Length 待填写字节数。
         * @details 失败且存在客户端 owner 时清零并记录失败。
         */
        static auto Random(std::uint8_t *Destination, std::size_t Length)
            -> void;

        /**
         * @brief 为请求体读取回调提供空数据。
         * @param 1 nghttp3 连接；当前回调不使用。
         * @param 2 请求所属流编号；当前回调不使用。
         * @param 3 输出向量；当前回调不填写。
         * @param 4 向量容量；当前回调不使用。
         * @param Flags 可选的读取标志输出；存在时写零。
         * @param 6 nghttp3 会话用户数据；当前回调不使用。
         * @param 7 nghttp3 流用户数据；当前回调不使用。
         * @return 始终返回 WouldBlock，表示当前没有请求体数据。
         */
        static auto ReadRequestBody(
            nghttp3_conn *, std::int64_t, nghttp3_vec *, std::size_t,
            std::uint32_t *Flags, void *, void *)
            -> nghttp3_ssize;

        /**
         * @brief 获取单调时钟时间戳。
         * @return 单调时钟起点以来的微秒数。
         */
        [[nodiscard]] static auto NowTstamp()
            -> std::uint64_t;

        /**
         * @brief 借用 nghttp3 缓冲的字符视图。
         * @param Buffer 待查看的缓冲；可为空。
         * @return 空指针对应空视图；否则返回借用视图，有效期不超过缓冲。
         */
        [[nodiscard]] static auto RcbufView(nghttp3_rcbuf *Buffer)
            -> std::string_view;
    };
}
