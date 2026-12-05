/**
 * @file Pipeline.hpp
 * @brief 基于已编译 Profile 的正式协议识别流水线。
 */
#pragma once

#include <Prism/Runtime/Recognition/RecConfig.hpp>
#include <Prism/Runtime/Recognition/TrialMode.hpp>
#include <Prism/Runtime/Recognition/ProbeBuf.hpp>
#include <Prism/Foundation/Utility/Diagnose/LogContext.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <utility>

namespace Prism::Recognition
{
    namespace Net = boost::asio;

    /**
     * @brief 仅接受唯一结构候选的识别入口。
     * @details 结构歧义在认证前终止。
     */
    class DeterministicMode
    {
    public:
        /**
         * @brief 按值接收识别 Profile 和诊断上下文。
         * @param Profile 共享的不可变识别 Profile，可为空。
         * @param Trace 按值接收的诊断上下文。
         */
        explicit DeterministicMode(
            SharedProfile Profile,
            Prism::Diagnose::LogContext Trace = Prism::Diagnose::CaptureCurrentContext())
            : Profile_(std::move(Profile)), Coordinator_(Profile_, std::move(Trace))
        {
        }

        /**
         * @brief 使用连接级缓冲执行确定性识别。
         * @param Inbound 按值持有的入站载体。
         * @param Buffer 借用至等待结束的连接级预读缓冲。
         * @param Control 按值接收的取消与截止时间控制；回调借用的状态须保持有效至等待结束。
         * @return 等待识别结束后返回候选、载体和状态；profile 不匹配时返回默认结果。
         * @note 调用方须保活本对象和 Buffer 至等待结束。profile 不匹配时不显式关闭或返回输入载体，
         *       调用方须另行保留载体 owner 并负责关闭和排空。
         */
        [[nodiscard]] auto Recognize(SharedIoCarrier Inbound, ProbeBuf& Buffer,
                                     RecognitionControl Control = {})
            -> Net::awaitable<RecognizeResult>;

    private:
        /** @brief 持有的识别配置。 */
        SharedProfile Profile_;
        /** @brief 执行确定性模式的混合试探协调器。 */
        TrialMode Coordinator_;
    };

    /**
     * @brief 持有不可变 Profile，按其正式识别模式执行。
     * @details 预读数据按识别模式回放。
     * @note 识别阶段不执行半关闭；返回载体非空时由调用方负责最终关闭和排空。
     */
    class Pipeline final
    {
    public:
        /**
         * @brief 按值接收识别配置、字节池和诊断上下文。
         * @param Profile 共享的不可变识别 Profile，可为空。
         * @param Bytes 创建连接级预读缓冲使用的共享字节池，可为空。
         * @param Trace 按值接收的诊断上下文。
         */
        explicit Pipeline(SharedProfile Profile, std::shared_ptr<Prism::Memory::BytePool> Bytes,
                          Prism::Diagnose::LogContext Trace = Prism::Diagnose::CaptureCurrentContext())
            : Profile_(std::move(Profile)), Bytes_(std::move(Bytes)), Trace_(std::move(Trace))
        {
        }

        /**
         * @brief 创建连接级预读缓冲并执行识别。
         * @param Transport 按值持有的入站载体。
         * @return 等待结束后返回候选、载体和识别状态；配置、载体或字节池为空时返回 IoError 和
         *         InvalidArgument，结果不含载体。
         * @note 调用方须保活本对象至等待结束；无效输入时应另持载体 owner 处理最终关闭和排空。
         *       载体存在而字节池缺失时仅调用 Close，不等待 drain；其他无效输入分支不显式调用 Close。
         */
        [[nodiscard]] auto Recognize(SharedIoCarrier Transport)
            -> Net::awaitable<RecognizeResult>;

        /**
         * @brief 在连接级预读 owner 与调用方期限上执行已编译识别。
         * @param Transport 按值持有的入站载体。
         * @param Buffer 借用至等待结束的连接级预读缓冲。
         * @param Control 按值接收的取消与截止时间控制；回调借用的状态须保持有效至等待结束。
         * @return 等待结束后返回候选、载体和识别状态；配置、载体或缓冲字节池为空时返回 IoError
         *         和 InvalidArgument，结果不含载体。
         * @note 调用方须保活本对象和 Buffer 至等待结束。控制竞速触发时请求取消并等待操作退休。
         *       无效输入时应另持载体 owner 处理最终关闭和排空；缺池且载体存在时仅调用 Close，不等待 drain。
         */
        [[nodiscard]] auto Recognize(SharedIoCarrier Transport, ProbeBuf& Buffer,
                                     RecognitionControl Control = {})
            -> Net::awaitable<RecognizeResult>;

    private:
        /** @brief 持有的识别配置。 */
        SharedProfile Profile_;
        /** @brief 创建预读缓冲所用的字节池。 */
        std::shared_ptr<Prism::Memory::BytePool> Bytes_;
        /** @brief 提交阶段使用的诊断上下文。 */
        Prism::Diagnose::LogContext Trace_;
    };
}
