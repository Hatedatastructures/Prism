/** @file AdmitBatch.hpp @brief 批投递失败时恢复拥有型数据报。 */
#pragma once

#include <Prism/Contract/Ingress/Datagram/Raw.hpp>

#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace Prism::Shadowsocks2022::Detail
{
    /**
     * @brief 投递时关联原数据报和已预约准入项。
     * @tparam Admission 按顺序持有数据报的准入项类型。
     */
    template <typename Admission>
    struct AdmitBatch final
    {
        /** @brief 借用的原数据报槽位，数量不少于准入项。 */
        std::span<Prism::Contract::DatagramPacket> Packets;
        /** @brief 按槽位顺序排列的共享准入项列表。 */
        std::shared_ptr<std::vector<Admission>> Admissions;
    };

    /**
     * @brief 同步提交整批准入项，提交异常时逐项恢复。
     * @tparam Admission 准入项类型。
     * @tparam Publish 接收共享准入项列表的投递函数类型。
     * @tparam Restore 将准入项恢复到原槽位的函数类型。
     * @param Batch 原槽位及非空的准入项列表共享句柄。
     * @param PublishValue 接收准入项列表的投递函数。
     * @param RestoreValue 投递抛异常时逐项调用的恢复函数。
     * @return 投递函数返回时为 true；投递抛异常且恢复完成时为 false。
     * @details 恢复函数抛出的异常继续向上传播。
     */
    template <typename Admission, typename Publish, typename Restore>
    [[nodiscard]] auto PublishAdmissions(AdmitBatch<Admission> Batch, Publish&& PublishValue,
                                         Restore&& RestoreValue)
        -> bool
    {
        try
        {
            std::forward<Publish>(PublishValue)(Batch.Admissions);
            return true;
        }
        catch (...)
        {
            for (std::size_t Index = 0; Index < Batch.Admissions->size(); ++Index)
            {
                RestoreValue(Batch.Packets[Index], (*Batch.Admissions)[Index]);
            }
            Batch.Admissions->clear();
            return false;
        }
    }
} // namespace Prism::Shadowsocks2022::Detail
