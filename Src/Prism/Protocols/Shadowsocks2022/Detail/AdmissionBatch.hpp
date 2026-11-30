/** @file AdmissionBatch.hpp @brief 批投递失败时恢复拥有型数据报。 */
#pragma once

#include <Prism/Contract/Ingress/Datagram/Raw.hpp>

#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace Prism::Shadowsocks2022::Detail
{
    template <typename Admission>
    struct AdmissionBatch final
    {
        std::span<Prism::Contract::DatagramPacket> Packets;
        std::shared_ptr<std::vector<Admission>> Admissions;
    };

    /** @brief 投递成功移交整批；异常时恢复原顺序并释放预约。 */
    template <typename Admission, typename Publish, typename Restore>
    [[nodiscard]] auto PublishAdmissions(AdmissionBatch<Admission> Batch,
        Publish&& PublishValue, Restore&& RestoreValue)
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
                RestoreValue(Batch.Packets[Index], (*Batch.Admissions)[Index]);
            Batch.Admissions->clear();
            return false;
        }
    }
}
