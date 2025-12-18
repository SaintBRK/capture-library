from typing import List, Dict
from ..models import PacketRecord, TrafficReport


class TrafficAnalyzer:
    """
    Агрегирует список PacketRecord в TrafficReport.
    MVP: статистика, топы, TCP-флаги, объем трафика.
    """

    def buildReport(self, records: List[PacketRecord], durationSec: float) -> TrafficReport:
        report = TrafficReport(durationSec=durationSec)

        domainCounts: Dict[str, int] = {}
        conversationCounts: Dict[str, int] = {}

        for record in records:
            report.totalPackets += 1
            report.dataVolumeBytes += record.lengthBytes

            report.protocols[record.protocol] = report.protocols.get(record.protocol, 0) + 1

            if record.service:
                report.services[record.service] = report.services.get(record.service, 0) + 1

            if record.domain:
                domainCounts[record.domain] = domainCounts.get(record.domain, 0) + 1

            conversationKey = (
                f"{record.srcIp}:{record.srcPort or '*'} -> "
                f"{record.dstIp}:{record.dstPort or '*'} ({record.protocol})"
            )
            conversationCounts[conversationKey] = conversationCounts.get(conversationKey, 0) + 1

            for flag in record.tcpFlags:
                report.tcpFlagStats[flag] = report.tcpFlagStats.get(flag, 0) + 1

        report.topDomains = [
            f"{domain} ({count})"
            for domain, count in sorted(domainCounts.items(), key=lambda x: -x[1])[:5]
        ]

        report.topConversations = [
            f"{count}x {conv}"
            for conv, count in sorted(conversationCounts.items(), key=lambda x: -x[1])[:5]
        ]

        report.samplePackets = records[:5]

        return report
