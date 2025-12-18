import time
import logging
from typing import List, Optional

from scapy.all import conf
conf.use_pcap = True  # просим scapy использовать libpcap/npcap

from scapy.all import sniff, IP, TCP, UDP, Raw

from ..models import PacketRecord, TrafficReport
from .analyzer import TrafficAnalyzer

logger = logging.getLogger("traffic_monitor")

tlsAvailable = False
dnsAvailable = False

try:
    from scapy.layers.tls.all import TLS, TLSClientHello, TLS_Ext_ServerName
    tlsAvailable = True
except ImportError:
    pass

try:
    from scapy.layers.dns import DNS, DNSQR
    dnsAvailable = True
except ImportError:
    pass


class TrafficMonitor:
    """
    Главный класс библиотеки (MVP):
    - захват пакетов
    - преобразование scapy packet -> PacketRecord
    - построение отчета TrafficReport
    """

    def __init__(self, interface: str = "eth1", bpfFilter: str = "ip", maxRecords: int = 50_000):
        self.interface = interface
        self.bpfFilter = bpfFilter
        self.maxRecords = maxRecords

        self.capturedRecords: List[PacketRecord] = []
        self.analyzer = TrafficAnalyzer()
        self.lastReport: Optional[TrafficReport] = None

    def capture(self, durationSec: int = 5) -> TrafficReport:
        """
        Захватывает трафик durationSec секунд.
        Каждый вызов capture() формирует НОВОЕ окно.
        """

        self.capturedRecords.clear()
        self.lastReport = None

        logger.info(
            'Запуск захвата: interface="%s", filter="%s", duration=%ss',
            self.interface, self.bpfFilter, durationSec
        )

        startTime = time.time()

        sniff(
            iface=self.interface,     # важно: iface, а не interface
            prn=self._onPacket,
            filter=self.bpfFilter,
            timeout=durationSec,
            store=0
        )

        elapsedSec = time.time() - startTime
        self.lastReport = self.analyzer.buildReport(self.capturedRecords, elapsedSec)

        logger.info(
            "Остановка захвата: общее число пакетов=%d, время выполнения=%.2fs",
            len(self.capturedRecords), elapsedSec
        )

        return self.lastReport

    def getLastReport(self) -> Optional[TrafficReport]:
        """Вернуть отчет последнего захвата (если был)."""

        return self.lastReport

    def exportReportJson(self, filename: str = "traffic-report.json") -> None:
        """Экспорт последнего отчета в JSON."""

        if not self.lastReport:
            raise RuntimeError("Отсутствует последний отчет. Для начала запустите capture()")

        import json
        with open(filename, "w", encoding="utf-8") as f:
            json.dump(self.lastReport.model_dump(mode="json"), f, indent=2, ensure_ascii=False)

        logger.info('Экспорт отчета в файл с именем: "%s"', filename)

    # ---------------- Приватные внутренние методы ----------------

    def _onPacket(self, packet) -> None:
        """Callback scapy: вызывается для каждого пакета."""
        if len(self.capturedRecords) >= self.maxRecords:
            return

        record = self._parsePacket(packet)

        if record is not None:
            self.capturedRecords.append(record)

    def _parsePacket(self, packet) -> Optional[PacketRecord]:
        """
        Преобразует scapy-пакет в PacketRecord.
        Если это не IP-пакет — возвращает None.
        """

        if IP not in packet:
            return None

        ipLayer = packet[IP]
        protocolMap = {1: "ICMP", 6: "TCP", 17: "UDP"}
        protocol = protocolMap.get(ipLayer.proto, f"IP/{ipLayer.proto}")

        record = PacketRecord(
            timestamp=float(packet.time),
            srcIp=str(ipLayer.src),
            dstIp=str(ipLayer.dst),
            protocol=protocol,
            lengthBytes=len(packet)
        )

        if TCP in packet:
            self._parseTcp(packet, record)
        elif UDP in packet:
            self._parseUdp(packet, record)

        return record

    def _parseTcp(self, packet, record: PacketRecord) -> None:
        tcpLayer = packet[TCP]
        record.protocol = "TCP"
        record.srcPort = int(tcpLayer.sport)
        record.dstPort = int(tcpLayer.dport)

        tcpFlags: List[str] = []

        if tcpLayer.flags & 0x02:
            tcpFlags.append("SYN")

        if tcpLayer.flags & 0x10:
            tcpFlags.append("ACK")

        if tcpLayer.flags & 0x04:
            tcpFlags.append("RST")

        record.tcpFlags = tcpFlags

        self._tryExtractTlsSni(packet, record)
        self._tryExtractHttp(packet, record)

    def _parseUdp(self, packet, record: PacketRecord) -> None:
        udpLayer = packet[UDP]
        record.protocol = "UDP"
        record.srcPort = int(udpLayer.sport)
        record.dstPort = int(udpLayer.dport)

        self._tryExtractDns(packet, record)

    def _tryExtractTlsSni(self, packet, record: PacketRecord) -> None:
        if not tlsAvailable:
            return

        if TLS not in packet or not getattr(packet[TLS], "msg", None):
            return

        for msg in packet[TLS].msg:
            if isinstance(msg, TLSClientHello):
                for ext in getattr(msg, "ext", []):
                    if isinstance(ext, TLS_Ext_ServerName):
                        try:
                            sni = ext.servernames[0].servername.decode(errors="ignore").rstrip(".")
                            record.domain = sni
                            record.protocol = "TLS"
                        except Exception:
                            pass

                        return

    def _tryExtractHttp(self, packet, record: PacketRecord) -> None:
        if Raw not in packet:
            return

        payload = packet[Raw].load
        record.payloadPreviewHex = payload[:32].hex()

        try:
            textPayload = payload.decode("utf-8", errors="ignore")
            firstLine = textPayload.split("\r\n", 1)[0]
        except Exception:
            return

        if firstLine.startswith(("GET ", "POST ", "HEAD ", "PUT ", "DELETE ")):
            record.protocol = "HTTP"
            parts = firstLine.split()

            if len(parts) >= 2:
                record.urlPath = parts[1]

            for line in textPayload.split("\r\n")[1:]:
                if line.lower().startswith("host:"):
                    record.domain = line.split(":", 1)[1].strip()

                    return

    def _tryExtractDns(self, packet, record: PacketRecord) -> None:
        if not dnsAvailable:
            return

        if DNS not in packet or not getattr(packet[DNS], "qd", None):
            return

        try:
            qname = packet[DNSQR].qname.decode(errors="ignore").rstrip(".")
            record.domain = qname
            record.protocol = "DNS"
        except Exception:
            pass
