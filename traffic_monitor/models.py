from typing import Optional, List, Dict
from pydantic import BaseModel, Field, field_validator

class PacketRecord(BaseModel):
    """
    Метаданные одного сетевого пакета (MVP).
    Мы не храним полный payload — только короткий безопасный preview (hex).
    """

    timestamp: float
    srcIp: str
    dstIp: str
    protocol: str  # TCP/UDP/ICMP или HTTP/TLS/DNS если распознали

    srcPort: Optional[int] = None
    dstPort: Optional[int] = None

    lengthBytes: int

    tcpFlags: List[str] = Field(default_factory=list)
    service: Optional[str] = None
    domain: Optional[str] = None
    urlPath: Optional[str] = None
    payloadPreviewHex: Optional[str] = None

    @field_validator("service", mode="before")
    @classmethod
    def inferServiceByPort(cls, value, info):
        """
        Простая эвристика: определяем сервис по порту назначения.
        (Это прототип, можно расширять)
        """
        dstPort = info.data.get("dstPort")

        if dstPort == 53:
            return "DNS"

        if dstPort == 80:
            return "HTTP"

        if dstPort in (443, 8080):
            return "HTTPS"

        if dstPort == 123:
            return "NTP"

        if dstPort == 22:
            return "SSH"

        return value


class TrafficReport(BaseModel):
    """
    Итоговый отчет за одно окно захвата.
    """

    totalPackets: int = 0
    durationSec: float = 0.0

    protocols: Dict[str, int] = Field(default_factory=dict)
    services: Dict[str, int] = Field(default_factory=dict)

    topDomains: List[str] = Field(default_factory=list)
    topConversations: List[str] = Field(default_factory=list)

    tcpFlagStats: Dict[str, int] = Field(default_factory=dict)

    dataVolumeBytes: int = 0
    samplePackets: List[PacketRecord] = Field(default_factory=list)
