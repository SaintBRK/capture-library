import logging

from traffic_monitor.core.capture import TrafficMonitor

logging.basicConfig(level=logging.INFO)

def main():
    monitor = TrafficMonitor(interface="eth0", bpfFilter="ip", maxRecords=20)
    report = monitor.capture(durationSec=60)

    print("\n--- Отчет Traffic Report ---")
    print(report)

    monitor.exportReportJson("traffic-report.json")


if __name__ == "__main__":
    main()
