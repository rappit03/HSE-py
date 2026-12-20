#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Анализ сетевого трафика с помощью Suricata и VirusTotal.

Пример:
    python main.py "DNS filter.pcapng"
    python main.py "DNS filter.pcapng" --output-dir reports
    python main.py "DNS filter.pcapng" --target-ip 192.168.31.146

Требования:
    - установленная Suricata (команда suricata должна быть доступна в PATH);
    - Python-пакеты из requirements.txt;
    - API-ключ VirusTotal (необязательно; можно задать переменную окружения VT_API_KEY).
"""

import argparse
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from getpass import getpass
from pathlib import Path
from statistics import median

import matplotlib.pyplot as plt
import requests


def parse_args():
    parser = argparse.ArgumentParser(
        description="Анализ PCAP/PCAPNG-файла с помощью Suricata и VirusTotal."
    )
    parser.add_argument("pcap", help="Путь к входному PCAP или PCAPNG-файлу")
    parser.add_argument(
        "--output-dir", default="reports",
        help="Каталог для JSON-отчёта и графика (по умолчанию: reports)"
    )
    parser.add_argument(
        "--logs-dir", default="suricata_logs",
        help="Каталог журналов Suricata (по умолчанию: suricata_logs)"
    )
    parser.add_argument(
        "--ip-limit", type=int, default=5,
        help="Максимальное число публичных IP для проверки VirusTotal (по умолчанию: 5)"
    )
    parser.add_argument(
        "--vt-delay", type=float, default=15,
        help="Пауза между запросами VirusTotal в секундах (по умолчанию: 15)"
    )
    parser.add_argument(
        "--target-ip", default=None,
        help="Дополнительно вывести подробную статистику по указанному IP"
    )
    parser.add_argument(
        "--update-rules", action="store_true",
        help="Перед анализом выполнить suricata-update для обновления правил"
    )
    parser.add_argument(
        "--skip-virustotal", action="store_true",
        help="Не обращаться к VirusTotal API"
    )
    return parser.parse_args()


def run_command(command, description):
    print(f"\n{description}...")
    try:
        subprocess.run(command, check=True)
    except FileNotFoundError:
        raise RuntimeError(
            f"Команда '{command[0]}' не найдена. Установите Suricata "
            "и убедитесь, что она доступна через PATH."
        )
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(
            f"Команда завершилась с ошибкой (код {exc.returncode}): "
            f"{' '.join(command)}"
        )


def run_suricata(pcap_path: Path, logs_dir: Path, update_rules: bool):
    if shutil.which("suricata") is None:
        raise RuntimeError(
            "Suricata не найдена. Установите её отдельно для своей ОС "
            "и проверьте, что команда 'suricata' доступна через PATH."
        )

    if update_rules:
        if shutil.which("suricata-update") is None:
            raise RuntimeError(
                "Запрошено обновление правил, но команда 'suricata-update' не найдена."
            )
        run_command(["suricata-update"], "Обновление правил Suricata")

    logs_dir.mkdir(parents=True, exist_ok=True)
    eve_path = logs_dir / "eve.json"

    # Удаляем старый журнал, чтобы не смешивать результаты разных запусков.
    if eve_path.exists():
        eve_path.unlink()

    run_command(
        ["suricata", "-r", str(pcap_path), "-l", str(logs_dir)],
        "Анализ PCAP-файла Suricata"
    )

    if not eve_path.exists():
        raise RuntimeError(f"Suricata не создала ожидаемый журнал: {eve_path}")

    return eve_path


def load_events(eve_path: Path):
    events = []
    with eve_path.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError as exc:
                print(
                    f"Предупреждение: пропущена некорректная JSON-строка "
                    f"{line_number}: {exc}",
                    file=sys.stderr
                )
    return events


def analyze_events(events):
    src_ips = Counter()
    dst_ips = Counter()
    protocols = Counter()
    dns_domains = Counter()
    dns_events = 0
    alert_events = []

    for event in events:
        if event.get("src_ip"):
            src_ips[event["src_ip"]] += 1
        if event.get("dest_ip"):
            dst_ips[event["dest_ip"]] += 1

        protocols[event.get("proto", "UNKNOWN")] += 1

        if event.get("event_type") == "dns":
            dns_events += 1
            domain = event.get("dns", {}).get("rrname")
            if domain:
                dns_domains[domain] += 1

        if event.get("event_type") == "alert":
            alert_events.append(event)

    print(f"\nВсего загружено событий Suricata: {len(events)}")
    print(f"Уникальных IP источников: {len(src_ips)}")
    print(f"Уникальных IP назначений: {len(dst_ips)}")

    print("\nТоп-5 IP источников:")
    for ip, count in src_ips.most_common(5):
        print(f"  {ip}: {count} событий")

    print("\nКоличество событий по протоколам:")
    for protocol, count in protocols.most_common():
        print(f"  {protocol}: {count}")

    print(f"\nВсего DNS-событий: {dns_events}")
    print(f"Уникальных доменов: {len(dns_domains)}")
    print("Топ-5 наиболее часто запрашиваемых доменов:")
    for domain, count in dns_domains.most_common(5):
        print(f"  {domain}: {count} запросов")

    print(f"\nСобытий типа alert: {len(alert_events)}")
    for event in alert_events[:10]:
        alert = event.get("alert", {})
        print(
            f"  {event.get('src_ip', 'неизвестный IP')} -> "
            f"{event.get('dest_ip', 'неизвестный IP')}: "
            f"{alert.get('signature', 'без описания сигнатуры')}"
        )

    return {
        "src_ips": src_ips,
        "dst_ips": dst_ips,
        "protocols": protocols,
        "dns_domains": dns_domains,
        "dns_events": dns_events,
        "alert_events": alert_events,
    }


def get_public_ips(events):
    all_ips = set()
    for event in events:
        for field in ("src_ip", "dest_ip"):
            value = event.get(field)
            if not value:
                continue
            try:
                address = ipaddress.ip_address(value)
            except ValueError:
                continue
            if address.is_global:
                all_ips.add(str(address))

    public_ips = sorted(all_ips)
    print(f"\nВсего уникальных публичных IP: {len(public_ips)}")
    return public_ips


def check_virustotal(public_ips, ip_limit, delay, skip):
    if skip:
        print("\nПроверка VirusTotal пропущена по параметру --skip-virustotal.")
        return []

    ips_to_check = public_ips[:max(0, ip_limit)]
    if not ips_to_check:
        print("\nПубличные IP для проверки VirusTotal не найдены.")
        return []

    api_key = os.getenv("VT_API_KEY") or getpass(
        "Введите API-ключ VirusTotal (Enter — пропустить проверку): "
    )
    if not api_key:
        print("API-ключ не указан. Проверка VirusTotal пропущена.")
        return []

    results = []
    headers = {"x-apikey": api_key}

    for index, ip in enumerate(ips_to_check):
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
        print(f"\nЗапрос VirusTotal: {ip}")

        try:
            response = requests.get(url, headers=headers, timeout=20)
        except requests.RequestException as exc:
            print(f"Ошибка соединения с VirusTotal для {ip}: {exc}")
            continue

        if response.status_code == 200:
            try:
                data = response.json()
                stats = data["data"]["attributes"]["last_analysis_stats"]
            except (ValueError, KeyError, TypeError) as exc:
                print(f"Не удалось разобрать ответ VirusTotal для {ip}: {exc}")
                continue

            result = {
                "ip": ip,
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
            }
            results.append(result)
            print(
                f"  malicious={result['malicious']}, "
                f"suspicious={result['suspicious']}, "
                f"harmless={result['harmless']}, "
                f"undetected={result['undetected']}"
            )
        else:
            print(
                f"Ошибка API для {ip}: HTTP {response.status_code}; "
                f"{response.text[:250]}"
            )

        if index < len(ips_to_check) - 1 and delay > 0:
            time.sleep(delay)

    return results


def create_soc_alerts(src_ips, vt_results, deviation_factor=10):
    if not src_ips:
        return None, []

    median_activity = median(src_ips.values())
    if median_activity <= 0:
        return median_activity, []

    vt_lookup = {item["ip"]: item for item in vt_results}
    alerts = []

    for ip, count in src_ips.most_common():
        deviation = count / median_activity
        if deviation >= deviation_factor:
            vt_info = vt_lookup.get(ip)
            alerts.append({
                "ip": ip,
                "events_count": count,
                "median_activity": median_activity,
                "deviation": round(deviation, 2),
                "message": "Обнаружена повышенная сетевая активность",
                "virustotal": (
                    {
                        "malicious": vt_info["malicious"],
                        "suspicious": vt_info["suspicious"],
                    }
                    if vt_info else None
                ),
            })

    print(f"\nМедианная активность IP-источников: {median_activity}")
    print(f"Коэффициент отклонения: {deviation_factor}")
    print(f"Сформировано предупреждений SOC: {len(alerts)}")

    for alert in alerts:
        print("\n" + "=" * 50)
        print("ПРЕДУПРЕЖДЕНИЕ SOC")
        print("IP-адрес:", alert["ip"])
        print("Количество событий:", alert["events_count"])
        print("Превышение медианы:", alert["deviation"], "раз")
        print("Статус:", alert["message"])
        if alert["virustotal"] is not None:
            print("VirusTotal malicious:", alert["virustotal"]["malicious"])
            print("VirusTotal suspicious:", alert["virustotal"]["suspicious"])
        else:
            print("VirusTotal: адрес не проверялся")

    return median_activity, alerts


def print_target_ip_details(events, target_ip):
    event_types = Counter()
    destinations = Counter()
    protocols = Counter()
    dest_ports = Counter()

    for event in events:
        if event.get("src_ip") != target_ip:
            continue
        event_types[event.get("event_type", "unknown")] += 1
        if event.get("dest_ip"):
            destinations[event["dest_ip"]] += 1
        if event.get("proto"):
            protocols[event["proto"]] += 1
        if event.get("dest_port"):
            dest_ports[event["dest_port"]] += 1

    print(f"\nДополнительный анализ IP: {target_ip}")
    print("Типы событий:", dict(event_types))
    print("Топ-10 адресатов:", destinations.most_common(10))
    print("Протоколы:", dict(protocols))
    print("Топ-10 портов назначения:", dest_ports.most_common(10))


def save_report(
    pcap_path, output_dir, events, analysis, public_ips,
    vt_results, median_activity, alerts, deviation_factor
):
    report = {
        "analysis": {
            "source_file": pcap_path.name,
            "analysis_date": datetime.now(timezone.utc).isoformat(),
            "total_events": len(events),
            "unique_source_ips": len(analysis["src_ips"]),
            "median_activity": median_activity,
        },
        "network_activity": [
            {"ip": ip, "events": count}
            for ip, count in analysis["src_ips"].most_common()
        ],
        "protocols": dict(analysis["protocols"]),
        "dns_analysis": {
            "total_dns_events": analysis["dns_events"],
            "unique_domains": len(analysis["dns_domains"]),
            "top_domains": [
                {"domain": domain, "requests": count}
                for domain, count in analysis["dns_domains"].most_common(10)
            ],
        },
        "suricata_alerts": [
            {
                "timestamp": event.get("timestamp"),
                "src_ip": event.get("src_ip"),
                "dest_ip": event.get("dest_ip"),
                "signature": event.get("alert", {}).get("signature"),
                "category": event.get("alert", {}).get("category"),
                "severity": event.get("alert", {}).get("severity"),
            }
            for event in analysis["alert_events"]
        ],
        "public_ips_found": public_ips,
        "virustotal": vt_results,
        "soc": {
            "deviation_factor": deviation_factor,
            "alerts_count": len(alerts),
            "alerts": alerts,
        },
    }

    output_dir.mkdir(parents=True, exist_ok=True)
    report_path = output_dir / "report.json"
    with report_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, ensure_ascii=False, indent=4)

    print(f"\nJSON-отчёт сохранён: {report_path.resolve()}")
    print(f"Размер файла: {report_path.stat().st_size} байт")
    return report_path


def save_chart(src_ips, output_dir):
    output_dir.mkdir(parents=True, exist_ok=True)
    chart_path = output_dir / "traffic.png"

    top_ips = src_ips.most_common(10)
    plt.figure(figsize=(10, 6))

    if top_ips:
        ips = [item[0] for item in top_ips]
        counts = [item[1] for item in top_ips]
        plt.barh(ips[::-1], counts[::-1])
        plt.xlabel("Количество событий Suricata")
        plt.ylabel("IP-адрес")
        plt.title("Топ-10 IP-адресов по сетевой активности")
        plt.grid(axis="x", alpha=0.3)
    else:
        plt.text(0.5, 0.5, "IP-адреса не найдены", ha="center", va="center")
        plt.axis("off")

    plt.tight_layout()
    plt.savefig(chart_path, dpi=300, bbox_inches="tight")
    plt.close()

    print(f"График сохранён: {chart_path.resolve()}")
    return chart_path


def main():
    args = parse_args()
    pcap_path = Path(args.pcap).expanduser().resolve()
    output_dir = Path(args.output_dir).expanduser().resolve()
    logs_dir = Path(args.logs_dir).expanduser().resolve()
    deviation_factor = 10

    if not pcap_path.is_file():
        raise RuntimeError(f"PCAP-файл не найден: {pcap_path}")
    if args.ip_limit < 0:
        raise RuntimeError("--ip-limit не может быть отрицательным.")
    if args.vt_delay < 0:
        raise RuntimeError("--vt-delay не может быть отрицательным.")

    print(f"Входной файл: {pcap_path}")
    print(f"Размер: {pcap_path.stat().st_size / 1024:.2f} КБ")

    eve_path = run_suricata(pcap_path, logs_dir, args.update_rules)
    events = load_events(eve_path)
    if not events:
        raise RuntimeError("Журнал eve.json пуст: анализировать нечего.")

    analysis = analyze_events(events)
    public_ips = get_public_ips(events)

    vt_results = check_virustotal(
        public_ips, args.ip_limit, args.vt_delay, args.skip_virustotal
    )

    median_activity, alerts = create_soc_alerts(
        analysis["src_ips"], vt_results, deviation_factor
    )

    if args.target_ip:
        print_target_ip_details(events, args.target_ip)

    save_report(
        pcap_path, output_dir, events, analysis, public_ips,
        vt_results, median_activity, alerts, deviation_factor
    )
    save_chart(analysis["src_ips"], output_dir)

    print("\nАнализ завершён.")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError) as error:
        print(f"\nОшибка: {error}", file=sys.stderr)
        sys.exit(1)
