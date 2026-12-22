#!/usr/bin/env python3
"""OCI Security List JSON -> rules.csv, or optional purpose-specific CSVs.

Supports:
  - CLI rule arrays: --ingress ingress.json --egress egress.json
  - Original OCI CLI get output: --oci-get source.json

Requires Python 3.9+ and no external packages.
The output schema is compatible with the previously shown CSV -> JSON generator.
Unconverted rules are preserved in unconverted-rules.json; partial conversion
returns a nonzero CLI status. No OCI API calls are made.
"""

import argparse
import base64
import csv
import ipaddress
import json
import os
import re
import sys
import tempfile
from pathlib import Path

CSV_FIELDS = {
    "tcp": ["direction", "cidr", "address_type", "dst_min", "dst_max", "stateless", "description"],
    "udp": ["direction", "cidr", "address_type", "dst_min", "dst_max", "stateless", "description"],
    "icmp": ["direction", "cidr", "address_type", "type", "code", "stateless", "description"],
    "all": ["direction", "cidr", "address_type", "stateless", "description"],
    "service": ["direction", "cidr", "protocol", "dst_min", "dst_max", "type", "code",
                "stateless", "description"],
}
COMBINED_FIELDS = ["direction", "cidr", "address_type", "protocol", "dst_min",
                   "dst_max", "type", "code", "stateless", "description"]
REPORT_FILENAME = "unconverted-rules.json"
PROTOCOL_TO_CSV = {"6": "tcp", "17": "udp", "1": "icmp", "all": "all"}
COMMON_FIELDS = {
    "protocol", "isStateless", "description", "tcpOptions", "udpOptions", "icmpOptions"
}


def die(message):
    raise ValueError(message)


def load_json(path):
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                die(f"JSONキーが重複しています: {key}")
            result[key] = value
        return result

    def reject_constant(value):
        die(f"JSONの非標準数値は使用できません: {value}")

    try:
        with path.open("r", encoding="utf-8-sig") as stream:
            return json.load(stream, object_pairs_hook=unique_object,
                             parse_constant=reject_constant)
    except (OSError, ValueError) as exc:
        raise ValueError(f"{path}: JSON読み込みに失敗しました: {exc}") from exc


def camel_key(key):
    return re.sub(r"-([a-z])", lambda match: match.group(1).upper(), key)


def normalize_keys(value, recursive=True):
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            normalized = camel_key(key)
            if normalized in result:
                die(f"同じキーが重複しています: {key} / {normalized}")
            result[normalized] = normalize_keys(item) if recursive else item
        return result
    if isinstance(value, list) and recursive:
        return [normalize_keys(item) for item in value]
    return value


def check_fields(obj, permitted, where):
    unexpected = set(obj) - permitted
    if unexpected:
        die(f"{where}: CSVに表現できない項目があります: {', '.join(sorted(unexpected))}")


def integer(value, label, low, high):
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        die(f"{label}: {low}～{high}の整数が必要です（実際の値: {value!r}）")
    return value


def port_columns(rule, protocol, where):
    opt_name = "tcpOptions" if protocol == "tcp" else "udpOptions"
    options = rule.get(opt_name)
    if options is None:
        return None, None
    if not isinstance(options, dict):
        die(f"{where}: {opt_name}はオブジェクトが必要です")
    check_fields(options, {"destinationPortRange", "sourcePortRange"}, where)
    if options.get("sourcePortRange") is not None:
        die(f"{where}: 送信元ポート制限（sourcePortRange）は現在のCSV形式で表現できません")
    pr = options.get("destinationPortRange")
    if pr is None:
        return None, None
    if not isinstance(pr, dict):
        die(f"{where}: destinationPortRangeはオブジェクトが必要です")
    check_fields(pr, {"min", "max"}, where)
    if "min" not in pr or "max" not in pr:
        die(f"{where}: destinationPortRangeにはminとmaxが必要です")
    minimum = integer(pr["min"], f"{where}: min", 1, 65535)
    maximum = integer(pr["max"], f"{where}: max", 1, 65535)
    if minimum > maximum:
        die(f"{where}: ポート範囲 min > max")
    return minimum, maximum


def convert_rule(raw, direction, index):
    where = f"{direction}[{index}]"
    if not isinstance(raw, dict):
        die(f"{where}: ルールはJSONオブジェクトである必要があります")
    rule = normalize_keys(raw)
    addr_key = "source" if direction == "ingress" else "destination"
    type_key = "sourceType" if direction == "ingress" else "destinationType"
    check_fields(rule, COMMON_FIELDS | {addr_key, type_key}, where)

    proto_value = rule.get("protocol")
    if isinstance(proto_value, bool):
        die(f"{where}: 不正なprotocol値")
    protocol = str(proto_value)
    if protocol not in PROTOCOL_TO_CSV:
        die(f"{where}: 未対応のprotocol {proto_value!r}（6/17/1/allのみ）")
    name = PROTOCOL_TO_CSV[protocol]

    addr_type = rule.get(type_key)
    if addr_type is None:
        addr_type = "CIDR_BLOCK"
    if addr_type not in ("CIDR_BLOCK", "SERVICE_CIDR_BLOCK"):
        die(f"{where}: 未対応の{type_key}={addr_type!r}（CIDR_BLOCK/SERVICE_CIDR_BLOCKのみ）")
    address = rule.get(addr_key)
    if not isinstance(address, str):
        die(f"{where}: {addr_key}はCIDRまたはサービスCIDRラベルの文字列が必要です")
    if addr_type == "CIDR_BLOCK":
        try:
            network = ipaddress.ip_network(address, strict=True)
        except ValueError as exc:
            raise ValueError(f"{where}: CIDRが不正です: {address!r}") from exc
        if name == "icmp" and network.version != 4:
            die(f"{where}: IPv6 ICMPはCSV→JSONスクリプトで未対応です")
        address = str(network)
    elif not address.strip():
        die(f"{where}: {addr_key}には空でないサービスCIDRラベルが必要です")
    # Preserve opaque service labels without resolving or parsing their value.

    stateless = rule.get("isStateless", False)
    if stateless is None:
        stateless = False
    if not isinstance(stateless, bool):
        die(f"{where}: isStatelessはtrue/falseで指定してください")

    description = rule.get("description")
    if description is not None and not isinstance(description, str):
        die(f"{where}: descriptionは文字列である必要があります")

    csv_row = {
        "direction": direction,
        "cidr": address,
        "address_type": addr_type,
        "stateless": str(stateless).lower(),
        "description": description,
    }

    for opt_key in ("tcpOptions", "udpOptions", "icmpOptions"):
        expected = {"tcp": "tcpOptions", "udp": "udpOptions", "icmp": "icmpOptions"}.get(name)
        if opt_key != expected and rule.get(opt_key) not in (None, {}):
            die(f"{where}: {name}ルールに不適切な{opt_key}が指定されています")

    if name in ("tcp", "udp"):
        csv_row["dst_min"], csv_row["dst_max"] = port_columns(rule, name, where)
    elif name == "icmp":
        options = rule.get("icmpOptions")
        if options is None:
            csv_row["type"], csv_row["code"] = None, None
        else:
            if not isinstance(options, dict):
                die(f"{where}: icmpOptionsはオブジェクトが必要です")
            check_fields(options, {"type", "code"}, where)
            if "type" not in options:
                die(f"{where}: icmpOptions.typeがありません")
            csv_row["type"] = integer(options["type"], f"{where}: ICMP type", 0, 255)
            code = options.get("code")
            csv_row["code"] = None if code is None else integer(code, f"{where}: ICMP code", 0, 255)

    # Validate UTF-8 here so an unrepresentable value is kept with its original
    # rule in the report instead of preventing other rules from being exported.
    address.encode("utf-8")
    if description is not None:
        description.encode("utf-8")
    if addr_type == "SERVICE_CIDR_BLOCK":
        del csv_row["address_type"]
        csv_row["protocol"] = name
        for unused in ("dst_min", "dst_max", "type", "code"):
            csv_row.setdefault(unused, None)
        return "service", csv_row
    return name, csv_row


def read_inputs(args):
    if args.oci_get is not None:
        if args.ingress is not None or args.egress is not None:
            die("--oci-getと--ingress/--egressは同時指定できません")
        loaded = load_json(args.oci_get)
        if not isinstance(loaded, dict):
            die("--oci-getのJSONはオブジェクトが必要です")
        content = loaded.get("data", loaded)
        if not isinstance(content, dict):
            die("get出力のdataはオブジェクトが必要です")
        # Preserve rules exactly as loaded, including CLI hyphenated keys.
        # Rule-key normalization and errors belong to convert_rule().
        content = normalize_keys(content, recursive=False)
        if "ingressSecurityRules" not in content or "egressSecurityRules" not in content:
            die("get出力にingress-security-rules/egress-security-rulesがありません")
        ingress = content["ingressSecurityRules"]
        egress = content["egressSecurityRules"]
    else:
        if args.ingress is None or args.egress is None:
            die("--ingressと--egressの両方、または--oci-getを指定してください")
        ingress, egress = load_json(args.ingress), load_json(args.egress)

    if not isinstance(ingress, list) or not isinstance(egress, list):
        die("Ingress/EgressのルールはどちらもJSON配列 [...] である必要があります")
    return ingress, egress


def encode_csv_row(row, fields):
    """Use NULL for absent values; escape literal NULL/backslashes in text."""
    result = {}
    for field in fields:
        value = row.get(field)
        if value is None:
            value = "NULL"
        elif field in ("description", "cidr") and (value == "NULL" or value.startswith("\\")):
            value = "\\" + value
        result[field] = value
    return result


def export_csv(args):
    ingress, egress = read_inputs(args)
    only = getattr(args, "only", None)
    split = getattr(args, "split", False)
    if only and (split or any(name not in CSV_FIELDS for name in only)):
        die("--onlyにはtcp/udp/icmp/all/serviceを指定し、--splitとは併用しないでください")
    selected = list(dict.fromkeys(only)) if only else list(CSV_FIELDS)
    schemas = ({name: CSV_FIELDS[name] for name in selected}
               if split or only else {"rules": COMBINED_FIELDS})
    tables = {name: [] for name in schemas}
    excluded_count = 0
    report = {"format_version": 1, "status": "complete", "ingress": [], "egress": []}
    # Store only the sequence of file names. Row order inside each CSV stays editable.
    if "rules" not in tables:
        report["split_order"] = {"ingress": [], "egress": []}
    for direction, entries in (("ingress", ingress), ("egress", egress)):
        for index, item in enumerate(entries, start=1):
            try:
                name, converted = convert_rule(item, direction, index)
            except ValueError as exc:
                report[direction].append({"index": index, "error": str(exc), "rule": item})
            else:
                if name not in selected:
                    excluded_count += 1
                elif "rules" in tables:
                    combined = dict(converted)
                    combined["address_type"] = ("SERVICE_CIDR_BLOCK" if name == "service"
                                                else combined["address_type"])
                    combined.setdefault("protocol", name)
                    tables["rules"].append(combined)
                else:
                    tables[name].append(converted)
                    report["split_order"][direction].append(name)
    unconverted_count = len(report["ingress"]) + len(report["egress"])
    if unconverted_count:
        report["status"] = "partial"

    if only:
        report["selected_purposes"] = selected
        report["excluded_count"] = excluded_count

    output_dir = args.output_dir
    paths = {name: output_dir / f"{name}.csv" for name in schemas}
    # Do not mix stale exports from different modes or selections.
    conflicting = [output_dir / f"{name}.csv" for name in ["rules", *CSV_FIELDS]
                   if name not in schemas and (output_dir / f"{name}.csv").exists()]
    if conflicting:
        die("別の出力形式・用途のCSVがあります。空の出力フォルダを指定してください: "
            + ", ".join(str(path) for path in conflicting))
    paths["report"] = output_dir / REPORT_FILENAME
    existing = [str(path) for path in paths.values() if path.exists()]
    if existing and not args.force:
        die("上書きを防止しました。次のファイルが存在します。\n  " + "\n  ".join(existing)
            + "\n必要であれば--forceを指定してください")
    if output_dir.exists() and not output_dir.is_dir():
        die(f"出力先がディレクトリではありません: {output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)

    # Stage the selected CSV outputs and report before publishing per file.
    staged = {}
    try:
        for name, fields in schemas.items():
            # utf-8-sig makes Japanese descriptions easy to open in Excel.
            with tempfile.NamedTemporaryFile("w", encoding="utf-8-sig", newline="",
                                             dir=output_dir, suffix=".tmp", delete=False) as temp:
                staged[name] = Path(temp.name)
                writer = csv.DictWriter(temp, fieldnames=fields, lineterminator="\n")
                writer.writeheader()
                writer.writerows(encode_csv_row(row, fields) for row in tables[name])
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", newline="\n",
                                         dir=output_dir, suffix=".tmp", delete=False) as temp:
            staged["report"] = Path(temp.name)
            # Escaping preserves even invalid Unicode from unconverted rules.
            json.dump(report, temp, ensure_ascii=True, indent=2, allow_nan=False)
            temp.write("\n")
        for name in paths:
            publish_file(staged[name], paths[name], args.force)
            if name != "report":
                print(f"{paths[name]}: {len(tables[name])}件")
        print(f"{paths['report']}: 未変換{unconverted_count}件")
    finally:
        for temp_path in staged.values():
            temp_path.unlink(missing_ok=True)
    return unconverted_count


def publish_file(staged, destination, force):
    if force:
        os.replace(staged, destination)
    elif os.name == "nt":
        os.rename(staged, destination)
    else:
        os.link(staged, destination)


def capture_inputs(args):
    """Retain failed input files without adding their absolute paths to metadata."""
    inputs = []
    for name in ("oci_get", "ingress", "egress"):
        path = getattr(args, name, None)
        if path is None:
            continue
        item = {"argument": "--" + name.replace("_", "-"), "file": path.name}
        try:
            content = path.read_bytes()
        except OSError as exc:
            item["read_error"] = str(exc)
        else:
            try:
                item["text"] = content.decode("utf-8")
            except UnicodeError:
                item["base64"] = base64.b64encode(content).decode("ascii")
        inputs.append(item)
    return inputs


def save_failed_report(args, error):
    report = {"format_version": 1, "status": "failed", "ingress": [], "egress": [],
              "error": str(error), "inputs": capture_inputs(args)}
    output_dir = args.output_dir
    destination = output_dir / REPORT_FILENAME
    if destination.exists() and not args.force:
        die(f"既存レポートを上書きしません: {destination}（上書き時は--forceを指定）")
    if output_dir.exists() and not output_dir.is_dir():
        die(f"出力先がディレクトリではありません: {output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)
    staged = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", newline="\n",
                                         dir=output_dir, suffix=".tmp", delete=False) as temp:
            staged = Path(temp.name)
            json.dump(report, temp, ensure_ascii=True, indent=2, allow_nan=False)
            temp.write("\n")
        publish_file(staged, destination, args.force)
    finally:
        if staged is not None:
            staged.unlink(missing_ok=True)
    return destination


class ReportArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        # Let main preserve malformed CLI inputs in the same failure report.
        raise ValueError(message)


def main():
    parser = ReportArgumentParser(
        description="OCIセキュリティリストJSONを統合CSV（任意で用途別CSV）へ変換し、未変換ルールをJSONに保存します。OCIへの変更は行いません。"
    )
    parser.add_argument("--ingress", type=Path, help="ingress.json（JSON配列）")
    parser.add_argument("--egress", type=Path, help="egress.json（JSON配列）")
    parser.add_argument("--oci-get", type=Path, help="oci network security-list get のJSON出力")
    parser.add_argument("--output-dir", type=Path, default=Path("csv_export"), help="CSV出力先（既定: csv_export）")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--split", action="store_true", help="5用途別のCSVに分割する")
    mode.add_argument("--only", nargs="+", choices=list(CSV_FIELDS),
                      help="指定用途だけを個別CSVに出力（例: --only tcp service）")
    parser.add_argument("--force", action="store_true", help="既存CSVとレポートを上書き")
    args = argparse.Namespace()
    try:
        parser.parse_args(namespace=args)
        unconverted_count = export_csv(args)
    except (ValueError, OSError, csv.Error) as exc:
        print(f"エラー: {exc}", file=sys.stderr)
        try:
            destination = save_failed_report(args, exc)
        except (ValueError, OSError, csv.Error) as report_error:
            print(f"失敗した入力をJSONに保存できませんでした: {report_error}", file=sys.stderr)
        else:
            print(f"失敗した入力を保存しました: {destination}", file=sys.stderr)
        return 1
    if unconverted_count:
        print(f"未変換ルールが{unconverted_count}件あります。原文と理由を保存しました: "
              f"{args.output_dir / REPORT_FILENAME}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
