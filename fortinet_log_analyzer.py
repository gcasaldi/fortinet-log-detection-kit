# fortinet_log_analyzer.py

LOG_PATH = "sample_logs/fortinet_sample.log"

SENSITIVE_PORTS = {22, 3389, 445, 1433, 3306}

def parse_log_line(line):
    """
    Esempio di riga finta tipo:
    2025-11-21T10:15:03 action=deny srcip=10.0.0.5 dstip=8.8.8.8 srcport=51542 dstport=22 policyid=3 app=ssh
    """
    parts = line.strip().split()
    data = {}
    if not parts:
        return None

    data["timestamp"] = parts[0]

    for p in parts[1:]:
        if "=" in p:
            k, v = p.split("=", 1)
            data[k] = v

    # cast porte a int se ci sono
    for key in ["srcport", "dstport", "policyid"]:
        if key in data:
            try:
                data[key] = int(data[key])
            except ValueError:
                pass

    return data

def load_logs(path):
    events = []
    import sys

    try:
        if path == "-":
            f = sys.stdin
            for line in f:
                ev = parse_log_line(line)
                if ev:
                    events.append(ev)
        else:
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    ev = parse_log_line(line)
                    if ev:
                        events.append(ev)
    except FileNotFoundError:
        print(f"Log file not found: {path}", file=sys.stderr)
        # return None to allow caller to distinguish missing file vs empty file
        return None
    except Exception as e:
        print(f"Error reading log file {path}: {e}", file=sys.stderr)
        return None

    return events

def basic_stats(events):
    total = len(events)
    allow = sum(1 for e in events if e.get("action") == "allow")
    deny = sum(1 for e in events if e.get("action") == "deny")

    print(f"Total events: {total}")
    print(f"Allowed: {allow}")
    print(f"Denied:  {deny}")

def top_src_ips(events, top_n=5):
    from collections import Counter
    c = Counter(e.get("srcip") for e in events if e.get("srcip"))
    print(f"\nTop {top_n} source IPs:")
    for ip, count in c.most_common(top_n):
        print(f"  {ip}: {count} events")

def sensitive_ports(events):
    print("\nEvents to sensitive ports:")
    for e in events:
        dstport = e.get("dstport")
        if isinstance(dstport, int) and dstport in SENSITIVE_PORTS:
            print(f"{e.get('timestamp')} {e.get('srcip')} -> {e.get('dstip')}:{dstport} ({e.get('action')})")

if __name__ == "__main__":
    import argparse
    import sys

    parser = argparse.ArgumentParser(description="Analizza i log Fortinet e mostra statistiche semplici")
    parser.add_argument("--log", "-l", default=LOG_PATH, help="Percorso al file di log da analizzare")
    args = parser.parse_args()

    events = load_logs(args.log)
    # events == None means file missing or an IO error
    if events is None:
        print("Impossibile aprire il file di log. Controlla il percorso.", file=sys.stderr)
        sys.exit(1)

    if not events:
        print("Attenzione: file di log vuoto o nessun evento caricato.", file=sys.stderr)

    basic_stats(events)
    top_src_ips(events)
    sensitive_ports(events)

