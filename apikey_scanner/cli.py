"""CLI."""
import argparse, sys
from .scanner import scan_dir, scan_file
from pathlib import Path

def main():
    p = argparse.ArgumentParser()
    p.add_argument("path", default=".", nargs="?")
    p.add_argument("--verbose", "-v", action="store_true")
    args = p.parse_args()

    if not Path(args.path).exists():
        print(f"Error: {args.path} not found"); sys.exit(1)

    print(f"Scanning {args.path}...")
    results = scan_dir(args.path)

    if not results:
        print("\n✅ No secrets found!")
    else:
        print(f"\n🚫 Found {len(results)} potential secrets!\n")
        for f in results:
            icon = "🔴" if f.severity == "high" else "🟡"
            print(f"  {icon} [{f.type}] {f.file}:{f.line} = {f.value}")
        high = [f for f in results if f.severity == "high"]
        if high: print(f"\n⚠️ {len(high)} HIGH severity!"); sys.exit(1)

if __name__ == "__main__": main()
