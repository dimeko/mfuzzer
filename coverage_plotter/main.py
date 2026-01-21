import argparse
import glob
import os
import re
import matplotlib.pyplot as plt


def parse_info_file(path):
    time_re = re.compile(r"EXEC_TIME:([\d\.]+)s")
    hits_re = re.compile(r"HITS: (\d+)")

    with open(path, "r") as f:
        content = f.read()

    time_match = time_re.search(content)
    hits_match = hits_re.search(content)

    if not time_match or not hits_match:
        raise ValueError("Malformed .info file")

    exec_time = float(time_match.group(1))
    hit_count = int(hits_match.group(1))

    if exec_time <= 0:
        raise ValueError("Execution time must be > 0 for log-scale plot")

    return exec_time, hit_count


def main():
    parser = argparse.ArgumentParser(
        description="Plot execution time vs edge coverage from .info files"
    )
    parser.add_argument(
        "coverage_dir",
        help="Directory containing coverage .info files",
    )
    parser.add_argument(
        "--output",
        help="Output file (e.g. coverage.pdf, coverage.png). If omitted, show interactively.",
    )

    args = parser.parse_args()
    coverage_dir = args.coverage_dir

    if not os.path.isdir(coverage_dir):
        raise RuntimeError(f"Not a directory: {coverage_dir}")

    info_files = glob.glob(os.path.join(coverage_dir, "*.info"))

    if not info_files:
        raise RuntimeError("No .info files found in directory")

    times = []
    hits = []

    for path in info_files:
        try:
            t, h = parse_info_file(path)
            times.append(t)
            hits.append(h)
        except Exception as e:
            print(f"[!] Skipping {path}: {e}")

    if not times:
        raise RuntimeError("No valid coverage data found")

    # Sort by time
    times, hits = zip(*sorted(zip(times, hits)))

    plt.figure()
    plt.plot(times, hits, marker="o")
    plt.xlabel("Execution Time (seconds)")
    plt.ylabel("Edge Coverage (HITS)")
    plt.title("Coverage Over Time")
    plt.xscale("log")  # 🔑 fuzzing-standard log time axis
    plt.grid(True, which="both", linestyle="--", linewidth=0.5)
    plt.tight_layout()

    if args.output:
        plt.savefig(args.output)
        print(f"[+] Plot saved to {args.output}")
    else:
        plt.show()


if __name__ == "__main__":
    main()