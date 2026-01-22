import argparse
import glob
import os
import re
import matplotlib.pyplot as plt


def parse_info_file(file_line):
    time_re = re.compile(r"ELAPSED_TIME:([\d\.]+)s")
    hits_re = re.compile(r"HITS:(\d+)")

    time_match = time_re.search(file_line)
    hits_match = hits_re.search(file_line)

    if not time_match or not hits_match:
        return None, None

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
        "coverage_file",
        help="Directory containing coverage .info files",
    )
    parser.add_argument(
        "--output",
        help="Output file (e.g. coverage.pdf, coverage.png). If omitted, show interactively.",
    )

    args = parser.parse_args()
    coverage_file = args.coverage_file

    if not os.path.isfile(coverage_file):
        raise RuntimeError(f"Not a directory: {coverage_file}")

    cov_file = open(coverage_file)

    if not cov_file:
        raise RuntimeError("No coverage files found in directory")

    times = []
    hits = []

    while True:
        try:
            t, h = parse_info_file(cov_file.readline())
            if t is None and h is None:
                break
            times.append(t)
            hits.append(h)
        except Exception as e:
            print(f"[!] Error parsing coverage file: {e}")
            break

    if not times:
        raise RuntimeError("No valid coverage data found")

    # Sort by time
    times, hits = zip(*sorted(zip(times, hits)))

    plt.figure()
    plt.plot(times, hits)
    plt.xlabel("Execution Time (seconds)")
    plt.ylabel("Edge Coverage (HITS)")
    plt.title("Coverage Over Time")
    plt.xscale("log")
    plt.grid(True, which="both", linestyle="--", linewidth=0.5)
    plt.tight_layout()

    if args.output:
        plt.savefig(args.output)
        print(f"[+] Plot saved to {args.output}")
    else:
        plt.show()


if __name__ == "__main__":
    main()