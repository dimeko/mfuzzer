import argparse
import glob
import os
import re
import matplotlib.pyplot as plt


def parse_info_file(file_line):
    time_re = re.compile(r"ELAPSED_TIME:([\d\.]+)(s|ms)")
    hits_re = re.compile(r"HITS:(\d+)")
    unique_edges_re = re.compile(r"UNIQUE_HITS:(\d+)")

    time_match = time_re.search(file_line)
    hits_match = hits_re.search(file_line)
    unique_edges_match = unique_edges_re.search(file_line)

    if not time_match or not hits_match or not unique_edges_match:
        return None, None, None

    exec_time = float(time_match.group(1))
    hit_count = int(hits_match.group(1))
    unique_edges = int(unique_edges_match.group(1))

    if exec_time <= 0:
        raise ValueError("Execution time must be > 0 for log-scale plot")

    return exec_time, hit_count, unique_edges


def main():
    parser = argparse.ArgumentParser(
        description="Plot execution time vs edge coverage from .info files"
    )
    parser.add_argument(
        "coverage_file",
        help="Directory containing coverage .info files",
    )
    parser.add_argument(
        "--output-dir",
        help="Output dir.",
    )

    args = parser.parse_args()
    coverage_file = args.coverage_file
    output_dir = args.output_dir

    if not os.path.isfile(coverage_file):
        raise RuntimeError(f"Not a file: {coverage_file}")
    
    if not os.path.isdir(output_dir):
        raise RuntimeError(f"Not a directory: {output_dir}")

    cov_file = open(coverage_file)

    if not cov_file:
        raise RuntimeError("No coverage files found in directory")

    times1 = []
    hits = []

    times2 = []
    unique= []

    times3 = []
    hits2 = []

    while True:
        try:
            t, h, u = parse_info_file(cov_file.readline())
            print(t, h, u)
            if t is None and h is None:
                break
            times1.append(t)
            times2.append(t)
            times3.append(t)
            hits.append(h)
            hits2.append(h)
            unique.append(u)
        except Exception as e:
            print(f"[!] Error parsing coverage file: {e}")
            break

    if not times1 or not times2:
        raise RuntimeError("No valid coverage data found")

    # Sort by time
    times1, hits = zip(*sorted(zip(times1, hits)))

    times2, unique = zip(*sorted(zip(times2, unique)))

    times3, hits2 = zip(*sorted(zip(times3, hits2)))
    cov_growth_time = []
    cov_growth_hits = []
    current_edges_value = hits2[0]
    for idx, _h in enumerate(hits2):
        cov_growth_time.append(times3[idx])
        if _h > current_edges_value:
            current_edges_value = _h
            cov_growth_hits.append(_h)
        else:
            cov_growth_hits.append(current_edges_value)

    plt.figure()
    plt.plot(times1, hits)
    plt.xlabel("Execution Time (seconds)")
    plt.ylabel("Edge Coverage (HITS)")
    plt.title("Coverage Over Time")
    plt.xscale("log")
    plt.grid(True, which="both", linestyle="--", linewidth=0.5)
    plt.tight_layout()

    if output_dir:
        plt.savefig(os.path.join(output_dir, "hits_time.png"))
        print(f"[+] Hits plot saved to {output_dir}")
    else:
        plt.show()

    plt.figure()
    plt.plot(times2, unique)
    plt.xlabel("Execution Time (seconds)")
    plt.ylabel("Unique Edges (HITS)")
    plt.title("Unique Edges Count Over Time")
    plt.xscale("log")
    plt.grid(True, which="both", linestyle="--", linewidth=0.5)
    plt.tight_layout()

    if output_dir:
        plt.savefig(os.path.join(output_dir, "unique_edges_time.png"))
        print(f"[+] Unique Edges plot saved to {output_dir}")
    else:
        plt.show()

    plt.figure()
    plt.plot(cov_growth_time, cov_growth_hits)
    plt.xlabel("Execution Time (seconds)")
    plt.ylabel("Coverage Growth (HITS)")
    plt.title("Coverage Growth Overtime")
    plt.xscale("log")
    plt.grid(True, which="both", linestyle="--", linewidth=0.5)
    plt.tight_layout()

    if output_dir:
        plt.savefig(os.path.join(output_dir, "coverage_growth.png"))
        print(f"[+] Unique Edges plot saved to {output_dir}")
    else:
        plt.show()




if __name__ == "__main__":
    main()