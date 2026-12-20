"""Воспроизводимый стенд native-декомпиляции и наблюдения (этапы 1–3).

python dev_tools/benchmarks/decompiler_bench.py build --out reports/native/build
python dev_tools/benchmarks/decompiler_bench.py measure --build reports/native/build --out reports/native/baseline
python dev_tools/benchmarks/decompiler_bench.py compare --before reports/native/baseline --after reports/native/repeat
"""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from analyzer.rizin import SessionLimits
from bench.native import compare_runs, measure_suite, summary_table
from bench.native_observe import compare_observations, observe_suite
from bench.native_build import ARCHES, OPTIMIZATIONS, build_suite, save_json
from bench.native_artifacts import compact


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Native baseline: сборка, измерение, парное сравнение")
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("build", help="собрать только доверенный корпус, не запускать DLL")
    build.add_argument("--out", type=Path, required=True)
    build.add_argument("--msvc-root", type=Path)
    build.add_argument("--arch", choices=ARCHES, nargs="+", default=list(ARCHES))
    build.add_argument("--optimization", choices=OPTIMIZATIONS, nargs="+", default=list(OPTIMIZATIONS))
    measure = commands.add_parser("measure", help="измерить существующую сборку, без перекомпиляции")
    measure.add_argument("--build", type=Path, required=True)
    measure.add_argument("--out", type=Path, required=True)
    measure.add_argument("--symbols", choices=("none", "pdb"), nargs="+", default=["none", "pdb"])
    measure.add_argument("--timeout", type=float, default=30)
    measure.add_argument("--analysis-timeout", type=float, default=120)
    measure.add_argument("--observe", action="store_true", help="нормализовать сохранённый вывод без новых команд")
    observe = commands.add_parser("observe", help="нормализовать существующий transcript без запуска Rizin")
    observe.add_argument("--measurement", type=Path, required=True)
    observe.add_argument("--out", type=Path, required=True)
    observe.add_argument("--previous", type=Path, help="предыдущая модель для истории фактов")
    observations = commands.add_parser("compare-observations", help="сравнить нормализованные модели")
    observations.add_argument("--before", type=Path, required=True)
    observations.add_argument("--after", type=Path, required=True)
    observations.add_argument("--out", type=Path)
    compare = commands.add_parser("compare", help="сравнить измерения на одних и тех же DLL")
    compare.add_argument("--before", type=Path, required=True)
    compare.add_argument("--after", type=Path, required=True)
    compare.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "build":
            result = build_suite(args.out, arches=args.arch, optimizations=args.optimization, msvc_root=args.msvc_root)
            print(f"Сборок: {len(result['variants'])}; build_id={result['build_id']}")
        elif args.command == "measure":
            limits = SessionLimits(command_timeout=args.timeout, analysis_timeout=args.analysis_timeout)
            result = measure_suite(args.build, args.out, symbols=args.symbols, limits=limits,
                                   progress=lambda case: print(case, flush=True))
            print(summary_table(result))
            if args.observe:
                observed = observe_suite(args.out, args.out / "observations", progress=lambda c: print(c, flush=True))
                print(f"Нормализовано функций: {observed['functions']}")
            if result["status"] in ("complete", "complete-with-diagnostics"):
                compact(args.out)
            return 0 if result["status"] in ("complete", "complete-with-diagnostics") else 1
        elif args.command == "observe":
            result = observe_suite(args.measurement, args.out, previous=args.previous,
                                   progress=lambda c: print(c, flush=True))
            print(f"Нормализовано функций: {result['functions']}")
            compact(args.out)
        else:
            result = (compare_observations(args.before, args.after) if args.command == "compare-observations"
                      else compare_runs(args.before, args.after))
            if args.out:
                save_json(args.out, result)
            print(json.dumps(result, indent=2, ensure_ascii=False))
    except (OSError, ValueError, RuntimeError, KeyError, TypeError) as exc:
        print(f"Ошибка стенда: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
