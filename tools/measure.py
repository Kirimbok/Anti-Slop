import collections
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import analyzer  # noqa: E402


def main() -> int:
    corpus = Path(sys.argv[1])
    out = Path(sys.argv[2]) if len(sys.argv) > 2 else corpus / "_results"
    out.mkdir(parents=True, exist_ok=True)
    names = sys.argv[3:] or sorted(p.name for p in corpus.iterdir() if p.is_dir() and not p.name.startswith("_"))
    total = collections.Counter()
    for name in names:
        start = time.time()
        files = list(analyzer.iter_python_files([str(corpus / name)]))
        findings = []
        for f in files:
            try:
                findings.extend(analyzer.analyze_file(f))
            except Exception as e:
                print(f"  ERROR {f}: {e!r}", flush=True)
        counts = collections.Counter(f.rule for f in findings)
        total.update(counts)
        (out / f"{name}.json").write_text(
            json.dumps([f.to_dict() for f in findings], ensure_ascii=False, indent=1), encoding="utf-8"
        )
        print(
            f"{name}: files={len(files)} findings={len(findings)} time={time.time() - start:.1f}s "
            + " ".join(f"{k}={v}" for k, v in sorted(counts.items())),
            flush=True,
        )
    print("TOTAL", " ".join(f"{k}={v}" for k, v in sorted(total.items())), sum(total.values()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
