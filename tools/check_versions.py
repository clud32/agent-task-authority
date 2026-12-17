"""Check a workflow kit against REGISTRY.md without editing any files. Python 3.9+."""
import argparse
from hashlib import sha256
from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parents[1]
ROLES = ("审计与推理AI/agent.md", "执行AI/agent.md")
CORE = ("AUTHORITY.md", *ROLES)
TEMPLATES = ("任务登记簿", "任务配置", "任务卡", "执行回执", "审计意见")
MANUAL = "docs/使用与维护手册.md"


def check(root, compare=None):
    """Validate only current version declarations, leaving historical examples alone."""
    registry = (root / "REGISTRY.md").read_text(encoding="utf-8")
    versions = re.findall(r"^\| 当前版本 \| (v\d+(?:\.\d+)+) \|$", registry, re.M)
    if len(versions) != 1:
        raise ValueError("REGISTRY.md 应有唯一的当前版本")
    version = versions[0]
    errors = []
    history = re.findall(r"^\| \d{4}-\d\d-\d\d[^|\n]*\| (v[^|\n]+) \|", registry, re.M)
    if not history or history[-1] != version:
        errors.append(f"REGISTRY.md 末条修订记录应为 {version}")

    fields = {
        "README.md": r"^\*\*当前版本 \[([^\]]+)\]\(REGISTRY\.md#当前登记\)\*\*",
        "AUTHORITY.md": r"^版本 (\S+?)。",
        MANUAL: r"本手册对应 (\S+?)。",
    }
    for name in ROLES:
        fields[name] = r"采用\[通用权威体系 (\S+?)\]\(\.\./AUTHORITY\.md\)"
    templates = set(TEMPLATES)
    for folder in (root, compare):
        if folder is not None:
            templates.update(path.stem for path in (folder / "starter").glob("*.md"))
    for name in sorted(templates):
        fields[f"starter/{name}.md"] = r"^\| 采用的通用母本版本 \| ([^|\n]+) \|$"

    for name, pattern in fields.items():
        data = (root / name).read_bytes()
        text = data.decode("utf-8").replace("\r\n", "\n")
        found = re.findall(pattern, text, re.M)
        if found != [version]:
            errors.append(f"{name} 应为 {version}，实际读到 {found}")
        if name == "README.md":
            releases = "https://github.com/clud32/agent-task-authority/releases"
            archive = f"agent-task-authority-{version}.zip"
            for path in (f"tag/{version}", f"download/{version}/{archive}",
                         f"download/{version}/SHA256SUMS.txt"):
                if f"]({releases}/{path})" not in text:
                    errors.append(f"README.md 缺少对应的发行链接 {path}")
        if name in CORE:
            row = rf"^\| \[[^]]+\]\({re.escape(name)}\) \| ([^|\n]+) \| ([0-9a-f]{{64}}) \|$"
            if re.findall(row, registry, re.M) != [(version, sha256(data).hexdigest())]:
                errors.append(f"REGISTRY.md 中 {name} 的版本或 SHA-256 不符")
    if compare is not None:
        for name in ("REGISTRY.md", *fields):
            if (root / name).read_bytes() != (compare / name).read_bytes():
                errors.append(f"副本与母本不同 {compare / name}")
    if errors:
        raise ValueError("\n".join(errors))
    return version


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path, help="另查指定空白套件的登记簿、README、正文、角色、手册和模板")
    args = parser.parse_args()
    try:
        version = check(ROOT, args.compare)
    except (OSError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 1
    print(f"{version} 版本与核心文件摘要核对通过" + ("，副本一致" if args.compare else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
