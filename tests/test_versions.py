from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from check_versions import CORE, MANUAL, check


class KitVersions(unittest.TestCase):
    def test_current_kit(self):
        check(ROOT)

    def test_stale_template_and_modified_core(self):
        with TemporaryDirectory() as tmp:
            copy = Path(tmp)
            for name in ("REGISTRY.md", "README.md", *CORE, MANUAL):
                (copy / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / name, copy / name)
            shutil.copytree(ROOT / "starter", copy / "starter")
            version = check(ROOT, compare=copy)
            readme = copy / "README.md"
            page = readme.read_bytes()
            readme.write_bytes(page.replace(f"download/{version}/".encode(), b"download/v0.0/"))
            with self.assertRaisesRegex(ValueError, "README.md"):
                check(copy)
            readme.write_bytes(page)
            template = copy / "starter/任务登记簿.md"
            original = template.read_bytes()
            template.write_bytes(original.replace(version.encode(), b"v0.0"))
            with self.assertRaisesRegex(ValueError, "任务登记簿"):
                check(copy)
            template.write_bytes(original)
            authority = copy / "AUTHORITY.md"
            authority.write_bytes(authority.read_bytes() + b"\n")
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                check(copy)
            with self.assertRaisesRegex(ValueError, "AUTHORITY.md"):
                check(ROOT, compare=copy)
