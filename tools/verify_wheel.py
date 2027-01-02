"""Check the controller wheel against the reviewed, flat Python source tree."""

import argparse
import ast
from pathlib import Path
import re
from zipfile import ZipFile


def verify(root: Path, wheel: Path) -> None:
    package = root / "toinex_cd"
    tree = ast.parse((package / "__init__.py").read_bytes())
    version, = (ast.literal_eval(node.value) for node in tree.body
                if isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "__version__")
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("Expected a numeric controller release")
    distribution = "toinex_pull_cd-" + version
    if wheel.name != distribution + "-py3-none-any.whl":
        raise ValueError("Unexpected controller wheel name")
    prefix = distribution + ".dist-info/"
    metadata = {prefix + name for name in
                ("METADATA", "WHEEL", "entry_points.txt", "RECORD", "top_level.txt")}
    files = {path.relative_to(root).as_posix(): path for path in package.glob("*.py")}
    files[prefix + "licenses/LICENSE"] = root / "LICENSE"
    with ZipFile(wheel) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)) or set(names) != metadata | files.keys():
            raise ValueError("Missing, duplicate or unexpected wheel entries. Build in a fresh checkout.")
        for name, path in files.items():
            if path.is_symlink() or not path.is_file():
                raise ValueError("Expected regular source files")
            if archive.getinfo(name).file_size != path.stat().st_size or archive.read(name) != path.read_bytes():
                raise ValueError("Wheel contents differ from the checkout")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    output = parser.parse_args().directory
    wheels = list(output.glob("*.whl"))
    if len(wheels) != 1:
        parser.error("expected one wheel in the output directory")
    verify(Path(__file__).resolve().parents[1], wheels[0])
    print("Verified controller sources and license in", wheels[0].name)
