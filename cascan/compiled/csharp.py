"""Calls in the assemblies that the C# compiler builds from the pinned sources, read by tools-src/ilcalls from IL and the
sequence points of the portable debug symbols."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent.parent / "frontends" / "ilcalls"


def calls(root: Path, build: Path, tools: Path, project: str, prefix: str, log):
    dotnet = tools / "dotnet" / ("dotnet.exe" if os.name == "nt" else "dotnet")
    dotnet = str(dotnet) if dotnet.exists() else "dotnet"
    e = {**os.environ, "NUGET_PACKAGES": str(tools / "nuget"), "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "DOTNET_NOLOGO": "1",
         "DOTNET_ROOT": str(tools / "dotnet"), "DOTNET_CLI_HOME": str(tools / "dotnet-home")}
    run = lambda *a, cwd: subprocess.run([dotnet, *a], cwd=cwd, env=e, capture_output=True, text=True, encoding="utf-8", errors="replace")
    reader = build / "reader"
    r = run("build", "-c", "Release", "-o", str(reader), cwd=SRC)
    if r.returncode:
        raise RuntimeError("ilcalls: " + r.stdout[-600:])
    sdk = root / "global.json"
    older = ["-p:LangVersion=13"] if "@" in root.name else []      # an older release pins an older SDK and language version
    if older and sdk.exists():
        sdk.unlink()
    out = build / "client"
    if not (out / "done").exists():
        r = run("build", project, "-c", "Debug", "--artifacts-path", str(out), "-p:TreatWarningsAsErrors=false", "-p:DebugType=portable",
                "-p:DeterministicSourcePaths=false", *older, cwd=root)
        log(r.stdout[-1500:])
        if r.returncode:
            raise RuntimeError("client build: " + r.stdout[-600:])
        (out / "done").write_text("")
    p = subprocess.run([dotnet, str(reader / "ilcalls.dll"), str(out / "bin"), prefix, str(root)], env=e, stdout=subprocess.PIPE, text=True,
                       encoding="utf-8", check=True)
    for line in p.stdout.splitlines():
        yield json.loads(line)
