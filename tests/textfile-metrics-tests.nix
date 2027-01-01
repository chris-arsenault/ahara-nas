# Fast build-time check for nas-textfile-metrics.py:
#   1. Syntax-checks the rendered Python script (py_compile)
#   2. Verifies every metric name asserted in tests/nas-vm-*.nix actually exists
#      in the rendered script so metric typos fail in <2s instead of inside QEMU.
{
  pkgs,
  nasConfig,
}:
let
  execStart = nasConfig.systemd.services.nas-textfile-metrics.serviceConfig.ExecStart;
in
pkgs.runCommand "ahara-nas-textfile-metrics-tests"
  {
    nativeBuildInputs = [
      pkgs.python3
    ];
  }
  ''
    set -euo pipefail
    python3 - <<'PY'
    import pathlib, py_compile, re, sys

    exec_start = ${builtins.toJSON execStart}
    parts = exec_start.split()
    script_path = pathlib.Path(parts[-1])
    if not script_path.is_file():
        sys.exit(f"ERROR: textfile metrics script not found: {script_path}")

    # 1. Compile-check rendered Python script (write .pyc into writable /tmp)
    py_compile.compile(str(script_path), cfile="/tmp/nas-textfile-metrics.pyc", doraise=True)
    script_src = script_path.read_text()

    # Collect all metric names emitted by nas-textfile-metrics.py
    emitted = set(re.findall(r"\b(nas_[a-z0-9_]+)\b", script_src))
    required_core = {
        "nas_update_rollback_total",
        "nas_update_quarantined",
        "nas_service_memory_current_bytes",
        "nas_cert_expiry_timestamp_seconds",
    }
    missing_core = required_core - emitted
    if missing_core:
        sys.exit(f"ERROR: nas-textfile-metrics missing expected metrics: {sorted(missing_core)}")

    # 2. Cross-check every nas_* metric asserted against nas_custom.prom in VM tests
    for vm_file in [
        pathlib.Path("${./nas-vm-core.nix}"),
        pathlib.Path("${./nas-vm-k3s.nix}"),
    ]:
        if not vm_file.is_file():
            continue
        text = vm_file.read_text()
        for m in re.finditer(r"grep\s+-q\s+'?\^(nas_[a-z0-9_]+)", text):
            metric = m.group(1)
            if metric not in emitted:
                sys.exit(f"ERROR: {vm_file.name} asserts '{metric}' which is not emitted by nas-textfile-metrics.py")

    print(f"OK: nas-textfile-metrics.py compiled cleanly ({len(emitted)} metrics verified).")
    PY
    touch "$out"
  ''
