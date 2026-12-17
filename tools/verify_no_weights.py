"""Prove that an installed NOVA contains no model weights and no mock backend, and write the release manifest.
Usage: verify_no_weights.py <install-dir> <manifest-out.json> [installer.exe]"""
import hashlib, json, os, sys

WEIGHT_EXT = (".gguf", ".ggml", ".safetensors", ".onnx", ".pt", ".pth", ".bin")
MAX_FILE = 200 * 1024 * 1024  # no application file comes near this; model weights do


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


root, out = sys.argv[1], sys.argv[2]
files, problems = [], []
for d, _, names in os.walk(root):
    for n in names:
        p = os.path.join(d, n)
        rel, size = os.path.relpath(p, root).replace("\\", "/"), os.path.getsize(p)
        with open(p, "rb") as f:
            magic = f.read(4)
        if magic == b"GGUF" or n.lower().endswith(WEIGHT_EXT) or size > MAX_FILE:
            problems.append(f"possible model weights: {rel} ({size} bytes)")
        if "mock" in n.lower():
            problems.append(f"mock backend shipped: {rel}")
        files.append({"path": rel, "bytes": size, "sha256": sha(p)})
if not files:
    problems.append("install directory is empty")
manifest = {"model_weights_embedded": bool(problems), "installed_bytes": sum(f["bytes"] for f in files), "files": files}
if len(sys.argv) > 3:
    manifest["installer"] = {"name": os.path.basename(sys.argv[3]), "bytes": os.path.getsize(sys.argv[3]), "sha256": sha(sys.argv[3])}
    if manifest["installer"]["bytes"] > MAX_FILE:
        problems.append("installer is too large to be model-free")
        manifest["model_weights_embedded"] = True
json.dump(manifest, open(out, "w"), indent=2)
print("\n".join(problems) or f"OK: {len(files)} files, {manifest['installed_bytes']} bytes, no model weights, no mock")
sys.exit(1 if problems else 0)
