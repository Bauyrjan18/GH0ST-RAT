from pathlib import Path
import yaml
files = sorted(Path("rules/sigma").glob("*.yml"))
if len(files) != 4:
    raise SystemExit("Expected four Stage 2 Sigma files")
for path in files:
    with path.open(encoding="utf-8-sig") as stream:
        doc = yaml.safe_load(stream)
    print(path,doc["logsource"],doc["detection"]["condition"])
print("Structure only. A backend replay is still required.")
