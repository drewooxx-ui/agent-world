import json
from pathlib import Path
sc = json.loads(Path("seams/billing-api.schema.json").read_text(encoding="utf-8"))
assert sc["properties"]["net_paid_cents"]["type"] == "integer" and sc["properties"]["net_paid_cents"]["minimum"] == 0
print("BIL-01 PASS")
