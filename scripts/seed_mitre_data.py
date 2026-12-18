import sys
import json
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import settings
from app.services.mitre.technique_lookup import TechniqueLookup
from app.services.mitre.tactic_categorizer import TacticCategorizer


def print_header(text: str):
    print("\n" + "=" * 60)
    print(text)
    print("=" * 60)


def build_enterprise_attack_json() -> dict:
    lookup = TechniqueLookup()
    categorizer = TacticCategorizer()

    techniques = []
    for technique_id, data in lookup.TECHNIQUE_DATABASE.items():
        techniques.append({
            "technique_id": technique_id,
            "name": data["name"],
            "tactic": data["tactic"],
            "tactic_id": data["tactic_id"],
            "is_sub_technique": lookup.is_sub_technique(technique_id),
            "parent_technique": lookup.get_parent_technique(technique_id),
        })

    tactics = []
    for tactic_name, order in categorizer.TACTIC_ORDER.items():
        tactics.append({
            "tactic": tactic_name,
            "kill_chain_order": order,
            "description": categorizer.TACTIC_DESCRIPTIONS.get(tactic_name, ""),
            "technique_count": sum(1 for t in techniques if t["tactic"] == tactic_name),
        })

    tactics_sorted = sorted(tactics, key=lambda x: x["kill_chain_order"])

    return {
        "framework": "MITRE ATT&CK Enterprise",
        "version": "local-subset-v1",
        "source": "SOC Insight AI built-in technique database",
        "total_tactics": len(tactics_sorted),
        "total_techniques": len(techniques),
        "tactics": tactics_sorted,
        "techniques": sorted(techniques, key=lambda x: x["technique_id"]),
    }


def write_mitre_json(data: dict, output_path: Path):
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def validate_data_integrity(data: dict) -> bool:
    issues = []

    if data["total_techniques"] != len(data["techniques"]):
        issues.append("Technique count mismatch")

    if data["total_tactics"] != len(data["tactics"]):
        issues.append("Tactic count mismatch")

    technique_ids = [t["technique_id"] for t in data["techniques"]]
    if len(technique_ids) != len(set(technique_ids)):
        issues.append("Duplicate technique IDs found")

    valid_tactics = {t["tactic"] for t in data["tactics"]}
    for technique in data["techniques"]:
        if technique["tactic"] not in valid_tactics:
            issues.append(f"Technique {technique['technique_id']} references unknown tactic '{technique['tactic']}'")

    if issues:
        print("  Data integrity issues found:")
        for issue in issues:
            print(f"    - {issue}")
        return False

    return True


def print_summary(data: dict):
    print_header("MITRE ATT&CK Data Summary")
    print(f"  Framework: {data['framework']}")
    print(f"  Total tactics: {data['total_tactics']}")
    print(f"  Total techniques: {data['total_techniques']}")
    print("\n  Techniques per tactic:")
    for tactic in data["tactics"]:
        print(f"    {tactic['kill_chain_order']:>2}. {tactic['tactic']:<25} {tactic['technique_count']:>3} techniques")


def main():
    print_header("SOC Insight AI - MITRE ATT&CK Data Seeding")

    print("  Building technique database from built-in lookup tables...")
    data = build_enterprise_attack_json()

    print("  Validating data integrity...")
    if not validate_data_integrity(data):
        print("\n  ERROR: Data validation failed. Aborting.")
        sys.exit(1)
    print("  Validation passed.")

    output_path = settings.MITRE_DIR / "enterprise_attack.json"
    print(f"\n  Writing data to {output_path}...")
    write_mitre_json(data, output_path)
    print("  Write complete.")

    print_summary(data)

    print_header("Seeding complete")
    print(f"  MITRE ATT&CK technique data is available at: {output_path}")
    print(f"  File size: {output_path.stat().st_size:,} bytes")
    print()


if __name__ == "__main__":
    main()